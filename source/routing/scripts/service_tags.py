"""Group presentation tags by registrable domain using the bundled PSL.

Only tags change for IP grouping: matchers, address coverage and source attribution
are preserved. Domain finalize may also invent safe parent matchers.
PSL source/license are recorded in config/public_suffix_list.dat.
"""
from collections import defaultdict
from functools import lru_cache
import ipaddress
from pathlib import Path
import re

PSL = Path(__file__).resolve().parent.parent / 'config/public_suffix_list.dat'

@lru_cache(maxsize=1)
def suffixes():
    exact, wildcard, exceptions = set(), set(), set()
    for line in PSL.read_text().splitlines():
        value = line.strip()
        if not value or value.startswith('//'):
            continue
        target = exceptions if value.startswith('!') else wildcard if value.startswith('*.') else exact
        value = value.removeprefix('!').removeprefix('*.')
        target.add(value.encode('idna').decode('ascii').lower())
    return exact, wildcard, exceptions

@lru_cache(maxsize=8192)
def service_tag(tag):
    try:
        ipaddress.ip_address(tag)
        return tag
    except ValueError:
        pass
    host = tag.rstrip('.').lower()
    if '.' not in host or not re.fullmatch(r'[a-z0-9.-]+', host):
        return tag
    labels = host.split('.')
    if any(not part or part.startswith('-') or part.endswith('-') for part in labels):
        return tag
    # Government services are deliberately grouped under gov.ru, although
    # the PSL treats gov.ru as a public suffix for cookie/security boundaries.
    if host == 'gov.ru' or host.endswith('.gov.ru'):
        return 'gov.ru'
    exact, wildcard, exceptions = suffixes()
    size = 1
    for i in range(len(labels)):
        suffix = '.'.join(labels[i:])
        if suffix in exceptions:
            size = len(labels) - i - 1
            break
        if suffix in exact:
            size = max(size, len(labels) - i)
        if i > 0 and suffix in wildcard:
            size = max(size, len(labels) - i + 1)
    return '.'.join(labels[-(size + 1):]) if len(labels) > size else tag


def group_rules(data, field):
    groups = {}
    for rule in data['rules']:
        if set(rule) != {'ruleTag', field}:
            raise ValueError('Service grouping requires ruleTag/' + field + ' fragments')
        tag = service_tag(rule['ruleTag'])
        groups.setdefault(tag, set()).update(rule[field])
    return {**data, 'rules': [{'ruleTag': tag, field: sorted(values, key=(lambda value: (ipaddress.ip_network(value).version, int(ipaddress.ip_network(value).network_address), ipaddress.ip_network(value).prefixlen)) if field == 'ip' else None)}
                            for tag, values in sorted(groups.items()) if values]}


def sibling_parent(host):
    """Return a one-label-up parent for host when it stays under the same registrable.

    Intermediate parents (e.g. img.avito.st) and registrable parents (e.g. mts.ru)
    are returned; callers still require ≥2 observed siblings before inventing
    domain:parent. ASN exclusions are not consulted here — excluded leaves are
    filtered out before collapse, but inventing a parent that would also cover an
    excluded hostname is allowed.
    """
    host = host.rstrip('.').lower()
    labels = host.split('.')
    if len(labels) < 3:
        return None
    parent = '.'.join(labels[1:])
    if service_tag(parent) != service_tag(host):
        return None
    return parent


def covers_host(matcher, host):
    """Whether an Xray domain matcher would match host (mirrors domain_coverage.cjs)."""
    if not isinstance(matcher, str) or ':' not in matcher:
        return False
    kind, text = matcher.split(':', 1)
    host = host.lower().rstrip('.')
    text = text.lower().rstrip('.')
    if not text:
        return False
    if kind == 'keyword':
        return text in host
    if kind == 'full':
        return host == text
    if kind == 'domain':
        return host == text or host.endswith('.' + text)
    return False


def _collapse_parents(hosts, excluded=()):
    """Parents with ≥2 observed children. Excluded child hosts do not block invent.

    A parent whose own hostname is excluded is not invented: publishing
    domain:forbes.ru while forbes.ru is excluded would route that host.
    """
    blocked = {host.lower() for host in excluded}
    by_parent = defaultdict(set)
    for host in hosts:
        parent = sibling_parent(host)
        if parent:
            by_parent[parent].add(host)
        # Also consider collapsing directly to the registrable (eTLD+1 / gov.ru).
        registrable = service_tag(host)
        if registrable != host and '.' in registrable:
            by_parent[registrable].add(host)
    return {parent for parent, members in by_parent.items()
            if len(members) >= 2 and parent not in blocked}, by_parent


def generalize_siblings(data, excluded=()):
    """Replace ≥2 sibling domain: hosts with one domain:parent matcher.

    Invents intermediate and registrable (eTLD+1) parents from the matchers
    already present. An excluded child does not block inventing a parent that
    is not itself excluded. A parent hostname that is itself excluded is not
    invented, so its remaining children stay as leaf matchers. Prefers the
    broadest parent so domain:mts.ru wins over domain:a.mts.ru when both qualify.
    """
    hosts = []
    for rule in data['rules']:
        if set(rule) != {'ruleTag', 'domain'}:
            raise ValueError('Sibling generalization requires ruleTag/domain fragments')
        for value in rule['domain']:
            if isinstance(value, str) and value.startswith('domain:'):
                hosts.append(value.split(':', 1)[1].lower())
    parents, by_parent = _collapse_parents(hosts, excluded)
    if not parents:
        return data
    # Prefer the broadest parent (eTLD+1 before intermediate).
    selected = set()
    for parent in sorted(parents, key=lambda value: (value.count('.'), value)):
        if any(parent == other or parent.endswith('.' + other) for other in selected):
            continue
        selected.add(parent)
    covered = {host for parent in selected for host in by_parent[parent]}
    groups = defaultdict(set)
    for rule in data['rules']:
        tag = rule['ruleTag']
        for value in rule['domain']:
            if not isinstance(value, str) or ':' not in value:
                groups[tag].add(value)
                continue
            kind, host = value.split(':', 1)
            host = host.lower()
            if kind == 'domain' and host in covered:
                continue
            groups[tag].add(f'{kind}:{host}' if kind in ('domain', 'full', 'keyword') else value)
    for parent in selected:
        groups[service_tag(parent)].add('domain:' + parent)
    return {'rules': [{'ruleTag': tag, 'domain': sorted(values)}
                      for tag, values in sorted(groups.items()) if values]}


def respect_exclusions(data, excluded):
    """Narrow or drop matchers that would route ASN-excluded hostnames.

    Used before collapse. After invent, ancestor narrowing is not repeated:
    an invented domain:parent may cover an excluded child, and converting it
    back to full:parent would uncover the non-excluded siblings.
    """
    blocked = set(excluded)
    rules = []
    for rule in data['rules']:
        if set(rule) != {'ruleTag', 'domain'}:
            raise ValueError('Exclusion narrowing requires ruleTag/domain fragments')
        matchers = []
        for value in rule['domain']:
            if not any(covers_host(value, host) for host in excluded):
                matchers.append(value)
                continue
            kind, text = value.split(':', 1) if isinstance(value, str) and ':' in value else ('', '')
            if kind == 'domain' and text not in blocked:
                matchers.append('full:' + text)
        if matchers:
            rules.append({'ruleTag': rule['ruleTag'], 'domain': sorted(set(matchers))})
    return {**data, 'rules': rules}


def drop_excluded_host_matchers(data, excluded):
    """Drop domain:/full: matchers whose own hostname is ASN-excluded.

    Invent can emit domain:forbes.ru from non-excluded children. That matcher
    must not be published while forbes.ru itself is excluded.
    """
    blocked = {host.lower() for host in excluded}
    if not blocked:
        return data
    rules = []
    for rule in data['rules']:
        if set(rule) != {'ruleTag', 'domain'}:
            raise ValueError('Exclusion drop requires ruleTag/domain fragments')
        matchers = []
        for value in rule['domain']:
            if isinstance(value, str) and ':' in value:
                kind, host = value.split(':', 1)
                if kind in ('domain', 'full') and host.lower() in blocked:
                    continue
            matchers.append(value)
        if matchers:
            rules.append({'ruleTag': rule['ruleTag'], 'domain': sorted(set(matchers))})
    return {**data, 'rules': rules}


def _matcher_covers(broad, narrow):
    """Conservative matcher containment, matching domain_coverage.cjs covers()."""
    if not isinstance(broad, str) or not isinstance(narrow, str):
        return False
    if broad != broad.lower() or narrow != narrow.lower() or ':' not in broad or ':' not in narrow:
        return False
    broad_kind, broad_text = broad.split(':', 1)
    narrow_kind, narrow_text = narrow.split(':', 1)
    if not broad_text or not narrow_text:
        return False
    if broad_kind not in ('full', 'domain', 'keyword') or narrow_kind not in ('full', 'domain', 'keyword'):
        return False
    if broad_kind == 'keyword':
        return broad_text in narrow_text
    if narrow_kind == 'keyword':
        return False
    if broad_kind == 'full':
        return narrow_kind == 'full' and broad_text == narrow_text
    return narrow_text == broad_text or narrow_text.endswith('.' + broad_text)


def minimize_domain_rules(data):
    """Drop matchers already covered by a broader generated matcher.

    After invent, domain:jivo.ru covers a leftover full:jivo.ru from pre-collapse
    narrowing. Compact runs before invent, so this pass is what clears that full:.
    """
    rules = data['rules']
    candidates = [(group, index, value)
                  for group, rule in enumerate(rules)
                  for index, value in enumerate(rule['domain'])]
    candidates.sort(key=lambda row: (rules[row[0]]['ruleTag'], row[2], row[1]))
    kept = set()
    for i, current in enumerate(candidates):
        group, index, value = current
        if any(j != i and _matcher_covers(other[2], value)
               and (not _matcher_covers(value, other[2]) or j < i)
               for j, other in enumerate(candidates)):
            continue
        kept.add((group, index, value))
    minimized = []
    for group, rule in enumerate(rules):
        domain = sorted({value for row_group, index, value in kept if row_group == group})
        if domain:
            minimized.append({'ruleTag': rule['ruleTag'], 'domain': domain})
    minimized.sort(key=lambda rule: rule['ruleTag'])
    return {**data, 'rules': minimized}


def finalize_domain_rules(data, excluded=()):
    """Sibling/registrable collapse, then drop excluded host matchers and dedup.

    Collapse may invent domain:parent even when an excluded child falls under
    that parent. It must not publish domain: or full: for a host that is itself
    excluded. Publish then minimizes so a leftover full: covered by the invented
    domain: parent is removed.
    """
    collapsed = group_rules(generalize_siblings(data, excluded), 'domain')
    return drop_excluded_host_matchers(collapsed, excluded)
