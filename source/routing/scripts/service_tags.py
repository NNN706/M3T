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

    Intermediate parents deeper than eTLD+1 are always eligible (e.g. img.avito.st).
    Parents equal to the registrable (e.g. mts.ru) are returned too; callers must
    still enforce ≥2 siblings and exclusion safety before inventing domain:parent.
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


def _safe_parents(hosts, excluded):
    """Parents with ≥2 observed children that do not cover ASN-excluded hosts."""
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
            if len(members) >= 2
            and not any(covers_host('domain:' + parent, host) for host in excluded)}, by_parent


def generalize_siblings(data, excluded=()):
    """Replace ≥2 sibling domain: hosts with one domain:parent matcher when safe.

    Invents intermediate parents and registrable (eTLD+1) parents. Skips a parent
    when domain:parent would also match an ASN-excluded hostname (e.g. c.mts.ru
    blocks domain:mts.ru; c60.img.avito.st blocks domain:img.avito.st).
    Prefers the broadest safe parent so domain:mts.ru wins over domain:a.mts.ru
    when both are eligible.
    """
    hosts = []
    for rule in data['rules']:
        if set(rule) != {'ruleTag', 'domain'}:
            raise ValueError('Sibling generalization requires ruleTag/domain fragments')
        for value in rule['domain']:
            if isinstance(value, str) and value.startswith('domain:'):
                hosts.append(value.split(':', 1)[1].lower())
    parents, by_parent = _safe_parents(hosts, excluded)
    if not parents:
        return data
    # Prefer the broadest safe parent (eTLD+1 before intermediate) so one
    # domain:mts.ru replaces domain:a.mts.ru when both are eligible.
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
    """Narrow or drop matchers that would route ASN-excluded hostnames."""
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


def finalize_domain_rules(data, excluded=()):
    """Safe sibling/registrable collapse, PSL ruleTag grouping, then exclusion narrowing."""
    return respect_exclusions(
        group_rules(generalize_siblings(data, excluded), 'domain'), excluded)
