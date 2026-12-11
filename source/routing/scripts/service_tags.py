"""Group presentation tags by registrable domain using the bundled PSL.

Only tags change for IP grouping: matchers, address coverage and source attribution
are preserved. Domain finalize may also invent safe intermediate parent matchers.
PSL source/license are recorded in config/public_suffix_list.dat.
"""
from collections import defaultdict
from functools import lru_cache
import ipaddress
from pathlib import Path
import re

PSL = Path(__file__).resolve().parent.parent / 'config/public_suffix_list.dat'
# CDN-style leftmost labels: pure digits (20.img…) or digit-bearing tokens (c60, ok9-14).
CDN_LABEL = re.compile(r'^(?:\d+|[a-z]*\d[a-z0-9-]*)$')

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
    """Return an intermediate CDN parent for host, or None when unsafe/ambiguous.

    Invents parents only when the immediate parent is deeper than the registrable
    domain (e.g. img.avito.st under avito.st). Parents equal to the eTLD+1
    (e.g. vkuser.net) are refused so incidental ok9-*.vkuser.net stay exact.
    """
    host = host.rstrip('.').lower()
    labels = host.split('.')
    if len(labels) < 3 or not CDN_LABEL.fullmatch(labels[0]):
        return None
    parent = '.'.join(labels[1:])
    if service_tag(host) == parent:
        return None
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


def generalize_siblings(data, excluded=()):
    """Replace ≥2 CDN-style sibling domain: hosts with one domain:parent matcher.

    Skips a parent when domain:parent would also match an ASN-excluded hostname.
    """
    hosts = []
    for rule in data['rules']:
        if set(rule) != {'ruleTag', 'domain'}:
            raise ValueError('Sibling generalization requires ruleTag/domain fragments')
        for value in rule['domain']:
            if isinstance(value, str) and value.startswith('domain:'):
                hosts.append(value.split(':', 1)[1].lower())
    by_parent = defaultdict(set)
    for host in hosts:
        parent = sibling_parent(host)
        if parent:
            by_parent[parent].add(host)
    parents = {parent for parent, members in by_parent.items()
               if len(members) >= 2
               and not any(covers_host('domain:' + parent, host) for host in excluded)}
    if not parents:
        return data
    covered = {host for parent in parents for host in by_parent[parent]}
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
    for parent in parents:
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
    """Safe CDN sibling collapse, PSL ruleTag grouping, then exclusion narrowing."""
    return respect_exclusions(
        group_rules(generalize_siblings(data, excluded), 'domain'), excluded)
