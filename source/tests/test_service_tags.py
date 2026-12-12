"""Registrable service tags preserve exact routing data and original sources."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'routing/scripts'))
from service_tags import (
    service_tag, group_rules, sibling_parent, generalize_siblings, finalize_domain_rules,
    drop_excluded_host_matchers, minimize_domain_rules,
)

for host, expected in {
    'spb.mts.ru': 'mts.ru', 'sc.gosuslugi.ru': 'gosuslugi.ru',
    'search.gosuslugi.ru': 'gosuslugi.ru', 'nalog.gov.ru': 'gov.ru',
    'nuc-cdp.digital.gov.ru': 'gov.ru', 'lk.megafon.ru': 'megafon.ru',
    'spb.megafon.ru': 'megafon.ru', 'a.service.co.uk': 'service.co.uk',
    'a.alice.github.io': 'alice.github.io', 'b.bob.github.io': 'bob.github.io',
    'a.b.ck': 'a.b.ck', 'a.www.ck': 'www.ck',
    'legacy': 'legacy', 'AS123': 'AS123', 'local networks': 'local networks',
    '192.0.2.1': '192.0.2.1', 'megafon.ru': 'megafon.ru',
}.items():
    assert service_tag(host) == expected, (host, service_tag(host), expected)
for field, values in [('ip', ['85.143.124.0/22', '85.143.160.0/21']),
                      ('domain', ['full:sc.gosuslugi.ru', 'domain:search.gosuslugi.ru'])]:
    original = {'rules': [{'ruleTag': tag, field: [value]} for tag, value in
                          zip(['sc.gosuslugi.ru', 'search.gosuslugi.ru'], values)]}
    result = group_rules(original, field)
    assert result == {'rules': [{'ruleTag': 'gosuslugi.ru', field: sorted(values)}]}
    assert original['rules'][0]['ruleTag'] == 'sc.gosuslugi.ru'
    assert group_rules(result, field) == result

assert sibling_parent('20.img.avito.st') == 'img.avito.st'
assert sibling_parent('c60.img.avito.st') == 'img.avito.st'
assert sibling_parent('aes.mts.ru') == 'mts.ru'
assert sibling_parent('ok9-14.vkuser.net') == 'vkuser.net'
assert sibling_parent('img.avito.st') == 'avito.st'
assert sibling_parent('mts.ru') is None

avito = {'rules': [
    {'ruleTag': '20.img.avito.st', 'domain': ['domain:20.img.avito.st']},
    {'ruleTag': '30.img.avito.st', 'domain': ['domain:30.img.avito.st']},
    {'ruleTag': '40.img.avito.st', 'domain': ['domain:40.img.avito.st']},
]}
assert finalize_domain_rules(avito) == {'rules': [
    {'ruleTag': 'avito.st', 'domain': ['domain:avito.st']},
]}
assert avito['rules'][0]['ruleTag'] == '20.img.avito.st'
# Collapse invent ignores excluded_domains: parent is still invented when an
# excluded sibling would fall under it (that leaf was filtered out earlier).
assert finalize_domain_rules(avito, excluded=['c60.img.avito.st']) == {'rules': [
    {'ruleTag': 'avito.st', 'domain': ['domain:avito.st']},
]}

mts = {'rules': [
    {'ruleTag': 'aes.mts.ru', 'domain': ['domain:aes.mts.ru']},
    {'ruleTag': 'dsp.mts.ru', 'domain': ['domain:dsp.mts.ru']},
    {'ruleTag': 'esim.mts.ru', 'domain': ['domain:esim.mts.ru']},
]}
assert finalize_domain_rules(mts) == {'rules': [
    {'ruleTag': 'mts.ru', 'domain': ['domain:mts.ru']},
]}
# c.mts.ru excluded elsewhere must not block inventing domain:mts.ru.
assert finalize_domain_rules(mts, excluded=['c.mts.ru']) == {'rules': [
    {'ruleTag': 'mts.ru', 'domain': ['domain:mts.ru']},
]}
# The excluded host itself is not published as domain:parent; children stay.
forbes = {'rules': [
    {'ruleTag': 'forbes.ru', 'domain': ['domain:cdn.forbes.ru', 'domain:waterfall.forbes.ru']},
]}
assert finalize_domain_rules(forbes, excluded=['forbes.ru', 'www.forbes.ru']) == {'rules': [
    {'ruleTag': 'forbes.ru', 'domain': ['domain:cdn.forbes.ru', 'domain:waterfall.forbes.ru']},
]}
assert drop_excluded_host_matchers(
    {'rules': [{'ruleTag': 'forbes.ru', 'domain': ['domain:forbes.ru', 'domain:cdn.forbes.ru']}]},
    ['forbes.ru'],
) == {'rules': [{'ruleTag': 'forbes.ru', 'domain': ['domain:cdn.forbes.ru']}]}
# Invented domain: covers a leftover exact full: from pre-collapse narrowing.
assert minimize_domain_rules({'rules': [
    {'ruleTag': 'datahouse.ru', 'domain': ['full:jivo.ru']},
    {'ruleTag': 'jivo.ru', 'domain': ['domain:jivo.ru']},
]}) == {'rules': [{'ruleTag': 'jivo.ru', 'domain': ['domain:jivo.ru']}]}

vk = {'rules': [
    {'ruleTag': '1l-s2s.mail.ru', 'domain': [
        'domain:ok9-14.vkuser.net', 'domain:ok9-6.vkuser.net']},
    {'ruleTag': 'ok158-1.vkuser.net', 'domain': ['domain:ok158-1.vkuser.net']},
]}
assert finalize_domain_rules(vk) == {'rules': [
    {'ruleTag': 'vkuser.net', 'domain': ['domain:vkuser.net']},
]}
assert generalize_siblings(vk)['rules'][0]['domain'] == ['domain:vkuser.net']

print('PASS service grouping, PSL suffixes, collapse keeps excluded hosts unpublished')
