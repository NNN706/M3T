"""Separate domain/IP files, domain attribution and persistent one-time legacy import."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import sys
root=Path(__file__).resolve().parents[1]/'routing'
sys.path.insert(0, str(root/'scripts'))
from prefix_limits import PrefixLimits
spec=importlib.util.spec_from_file_location('routing',root/'scripts/update_routing.py')
routing=importlib.util.module_from_spec(spec);spec.loader.exec_module(routing)
raw={'rules':[{'ruleTag':'a.example','ip':['192.0.2.0/25'],'domain':['domain:a.example','domain:api.a.example','domain:shared.example','domain:api.a.example']},
              {'ruleTag':'b.example','ip':['198.51.100.0/24'],'domain':['domain:b.example','domain:shared.example']}]}
domains=routing.domain_rules(raw,['a.example','b.example'])
assert domains['rules'][0]['domain']==['domain:a.example','domain:api.a.example','domain:shared.example']
assert domains['rules'][1]['domain']==['domain:b.example','domain:shared.example']
with tempfile.TemporaryDirectory() as directory:
    tmp=Path(directory);sites=tmp/'sites.txt';sites.write_text('a.example\nb.example\n')
    output=tmp/'IP.json';domain_file=tmp/'domains.json';scanner=tmp/'scan.sh'
    legacy={'ruleTag':'legacy','ip':['10.0.0.0/8','2001:db8::/32']}
    output.write_text(json.dumps({'rules':[{'ruleTag':'a.example','ip':['192.0.2.128/25']},legacy]}))
    domain_file.write_text(json.dumps({'rules':[{'ruleTag':'a.example','domain':['domain:old.a.example']}]}))
    def run(code):
        scanner.write_text("printf '%s\\n' '"+json.dumps(raw)+"'\nexit "+str(code)+'\n')
        return subprocess.run(['python3',str(root/'scripts/update_routing.py'),'--allow-partial','--sites',str(sites),'--output',str(output),'--scanner',str(scanner)],capture_output=True,text=True)
    result=run(3);assert result.returncode==0,result.stderr
    ip_rules=json.loads(output.read_text())['rules'];assert ip_rules[0]['ip']==['192.0.2.0/24']
    assert legacy in ip_rules
    partial_domains = json.loads(domain_file.read_text())
    # Partial scans keep the previous host. Sibling collapse may replace the
    # literal matcher with a covering domain: parent such as domain:a.example.
    assert any(
        value == 'domain:old.a.example'
        or (value.startswith('domain:') and 'old.a.example'.endswith('.' + value.split(':', 1)[1]))
        for rule in partial_domains['rules'] for value in rule['domain']
    )
    assert all('domain' not in r for r in ip_rules)
    result=run(0);assert result.returncode==0,result.stderr
    assert legacy in json.loads(output.read_text())['rules']
    assert 'domain:old.a.example' not in json.loads(domain_file.read_text())['rules'][0]['domain']
    old_ip=output.read_text();old_domains=domain_file.read_text()
    sites.write_text('a.example c.example\n')
    raw['rules'].append(raw['rules'][1])
    result = run(0)
    assert result.returncode != 0
    for detail in ("нет тегов: 'c.example'", "лишние теги: 'b.example'",
                   "повторяющиеся теги: 'b.example'"):
        assert detail in result.stderr, result.stderr
    assert output.read_text() == old_ip and domain_file.read_text() == old_domains
    raw['rules'].pop()
    sites.write_text('a.example b.example\n')
    raw['rules'][0]['domain']=['https://invalid.example/path']
    result=run(0);assert result.returncode!=0
    assert output.read_text()==old_ip and domain_file.read_text()==old_domains
# Validate the actual committed migration outputs too.
ips=json.loads((root/'generated/IP.json').read_text())['rules']
assert len({r['ruleTag'] for r in ips})==len(ips)
signature=json.loads((root/'state/sources.json').read_text()).get('ipv4_prefix_limits', {})
limits=PrefixLimits({int(k):v[0] for k,v in signature.items()}, {int(k):v[1] for k,v in signature.items()})
for rule in ips:
    nets=[ipaddress.ip_network(x,strict=True) for x in rule['ip']]
    assert len(nets)==len(set(nets))
    collapsed=[str(n) for version in (4,6) for n in ipaddress.collapse_addresses(n for n in nets if n.version==version)]
    expected=limits.finalize({'rules':[{'ruleTag':rule['ruleTag'],'ip':collapsed}]})['rules'][0]['ip']
    assert rule['ip']==expected
current_domains=json.loads((root/'generated/domains.json').read_text())
# The committed JSON describes the previous scan. sites.txt may already have changed.
# outboundTag is deployment policy, outside the generated domain data.
current_domains['rules'] = [
    {key: value for key, value in rule.items() if key != 'outboundTag'}
    for rule in current_domains['rules']
]
assert current_domains == routing.domain_rules(
    current_domains, [rule['ruleTag'] for rule in current_domains['rules']], include_seed=False, allow_keywords=True
), 'domains.json differs from canonical domain rules (ignoring outboundTag)' 
assert 'asn.txt' in {entry.name for entry in root.iterdir()}
assert 'ASN.txt' not in {entry.name for entry in root.iterdir()}
print('PASS separate JSON outputs, source domain attribution, partial union, persistent IPv4/IPv6 legacy, invalid domain atomic rejection, committed routing JSON')
