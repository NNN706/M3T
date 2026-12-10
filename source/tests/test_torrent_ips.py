"""torrent.txt is ingested as DIRECT IP rules, never as domain matchers."""
import argparse
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
import subprocess

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'routing/scripts'))
from update_routing import incremental_update, load_cidr_file, write_json

with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    torrent = tmp / 'torrent.txt'
    torrent.write_text('# Dest /32\n203.0.113.10/32\n203.0.113.11/32\n')
    assert load_cidr_file(torrent, 'torrent.txt') == ['203.0.113.10/32', '203.0.113.11/32']
    try:
        (tmp / 'bad.txt').write_text('not-an-ip\n')
        load_cidr_file(tmp / 'bad.txt', 'torrent.txt')
    except ValueError as error:
        assert 'torrent.txt, строка 1' in str(error)
    else:
        raise AssertionError('invalid torrent CIDR accepted')

    args = argparse.Namespace(
        scanner=root / 'SubnetResolve.sh', verbose=False, allow_partial=True, resume=None,
        full_refresh=False, domains_output=tmp / 'domains.json', sources_output=tmp / 'sources.json',
        output=tmp / 'IP.json', evidence=tmp / 'evidence', manual_rules=None, manual_ips=None,
        torrent_ips=torrent, prefix_limit_policy=None, previous_provenance=None,
        sites=tmp / 'sites.txt', asn_file=None,
    )
    args.sites.write_text('site.example\n')
    write_json(args.sources_output, {'rules': [
        {'ruleTag': 'site.example', 'ip': ['192.0.2.0/24']}]})
    write_json(args.domains_output, {'rules': [
        {'ruleTag': 'site.example', 'domain': ['domain:site.example']}]})
    discovery = {'pages': [{'site': 'site.example', 'domains': ['site.example'], 'errors': []}]}
    with patch('update_routing.subprocess.run',
               return_value=subprocess.CompletedProcess([], 0, json.dumps(discovery))) as run:
        incremental_update(args, [('site.example', 'site.example')], set(), lambda *_: ([], [], ''))
        assert run.call_count == 1
    rules = {rule['ruleTag']: rule for rule in json.loads(args.output.read_text())['rules']}
    assert rules['torrent']['ip'] == ['203.0.113.10/31'], rules  # adjacent /32s collapse
    assert rules['site.example']['ip'] == ['192.0.2.0/24']
    domains = json.loads(args.domains_output.read_text())
    assert all(not value.startswith('domain:203.') for rule in domains['rules'] for value in rule['domain'])
    assert any(rule['ruleTag'] == 'torrent' for rule in
               json.loads(args.sources_output.read_text())['manual_rules'])

print('PASS torrent.txt loads as IP DIRECT ruleTag torrent, not domain matchers')
