"""Real local Git remote verifies publication when test advances during a scan."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('publish', root/'routing/scripts/publish_routing.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
def git(repo,*args):
    return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.STDOUT,text=True).strip()

with tempfile.TemporaryDirectory() as directory:
    tmp=Path(directory); remote=tmp/'remote.git'; repo=tmp/'scanner'; other=tmp/'other'
    subprocess.run(['git','init','--bare',str(remote)],check=True,capture_output=True)
    subprocess.run(['git','clone',str(remote),str(repo)],check=True,capture_output=True)
    git(repo,'config','user.name','Test');git(repo,'config','user.email','test@example.invalid')
    git(repo,'checkout','-b','test')
    for path in module.LISTS + module.INPUTS[:-1]:
        target=repo/path;target.parent.mkdir(parents=True,exist_ok=True)
        if path == 'source/routing/domains-manual.txt':
            target.write_text('# fixture: no manual domains\n')
        elif path == 'source/routing/torrent.txt':
            target.write_text('# fixture torrent Dest IPs\n203.0.113.9/32\n')
        else:
            target.write_text('initial\n')
    git(repo,'add','.');git(repo,'commit','-m','Initial');git(repo,'push','origin','test')
    base=git(repo,'rev-parse','HEAD')
    subprocess.run(['git','clone','--branch','test',str(remote),str(other)],check=True,capture_output=True)
    git(other,'config','user.name','Test');git(other,'config','user.email','test@example.invalid')
    (other/'unrelated.txt').write_text('keep this\n')
    git(other,'add','.');git(other,'commit','-m','Concurrent unrelated change');git(other,'push')
    latest=git(other,'rev-parse','HEAD')
    payload=tmp/'IP.json';payload.write_text('{"rules":[]}\n')
    domain_payload=tmp/'domains.json';domain_payload.write_text('{"rules":[]}\n')
    sources_payload=tmp/'sources.json';sources_payload.write_text('{"rules":[]}\n')
    module.publish(repo,payload,base,domains=domain_payload,sources=sources_payload)
    published=git(other,'ls-remote','origin','refs/heads/test').split()[0]
    git(other,'fetch','origin','test')
    assert git(other,'rev-parse',published+'^')==latest
    assert git(other,'show',published+':unrelated.txt')=='keep this'
    assert git(other,'show',published+':'+module.OUTPUT)=='{"rules":[]}'
    assert git(other,'show',published+':source/routing/generated/domains.json')=='{"rules":[]}'
    assert set(git(other,'diff-tree','--no-commit-id','--name-only','-r',published).splitlines())=={module.OUTPUT,'source/routing/generated/domains.json','source/routing/state/sources.json'}
    assert git(repo,'status','--porcelain')==''
    assert git(repo,'worktree','list','--porcelain').count('worktree ')==1
    module.publish(repo,payload,published)
    assert git(other,'ls-remote','origin','refs/heads/test').split()[0]==published
    # Advance the real remote between fetch and push; retry must keep that commit.
    git(other,'reset','--hard',published)
    payload.write_text('{"rules":[{"ruleTag":"new","ip":[]}]}\n')
    original_git=module.git
    raced=[]
    def race_git(directory,*args,**kwargs):
        if args and args[0]=='push' and not raced:
            (other/'unrelated.txt').write_text('concurrent push\n')
            git(other,'add','.');git(other,'commit','-m','Race before push');git(other,'push')
            raced.append(git(other,'rev-parse','HEAD'))
        return original_git(directory,*args,**kwargs)
    module.git=race_git
    try:module.publish(repo,payload,published)
    finally:module.git=original_git
    published=git(other,'ls-remote','origin','refs/heads/test').split()[0]
    git(other,'fetch','origin','test')
    assert git(other,'rev-parse',published+'^')==raced[0]
    assert git(other,'show',published+':unrelated.txt')=='concurrent push'
    # A newer input list remains untouched while collected results are published.
    git(other,'reset','--hard',published)
    (other/module.LISTS[0]).write_text('changed.example\n')
    (other/module.LISTS[1]).write_text('AS123\n')
    git(other,'add','.');git(other,'commit','-m','Change lists');git(other,'push')
    list_commit=git(other,'rev-parse','HEAD')
    payload.write_text('{"rules":[{"ruleTag":"result","ip":["192.0.2.0/24"]}]}\n')
    module.publish(repo,payload,published)
    changed=git(other,'ls-remote','origin','refs/heads/test').split()[0]
    git(other,'fetch','origin','test')
    assert git(other,'rev-parse',changed+'^')==list_commit
    assert git(other,'show',changed+':'+module.LISTS[0])=='changed.example'
    assert git(other,'show',changed+':'+module.LISTS[1])=='AS123'
    git(other,'reset','--hard',changed)
    # The previous output also belongs to the input snapshot used for partial unions.
    (other/module.OUTPUT).write_text('newer output\n')
    git(other,'add','.');git(other,'commit','-m','Other update');git(other,'push')
    try:module.publish(repo,payload,changed)
    except RuntimeError as error:assert 'changed during scan' in str(error)
    else:raise AssertionError('Newer IP.json was overwritten')
    try:
        module.publish_payloads(repo, changed, {module.REPORT: b'# Old report\n'},
                                module.REPORT_INPUTS, 'Report')
    except RuntimeError as error:
        assert module.OUTPUT in str(error)
    else:
        raise AssertionError('Report was published for a replaced IP.json')
    latest = git(other, 'rev-parse', 'HEAD')
    module.publish_payloads(repo, latest, {module.REPORT: b'# Current report\n'},
                            module.REPORT_INPUTS, 'Report')
    report_commit = git(other, 'ls-remote', 'origin', 'refs/heads/test').split()[0]
    git(other, 'fetch', 'origin', 'test')
    assert set(git(other, 'diff-tree', '--no-commit-id', '--name-only', '-r', report_commit).splitlines()) == {module.REPORT, module.REPORT_README}
    assert git(other, 'show', f'{report_commit}:{module.REPORT_README}') == '# Current report'
    assert git(other, 'show', f'{report_commit}:{module.REPORT}') == '# Current report'
    git(other, 'reset', '--hard', report_commit)
    template = other / module.TEMPLATE
    template.parent.mkdir(parents=True, exist_ok=True)
    template.write_text('{"routing":{"rules":[{"protocol":["bittorrent"],"outboundTag":"direct"}]}}')
    git(other, 'add', '.')
    git(other, 'commit', '-m', 'Add routing template')
    git(other, 'push')
    assembled_base = git(other, 'rev-parse', 'HEAD')
    domain_payload.write_text('{"rules":[{"ruleTag":"result","domain":["domain:result.example"]}]}')
    published = module.publish(repo, payload, assembled_base, domains=domain_payload,
                               sources=sources_payload, build_routing=True)
    assert published == git(other, 'ls-remote', 'origin', 'refs/heads/test').split()[0]
    git(other, 'fetch', 'origin', 'test')
    assembled = git(other, 'show', published + ':' + module.TEMPLATE)
    assert '"192.0.2.0/24"' in assembled and '"domain:result.example"' in assembled
    assert '"outboundTag": "direct"' in assembled
    changed_files = set(git(other, 'diff-tree', '--no-commit-id', '--name-only', '-r', published).splitlines())
    assert module.TEMPLATE in changed_files and 'source/routing/generated/domains.json' in changed_files
    assert module.publish(repo, payload, published, domains=domain_payload,
                          sources=sources_payload, build_routing=True) == published
    manual_payload = tmp / 'ip-manual.txt'
    manual_payload.write_text('#### Локальные подсети\n10.0.0.0/8\n\n#### Остальные подсети\n')
    with_manual = module.publish(repo, payload, published, domains=domain_payload,
                                 sources=sources_payload, build_routing=True, manual_ips=manual_payload)
    git(other, 'fetch', 'origin', 'test')
    assert git(other, 'show', with_manual + ':source/routing/ip-manual.txt') == manual_payload.read_text().strip()
    assert git(other, 'rev-parse', with_manual + '^') == published

    # Semantic compaction and cache publication are atomic; removing a manual
    # parent/keyword later restores candidates from the explicit state snapshot.
    git(other, 'reset', '--hard', with_manual)
    template.write_text(json.dumps({'routing':{'rules':[
        {'ruleTag':'main','domain':['domain:vtb.ru','keyword:yandex'],'outboundTag':'direct'}]}}))
    git(other,'add','.');git(other,'commit','-m','Generalized domain rules');git(other,'push')
    base=git(other,'rev-parse','HEAD')
    observed={'rules':[
        {'ruleTag':'online.vtb.ru','domain':['domain:online.vtb.ru']},
        {'ruleTag':'unrelated','domain':['domain:unrelated.example']},
        {'ruleTag':'yandex','domain':['domain:mc.yandex.ru']},
    ]}
    domain_payload.write_text(json.dumps(observed))
    sources_payload.write_text(json.dumps({'rules':[],'domain_observations':observed}))
    compacted=module.publish(repo,payload,base,domains=domain_payload,sources=sources_payload,build_routing=True)
    git(other,'fetch','origin','test')
    compact=json.loads(git(other,'show',compacted+':source/routing/generated/domains.json'))
    # After compact, finalize regroups by PSL; online.vtb.ru / yandex collapse away under
    # template parents, leaving unrelated.example under its registrable tag.
    assert compact=={'rules':[{'ruleTag':'unrelated','domain':['domain:unrelated.example']}]}
    state=json.loads(git(other,'show',compacted+':source/routing/state/sources.json'))
    assert state['domain_observations']==observed
    git(other,'reset','--hard',compacted)
    template.write_text('{"routing":{"rules":[]}}')
    git(other,'add','.');git(other,'commit','-m','Remove generalized rules');git(other,'push')
    domain_payload.write_text(json.dumps(compact))
    restored=module.publish(repo,payload,git(other,'rev-parse','HEAD'),domains=domain_payload,
                            sources=sources_payload,build_routing=True)
    git(other,'fetch','origin','test')
    restored_domains=json.loads(git(other,'show',restored+':source/routing/generated/domains.json'))
    assert restored_domains=={'rules':[
        {'ruleTag':'unrelated','domain':['domain:unrelated.example']},
        {'ruleTag':'vtb.ru','domain':['domain:online.vtb.ru']},
        {'ruleTag':'yandex','domain':['domain:mc.yandex.ru']},
    ]}

    # Latest manual text can change during a scan; publication uses the newest
    # rules without repeating discovery or overwriting the edited list.
    git(other,'reset','--hard',restored)
    manual_domains=other/'source/routing/domains-manual.txt'
    manual_domains.write_text('#### main\nkeyword:yandex\ndomain:vtb.ru\n')
    git(other,'add','.');git(other,'commit','-m','Edit manual domains');git(other,'push')
    manual_result=module.publish(repo,payload,restored,domains=domain_payload,
                                sources=sources_payload,build_routing=True)
    git(other,'fetch','origin','test')
    compact=json.loads(git(other,'show',manual_result+':source/routing/generated/domains.json'))
    assert compact=={'rules':[
        {'ruleTag':'main','domain':['domain:vtb.ru','keyword:yandex']},
        {'ruleTag':'unrelated','domain':['domain:unrelated.example']}]}
    assert git(other,'show',manual_result+':source/routing/domains-manual.txt')==manual_domains.read_text().strip()

    # Sibling collapse: avito → registrable when safe; vkuser eTLD+1 when ≥2 and no exclusions.
    git(other,'reset','--hard',manual_result)
    template.write_text('{"routing":{"rules":[]}}')
    manual_domains.write_text('# fixture: no manual domains\n')
    git(other,'add','.');git(other,'commit','-m','Clear template parents and manual domains');git(other,'push')
    sibling_obs={'rules':[
        {'ruleTag':'20.img.avito.st','domain':['domain:20.img.avito.st']},
        {'ruleTag':'30.img.avito.st','domain':['domain:30.img.avito.st']},
        {'ruleTag':'1l-s2s.mail.ru','domain':['domain:ok9-14.vkuser.net','domain:ok9-6.vkuser.net']},
    ]}
    domain_payload.write_text(json.dumps(sibling_obs))
    sources_payload.write_text(json.dumps({'rules':[],'domain_observations':sibling_obs}))
    sibling_pub=module.publish(repo,payload,git(other,'rev-parse','HEAD'),domains=domain_payload,
                               sources=sources_payload,build_routing=True)
    git(other,'fetch','origin','test')
    sibling_domains=json.loads(git(other,'show',sibling_pub+':source/routing/generated/domains.json'))
    assert sibling_domains=={'rules':[
        {'ruleTag':'avito.st','domain':['domain:avito.st']},
        {'ruleTag':'vkuser.net','domain':['domain:vkuser.net']},
    ]}, sibling_domains

    # Excluded apex is not invented; a covering domain: drops the leftover full:.
    git(other,'reset','--hard',sibling_pub)
    excluded_obs={'rules':[
        {'ruleTag':'forbes.ru','domain':['domain:cdn.forbes.ru','domain:waterfall.forbes.ru']},
        {'ruleTag':'datahouse.ru','domain':['domain:code.jivo.ru','domain:telemetry.jivo.ru','full:jivo.ru']},
    ]}
    domain_payload.write_text(json.dumps(excluded_obs))
    sources_payload.write_text(json.dumps({
        'rules':[], 'domain_observations':excluded_obs,
        'excluded_domains':['forbes.ru','www.forbes.ru','node-sb1-az3-24.jivo.ru'],
    }))
    excluded_pub=module.publish(repo,payload,git(other,'rev-parse','HEAD'),domains=domain_payload,
                                sources=sources_payload,build_routing=True)
    git(other,'fetch','origin','test')
    excluded_domains=json.loads(git(other,'show',excluded_pub+':source/routing/generated/domains.json'))
    assert excluded_domains=={'rules':[
        {'ruleTag':'forbes.ru','domain':['domain:cdn.forbes.ru','domain:waterfall.forbes.ru']},
        {'ruleTag':'jivo.ru','domain':['domain:jivo.ru']},
    ]}, excluded_domains

    try:module.publish(repo,payload,changed,branch='unsupported')
    except ValueError:pass
    else:raise AssertionError('unsupported branch publication enabled')
print('PASS latest-parent publication, concurrent edit retained, unchanged no-op, newer lists retained and newer output protected, worktree cleaned')

# Publish to main without changing test; both routing output and reports use the selected branch.
with tempfile.TemporaryDirectory() as directory:
    root=Path(directory); remote=root/'remote.git'; repo=root/'repo'
    git(root,'init','--bare',str(remote))
    git(root,'clone',str(remote),str(repo))
    git(repo,'config','user.name','Test');git(repo,'config','user.email','test@example.invalid')
    git(repo,'checkout','-b','main')
    (repo/'seed').write_text('initial')
    git(repo,'add','.');git(repo,'commit','-m','Initial');git(repo,'push','origin','main')
    base=git(repo,'rev-parse','HEAD');git(repo,'push','origin','HEAD:refs/heads/test')
    payload=root/'IP.json';payload.write_text('{"rules":[]}')
    result=module.publish(repo,payload,base,branch='main')
    assert git(repo,'ls-remote','origin','refs/heads/main').split()[0]==result
    assert git(repo,'ls-remote','origin','refs/heads/test').split()[0]==base
    report=module.publish_payloads(repo,result,{module.REPORT:b'# Report\n'},module.REPORT_INPUTS,'Report',branch='main')
    assert git(repo,'ls-remote','origin','refs/heads/main').split()[0]==report
    assert git(repo,'ls-remote','origin','refs/heads/test').split()[0]==base
print('PASS main routing/report publication isolated from test')
