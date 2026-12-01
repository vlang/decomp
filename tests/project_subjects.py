#!/usr/bin/env python3
"""CLI/resident regression checks for project parameter, frame and field records."""
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(os.environ.get('DECOMP_BINARY', root / 'bin' / 'decomp'))
mem_error = re.compile(r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|use[- ]after[- ]free|AddressSanitizer', re.I)


def run(*args, input=None, expect=0):
    result = subprocess.run([str(exe), *map(str, args)], input=input, capture_output=True, text=True, timeout=120)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not mem_error.search(result.stdout + result.stderr), (result.stdout, result.stderr)
    return result.stdout


with tempfile.TemporaryDirectory(prefix='project-subjects-', dir=root / 'build') as temporary:
    directory = Path(temporary)
    binary = directory / 'fixture'
    subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-g', str(root / 'tests/fixtures/project_fixture.c'), '-o', str(binary)], check=True)
    functions = {r['name']: r for r in json.loads(run('functions', binary, '--json'))}
    function = functions['list_sum']['address']
    other = functions['node_new']['address']
    project = Path(str(binary) + '.fdproj')
    run('project', 'init', binary)
    baseline = run('ir', binary, '--function', 'list_sum', '--stage', 'opt')
    run('annotate', binary, 'field', 'Node', '0', '--name', 'value', '--type', 'int')
    run('annotate', binary, 'field', 'Node', '8', '--name', 'next', '--type', 'struct Node *', '--comment', 'next link')
    run('annotate', binary, 'param', function, 'a1', '--name', 'head', '--type', 'struct Node *', '--by', 'test')
    run('annotate', binary, 'frame', other, 'local_18', '--name', 'saved_node')
    records_file = project / 'annotations.jsonl'
    records = [json.loads(line) for line in records_file.read_text().splitlines()]
    parameter = next(r for r in records if r.get('local', {}).get('param') == 1)
    assert parameter['local']['func'] == function
    assert re.fullmatch(r'[0-9a-f]{16}', parameter['fp']) and parameter['size'] > 0
    assert any(r.get('local', {}).get('frame') == '-0x18' for r in records)
    run('project', 'check', binary)
    assert 'head' in run('decompile', binary, '--function', 'list_sum')
    described = json.loads(run('decompile', binary, '--function', 'list_sum', '--json'))
    assert described['signature']['text'] in described['text'].splitlines()
    assert described['signature']['params'][0]['name'] == 'head'
    machine = int.from_bytes(binary.read_bytes()[18:20], 'little')
    assert described['signature']['params'][0]['location'] == {62: 'rdi', 183: 'x0'}[machine]
    assert described['signature']['params'][0]['status'] == 'asserted'
    assert described['signature']['source'] == 'analysis'
    assert described['c_name'] and described['name_source'] in ('symbol', 'dwarf')
    assert all(isinstance(row, dict) and {'severity', 'code', 'message', 'address'} <= row.keys() for row in described['diagnostics'])
    assert any(row['name'] in ('main', 'player_score') for row in described['callers'])
    assert any(row['subject'].startswith('param:') for row in described['project']['assertions'])
    creator = json.loads(run('decompile', binary, '--function', 'node_new', '--json'))
    assert any(row['name'] == 'g_counter' and 'write' in row['kinds'] for row in creator['globals'])
    main_description = json.loads(run('decompile', binary, '--function', 'main', '--json'))
    assert any('%d %d %f' in row['text'] for row in main_description['strings'])
    assert any(row.get('name') == 'node_new' and row['kind'] == 'call' for row in main_description['callees'])
    assert run('ir', binary, '--function', 'list_sum', '--stage', 'opt') == baseline
    run('project', 'compact', binary)
    compacted = records_file.read_bytes()
    run('project', 'compact', binary)
    assert records_file.read_bytes() == compacted
    run('annotate', binary, 'field', 'Node', '2', '--name', 'overlap', '--type', 'int', expect=2)
    assert records_file.read_bytes() == compacted
    run('annotate', binary, 'param', hex(int(function, 16) + 1), '1', '--name', 'inside', expect=2)
    assert records_file.read_bytes() == compacted
    requests = [
        {'id': 9007199254740993, 'op': 'annotate', 'record': {'local': {'func': function, 'param': 1}, 'name': 'root_node'}},
        {'id': 'dry', 'op': 'annotate', 'records': [{'local': {'func': function, 'param': 1}, 'name': 'dry_name'}], 'dry_run': True},
        {'id': 'text', 'op': 'decompile', 'function': 'list_sum'},
        {'id': 'globals', 'op': 'globals'},
        {'id': 'vcalls', 'op': 'vcalls'},
        {'id': 'changed', 'op': 'changes_since', 'token': 0},
        {'id': 'reload', 'op': 'reload'},
        {'id': 'same_after_reload', 'op': 'changes_since', 'token': 1},
        {'id': 'same_record', 'op': 'annotate', 'record': {'local': {'func': function, 'param': 1}, 'name': 'root_node'}},
        {'id': 'same_after_record', 'op': 'changes_since', 'token': 2},
        {'id': 'current_changes', 'op': 'changes_since', 'token': 3},
        {'id': 'original_changes', 'op': 'changes_since', 'token': 0},
    ]
    replies = [json.loads(line) for line in run('serve', binary, input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()]
    assert all(reply['ok'] for reply in replies), replies
    assert replies[0]['id'] == 9007199254740993
    assert replies[1]['result']['written'] == 0
    assert 'root_node' in replies[2]['result']['text'] and 'dry_name' not in replies[2]['result']['text']
    assert replies[2]['result']['signature']['params'][0]['name'] == 'root_node'
    assert replies[2]['result']['signature']['params'][0]['status'] == 'asserted'
    assert replies[2]['result']['signature']['text'] in replies[2]['result']['text'].splitlines()
    assert isinstance(replies[3]['result']['globals'], list)
    assert isinstance(replies[4]['result']['vcalls'], list)
    changed = {row['address'] for row in replies[5]['result']['functions']}
    assert function in changed and len(changed) < len(functions), changed
    assert replies[5]['result']['confirmed'] is True
    assert replies[6]['token'] == 2 and not replies[7]['result']['functions']
    assert replies[8]['token'] == 3 and not replies[9]['result']['functions']
    assert not replies[10]['result']['functions']
    assert {row['address'] for row in replies[11]['result']['functions']} == changed
    before = records_file.read_bytes()
    duplicate = '{"op":"annotate","record":{"local":{"func":"' + function + '","param":1,"param":2},"name":"bad"}}\n'
    reply = json.loads(run('serve', binary, input=duplicate))
    assert not reply['ok'] and records_file.read_bytes() == before
    run('annotate', binary, 'param', function, '1', '--name=', '--delete')
    last = json.loads(records_file.read_text().splitlines()[-1])
    assert last['delete'] and last['name'] == '' and 'type' not in last
    run('project', 'check', binary)
    # The pending record can repair an invalid effective signature.
    with records_file.open('a') as output:
        output.write(json.dumps({'func': function, 'sig': 'not a signature'}) + '\n')
    run('annotate', binary, 'func', function, '--sig', 'int list_sum(struct Node *head)')
    run('project', 'check', binary)
    assert run('ir', binary, '--function', 'list_sum', '--stage', 'opt') == baseline
    asserted = json.loads(run('decompile', binary, '--function', 'list_sum', '--json'))
    assert asserted['signature']['source'] == 'project'
    assert asserted['signature']['params_list']['status'] == 'asserted'
    assert asserted['signature']['result']['status'] == 'asserted'
    assert asserted['signature']['text'] in asserted['text'].splitlines()
    run('annotate', binary, 'func', function, '--name', 'ListTotal')
    renamed = json.loads(run('decompile', binary, '--address', function, '--json'))
    assert renamed['name'] == 'ListTotal' and renamed['name_source'] == 'user'
    assert renamed['replaces']['name'] == 'list_sum'
    assert renamed['replaces']['source'] in ('symbol', 'dwarf')
    page_requests = [
        {'id': 'first', 'op': 'decompile', 'address': function, 'max_bytes': 16},
        {'id': 'second', 'op': 'decompile', 'address': function, 'offset': 16, 'max_bytes': 16},
    ]
    pages = [json.loads(line)['result'] for line in run('serve', binary, input='\n'.join(map(json.dumps, page_requests)) + '\n').splitlines()]
    assert pages[0]['truncated'] and pages[0]['next_offset'] == 16
    assert pages[0]['signature'] == pages[1]['signature'] == renamed['signature']
    assert pages[0]['text'] + pages[1]['text'] == renamed['text'][:32]
    assert isinstance(json.loads(run('globals', binary, '--json')), list)
    assert isinstance(json.loads(run('vcalls', binary, '--json')), list)
print('PASS project subjects, structured decompile descriptions and resident generations')
