#!/usr/bin/env python3
"""Black-box checks using a compiled upstream C fixture, including stripped ELF."""
from pathlib import Path
import json
import os
import re
import select
import shutil
import subprocess

root = Path(__file__).resolve().parents[1]
build = root / 'build' / 'integration'
build.mkdir(parents=True, exist_ok=True)
exe = root / 'bin' / 'decomp'
fixture = build / 'fixture'
project_dir = build / 'fixture.fdproj'
if project_dir.exists():
    shutil.rmtree(project_dir)
subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-g', str(root / 'tests' / 'fixtures' / 'project_fixture.c'), '-o', str(fixture)], check=True)


def run(*args, input=None, expect=0):
    result = subprocess.run([str(exe), *map(str, args)], input=input, capture_output=True, text=True, timeout=90)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not re.search(r'double(?:[- ]\w+\.)?[- ]?free|use[- ]after[- ]free|AddressSanitizer', result.stderr, re.I), result.stderr
    return result.stdout


assert run('--version').strip() == 'decomp 0.1.0'
assert 'decompile' in run('--help')
info = json.loads(run('info', fixture, '--json'))
machine = int.from_bytes(fixture.read_bytes()[18:20], 'little')
assert info['format'] == 'elf' and info['architecture'] == {62: 'x86_64', 183: 'aarch64'}[machine]
functions = json.loads(run('functions', fixture, '--json'))
named = {row['name']: row for row in functions}
imports = json.loads(run('imports', fixture, '--json'))
assert any(row['name'] == 'calloc' and 'calloc(' in row['declaration'] for row in imports)
assert {'main', 'list_sum', 'list_count', 'node_new', 'apply'} <= named.keys()
sum_address = named['list_sum']['address']
disasm = run('disasm', fixture, '--function', 'list_sum')
assert 'ret' in disasm and 'block' in disasm
lifted = run('ir', fixture, '--function', 'list_sum', '--stage', 'lifted')
assert 'get_reg' in lifted or 'getreg' in lifted
text = run('decompile', fixture, '--function', 'list_sum')
assert 'list_sum' in text and 'return' in text
assert '__unknown(' not in text
assert run('decompile', fixture, '--address', sum_address) == text
checked = run('selfcheck', fixture)
assert 'IR execution samples matched:' in checked and 'IR execution samples skipped:' in checked
# Fortified glibc imports include narrow integer parameters in otherwise
# pointer-sized PLT tail-call snapshots (the first __printf_chk argument).
# Exercise them even when the host compiler does not enable fortification.
fortified = build / 'fixture-fortified'
subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-g', '-U_FORTIFY_SOURCE',
                '-D_FORTIFY_SOURCE=2', str(root / 'tests' / 'fixtures' / 'project_fixture.c'),
                '-o', str(fortified)], check=True)
assert 'verification failures: 0' in run('selfcheck', fortified)
verified = json.loads(run('decompile', fixture, '--function', 'list_sum', '--verify', '--seeds', 3, '--json'))
assert verified['verification']['runs'] == 3
assert verified['verification']['matched'] + verified['verification']['skipped'] == 3
assert verified['verification']['matched'] > 0
addressed = run('decompile', fixture, '--function', 'list_sum', '--addresses')
assert len(addressed) > len(text)
export = build / 'export'
run('export', fixture, '--out', export)
expected_file = export / 'functions' / f'{int(sum_address, 16):x}_list_sum.c'
exported = expected_file.read_text()
shared_types = (export / 'types.h').read_text()
assert exported.startswith('#include "../fd_prelude.h"\n#include "../types.h"\n')
assert shared_types in text
assert exported.split('// 0x' + sum_address[2:].lower(), 1)[1] == text.split('// 0x' + sum_address[2:].lower(), 1)[1]
assert all((export / name).exists() for name in ['index.tsv', 'fd_prelude.h', 'strings.tsv', 'globals.tsv', 'xrefs.tsv', 'vcalls.tsv', 'classes.tsv', 'methods.tsv'])
# Whole-program byte counts include the shared declarations once, just as an
# export stores types.h once. Use the export index so stale files cannot affect
# this independent size oracle, and count bytes rather than Unicode characters.
include_prefix = b'#include "../fd_prelude.h"\n#include "../types.h"\n'
export_rows = (export / 'index.tsv').read_text().splitlines()[1:]
assert len(export_rows) == len(functions)
expected_output_bytes = (export / 'types.h').stat().st_size
for row in export_rows:
    function_bytes = (export / row.split('\t')[4]).read_bytes()
    assert function_bytes.startswith(include_prefix)
    expected_output_bytes += len(function_bytes) - len(include_prefix)
for summary in [checked, run('bench', fixture)]:
    reported_output_bytes = int(re.search(r'^output: (\d+) bytes$', summary, re.M)[1])
    assert reported_output_bytes == expected_output_bytes, (reported_output_bytes, expected_output_bytes)
serial = build / 'export-serial'
parallel = build / 'export-parallel'
run('export', fixture, '--out', serial, '--jobs', 1)
run('export', fixture, '--out', parallel, '--jobs', 4)
for source in serial.rglob('*'):
    if source.is_file():
        assert source.read_bytes() == (parallel / source.relative_to(serial)).read_bytes()

collisions = build / 'collisions'
collisions.mkdir(exist_ok=True)
header_input = collisions / 'fd_prelude.h'
shutil.copy2(fixture, header_input)
original_header = header_input.read_bytes()
run('export', fixture, '--single-file', '--out', header_input, expect=2)
assert header_input.read_bytes() == original_header
run('export', header_input, '--single-file', '--out', collisions / 'all.c', expect=2)
assert header_input.read_bytes() == original_header
index_input = collisions / 'index.tsv'
shutil.copy2(fixture, index_input)
original_index = index_input.read_bytes()
run('export', index_input, '--out', collisions, expect=2)
assert index_input.read_bytes() == original_index

requests = [
    {'id': 1, 'op': 'functions', 'name': 'list_sum'},
    {'id': 'function', 'op': 'decompile', 'function': 'list_sum'},
    {'id': 3, 'op': 'disasm', 'function': 'list_sum'},
    {'id': 4, 'op': 'does-not-exist'},
    {'id': 5, 'op': 'callees', 'function': 'main'},
    {'id': 6, 'op': 'callers', 'function': 'list_sum'},
]
answers = [json.loads(line) for line in run('serve', fixture, input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()]
assert [a['id'] for a in answers] == [1, 'function', 3, 4, 5, 6]
assert answers[1]['result']['text'] == text
assert answers[2]['result']['text'] == disasm
assert answers[3]['ok'] is False
assert all(row['function'] == named['main']['address'] for row in answers[4]['result']['xrefs'])
assert all(row['target'] == sum_address for row in answers[5]['result']['xrefs'])
mcp = run('mcp', fixture, input=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2024-11-05'}}) + '\n' + json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}) + '\n')
responses = [json.loads(line) for line in mcp.splitlines()]
assert responses[0]['result']['serverInfo']['name'] == 'decomp'
assert any(t['name'] == 'decompile' for t in responses[1]['result']['tools'])

run('project', 'init', fixture, '--dir', project_dir)
run('annotate', fixture, 'types', '--project', project_dir, '--decl', 'struct node { int32_t key; int32_t flags; struct node *next; };')
run('annotate', fixture, 'func', sum_address, '--project', project_dir, '--name', 'sum_keys', '--sig', 'int32_t sum_keys(struct node *list)', '--comment', 'sum linked-list keys')
renamed = run('decompile', fixture, '--function', 'sum_keys', '--project', project_dir)
assert 'sum_keys' in renamed and 'sum linked-list keys' in renamed
assert re.search(r'struct node\s*\*\s*list', renamed), renamed
before_bad = (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir, '--sig', 'not_a_real_type broken(void)', expect=2)
assert before_bad == (project_dir / 'annotations.jsonl').read_bytes()
before_types = (project_dir / 'types.h').read_bytes()
run('annotate', fixture, 'types', '--project', project_dir, '--decl', 'struct invalid { struct invalid by_value; };', expect=2)
assert before_types == (project_dir / 'types.h').read_bytes()
run('project', 'check', fixture, '--dir', project_dir)
run('project', 'compact', fixture, '--dir', project_dir)
assert run('decompile', fixture, '--function', 'sum_keys', '--project', project_dir) == renamed

edits = [
    {'id': 'dry', 'op': 'annotate', 'record': {'func': sum_address, 'name': 'preview_name'}, 'dry_run': True},
    {'id': 'unchanged', 'op': 'functions', 'name': 'sum_keys'},
    {'id': 'save', 'op': 'annotate', 'record': {'func': sum_address, 'name': 'session_sum', 'comment': 'edited in session — Unicode 💡'}},
    {'id': 'read', 'op': 'decompile', 'function': 'session_sum'},
    {'id': 'changes', 'op': 'changes_since', 'token': 0},
    {'id': 'current', 'op': 'changes_since', 'token': 1},
    {'id': 'invalid', 'op': 'annotate', 'record': {'func': sum_address, 'sig': 'bad_type invalid(void)'}},
    {'id': 'check', 'op': 'project_check'},
]
edited = [json.loads(line) for line in run('serve', fixture, '--project', project_dir, input='\n'.join(map(json.dumps, edits)) + '\n').splitlines()]
assert all(item['ok'] for item in edited if item['id'] != 'invalid'), edited
assert edited[0]['token'] == 0 and edited[1]['token'] == 0
assert edited[1]['result']['functions'][0]['name'] == 'sum_keys'
assert edited[2]['token'] == 1 and edited[3]['token'] == 1
assert 'edited in session' in edited[3]['result']['text']
assert edited[4]['result']['functions'] and not edited[5]['result']['functions']
assert edited[6]['ok'] is False and edited[6]['token'] == 1
assert edited[3]['result']['text'] == run('decompile', fixture, '--function', 'session_sum', '--project', project_dir)

# A resident server must answer each request before stdin is closed. Batch
# communicate() tests alone cannot detect full-buffer reads or missing flushes.
def exchange(process, request):
    process.stdin.write((json.dumps(request) + '\n').encode())
    process.stdin.flush()
    assert select.select([process.stdout], [], [], 10)[0], 'resident response blocked before EOF'
    line = process.stdout.readline()
    assert line, 'resident server closed without a response'
    return json.loads(line)


with subprocess.Popen([str(exe), 'serve', str(fixture), '--project', str(project_dir)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as resident:
    assert exchange(resident, {'id': 1, 'op': 'help'})['ok']
    full = exchange(resident, {'id': 2, 'op': 'decompile', 'function': 'session_sum'})['result']['text']
    emoji_offset = full.encode('utf-8').index('💡'.encode('utf-8'))
    assert not exchange(resident, {'id': 3, 'op': 'decompile', 'function': 'session_sum', 'offset': emoji_offset, 'max_bytes': 1})['ok']
    assert not exchange(resident, {'id': 4, 'op': 'decompile', 'function': 'session_sum', 'offset': emoji_offset + 1, 'max_bytes': 4})['ok']
    page = exchange(resident, {'id': 5, 'op': 'decompile', 'function': 'session_sum', 'offset': emoji_offset, 'max_bytes': 4})
    assert page['result']['text'] == '💡' and page['result']['next_offset'] == emoji_offset + 4
    resident.stdin.close()
    assert resident.wait(timeout=10) == 0
    assert resident.stderr.read() == b''
with subprocess.Popen([str(exe), 'mcp', str(fixture)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as resident:
    response = exchange(resident, {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2024-11-05'}})
    assert response['result']['serverInfo']['name'] == 'decomp'
    assert exchange(resident, {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'})['result'] == {}
    resident.stdin.close()
    assert resident.wait(timeout=10) == 0
    assert resident.stderr.read() == b''

stripped = build / 'fixture-stripped'
shutil.copy2(fixture, stripped)
subprocess.run(['strip', '--strip-all', str(stripped)], check=True)
stripped_functions = json.loads(run('functions', stripped, '--json'))
assert any(row['address'] == sum_address for row in stripped_functions), 'EH-frame discovery lost stripped list_sum'
assert 'return' in run('decompile', stripped, '--address', sum_address)
run('selfcheck', stripped)
bad = build / 'malformed'
bad.write_bytes(b'\x7fELF\x02\x01')
run('info', bad, expect=2)
run('decompile', fixture, '--function', 'does-not-exist', expect=2)
run('functions', fixture, '--not-a-flag', expect=2)
run('functions', fixture, '--decl', 'int unsupported;', expect=2)
before_disabled = (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--no-project', '--name', 'disabled', expect=2)
assert before_disabled == (project_dir / 'annotations.jsonl').read_bytes()
print('PASS end-to-end CLI, deterministic parallel export, execution checks, typed annotations, resident edits, MCP, stripped ELF, malformed input')
