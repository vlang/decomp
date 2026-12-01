#!/usr/bin/env python3
"""Cross-host ARM64 CLI, projects, services, signatures and export regression.

The fixture is compiled independently with LLVM; running these checks requires
neither an ARM host nor an assembler/emulator. See generate_arm64_fixture.py.
"""
from pathlib import Path
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(os.environ.get('DECOMP_BINARY', root / 'bin' / 'decomp'))
fixture = root / 'tests' / 'fixtures' / 'arm64_fixture.elf'
memory_error = re.compile(r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|use[- ]after[- ]free|AddressSanitizer', re.I)


def run(*args, input=None, expect=0):
    result = subprocess.run([str(exe), *map(str, args)], input=input,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not memory_error.search(result.stdout + result.stderr), result.stderr
    return result.stdout


info = json.loads(run('info', fixture, '--json'))
assert info['architecture'] == 'aarch64' and info['abi'] == 'aapcs64'
assert info['functions'] == 9 and not info['warnings']
functions = {row['name']: row for row in json.loads(run('functions', fixture, '--json'))}
assert set(functions) == {'arm_add', 'arm_max', 'arm_sum', 'arm_twice', 'arm_call',
                          'arm_nine', 'arm_float', 'arm_global_load', 'arm_vector'}
descriptions = {}
for name in functions:
    description = json.loads(run('decompile', fixture, '--function', name,
                                  '--verify', '--seeds', 2, '--json'))
    assert description['structurally_valid'] and description['unknown_effects'] == 0, name
    assert description['facts']['frame']['balanced'], name
    assert description['verification']['contract_valid'], name
    assert description['verification']['matched'] + description['verification']['skipped'] == 2
    assert '__unknown(' not in description['text'], name
    descriptions[name] = description
assert descriptions['arm_add']['verification']['matched'] == 2
assert [p['location'] for p in descriptions['arm_add']['signature']['params']] == ['x0', 'x1']
assert [p['location'] for p in descriptions['arm_nine']['signature']['params']] == [
    *(f'x{i}' for i in range(8)), 'stack+0x0']
assert [p['location'] for p in descriptions['arm_float']['signature']['params']] == [
    'v0_lo64', 'v1_lo64', 'v2_lo64']
assert descriptions['arm_float']['signature']['result']['location'] == 'v0_lo64'
assert any(c['name'] == 'arm_twice' for c in descriptions['arm_call']['callees'])
assert 'lsl #3' in run('disasm', fixture, '--function', 'arm_sum')
assert 'v0.4s' in run('disasm', fixture, '--function', 'arm_vector')
assert 'get_reg' in run('ir', fixture, '--function', 'arm_add', '--stage', 'lifted')
graph = json.loads(run('cfg', fixture, '--function', 'arm_sum', '--json'))
assert graph['address'] == functions['arm_sum']['address']
assert {edge['kind'] for edge in graph['edges']} >= {'taken', 'not-taken'}
assert all(not block['unresolved'] for block in graph['blocks'])
assert all(not edge['outside'] and edge['case_index'] is None for edge in graph['edges'])
assert run('cfg', fixture, '--address', graph['address']).startswith('digraph cfg {\n')
assert run('decompile', fixture, '--address', functions['arm_add']['address']) == descriptions['arm_add']['text']
checked = run('selfcheck', fixture, '--jobs', 4, '--seeds', 2)
assert 'verification failures: 0' in checked and 'unknown effects: 0' in checked

with tempfile.TemporaryDirectory(prefix='arm64-integration-', dir=root / 'build') as temporary:
    directory = Path(temporary)
    binary = directory / 'fixture'
    shutil.copyfile(fixture, binary)
    serial, parallel = directory / 'serial', directory / 'parallel'
    run('export', binary, '--out', serial, '--jobs', 1)
    run('export', binary, '--out', parallel, '--jobs', 4)
    serial_files = {p.relative_to(serial): p.read_bytes() for p in serial.rglob('*') if p.is_file()}
    parallel_files = {p.relative_to(parallel): p.read_bytes() for p in parallel.rglob('*') if p.is_file()}
    assert serial_files == parallel_files
    assert len(list((serial / 'functions').glob('*.c'))) == 9

    # Remove the ELF symbol table without requiring a cross-target strip tool.
    stripped = directory / 'stripped'
    data = bytearray(fixture.read_bytes())
    shoff = struct.unpack_from('<Q', data, 40)[0]
    shsize, shnum = struct.unpack_from('<HH', data, 58)
    for index in range(shnum):
        offset = shoff + index * shsize
        if struct.unpack_from('<I', data, offset + 4)[0] == 2:
            data[offset:offset + shsize] = bytes(shsize)
    stripped.write_bytes(data)
    recovered = json.loads(run('functions', stripped, '--json'))
    assert {r['address'] for r in recovered} >= {r['address'] for r in functions.values()}
    assert 'return' in run('decompile', stripped, '--address', functions['arm_sum']['address'])
    comparison = json.loads(run('compare', binary, stripped, '--json'))
    assert comparison['architecture'] == 'aarch64'
    matched_rows = {r['before']['name']: r for r in comparison['functions'] if r['status'] == 'matched'}
    assert set(matched_rows) >= set(functions)
    assert all(r['code'] == 'identical_bytes' and not r['moved'] for r in matched_rows.values())
    assert matched_rows['arm_sum']['evidence'] == 'exact_bytes'
    assert '\texact_bytes\tidentical_bytes\t' in run('compare', binary, stripped)

    signatures = directory / 'fixture.libsig'
    run('libsig', 'build', binary, '--all-symbols', '--library', 'arm64-fixture', '-o', signatures)
    signature_info = run('libsig', 'info', signatures)
    assert 'gnu-arm64' in signature_info
    matched = run('libsig', 'match', binary, '--sig', signatures, '--only', '--list')
    assert 'arm_sum' in matched and 'arm_nine' in matched, matched

    run('project', 'init', binary)
    address = functions['arm_add']['address']
    run('annotate', binary, 'func', address, '--name', 'sum_values',
        '--sig', 'uint64_t sum_values(uint64_t left, uint64_t right)')
    asserted = json.loads(run('decompile', binary, '--function', 'sum_values', '--json'))
    assert [p['name'] for p in asserted['signature']['params']] == ['left', 'right']
    assert [p['location'] for p in asserted['signature']['params']] == ['x0', 'x1']
    run('project', 'check', binary)
    run('project', 'compact', binary)

    requests = [
        {'id': 1, 'op': 'info'},
        {'id': 2, 'op': 'decompile', 'function': 'sum_values'},
        {'id': 3, 'op': 'callees', 'function': 'arm_call'},
        {'id': 4, 'op': 'cfg', 'address': graph['address']},
    ]
    answers = [json.loads(line) for line in run('serve', binary, input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()]
    assert all(row['ok'] for row in answers)
    assert answers[1]['result']['text'] == asserted['text']
    assert any(row['target'] == functions['arm_twice']['address'] for row in answers[2]['result']['xrefs'])
    assert answers[3]['result'] == graph
    requests = [
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2024-11-05'}},
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'decompile', 'arguments': {'function': 'sum_values'}}},
        {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'cfg', 'arguments': {'function': 'arm_sum'}}},
    ]
    answers = [json.loads(line) for line in run('mcp', binary, input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()]
    assert answers[0]['result']['serverInfo']['name'] == 'decomp'
    assert 'sum_values' in answers[1]['result']['content'][0]['text']
    assert json.loads(answers[2]['result']['content'][0]['text']) == graph

print('ARM64 integration: discovery, semantics checks, ABI, stripped ELF, projects, libsig, exports, serve and MCP passed')
