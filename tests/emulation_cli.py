#!/usr/bin/env python3
"""Independent hand-encoded x86-64/AArch64 emulator protocol regressions."""
from pathlib import Path
import json
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / 'bin' / 'decomp'


def invoke(binary, arch, state, requests):
    result = subprocess.run([str(EXE), 'emulate', str(binary), '--loader', 'raw', '--arch', arch,
                             '--base', '0x1000', '--address', '0x1000', '--state', str(state),
                             '--no-project', '--no-debug', '--no-libsig'],
                            input=''.join(json.dumps(dict(id=i, **q)) + '\n' for i, q in enumerate(requests)),
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, (result.stdout, result.stderr)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == len(requests), rows
    assert [row['id'] for row in rows] == list(range(len(requests)))
    return rows


with tempfile.TemporaryDirectory(prefix='emulation-', dir=ROOT / 'build') as directory:
    work = Path(directory)
    for arch, code, argument in [('x86_64', '488d4707c3', 'rdi'),
                                  ('aarch64', '001c0091c0035fd6', 'x0')]:
        binary, state = work / (arch + '.bin'), work / (arch + '.json')
        binary.write_bytes(bytes.fromhex(code))
        state.write_text(json.dumps(dict(registers={argument: '35'}, regions=[dict(
            address='0x8000', size=32, hex='0102', writable=True)])))
        rows = invoke(binary, arch, state, [dict(op='help'), dict(op='state'),
            dict(op='breakpoint', address='0x1000'), dict(op='run'),
            dict(op='step'), dict(op='run'), dict(op='restore', checkpoint=1),
            dict(op='set_register', register=argument, value='100'), dict(op='step'),
            dict(op='run'), dict(op='write_memory', address='0x8000', hex='abcd'),
            dict(op='read_memory', address='0x8000', length=4),
            dict(op='write_memory', address='0x801f', hex='abcd'),
            dict(op='read_memory', address='0x801f', length=1), dict(op='quit')])
        assert all(row['ok'] for i, row in enumerate(rows) if i != 12), rows
        assert rows[3]['result']['steps'] == 0
        assert rows[5]['result']['result'] == '0x2a'
        assert rows[9]['result']['result'] == '0x6b'
        assert rows[11]['result']['hex'] == 'abcd0000'
        assert not rows[12]['ok'] and rows[13]['result']['hex'] == '00'
        state.write_text('{}')
        missing = invoke(binary, arch, state, [dict(op='run'), dict(op='state')])
        assert not missing[0]['ok'] and 'unspecified' in missing[0]['error']
        assert not missing[1]['result']['finished']

    # call 0x1010; ret. The unavailable callee is never executed or guessed.
    binary, state = work / 'call.bin', work / 'call.json'
    binary.write_bytes(bytes.fromhex('e80b000000c3' + '90' * 10 + 'c3'))
    state.write_text('{}')
    rows = invoke(binary, 'x86_64', state, [dict(op='run'),
        dict(op='model', model=dict(target='0x1010', kind='constant', value='42')),
        dict(op='run'), dict(op='restore', checkpoint=1),
        dict(op='model', replace=True, model=dict(target='0x1010', kind='constant', value='13')),
        dict(op='run'), dict(op='restore', checkpoint=1),
        dict(op='model', remove=True, model=dict(target='0x1010')), dict(op='run')])
    assert not rows[0]['ok'] and 'explicit model' in rows[0]['error']
    assert rows[2]['ok'] and rows[2]['result']['result'] == '0x2a'
    assert rows[5]['ok'] and rows[5]['result']['result'] == '0xd'
    assert rows[7]['ok'] and not rows[7]['result']['models']
    assert not rows[8]['ok'] and 'explicit model' in rows[8]['error']

print('PASS interactive x86-64/AArch64 emulation, edits, stops, history and explicit call models')
