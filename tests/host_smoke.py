#!/usr/bin/env python3
"""Portable CLI gates for Linux/macOS/Windows without a guest cross compiler."""
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
exe = root / 'bin' / ('decomp.exe' if sys.platform == 'win32' else 'decomp')
fixture = root / 'tests/fixtures/arm64_fixture.elf'


def run(*arguments):
    result = subprocess.run([str(exe), *map(str, arguments)], capture_output=True,
                            text=True, timeout=120, cwd=root)
    assert result.returncode == 0, (arguments, result.stdout, result.stderr)
    assert 'double string.free' not in result.stdout + result.stderr
    return result.stdout


assert run('--version').strip() == 'decomp 0.1.0'
assert json.loads(run('info', fixture, '--no-project', '--json'))['architecture'] == 'aarch64'
assert 'return' in run('decompile', fixture, '--function', 'arm_sum', '--no-project')
for suite in ['firmware_cli.py', 'platform_cli.py', 'emulation_cli.py', 'incremental_cli.py', 'extension_cli.py']:
    subprocess.run([sys.executable, str(root / 'tests' / suite)], check=True, cwd=root, timeout=300)
print('PASS portable host build, ARM64 fixture, firmware, project transactions and interactive emulation')
