#!/usr/bin/env python3
"""Compile every V test with ownership, then run end-to-end CLI checks.

Compiling individual test files also works with V revisions whose vtest driver
does not yet compile under ownership. No test silently drops -ownership.
"""
from pathlib import Path
import os
import shlex
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
build = root / 'build' / 'tests'
build.mkdir(parents=True, exist_ok=True)
v = os.environ.get('VEXE', 'v')
cc = os.environ.get('DECOMP_TEST_CC', os.environ.get('CC', 'cc'))
cflags = shlex.split(os.environ.get('DECOMP_TEST_CFLAGS', '-pipe -g0'))
low_disk = os.environ.get('DECOMP_TEST_LOW_DISK') == '1'
memory_diagnostic = re.compile(
    r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|double[- ]free|'
    r'use[- ]after[- ]free|invalid\s+(?:pointer\s+)?free|'
    r'AddressSanitizer|LeakSanitizer|MemorySanitizer|'
    r'runtime error:.*(?:out of bounds|misaligned|pointer|overflow)',
    re.IGNORECASE,
)


def execute(command):
    # Keep generated C and compiler caches bounded and local to this checkout.
    # Runtime fixtures inherit the same temporary location as their process.
    with tempfile.TemporaryDirectory(prefix='test-tmp-', dir=build.parent) as temporary:
        environment = os.environ.copy()
        environment['VTMP'] = temporary
        environment['TMPDIR'] = temporary
        return subprocess.run(command, cwd=root, capture_output=True,
                              text=True, env=environment)


def run_checked(command, label):
    """A zero exit code cannot hide an ownership runtime diagnostic."""
    result = execute(command)
    output = result.stdout + result.stderr
    if result.returncode or memory_diagnostic.search(output):
        print(f'FAIL {label} (exit {result.returncode})', file=sys.stderr)
        print(output, file=sys.stderr)
        return False
    return True


# Use the normal driver and the actual -ownership flag on every application and
# test compilation. The negative fixture below checks that move checking is live.
binary = root / 'bin' / 'decomp'
binary.parent.mkdir(parents=True, exist_ok=True)
if not run_checked([v, '-no-parallel', '-ownership', '-cc', cc, '-cflags', ' '.join(cflags), '-o', str(binary),
                    str(root / 'cmd' / 'decomp')], 'ownership CLI build'):
    sys.exit(1)

negative = root / 'tests' / 'ownership' / 'use_after_move.v'
rejected = execute([v, '-ownership', '-check', str(negative)])
diagnostic = rejected.stdout + rejected.stderr
if rejected.returncode == 0 or 'use of moved value' not in diagnostic or 'owned' not in diagnostic:
    print('FAIL ownership negative fixture: expected an owned-value move diagnostic', file=sys.stderr)
    print(diagnostic, file=sys.stderr)
    sys.exit(1)
print('PASS ownership rejects use after aggregate move', flush=True)

tests = sorted(root.glob('*/*_test.v'))
if not tests:
    sys.exit('FAIL no V test files found')
failed = []
for test in tests:
    output = build / (test.parent.name + '_' + test.stem)
    label = str(test.relative_to(root))
    command = [v, '-no-parallel', '-ownership', '-cc', cc, '-cflags', ' '.join(cflags), '-o', str(output), str(test)]
    if not run_checked(command, label + ' compilation') or not run_checked([str(output)], label):
        failed.append(label)
    else:
        print('PASS', label, flush=True)
        if low_disk:
            output.unlink(missing_ok=True)
if failed:
    sys.exit('FAILED: ' + ', '.join(failed))
integration_suites = ['integration.py', 'arm64_integration.py', 'libsig_integration.py',
                      'project_subjects.py', 'project_transfer.py', 'program_diff.py',
                      'upstream_parity.py', 'analysis_cli.py', 'firmware_cli.py',
                      'platform_cli.py', 'emulation_cli.py', 'incremental_cli.py', 'extension_cli.py']
for script in integration_suites:
    arguments = [str(binary)] if script == 'libsig_integration.py' else []
    if not run_checked([sys.executable, str(root / 'tests' / script), *arguments], script):
        sys.exit(1)
    print('PASS', script, flush=True)
if not run_checked([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests/extensions',
                    '-p', 'test_*.py', '-v'], 'extension SDK unit tests'):
    sys.exit(1)
print(f'PASS {len(tests)} ownership-compiled test suites and {len(integration_suites)} CLI integration suites', flush=True)
