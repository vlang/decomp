#!/usr/bin/env python3
"""Exercise a local analyzer through the real validated resident edit surface."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / 'bin' / ('decomp.exe' if os.name == 'nt' else 'decomp')
FLAGS = ['--format', 'raw', '--arch', 'x86_64', '--base', '0x1000', '--no-debug', '--no-libsig']
sys.path.insert(0, str(ROOT / 'sdk'))
from decomp_sdk import DecompError, Session


with tempfile.TemporaryDirectory(prefix='extension-', dir=ROOT / 'build') as directory:
    work = Path(directory)
    binary = work / 'return.bin'
    binary.write_bytes(bytes.fromhex('b82a000000c3'))
    subprocess.run([str(EXE), 'project', 'init', str(binary), *FLAGS], check=True,
                   capture_output=True, timeout=30)
    log = Path(str(binary) + '.fdproj') / 'annotations.jsonl'
    manifest = work / 'manifest.json'
    script = work / 'analyzer.py'
    manifest.write_text(json.dumps(dict(schema='decomp-extension/1', id='test.annotation',
        command=['${python}', script.name], capabilities=['annotations'])))
    script.write_text('''import json,sys
context=json.load(sys.stdin)
assert context['schema']=='decomp-analyzer-input/1'
print(json.dumps(dict(schema='decomp-analyzer-result/1',annotations=[dict(func='0x1000',comment='from extension')])))
''')
    command = [sys.executable, str(ROOT / 'sdk/run_analyzer.py'), str(manifest), str(binary), '--decomp', str(EXE)]
    for flag in FLAGS:
        command.append('--loader-option=' + flag)
    original = log.read_bytes()
    preview = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert preview.returncode == 0, (preview.stdout, preview.stderr)
    proposal = json.loads(preview.stdout)
    assert not proposal['applied'] and proposal['validation']['dry_run']
    assert proposal['annotations'][0]['by'] == 'extension:test.annotation'
    assert log.read_bytes() == original
    applied = subprocess.run(command + ['--apply'], capture_output=True, text=True, timeout=60)
    assert applied.returncode == 0, (applied.stdout, applied.stderr)
    assert json.loads(applied.stdout)['applied']
    assert 'from extension' in log.read_text()

    # The server rejects an entire invalid batch; the runner cannot skip validation.
    script.write_text('''import json,sys
json.load(sys.stdin)
print(json.dumps(dict(schema='decomp-analyzer-result/1',annotations=[dict(func='0x1000',comment='must not save'),dict(func='0x1000',sig='nonexistent invalid(void)')])))
''')
    previous = log.read_bytes()
    rejected = subprocess.run(command + ['--apply'], capture_output=True, text=True, timeout=60)
    assert rejected.returncode == 2, rejected.stdout
    assert log.read_bytes() == previous

    # Both a stale preview and a stale apply must fail under the project edit lock.
    with Session(binary, executable=EXE, writable=True, options=FLAGS) as first:
        revision = first.request('project_revision')['revision']
        with Session(binary, executable=EXE, writable=True, options=FLAGS) as second:
            second.request('annotate', record=dict(func='0x1000', comment='concurrent edit'))
        concurrent = log.read_bytes()
        for dry_run in (True, False):
            try:
                first.request('annotate', record=dict(func='0x1000', comment='stale edit'),
                              expect_project=revision, dry_run=dry_run)
            except DecompError as error:
                assert 'project changed since the preview' in str(error), str(error)
            else:
                raise AssertionError('stale analyzer proposal was accepted')
            assert log.read_bytes() == concurrent

print('PASS extension preview/apply, provenance, stale-state rejection and atomic server-side validation')
