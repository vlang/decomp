#!/usr/bin/env python3
"""Project revision/merge, shared archive and reviewed match workflows."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(os.environ.get('DECOMP_BINARY', root / 'bin/decomp'))
fixture = root / 'tests/fixtures/arm64_fixture.elf'
memory_error = re.compile(r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|use[- ]after[- ]free|AddressSanitizer', re.I)


def run(*args, expect=0):
    result = subprocess.run([str(exe), *map(str, args)], capture_output=True,
                            text=True, timeout=120)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not memory_error.search(result.stdout + result.stderr), result.stderr
    return result.stdout


def data(*args):
    return json.loads(run(*args))


with tempfile.TemporaryDirectory(prefix='platform-', dir=root / 'build') as temporary:
    directory = Path(temporary)
    old, new = directory / 'old', directory / 'new'
    shutil.copy2(fixture, old)
    shutil.copy2(fixture, new)
    local, remote = directory / 'local.fdproj', directory / 'remote.fdproj'
    run('project', 'init', old, '--dir', local)
    addresses = {r['name']: r['address'] for r in data('functions', old, '--json')}
    address = addresses['arm_sum']
    run('annotate', old, 'func', address, '--comment', 'base', '--dir', local)
    baseline = directory / 'baseline.json'
    first = data('platform', 'checkpoint', old, '--project', local,
                 '--out', baseline, '--by', 'alice', '--note', 'baseline')
    shutil.copytree(local, remote)
    run('annotate', old, 'func', address, '--name', 'local_sum', '--dir', local)
    run('annotate', old, 'func', address, '--comment', 'remote review', '--dir', remote)
    incoming = directory / 'incoming.json'
    data('platform', 'checkpoint', old, '--project', remote, '--out', incoming, '--by', 'bob')

    merge_args = ('platform', 'merge', old, '--project', local,
                  '--ancestor', baseline, '--incoming', incoming)
    preview = data(*merge_args)
    assert preview['unresolved'] == 0
    assert preview['changed'] == [f'annotation/func:{address}/comment']
    before_log = (local / 'annotations.jsonl').read_bytes()
    assert before_log.count(b'local_sum') == 1 and b'remote review' not in before_log
    run('annotate', old, 'func', addresses['arm_add'], '--comment', 'concurrent', '--dir', local)
    run(*merge_args, '--apply', '--expect', preview['revision'], expect=2)
    assert b'remote review' not in (local / 'annotations.jsonl').read_bytes()
    current = data(*merge_args)
    data(*merge_args, '--apply', '--expect', current['revision'], '--by', 'alice')
    saved = (local / 'annotations.jsonl').read_text()
    assert 'local_sum' in saved and 'remote review' in saved and 'concurrent' in saved
    history = data('platform', 'history', old, '--project', local)
    assert len(history) == 3 and history[2]['id'] == first['id']
    assert history[0]['merged'] and history[0]['parent'] == history[1]['id']
    assert history[1]['parent'] == first['id']
    assert (local / '.history' / (history[0]['merged'] + '.json')).is_file()

    # Same-property disagreement remains unresolved until a keyed decision is supplied.
    run('annotate', old, 'func', address, '--comment', 'local conflict', '--dir', local)
    conflict = data(*merge_args)
    assert conflict['unresolved'] == 1
    run(*merge_args, '--apply', '--expect', conflict['revision'], expect=2)
    choices = directory / 'choices.json'
    choices.write_text(json.dumps({conflict['conflicts'][0]['key']: 'incoming'}))
    data(*merge_args, '--resolve', choices, '--apply', '--expect', conflict['revision'])
    assert 'local conflict' not in (local / 'annotations.jsonl').read_text()

    # Shared types are checked against the destination ABI and all current annotations.
    header = directory / 'shared.h'
    header.write_text('struct SharedNode { uint64_t count; struct SharedNode *next; };\n')
    run('project', 'types', old, '--dir', remote, '--replace-from', header)
    archive = directory / 'shared.types.json'
    exported = data('platform', 'types-export', old, '--project', remote,
                    '--name', 'shared nodes', '--out', archive)
    assert exported['abi'] == 'aapcs64'
    import_args = ('platform', 'types-import', old, '--project', local, '--from', archive)
    imported = data(*import_args)
    run(*import_args, '--apply', '--expect', 'stale', expect=2)
    data(*import_args, '--apply', '--expect', imported['revision'])
    assert 'SharedNode' in (local / 'types.h').read_text()
    assert data('platform', 'recover', old, '--project', local, '--mode', 'finish')['revision'] == 'no unfinished transaction'

    # Persisted decisions cannot override the independently measured byte evidence.
    store = directory / 'matches.json'
    match_args = ('platform', 'match', old, new, '--store', store,
                  '--from-address', address, '--to-address', address)
    rejected = data(*match_args, '--decision', 'reject', '--by', 'reviewer')
    report = data('platform', 'compare', old, new, '--store', store)
    assert not any(r['status'] == 'matched' and r['before']['address'] == address
                   for r in report['comparison']['functions'] if r['before'])
    run(*match_args, '--decision', 'accept', expect=2)
    accepted = data(*match_args, '--decision', 'accept', '--expect', rejected['revision'])
    report = data('platform', 'compare', old, new, '--store', store)
    row = next(r for r in report['comparison']['functions'] if r['before'] and r['before']['address'] == address)
    assert row['evidence'] == 'analyst' and row['code'] == 'identical_bytes'
    data(*match_args, '--decision', 'clear', '--expect', accepted['revision'])
    assert data('platform', 'compare', old, new, '--store', store)['decisions']['entries'] == []

    index = directory / 'similarity.json'
    data('platform', 'similarity-index', new, '--out', index)
    hits = data('platform', 'similarity-search', old, '--address', address, '--index', index, '--limit', '3')
    assert hits and len(hits) <= 3
    assert hits[0]['score'] == 1.0
    assert all(r['evidence'] == 'structural_similarity_candidate' for r in hits)

print('PASS platform revisions, merge conflicts, recovery status, shared types, match decisions, and similarity CLI')
