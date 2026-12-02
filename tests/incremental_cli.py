#!/usr/bin/env python3
"""Check refresh scope and exact output against a fresh independent process."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'sdk'))
from decomp_sdk import DecompError, Session

EXE = ROOT / 'bin' / 'decomp'
FLAGS = ['--loader', 'raw', '--arch', 'x86_64', '--base', '0x1000', '--no-debug', '--no-libsig']


def cli(*args):
    result = subprocess.run([str(EXE), *map(str, args)], capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result.stdout


def assert_edits_rejected(session, project, reason):
    annotations = (project / 'annotations.jsonl').read_bytes()
    types = (project / 'types.h').read_bytes()
    token = session.token
    for operation, arguments in [
        ('project_revision', {}),
        ('annotate', dict(record=dict(func='0x1010', comment='must not persist'))),
        ('annotate', dict(types='struct MustNotPersist { uint64_t value; };')),
    ]:
        try:
            session.request(operation, **arguments)
        except DecompError as error:
            assert reason in str(error), str(error)
        else:
            raise AssertionError(f'{operation} accepted a stale project/source')
        assert session.token == token
        assert (project / 'annotations.jsonl').read_bytes() == annotations
        assert (project / 'types.h').read_bytes() == types


with tempfile.TemporaryDirectory(prefix='incremental-', dir=ROOT / 'build') as directory:
    binary = Path(directory) / 'calls.bin'
    binary.write_bytes(bytes.fromhex('e80b000000c3' + '90' * 10 + 'b82a000000c3'))
    with Session(binary, executable=EXE, writable=True, options=FLAGS) as unbound:
        # Ensure the process has opened the original file before replacing it.
        unbound.request('info')
        original = binary.read_bytes()
        binary.write_bytes(original + b'\x90')
        try:
            try:
                unbound.request('project_init')
            except DecompError as error:
                assert 'binary changed on disk' in str(error)
            else:
                raise AssertionError('project_init accepted a replaced binary')
            assert not Path(str(binary) + '.fdproj').exists()
            assert unbound.token == 0
        finally:
            binary.write_bytes(original)
    cli('project', 'init', binary, *FLAGS)
    with Session(binary, executable=EXE, writable=True, options=FLAGS) as session:
        caller = session.request('decompile', address='0x1000')
        before = session.request('project_revision')['revision']
        session.request('annotate', record=dict(func='0x1010', comment='reviewed callee'), expect_project=before)
        stats = session.request('refresh_stats')
        assert stats == dict(mode='display', prepared=0, decompiled=1, reused=1), stats
        after = session.request('decompile', address='0x1010')
        assert 'reviewed callee' in json.dumps(after)
        assert session.request('decompile', address='0x1000') == caller
        fresh = json.loads(cli('decompile', binary, '--address', '0x1010', '--json', *FLAGS))
        # Resident pages include paging metadata; text itself must match exactly.
        assert after['text'] == fresh['text'], (after, fresh)
        changes = session.request('changes_since', token=0)
        assert [row['address'] for row in changes['functions']] == ['0x1010'], changes
        try:
            session.request('annotate', record=dict(func='0x1010', comment='stale overwrite'), expect_project=before)
        except DecompError as error:
            assert 'changed since the preview' in str(error)
        else:
            raise AssertionError('stale edit was accepted')
        session.request('annotate', record=dict(func='0x1010', comment='reviewed callee'))
        assert session.request('changes_since', token=1)['functions'] == []
        session.request('annotate', record=dict(func='0x1010', name='answer'))
        assert session.request('refresh_stats')['mode'] == 'full'
        assert 'answer(' in session.request('decompile', address='0x1000')['text']

        # Field comments live in the bound type library and the shared header.
        # Both functions' output must change even though neither machine body
        # uses this otherwise independent record.
        field = dict(struct='ReviewField', offset=0)
        session.request('annotate', record=dict(field=field, name='count',
                        type='uint64_t', comment='field comment before'))
        field_token = session.token
        assert 'field comment before' in session.request('decompile', address='0x1000')['text']
        session.request('annotate', record=dict(field=field, comment='field comment after'))
        assert session.request('refresh_stats')['mode'] == 'full'
        changed = session.request('changes_since', token=field_token)
        assert {row['address'] for row in changed['functions']} == {'0x1000', '0x1010'}, changed
        for address in ('0x1000', '0x1010'):
            resident = session.request('decompile', address=address)['text']
            assert 'field comment after' in resident and 'field comment before' not in resident
            fresh = json.loads(cli('decompile', binary, '--address', address, '--json', *FLAGS))
            assert resident == fresh['text']
        # Classification must happen before validating against the old bound
        # layout: the old 8-byte field must not conflict with its 4-byte edit.
        session.request('annotate', record=dict(field=field, type='uint32_t'))
        assert session.request('refresh_stats')['mode'] == 'full'
        resident = session.request('decompile', address='0x1000')['text']
        assert 'uint32_t count' in resident
        fresh = json.loads(cli('decompile', binary, '--address', '0x1000', '--json', *FLAGS))
        assert resident == fresh['text']

        project = Path(str(binary) + '.fdproj')
        original_source = binary.read_bytes()
        changed_source = bytearray(original_source)
        changed_source[17] = 43
        binary.write_bytes(changed_source)
        try:
            assert_edits_rejected(session, project, 'binary changed on disk')
        finally:
            binary.write_bytes(original_source)

        metadata = project / 'project.toml'
        original_metadata = metadata.read_bytes()
        fingerprint = hashlib.sha256(original_source).hexdigest().encode()
        assert fingerprint in original_metadata
        metadata.write_bytes(original_metadata.replace(fingerprint, b'0' * 64))
        try:
            assert_edits_rejected(session, project, 'another binary')
        finally:
            metadata.write_bytes(original_metadata)

        loader = project / 'loader.json'
        original_loader = loader.read_bytes()
        loader.write_bytes(b'{}\n')
        try:
            assert_edits_rejected(session, project, 'loader configuration differs')
        finally:
            loader.write_bytes(original_loader)

        # A new revision cannot authorize edits against old prepared context.
        for filename, addition in [
            ('annotations.jsonl', b'{"func":"0x1010","comment":"external edit"}\n'),
            ('types.h', b'\nstruct ExternalEdit { uint64_t value; };\n'),
        ]:
            path = project / filename
            original = path.read_bytes()
            path.write_bytes(original + addition)
            try:
                assert_edits_rejected(session, project, 'project changed on disk')
            finally:
                path.write_bytes(original)

        active = project / '.platform-transaction'
        active.mkdir()
        try:
            assert_edits_rejected(session, project, 'unfinished transaction')
        finally:
            active.rmdir()
        # Failed edits retain a usable session once the original state returns.
        assert session.request('project_revision')['revision']
        assert session.request('decompile', address='0x1000')['text'] == resident

print('PASS scoped display refresh, fresh-output parity, shared field rebinding and stale source/project guards')
