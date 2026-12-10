#!/usr/bin/env python3
"""Preview or apply a local analyzer's atomic annotation proposal."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from decomp_sdk import DecompError, Session, run_bounded


def load_manifest(path: Path) -> dict:
    if not path.is_file():
        raise ValueError('extension manifest must be a regular file')
    with path.open('rb') as stream:
        payload = stream.read(65537)
    if len(payload) > 65536:
        raise ValueError('extension manifest exceeds 64 KiB')
    # JSON bytes are decoded as Unicode consistently on every host, independent
    # of the Windows active code page. The read itself is bounded.
    manifest = json.loads(payload)
    if not isinstance(manifest, dict) or manifest.get('schema') != 'decomp-extension/1':
        raise ValueError('unsupported extension manifest schema')
    if set(manifest) - {'schema', 'id', 'command', 'capabilities'}:
        raise ValueError('unknown extension manifest field')
    if not isinstance(manifest.get('id'), str) or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}', manifest['id']):
        raise ValueError('invalid extension ID')
    command = manifest.get('command')
    if not isinstance(command, list) or not command or len(command) > 64 or not all(
            isinstance(value, str) and value and '\0' not in value for value in command):
        raise ValueError('extension command must be a nonempty argv array')
    if manifest.get('capabilities') != ['annotations']:
        raise ValueError('version 1 analyzer runner supports only the annotations capability')
    return manifest


def validate_proposal(payload: bytes, extension_id: str) -> dict:
    proposal = json.loads(payload)
    if not isinstance(proposal, dict) or proposal.get('schema') != 'decomp-analyzer-result/1':
        raise ValueError('unsupported analyzer result schema')
    if set(proposal) - {'schema', 'annotations', 'diagnostics'}:
        raise ValueError('unknown analyzer result field')
    records = proposal.get('annotations')
    if not isinstance(records, list) or len(records) > 10000 or not all(isinstance(r, dict) for r in records):
        raise ValueError('analyzer annotations must be an array of at most 10000 records')
    diagnostics = proposal.get('diagnostics', [])
    if not isinstance(diagnostics, list) or len(diagnostics) > 1000 or not all(isinstance(x, str) for x in diagnostics):
        raise ValueError('analyzer diagnostics must be an array of strings')
    # Provenance is attached by the runner and cannot impersonate another source.
    for record in records:
        record['by'] = 'extension:' + extension_id
    return dict(annotations=records, diagnostics=diagnostics)


def analyzer_command(manifest: dict, directory: Path) -> list[str]:
    command = [sys.executable if value == '${python}' else value for value in manifest['command']]
    executable = Path(command[0])
    separators = [os.sep] + ([os.altsep] if os.altsep else [])
    if not executable.is_absolute() and any(separator in command[0] for separator in separators):
        # Unlike POSIX exec, Windows CreateProcess does not use cwd to resolve
        # the executable itself. Resolve path-bearing names explicitly; plain
        # executable names continue to use PATH.
        command[0] = str((directory / executable).resolve())
    return command


def run(args: argparse.Namespace) -> dict:
    manifest_path = args.manifest.resolve()
    manifest = load_manifest(manifest_path)
    binary = args.binary.resolve()
    with binary.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    with Session(binary, executable=args.decomp.resolve(), project=args.project,
                 writable=True, options=args.loader_option, timeout=args.timeout) as session:
        snapshot = session.request('project_revision')
        if snapshot['binary_sha256'] != digest:
            raise DecompError('binary changed while opening the analyzer session')
        revision = snapshot['revision']
        context = dict(schema='decomp-analyzer-input/1', binary=dict(path=str(binary), sha256=digest),
                       info=session.request('info'), functions=session.request('functions'),
                       memory_map=session.request('memory_map'))
        command = analyzer_command(manifest, manifest_path.parent)
        raw = run_bounded(command, json.dumps(context).encode(), cwd=manifest_path.parent,
                          timeout=args.timeout)
        proposal = validate_proposal(raw, manifest['id'])
        records = proposal['annotations']
        validation = None
        if records:
            validation = session.request('annotate', records=records, dry_run=not args.apply,
                                         expect_project=revision)
        return dict(schema='decomp-analyzer-preview/1', extension=manifest['id'],
                    project_revision=revision, applied=bool(records and args.apply),
                    validation=validation, **proposal)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--decomp', type=Path, default=Path('bin/decomp'))
    parser.add_argument('--project', type=Path)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--timeout', type=float, default=60)
    parser.add_argument('--loader-option', action='append', default=[],
                        help='repeat with =--flag or =value to pass explicit firmware options')
    args = parser.parse_args()
    try:
        print(json.dumps(run(args), indent=2))
    except (OSError, ValueError, DecompError) as error:
        parser.exit(2, f'extension: {error}\n')


if __name__ == '__main__':
    main()
