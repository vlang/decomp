#!/usr/bin/env python3
"""Black-box checks using a compiled upstream C fixture, including stripped ELF."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import zlib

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
mappings = json.loads(run('memory-map', fixture, '--json'))
assert any('x' in mapping['permissions'] for mapping in mappings)
header_address = next(mapping['start'] for mapping in mappings
                      if mapping['file_offset'] == 0 and mapping['file_size'] >= 4)
elf_bytes = {'address': header_address, 'length': 4, 'hex': '7f454c46'}
assert json.loads(run('bytes', fixture, '--address', header_address, '--length', 4, '--json')) == elf_bytes
assert '7f 45 4c 46' in run('bytes', fixture, '--address', header_address, '--length', 4)
zero_fill = next(mapping for mapping in mappings if mapping['zero_fill'])
zero_address = hex(int(zero_fill['end'], 16) - 1)
assert json.loads(run('bytes', fixture, '--address', zero_address, '--length', 1, '--json'))['hex'] == '00'
run('bytes', fixture, '--address', mappings[-1]['end'], '--length', 1, expect=2)
run('bytes', fixture, '--address', header_address, '--length', 65537, expect=2)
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
typed = json.loads(run('decompile', fixture, '--function', 'list_weight', '--json'))
assert typed['signature']['source'] == 'dwarf'
assert typed['signature']['params'][0]['type'] == 'struct node *'
assert typed['signature']['result']['type'] == 'double'
assert typed['signature']['result']['location'] == {62: 'xmm0_lo64', 183: 'v0_lo64'}[machine]
assert 'return fd_float64(' in typed['text']
untyped = json.loads(run('decompile', fixture, '--function', 'list_weight', '--json', '--no-debug'))
assert untyped['signature']['source'] == 'analysis'
# GNU and ELF compression must produce the same recovered prototype.
for compression in ('zlib', 'zlib-gnu'):
    compressed = build / f'fixture-{compression}'
    subprocess.run(['objcopy', f'--compress-debug-sections={compression}', fixture, compressed], check=True)
    recovered = json.loads(run('decompile', compressed, '--function', 'list_weight', '--json', '--no-project'))
    assert recovered['signature'] == typed['signature']

split_fixture = build / 'fixture-debuglink'
split_dir = build / '.debug'
split_dir.mkdir(exist_ok=True)
split_debug = split_dir / 'fixture-debuglink.debug'
subprocess.run(['objcopy', '--only-keep-debug', fixture, split_debug], check=True)
subprocess.run(['objcopy', '--strip-debug', f'--add-gnu-debuglink={split_debug}', fixture, split_fixture], check=True)
sidecar = json.loads(run('decompile', split_fixture, '--function', 'list_weight', '--json', '--no-project'))
assert sidecar['signature'] == typed['signature']
with split_debug.open('ab') as handle:
    handle.write(b'changed checksum')
mismatched = json.loads(run('decompile', split_fixture, '--function', 'list_weight', '--json', '--no-project'))
assert mismatched['signature']['source'] == 'analysis'
assert any('ELF debug identity mismatch' in note['message'] for note in mismatched['diagnostics'])

split_dwarf_object = build / 'fixture-split-dwarf.o'
split_dwarf_image = build / 'fixture-split-dwarf'
subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-gdwarf-5', '-gsplit-dwarf', '-c',
                root / 'tests' / 'fixtures' / 'project_fixture.c', '-o', split_dwarf_object], check=True)
subprocess.run([os.environ.get('CC', 'cc'), split_dwarf_object, '-o', split_dwarf_image], check=True)
dwo_signature = json.loads(run('decompile', split_dwarf_image, '--function', 'list_weight', '--json', '--no-project'))
assert dwo_signature['signature'] == typed['signature']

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
read_only_requests = [
    {'id': 'functions', 'op': 'functions', 'limit': 1},
    {'id': 'disasm', 'op': 'disasm', 'address': sum_address},
    {'id': 'pseudocode', 'op': 'decompile', 'address': sum_address},
    {'id': 'pseudocode-again', 'op': 'decompile', 'address': sum_address},
    {'id': 'reload', 'op': 'reload'},
    {'id': 'project-init', 'op': 'project_init', 'force': True},
    {'id': 'help', 'op': 'help'},
    {'id': 'memory', 'op': 'memory_map'},
    {'id': 'bytes', 'op': 'bytes', 'address': header_address, 'length': 4},
    {'id': 'strings', 'op': 'strings'},
    {'id': 'string-page', 'op': 'strings_page', 'limit': 1},
    {'id': 'symbol-page', 'op': 'symbols_page', 'category': 'functions', 'name': 'LIST_SUM'},
    {'id': 'import-page', 'op': 'symbols_page', 'category': 'imports', 'name': 'calloc'},
    {'id': 'export-page', 'op': 'symbols_page', 'category': 'exports', 'name': 'list_sum'},
    {'id': 'unannotated', 'op': 'function_annotations', 'address': sum_address},
    {'id': 'interior-address', 'op': 'function_annotations', 'address': hex(int(sum_address, 16) + 1)},
    {'id': 'instruction', 'op': 'line_annotations', 'address': sum_address},
    {'id': 'invalid-instruction', 'op': 'line_annotations', 'address': header_address},
    {'id': 'relocations', 'op': 'relocations_page', 'category': 'binding', 'grep': 'CALLOC'},
    {'id': 'invalid-relocations', 'op': 'relocations_page', 'limit': 0},
]
read_only = [json.loads(line) for line in run(
    'serve', fixture, '--read-only', input='\n'.join(map(json.dumps, read_only_requests)) + '\n'
).splitlines()]
assert [response['id'] for response in read_only] == [request['id'] for request in read_only_requests]
assert read_only[0]['result']['next'] == 1
assert read_only[1]['result']['text'] == disasm
assert read_only[2]['result']['text'] == read_only[3]['result']['text'] == text
assert all(response['ok'] is False and 'writable' in response['error']['message']
           for response in read_only[4:6])
assert 'reload' not in read_only[6]['result']['operations']
assert read_only[7]['result']['mappings'] == mappings
assert read_only[8]['result'] == elf_bytes
file_range = read_only[7]['result']['file_ranges'][0]
file_offset = file_range['file_offset']
file_length = min(16, file_range['file_size'])
file_address = 'file:' + file_range['start']
file_reply = json.loads(run('serve', fixture, '--read-only', input=json.dumps({
    'op': 'bytes', 'address': file_address, 'length': file_length
}) + '\n'))
assert file_reply['result'] == {
    'address': file_address, 'length': file_length,
    'hex': fixture.read_bytes()[file_offset:file_offset + file_length].hex(),
}
legacy_strings = read_only[9]['result']['strings']
first_string_page = read_only[10]['result']
assert legacy_strings and first_string_page['total'] == len(legacy_strings)
assert first_string_page['strings'] == legacy_strings[:1]
function_symbols = read_only[11]['result']['symbols']
assert any(row['name'] == 'list_sum' and row['address'] == sum_address and row['mapped']
           for row in function_symbols)
assert any(row['name'] == 'calloc' and row['slot_mapped'] for row in read_only[12]['result']['symbols'])
assert read_only[13]['result'] == {'symbols': [], 'total': 0}
assert read_only[14]['result'] == {'name': '', 'sig': '', 'comment': '', 'has_project': False, 'can_rename': True}
assert read_only[15]['ok'] is False
assert read_only[16]['result'] == {'comment': '', 'has_project': False}
assert read_only[17]['ok'] is False
assert 'search_memory' in read_only[6]['result']['operations']
assert 'find_memory' in read_only[6]['result']['operations']
assert 'preview_memory_pattern' in read_only[6]['result']['operations']
assert 'search_text' in read_only[6]['result']['operations']
assert 'relocations_page' in read_only[6]['result']['operations']
binding = next(row for row in read_only[18]['result']['rows'] if row['symbol'] == 'calloc')
assert binding['status'] == 'binding' and binding['source'] == 'ELF RELA' and binding['mapped']
assert binding['address'] in {row['slot'] for row in read_only[12]['result']['symbols']}
assert binding['target'] == '' and binding['width'] == 8
offset = int(binding['file_offset'], 16)
assert binding['original_bytes'] == fixture.read_bytes()[offset:offset + binding['width']].hex()
assert not read_only[19]['ok']
memory_search_requests = [
    {'id': 'exact', 'pattern': '7f454c46', 'end': hex(int(header_address, 16) + 4)},
    {'id': 'cap', 'pattern': '7f454c46', 'end': hex(int(header_address, 16) + 4),
     'include_context': True, 'limit': 1, 'stop_at_limit': True},
    {'id': 'context', 'pattern': '7f454c46', 'include_context': True,
     'end': hex(int(header_address, 16) + 4)},
    {'id': 'wildcard', 'pattern': '7? ?? 4c 46', 'end': hex(int(header_address, 16) + 4)},
    {'id': 'grouped-hex', 'pattern': '457. 464c', 'byte_order': 'little',
     'end': hex(int(header_address, 16) + 4)},
    {'id': 'binary', 'pattern': '01111111 01??01.1 1001100 1000110', 'encoding': 'binary',
     'alignment': 4, 'end': hex(int(header_address, 16) + 4)},
    {'id': 'bad-binary', 'pattern': '000000000', 'encoding': 'binary'},
    {'id': 'bad-alignment', 'pattern': '7f', 'alignment': 0},
    {'id': 'decimal', 'pattern': str(int('7f454c46', 16)), 'encoding': 'decimal',
     'width': 32, 'byte_order': 'big', 'end': hex(int(header_address, 16) + 4)},
    {'id': 'decimal-overflow', 'pattern': '128', 'encoding': 'decimal', 'width': 8},
    {'id': 'negative-unsigned', 'pattern': '-1', 'encoding': 'decimal', 'unsigned': True},
    {'id': 'bad-float', 'pattern': '1.25xyz', 'encoding': 'float'},
    {'id': 'literal', 'pattern': 'ELF', 'encoding': 'utf8', 'end': hex(int(header_address, 16) + 4)},
    {'id': 'regex', 'pattern': r'(?<=\x7f)E[L]F', 'encoding': 'regex',
     'end': hex(int(header_address, 16) + 4)},
    {'id': 'invalid-regex', 'pattern': '(', 'encoding': 'regex'},
    {'id': 'ignore-case', 'pattern': 'elf', 'encoding': 'ascii', 'ignore_case': True,
     'end': hex(int(header_address, 16) + 4)},
    {'id': 'match-value', 'pattern': 'elf', 'encoding': 'ascii', 'ignore_case': True,
     'include_context': True, 'end': hex(int(header_address, 16) + 4)},
    {'id': 'escaped', 'pattern': r'\x7fELF', 'encoding': 'ascii', 'escape_sequences': True,
     'end': hex(int(header_address, 16) + 4)},
    {'id': 'sensitive', 'pattern': 'elf', 'encoding': 'ascii', 'end': hex(int(header_address, 16) + 4)},
    {'id': 'bad-ascii', 'pattern': 'é', 'encoding': 'ascii'},
    {'id': 'too-short', 'pattern': '7f454c46', 'end': hex(int(header_address, 16) + 3)},
    {'id': 'disjoint-selection', 'pattern': '?', 'selection_ranges': [
        {'start': int(header_address, 16), 'end': int(header_address, 16) + 2},
        {'start': int(header_address, 16) + 3, 'end': int(header_address, 16) + 4},
    ]},
    {'id': 'zero', 'pattern': '00', 'address': zero_address, 'end': zero_fill['end']},
    {'id': 'bad-hex', 'pattern': '12g'},
    {'id': 'bad-hex-order', 'pattern': '1234', 'byte_order': 'middle'},
    {'id': 'bad-encoding', 'pattern': 'ab', 'encoding': 'utf32'},
    {'id': 'bad-bound', 'pattern': 'ab', 'address': '0xgarbage'},
]
search_replies = {reply['id']: reply for reply in map(json.loads, run(
    'serve', fixture, '--read-only', input='\n'.join(json.dumps({'op': 'search_memory', **request})
                                                 for request in memory_search_requests) + '\n'
).splitlines())}
assert search_replies['exact']['result']['matches'] == [elf_bytes]
assert search_replies['context']['result']['matches'] == [
    {**elf_bytes, 'context': {'kind': 'undefined', 'unit': 'Undefined data'}}
]
assert search_replies['cap']['result'] == {
    'matches': search_replies['context']['result']['matches'], 'next': '', 'limit_reached': True
}
assert 'limit_reached' not in search_replies['exact']['result']
assert search_replies['wildcard']['result'] == search_replies['exact']['result']
assert search_replies['grouped-hex']['result'] == search_replies['exact']['result']
assert search_replies['binary']['result'] == search_replies['exact']['result']
assert search_replies['decimal']['result'] == search_replies['exact']['result']
assert search_replies['literal']['result']['matches'] == [
    {'address': hex(int(header_address, 16) + 1), 'length': 3, 'hex': '454c46'}
]
assert search_replies['regex']['result'] == search_replies['literal']['result']
assert not search_replies['invalid-regex']['ok']
assert search_replies['ignore-case']['result'] == search_replies['literal']['result']
assert search_replies['match-value']['result']['matches'] == [
    {**search_replies['literal']['result']['matches'][0], 'value': 'ELF',
     'context': {'kind': 'undefined', 'unit': 'Undefined data'}}
]
assert search_replies['escaped']['result'] == search_replies['exact']['result']
assert search_replies['sensitive']['result']['matches'] == []
assert search_replies['too-short']['result']['matches'] == []
assert search_replies['disjoint-selection']['result']['matches'] == [
    {'address': hex(int(header_address, 16) + offset), 'length': 1, 'hex': byte}
    for offset, byte in [(0, '7f'), (1, '45'), (3, '46')]
]
assert search_replies['zero']['result']['matches'] == [{'address': zero_address, 'hex': '00', 'length': 1}]
assert all(not search_replies[key]['ok'] for key in (
    'bad-hex', 'bad-hex-order', 'bad-encoding', 'bad-bound', 'bad-binary', 'bad-alignment',
    'decimal-overflow', 'negative-unsigned', 'bad-float', 'bad-ascii',
))
preview_requests = [
    {'pattern': '457. 464c', 'byte_order': 'little'},
    {'pattern': '01111111 01??01.1', 'encoding': 'binary'},
    {'pattern': r'Wi\0', 'encoding': 'utf16be', 'ignore_case': True, 'escape_sequences': True},
    {'pattern': '-1 4660', 'encoding': 'decimal', 'width': 16},
    {'pattern': '12g'},
    {'pattern': '00' * 257},
    {'pattern': ' ' * 4097},
]
preview_replies = list(map(json.loads, run(
    'serve', fixture, '--read-only', input=''.join(
        json.dumps({'op': 'preview_memory_pattern', **request}) + '\n' for request in preview_requests
    )
).splitlines()))
assert [reply['result'] for reply in preview_replies[:4]] == [
    {'bytes': '70454c46', 'mask': 'f0ffffff'},
    {'bytes': '7f45', 'mask': 'ffcd'},
    {'bytes': '005700490000', 'mask': 'ffdfffdfffff'},
    {'bytes': 'ffff3412', 'mask': 'ffffffff'},
]
assert all(not reply['ok'] for reply in preview_replies[4:])
header = int(header_address, 16)
find_queries = [
    ('forward', header),
    ('backward', header + 2),
    ('backward', header + 1),
    ('forward', header + 1),
    ('sideways', header),
]
find_replies = list(map(json.loads, run(
    'serve', fixture, '--read-only', input=''.join(json.dumps({
        'op': 'find_memory', 'scope': scope, 'origin': hex(origin), 'pattern': 'ELF',
        'encoding': 'ascii', 'address': header_address, 'end': hex(header + 4),
    }) + '\n' for scope, origin in find_queries)
).splitlines()))
assert [reply['result']['matches'] for reply in find_replies[:4]] == [
    search_replies['literal']['result']['matches'],
    search_replies['literal']['result']['matches'], [], [],
]
assert all(reply['result']['next'] == '' for reply in find_replies[:4])
assert not find_replies[4]['ok']
code_type_replies = list(map(json.loads, run(
    'serve', fixture, '--read-only', input=''.join(json.dumps({
        'op': 'search_memory', 'pattern': 'ELF', 'encoding': 'ascii',
        'address': header_address, 'end': hex(header + 4), 'code_types': types,
    }) + '\n' for types in (['undefined'], ['defined', 'instruction'], ['unknown']))
).splitlines()))
assert code_type_replies[0]['result']['matches'] == search_replies['literal']['result']['matches']
assert code_type_replies[1]['result']['matches'] == []
assert not code_type_replies[2]['ok']
checksum_queries = [
    {'address': header_address, 'end': hex(int(header_address, 16) + 4)},
    {'address': header_address, 'end': hex(int(header_address, 16) + 4), 'scope': 'xor', 'complement': 'ones'},
    {'address': zero_address, 'end': zero_fill['end']},
    {},
]
checksums, xor_checksums, uninitialized, whole_checksums = map(json.loads, run(
    'serve', fixture, '--read-only',
    input=''.join(json.dumps({'op': 'checksums', **query}) + '\n' for query in checksum_queries)
).splitlines())
assert 'checksums' in read_only[6]['result']['operations']
assert checksums['result']['start'] == header_address and checksums['result']['bytes'] == 4
values = {row['name']: row for row in checksums['result']['values']}
header = bytes.fromhex(elf_bytes['hex'])
assert len(values) == 13 and values['SHA-256']['hex'] == hashlib.sha256(header).hexdigest()
assert values['CRC-32']['byte_order'] == zlib.crc32(header).to_bytes(4, 'little').hex()
xor_values = {row['name']: row for row in xor_checksums['result']['values']}
assert xor_values['Checksum-8']['hex'] == f'{(~(0x7f ^ 0x45 ^ 0x4c ^ 0x46)) & 255:02x}'
assert xor_values['SHA-256'] == values['SHA-256'] and uninitialized['ok'] is False
image_bytes = fixture.read_bytes()
initialized = b''.join(image_bytes[m['file_offset']:m['file_offset'] + m['file_size']]
                       for m in mappings if m['file_size'])
whole = whole_checksums['result']
assert whole['bytes'] == len(initialized) and whole['spans'] > 1
assert next(row['hex'] for row in whole['values'] if row['name'] == 'SHA-256') == hashlib.sha256(initialized).hexdigest()
instruction_rows = re.findall(r'^  (0x[0-9a-f]+)  ([0-9a-f]+) ', disasm, re.M)
instruction, _ = next((address, encoded) for address, encoded in instruction_rows if len(encoded) > 2)
interior = hex(int(instruction, 16) + 1)
jump_inputs = [instruction, '0' + str(int(instruction, 16)), interior, 'list_sum', header_address, '0xZZ',
               '0xffffffffffffffff', 'no_such_symbol']
jump_replies = [json.loads(line) for line in run('serve', fixture, '--read-only', input='\n'.join(
    json.dumps({'id': i, 'op': 'go_to', 'name': value}) for i, value in enumerate(jump_inputs)
) + '\n').splitlines()]
assert jump_replies[0]['result'] == jump_replies[1]['result']
assert jump_replies[0]['result']['matches'] == [
    {'address': instruction, 'function_address': sum_address, 'name': 'list_sum'},
]
assert jump_replies[2]['result']['matches'] == [{'address': interior, 'function_address': '', 'name': ''}]
assert jump_replies[3]['result']['total'] == 1  # The file symbol and recovered function share an address.
assert jump_replies[3]['result']['matches'][0]['address'] == sum_address
assert jump_replies[4]['result']['matches'][0]['function_address'] == ''
assert all(not reply['ok'] for reply in jump_replies[5:])

case_requests = [
    dict(op='go_to', name='LIST_SUM'),
    dict(op='go_to', name='LIST_SUM', ignore_case=True),
    dict(op='go_to', name='::LIST_S?M', ignore_case=True),
    dict(op='go_to', name='LIST_SUM + 1', ignore_case=True),
]
strict, insensitive, wildcard, expression = map(json.loads, run(
    'serve', fixture, '--read-only', input='\n'.join(map(json.dumps, case_requests)) + '\n',
).splitlines())
assert not strict['ok']
for reply in (insensitive, wildcard):
    assert reply['result']['total'] == 1 and reply['result']['matches'][0]['address'] == sum_address
assert expression['result']['matches'][0]['address'] == hex(int(sum_address, 16) + 1)

go_to_cases = [
    ('list_sum + (3*2-5)', '', hex(int(sum_address, 16) + 1)),
    ('"list_sum" + 1', '', hex(int(sum_address, 16) + 1)),
    ('+10', sum_address, hex(int(sum_address, 16) + 16)),
    ('-1', interior, instruction),
    (f'({hex(int(sum_address, 16) * 2)} >> 1)', '', sum_address),
    ('file(0)', '', header_address),
    ('file(0x1)', '', hex(int(header_address, 16) + 1)),
    ('+1', '', None),
    ('0xffffffffffffffff + 1', '', None),
    ('0x100 / 0', '', None),
    ('0x1 << 40', '', None),
    ('file(-1)', '', None),
    ('file(0x100000000)', '', None),
]
go_to_requests = [dict(op='go_to', name=query, address=origin) for query, origin, _ in go_to_cases]
go_to_replies = [json.loads(line) for line in run('serve', fixture, '--read-only',
                 input='\n'.join(map(json.dumps, go_to_requests)) + '\n').splitlines()]
assert len(go_to_replies) == len(go_to_cases)
for (query, _, address), response in zip(go_to_cases, go_to_replies):
    if address is None:
        assert not response['ok'], (query, response)
    else:
        assert response['ok'] and response['result']['total'] == 1, (query, response)
        assert response['result']['matches'][0]['address'] == address, (query, response)

assert 'instruction_info' in read_only[6]['result']['operations']
inspection_requests = [
    {'address': instruction, 'function_address': sum_address},
    {'address': instruction},
    {'address': interior},
    {'address': instruction, 'function_address': named['main']['address']},
]
inspections = list(map(json.loads, run(
    'serve', fixture, '--read-only', input='\n'.join(
        json.dumps({'id': i, 'op': 'instruction_info', **query})
        for i, query in enumerate(inspection_requests)) + '\n',
).splitlines()))
info = inspections[0]['result']
expected_bytes = dict(instruction_rows)[instruction]
assert info == inspections[1]['result']
assert info['address'] == instruction and info['function_address'] == sum_address
assert info['hex'] == expected_bytes and info['length'] == len(expected_bytes) // 2
assert any(row.startswith(f'  {instruction}  {expected_bytes}') and row.endswith(info['text'])
           for row in disasm.splitlines())
assert info['encoding'] and info['flow'] and isinstance(info['operands'], list)
assert not inspections[2]['ok'] and not inspections[3]['ok']
assert not project_dir.exists()
assert json.loads(run('project', 'types', fixture, '--dir', project_dir, '--json')) == {
    'has_project': False, 'text': '', 'revision': '',
}
mcp = run('mcp', fixture, input='\n'.join(map(json.dumps, [
    {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2024-11-05'}},
    {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
    {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
     'params': {'name': 'bytes', 'arguments': {'address': header_address, 'length': 4}}},
])) + '\n')
responses = [json.loads(line) for line in mcp.splitlines()]
assert responses[0]['result']['serverInfo']['name'] == 'decomp'
assert {'decompile', 'bytes', 'memory_map'} <= {tool['name'] for tool in responses[1]['result']['tools']}
assert json.loads(responses[2]['result']['content'][0]['text']) == elf_bytes

run('project', 'init', fixture, '--dir', project_dir)

def tag_command(action, *options, expect=0):
    output = run('function-tag', fixture, action, '--project', project_dir, '--json',
                 *options, expect=expect)
    return json.loads(output) if expect == 0 else None


tag_file = project_dir / 'function-tags.jsonl'
assert tag_command('list') == [] and not tag_file.exists()
assert not (project_dir / '.edit.lock').exists()
tag_name = 'Needs review'
tag_comment = 'Checked manually\nFollow up — λ'
assert tag_command('create', '--name', tag_name, '--comment', tag_comment) == [
    {'name': tag_name, 'comment': tag_comment, 'functions': []},
]
before_tags = tag_file.read_bytes()
tag_command('assign', '--name', tag_name, '--address', interior, expect=2)
assert tag_file.read_bytes() == before_tags
other_address = named['main']['address']
with ThreadPoolExecutor(max_workers=2) as executor:
    assignments = [executor.submit(tag_command, 'assign', '--name', tag_name, '--address', address)
                   for address in (sum_address, other_address)]
    for assignment in assignments:
        assignment.result()
assert set(tag_command('list')[0]['functions']) == {sum_address, other_address}
before_tags = tag_file.read_bytes()
tag_command('assign', '--name', tag_name, '--address', sum_address)
assert tag_file.read_bytes() == before_tags
renamed_tag = tag_command('edit', '--name', tag_name, '--new-name', 'Reviewed', '--comment', '')[0]
assert renamed_tag['name'] == 'Reviewed' and renamed_tag['comment'] == ''
assert set(renamed_tag['functions']) == {sum_address, other_address}
assert tag_command('list', '--address', sum_address) == [renamed_tag]
assert tag_command('unassign', '--name', 'Reviewed', '--address', sum_address)[0]['functions'] == [other_address]
assert tag_command('delete', '--name', 'Reviewed') == []
assert tag_command('list') == []


def type_header():
    return json.loads(run('project', 'types', fixture, '--dir', project_dir, '--json'))


def replace_header(path, snapshot, expect=0):
    return run('project', 'types', fixture, '--dir', project_dir, '--json',
               '--replace-from', path, '--expect-types', snapshot['revision'], expect=expect)


header_path = project_dir / 'types.h'
draft_path = build / 'draft types.h'
initial_header = type_header()
assert initial_header['has_project'] and initial_header['text'] == header_path.read_text()
assert initial_header['revision'] == hashlib.sha256(header_path.read_bytes()).hexdigest()
draft_path.write_text('')
empty_header = json.loads(replace_header(draft_path, initial_header))
assert empty_header['has_project'] and empty_header['text'] == '' and header_path.read_bytes() == b''
draft_path.write_text(initial_header['text'])
assert json.loads(replace_header(draft_path, empty_header)) == initial_header
run('annotate', fixture, 'types', '--project', project_dir, '--decl', 'struct node { int32_t key; int32_t flags; struct node *next; };')
run('annotate', fixture, 'func', sum_address, '--project', project_dir, '--name', 'sum_keys', '--sig', 'int32_t sum_keys(struct node *list)', '--comment', 'sum linked-list keys')
renamed = run('decompile', fixture, '--function', 'sum_keys', '--project', project_dir)
assert 'sum_keys' in renamed and 'sum linked-list keys' in renamed
assert re.search(r'struct node\s*\*\s*list', renamed), renamed
before_bad = (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir, '--sig', 'not_a_real_type broken(void)', expect=2)
assert before_bad == (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--name', 'revised_sum', '--clear-name', expect=2)
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--clear-comment', '--sig', 'not_a_real_type broken(void)', expect=2)
assert before_bad == (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--name', 'revised_sum', '--clear-comment')
revised = run('decompile', fixture, '--function', 'revised_sum', '--project', project_dir)
assert 'sum linked-list keys' not in revised and 'asserted signature:' in revised
comment = 'first line\nsecond line — Unicode 💡'
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--clear-name', '--comment', comment)
annotations = json.loads(run('serve', fixture, '--project', project_dir, '--read-only',
    input=json.dumps({'id': 1, 'op': 'function_annotations', 'address': sum_address}) + '\n'))
assert annotations['result'] == {'name': '', 'sig': 'int32_t sum_keys(struct node *list)', 'comment': comment,
                                'has_project': True, 'can_rename': True}
assert 'asserted signature:' in run('decompile', fixture, '--function', 'list_sum', '--project', project_dir)
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--name', 'sum_keys', '--comment', 'sum linked-list keys')
signature = 'int32_t sum_keys(\n    struct node *head);'
before_clear = (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--clear-sig', '--sig', signature, expect=2)
run('annotate', fixture, 'line', sum_address, '--project', project_dir,
    '--clear-sig', expect=2)
assert before_clear == (project_dir / 'annotations.jsonl').read_bytes()
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--clear-sig', '--comment', 'comment after clearing the signature')
cleared = json.loads(run('decompile', fixture, '--function', 'sum_keys', '--json', '--project', project_dir))
assert cleared['signature']['source'] != 'project'
assert 'comment after clearing the signature' in cleared['text']
run('annotate', fixture, 'func', sum_address, '--project', project_dir, '--sig', signature)
applied = json.loads(run('decompile', fixture, '--function', 'sum_keys', '--json', '--project', project_dir))
assert applied['signature']['source'] == 'project' and applied['signature']['params'][0]['name'] == 'head'
assert 'asserted signature: int32_t sum_keys(\n *       struct node *head);' in applied['text']
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--sig', 'int32_t sum_keys(struct node *list)', '--comment', 'sum linked-list keys')
line_comment = 'Instruction note — λ\nContinued on another line'
run('annotate', fixture, 'line', sum_address, '--project', project_dir, '--comment', line_comment)
line_requests = [
    {'id': 1, 'op': 'function_annotations', 'address': sum_address},
    {'id': 2, 'op': 'line_annotations', 'address': sum_address},
    {'id': 3, 'op': 'disasm', 'address': sum_address},
    {'id': 4, 'op': 'decompile', 'address': sum_address},
]
line_results = [json.loads(line)['result'] for line in run(
    'serve', fixture, '--project', project_dir, '--read-only',
    input='\n'.join(map(json.dumps, line_requests)) + '\n',
).splitlines()]
assert line_results[0]['comment'] == 'sum linked-list keys'
assert line_results[1] == {'comment': line_comment, 'has_project': True}
assert re.search(rf'^{re.escape("  " + sum_address)}  .*\n    ; Instruction note — λ\n    ; Continued',
                 line_results[2]['text'], re.M)
assert f' * {sum_address}: Instruction note — λ\n *   Continued on another line' in line_results[3]['text']


def search_text(*queries):
    requests = ({'id': i, 'op': 'search_text', **query} for i, query in enumerate(queries))
    return list(map(json.loads, run('serve', fixture, '--project', project_dir, '--read-only',
                                    input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()))


labels, comments, scoped, sensitive, instructions, invalid = search_text(
    {'grep': 'LIST_SUM', 'category': 'labels'},
    {'grep': 'NOTE — Λ', 'category': 'comments'},
    {'grep': 'note', 'category': 'comments', 'address': named['main']['address']},
    {'grep': 'NOTE', 'category': 'comments', 'match_case': True},
    {'grep': 'ret', 'category': 'instructions', 'address': sum_address},
    {'grep': 'ret', 'category': 'instructions', 'address': interior},
)
assert labels['result'] == {'total': 1, 'matches': [
    {'address': sum_address, 'function_address': sum_address, 'kind': 'label', 'text': 'list_sum'},
]}
assert comments['result'] == {'total': 1, 'matches': [
    {'address': sum_address, 'function_address': sum_address, 'kind': 'instruction-comment',
     'text': line_comment.replace('\n', ' ')},
]}
assert scoped['result']['total'] == sensitive['result']['total'] == 0
assert instructions['result']['matches']
assert all(hit['function_address'] == sum_address and 'ret' in hit['text']
           for hit in instructions['result']['matches'])
assert invalid['ok'] is False


def search_scalars(*queries):
    requests = ({'id': i, 'op': 'search_scalars', **query} for i, query in enumerate(queries))
    return list(map(json.loads, run('serve', fixture, '--read-only',
                                    input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()))


offset_query = {'minimum': '0x8', 'maximum': '08', 'width': 64, 'function_address': sum_address}
offsets, all_offsets, next_offset, absent, invalid_range, overflow = search_scalars(
    dict(offset_query, limit=1),
    offset_query,
    dict(offset_query, cursor=1),
    dict(offset_query, width=16),
    {'minimum': '1', 'maximum': '-0x1', 'signed': True},
    {'minimum': '9223372036854775808', 'signed': True},
)
assert offsets['result']['matches'] and offsets['result']['total'] == all_offsets['result']['total']
assert offsets['result']['matches'] + next_offset['result']['matches'] == all_offsets['result']['matches']
assert all(hit['kind'] == 'displacement' and hit['width'] == 64 and hit['hex'] == '0x8'
           and hit['function_address'] == sum_address and hit['signed'] == hit['unsigned'] == '8'
           for hit in all_offsets['result']['matches'])
assert absent['result'] == {'matches': [], 'total': 0}
assert not invalid_range['ok'] and not overflow['ok']


def list_comments(*queries):
    requests = ({'id': i, 'op': 'comments_page', **query} for i, query in enumerate(queries))
    return list(map(json.loads, run('serve', fixture, '--project', project_dir, '--read-only',
                                    input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()))


run('annotate', fixture, 'global', zero_address, '--project', project_dir, '--comment', 'Mapped data note')
by_kind, first, second, data_page, bad_page = list_comments(
    {'grep': 'NOTE — Λ', 'category': 'instruction-comment'},
    {'grep': sum_address.upper(), 'limit': 1},
    {'grep': sum_address, 'limit': 1, 'cursor': 1},
    {'category': 'data-comment'},
    {'cursor': -1},
)
assert by_kind['result'] == comments['result']
assert first['result']['total'] == second['result']['total'] == 2
assert first['result']['matches'][0]['kind'] == 'function-comment'
assert second['result']['matches'] == by_kind['result']['matches']
assert data_page['result'] == {'total': 1, 'matches': [
    {'address': zero_address, 'function_address': '', 'kind': 'data-comment', 'text': 'Mapped data note'},
]}
assert not bad_page['ok']
run('annotate', fixture, 'global', zero_address, '--project', project_dir, '--clear-comment')
assert 'Instruction note' not in run('disasm', fixture, '--address', sum_address, '--no-project')
run('annotate', fixture, 'line', sum_address, '--project', project_dir, '--clear-comment')
assert 'Instruction note' not in run('disasm', fixture, '--address', sum_address, '--project', project_dir)
assert search_text({'grep': 'Instruction note', 'category': 'comments'})[0]['result']['total'] == 0
assert list_comments({'category': 'instruction-comment'})[0]['result']['total'] == 0
before_types = (project_dir / 'types.h').read_bytes()
baseline_header = type_header()
draft_path.write_text(baseline_header['text'] + 'typedef struct node ListNode;\n')
with_alias = json.loads(replace_header(draft_path, baseline_header))
assert with_alias['text'] == draft_path.read_text() and with_alias['revision'] != baseline_header['revision']
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--sig', 'int32_t sum_keys(ListNode *head)')
draft_path.write_text(baseline_header['text'])
replace_header(draft_path, baseline_header, expect=2)  # A stale editor cannot replace the header.
replace_header(draft_path, with_alias, expect=2)  # A live signature still needs ListNode.
assert type_header() == with_alias
run('annotate', fixture, 'func', sum_address, '--project', project_dir,
    '--sig', 'int32_t sum_keys(struct node *list)')
header_path.write_text('struct broken { broken')
broken_header = type_header()
assert broken_header['text'] == 'struct broken { broken'
assert json.loads(replace_header(draft_path, broken_header))['text'] == baseline_header['text']
assert header_path.read_bytes() == before_types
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
