#!/usr/bin/env python3
"""Exercise native program diffs, including instruction and data definitions."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(os.environ.get('DECOMP_BINARY', root / 'bin' / 'decomp'))
memory_error = re.compile(r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|use[- ]after[- ]free|AddressSanitizer', re.I)


def run_cli(*args, expect=0, input=None):
    result = subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, input=input,
                            timeout=120)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not memory_error.search(result.stdout + result.stderr), (result.stdout, result.stderr)
    return result.stdout


def run(*args, expect=0):
    return run_cli('diff', *args, expect=expect)


def data_image(address, payload, size, permissions, entry=0, machine=62):
    """A sectionless x86-64 ELF with a data mapping and a zero-filled tail."""
    ident = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, machine, 1, entry, 64, 0, 0,
                         64, 56, 1, 64, 0, 0)
    segment = struct.pack('<IIQQQQQQ', 1, permissions, 0x1000, address, address,
                          len(payload), size, 0x1000)
    return (header + segment).ljust(0x1000, b'\0') + payload


def reference_image(base, data_target=0x1000, call_target=0x20, branch_target=0x18):
    """Two reads of one address followed by a call and a conditional branch."""
    ident = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    code = bytearray(b'\x90' * 0x36)
    code[:6] = b'\x8b\x05' + struct.pack('<i', 0x1000 - 6)
    code[6:12] = b'\x8b\x0d' + struct.pack('<i', data_target - 12)
    code[12:17] = b'\xe8' + struct.pack('<i', call_target - 17)
    code[17:22] = b'\x85\xc0\x75' + struct.pack('<b', branch_target - 21) + b'\xc3'
    code[0x18:0x1b] = b'\x31\xc0\xc3'
    code[0x1b:0x1e] = b'\x31\xc9\xc3'
    for offset, value in [(0x20, 5), (0x30, 6)]:
        code[offset:offset + 6] = b'\xb8' + struct.pack('<I', value) + b'\xc3'
    payload = struct.pack('<II', 3, 4)
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 62, 1, base, 64, 0, 0,
                         64, 56, 2, 64, 0, 0)
    code_segment = struct.pack('<IIQQQQQQ', 1, 5, 0x1000, base, base, len(code), len(code), 0x1000)
    data_segment = struct.pack('<IIQQQQQQ', 1, 6, 0x2000, base + 0x1000, base + 0x1000,
                               len(payload), len(payload), 0x1000)
    return ((header + code_segment + data_segment).ljust(0x1000, b'\0') + code).ljust(0x2000, b'\0') + payload


def check_bookmarks(work, old, new):
    left, right = work / 'left-bookmarks.fdproj', work / 'right-bookmarks.fdproj'
    for binary, directory in [(old, left), (new, right)]:
        run_cli('project', 'init', binary, '--dir', directory)
        assert json.loads(run_cli('bookmark', binary, 'list', '--dir', directory, '--json')) == []
        assert not (directory / 'bookmarks.jsonl').exists() and not (directory / '.edit.lock').exists()

    def bookmark(binary, directory, action, *args, expect=0):
        return run_cli('bookmark', binary, action, '--dir', directory, *args, expect=expect)

    bookmark(old, left, 'set', '--address', '0x401000', '--category', 'review', '--comment', 'draft')
    bookmark(old, left, 'set', '--address', '0x00401000', '--category', 'review', '--comment', 'before')
    bookmark(new, right, 'set', '--address', '0x601000', '--category', 'review', '--comment', 'after\nreview')
    bookmark(old, left, 'set', '--address', '0x401002', '--category', 'legacy')
    bookmark(new, right, 'set', '--address', '0x601006', '--type', 'Warning', '--category', 'new')
    for binary, directory, address in [(old, left, 0x401007), (new, right, 0x601007)]:
        bookmark(binary, directory, 'set', '--address', address, '--category', 'unchanged')
    for kind, category in [('A:B', 'C'), ('A', 'B:C')]:
        bookmark(old, left, 'set', '--address', '0x401000', '--type', kind, '--category', category)
        bookmark(new, right, 'set', '--address', '0x601000', '--type', kind, '--category', category)

    review = {'address': '0x401000', 'type': 'Note', 'category': 'review', 'comment': 'before'}
    assert json.loads(bookmark(old, left, 'list', '--address', '0x401000',
                               '--type', 'Note', '--category', 'review', '--json')) == [review]
    assert '0x401000\t"Note"\t"review"\t"before"' in bookmark(old, left, 'list', '--category', 'review')
    snapshot = {path: path.read_bytes() for directory in (left, right) for path in directory.iterdir()}
    opts = ('--source-project', left, '--project', right)
    diff = json.loads(run(old, new, *opts, '--relative', '--json'))['project']['bookmarks']
    assert [(r['address'], r['status']) for r in diff] == [('0x0', 'changed'), ('0x2', 'removed'), ('0x6', 'added')]
    assert diff[0]['before'] == review and diff[0]['after']['comment'] == 'after\nreview'
    assert diff[0]['after']['address'] == '0x601000'
    assert diff[1]['after'] is None and diff[2]['before'] is None
    assert diff[2]['after']['type'] == 'Warning'
    window = json.loads(run(old, new, *opts, '--relative', '--address', 0,
                            '--length', 1, '--json'))['project']['bookmarks']
    assert window == [diff[0]]
    absolute = json.loads(run(old, new, *opts, '--address', '0x401000',
                              '--length', 1, '--json'))['project']['bookmarks']
    assert absolute and all(row['status'] == 'removed' for row in absolute)
    assert 'bookmark\tchanged\t0x0\t{' in run(old, new, *opts, '--relative')
    assert {path: path.read_bytes() for directory in (left, right) for path in directory.iterdir()} == snapshot

    bookmark(old, left, 'set', '--address', '0x401000', '--category', 'review', '--comment', 'before')
    assert (left / 'bookmarks.jsonl').read_bytes() == snapshot[left / 'bookmarks.jsonl']
    for _ in range(2):
        bookmark(old, left, 'remove', '--address', '0x401002', '--category', 'legacy')
    assert json.loads(bookmark(old, left, 'list', '--category', 'legacy', '--json')) == []
    bookmark(old, left, 'set', '--address', '0x123', expect=2)
    bookmark(old, left, 'set', '--address', '0x401000', '--type', '', expect=2)
    bookmark(old, left, 'set', expect=2)
    bookmark(old, left, 'list', '--comment', 'invalid option', expect=2)
    bookmark(new, left, 'list', '--json', expect=2)

    def add_review(index):
        bookmark(old, left, 'set', '--address', '0x401001', '--category', f'worker {index}')

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(add_review, range(8)))
    listed = json.loads(bookmark(old, left, 'list', '--address', '0x401001', '--json'))
    assert [row['category'] for row in listed] == [f'worker {i}' for i in range(8)]
    assert 'bookmarks: 12\n' in run_cli('project', 'check', old, '--dir', left)
    path = left / 'bookmarks.jsonl'
    saved = path.read_bytes()
    path.write_bytes(saved + saved.splitlines(keepends=True)[0])
    bookmark(old, left, 'list', '--json', expect=2)
    bookmark(old, left, 'remove', '--address', '0x401000', expect=2)
    run(old, new, *opts, '--relative', '--json', expect=2)
    run_cli('project', 'check', old, '--dir', left, expect=2)
    assert path.read_bytes() == saved + saved.splitlines(keepends=True)[0]


def executable(work, name, code, address=0x401000, machine=62):
    path = work / f'{name}.elf'
    path.write_bytes(data_image(address, code, len(code), 5, entry=address, machine=machine))
    return path


def check_stack_references(work):
    # Frame-pointer prologue, a local store/load, and a read of the first
    # stack-passed argument at entry SP + 8.
    original = bytes.fromhex('554889e5897df88b45f80345105dc3')
    changed = bytes.fromhex('554889e5897dfc8b45fc0345105dc3')
    old = executable(work, 'old-stack', original)
    new = executable(work, 'new-stack', changed, 0x601000)
    rebased = executable(work, 'rebased-stack', original, 0x601000)
    flags = ('--stack-references', '--relative', '--json')
    assert json.loads(run(old, new, '--references', '--relative', '--json'))['references']['changes'] == []
    assert json.loads(run(old, rebased, *flags))['references']['changes'] == []
    delta = json.loads(run(old, new, *flags))['references']
    assert delta['added'] == delta['removed'] == 2
    rows = {(r['source'], r['status']): r for r in delta['changes']}
    assert set(rows) == {(offset, status) for offset in ('0x4', '0x7') for status in ('added', 'removed')}
    for offset, kind, operand in [('0x4', 'stack-write', 0), ('0x7', 'stack-read', 1)]:
        before, after = rows[offset, 'removed'], rows[offset, 'added']
        assert before['stack_offset'] == '-0x10' and after['stack_offset'] == '-0xc'
        assert before['width'] == after['width'] == 32
        assert before['kind'] == after['kind'] == kind and before['operand'] == after['operand'] == operand
        assert before['stack_area'] == after['stack_area'] == 'local'
        assert before['function'] == after['function'] == '0x0'
        assert before['function_address'] == '0x401000' and after['function_address'] == '0x601000'
    limited = json.loads(run(old, new, *flags, '--address', 4, '--length', 1))['references']
    assert limited == {'added': 1, 'removed': 1, 'changes': [r for r in delta['changes'] if r['source'] == '0x4']}
    absolute = json.loads(run(old, rebased, '--stack-references', '--json'))['references']
    assert absolute['added'] == absolute['removed'] == 3
    assert sorted(r['address'] for r in absolute['changes'] if r['status'] == 'removed') == [
        '0x401004', '0x401007', '0x40100a',
    ]
    incoming = next(r for r in absolute['changes'] if r['address'] == '0x40100a')
    assert incoming['kind'] == 'stack-read' and incoming['stack_area'] == 'incoming'
    assert incoming['stack_offset'] == '0x8'

    # The load keeps its encoding and uses a register assigned by LEA.
    before = executable(work, 'old-stack-alias', bytes.fromhex('554889e5488d4df88b015dc3'))
    after = executable(work, 'new-stack-alias', bytes.fromhex('554889e5488d4dfc8b015dc3'))
    alias = json.loads(run(before, after, *flags))['references']['changes']
    assert {(r['source'], r['stack_offset']) for r in alias} == {('0x8', '-0x10'), ('0x8', '-0xc')}

    # The rounded stack pointer has no fixed offset from entry.
    before = executable(work, 'old-aligned-stack', bytes.fromhex('554889e54883e4e08b4424084889ec5dc3'))
    after = executable(work, 'new-aligned-stack', bytes.fromhex('554889e54883e4e08b4424104889ec5dc3'))
    assert json.loads(run(before, after, *flags))['references']['changes'] == []

    first = [0xa9be7bfd, 0x910003fd, 0xb90013e0, 0xb94013a0, 0xa8c27bfd, 0xd65f03c0]
    second = first[:2] + [0xb90017e0, 0xb94017a0] + first[4:]
    before = executable(work, 'old-arm-stack', struct.pack('<6I', *first), machine=183)
    after = executable(work, 'new-arm-stack', struct.pack('<6I', *second), machine=183)
    arm = json.loads(run(before, after, *flags))['references']
    assert arm['added'] == arm['removed'] == 2
    assert {(r['source'], r['kind'], r['stack_offset']) for r in arm['changes']} == {
        ('0x8', 'stack-write', '-0x10'), ('0x8', 'stack-write', '-0xc'),
        ('0xc', 'stack-read', '-0x10'), ('0xc', 'stack-read', '-0xc'),
    }


def check_register_references(work):
    def fixture(name, code, address=0x401000):
        return executable(work, name, bytes.fromhex(code), address)

    original = '89f989c8c3'  # mov ecx, edi; mov eax, ecx; ret
    old = fixture('old-register', original)
    new = fixture('new-register', '89f189c8c3', 0x601000)
    rebased = fixture('rebased-register', original, 0x601000)
    flags = ('--register-references', '--relative', '--json')
    assert 'references' not in json.loads(run(old, new, '--json'))
    assert json.loads(run(old, rebased, *flags))['references']['changes'] == []
    delta = json.loads(run(old, new, *flags, '--references', '--stack-references'))['references']
    assert delta['added'] == delta['removed'] == 2
    rows = {(row['source'], row['status']): row for row in delta['changes']}
    assert set(rows) == {(address, status) for address in ('0x0', '0x2') for status in ('added', 'removed')}
    assert rows['0x0', 'removed']['register'] == 'edi' and rows['0x0', 'added']['register'] == 'esi'
    for status, register, slot, address in [('removed', 'rdi', 0, '0x401000'), ('added', 'rsi', 1, '0x601000')]:
        row = rows['0x2', status]
        assert row['kind'] == 'register-read' and row['register'] == 'ecx' and row['operand'] == 1
        assert row['entry_register'] == register and row['argument_slot'] == slot
        assert row['width'] == 32 and row['entry_bit'] == 0 and row['function_address'] == address
    window = json.loads(run(old, new, *flags, '--address', 2, '--length', 1))['references']
    assert window['added'] == window['removed'] == 1
    assert window['changes'] == [row for row in delta['changes'] if row['source'] == '0x2']

    # A high-byte write leaves DL intact. A read of DH now takes the constant.
    before = fixture('old-register-slice', 'b60188d0c3')
    after = fixture('new-register-slice', 'b60188f0c3')
    row, = json.loads(run(before, after, *flags))['references']['changes']
    assert (row['status'], row['register'], row['entry_register'], row['width']) == ('removed', 'dl', 'rdx', 8)
    unchanged = fixture('entry-register-slice', '909088f0c3')
    row, = json.loads(run(after, unchanged, *flags))['references']['changes']
    assert row['status'] == 'added' and row['register'] == 'dh' and row['entry_bit'] == 8

    # EDI reaches the read unchanged along only one predecessor.
    before = fixture('mixed-register-merge', '85c0740289f789f8c3')
    after = fixture('entry-register-merge', '85c07402669089f8c3')
    row, = json.loads(run(before, after, *flags, '--address', 6, '--length', 1))['references']['changes']
    assert row['status'] == 'added' and row['entry_register'] == 'rdi'

    before = fixture('call-clobbered-register', 'e80500000089f8c39090c3')
    after = fixture('unclobbered-register', '0f1f44000089f8c39090c3')
    row, = json.loads(run(before, after, *flags, '--address', 5, '--length', 1))['references']['changes']
    assert row['status'] == 'added' and row['entry_register'] == 'rdi'
    zero = fixture('zeroed-register', '31ffc3')
    nop = fixture('nop-register', '6690c3')
    assert json.loads(run(zero, nop, *flags))['references']['changes'] == []

    before = fixture('old-vector-register', 'f30f58c1c3')
    after = fixture('new-vector-register', 'f30f58c2c3')
    vectors = json.loads(run(before, after, *flags))['references']['changes']
    assert {(r['register'], r['entry_register'], r['width']) for r in vectors} == {
        ('xmm1', 'xmm1_lo64', 32), ('xmm2', 'xmm2_lo64', 32),
    }

    before = executable(work, 'old-arm-register', struct.pack('<3I', 0x2a0003e2, 0x2a0203e0, 0xd65f03c0), machine=183)
    after = executable(work, 'new-arm-register', struct.pack('<3I', 0x2a0103e2, 0x2a0203e0, 0xd65f03c0), machine=183)
    arm = json.loads(run(before, after, *flags, '--address', 4, '--length', 4))['references']['changes']
    assert {(r['register'], r['entry_register'], r['width']) for r in arm} == {
        ('w2', 'x0', 32), ('w2', 'x1', 32),
    }


def check_site_references(work):
    image = work / 'reference-sites.elf'
    image.write_bytes(reference_image(0x401000))
    requests = [
        {'op': 'help'},
        {'scope': 'to', 'address': '0x402000'},
        {'scope': 'to', 'address': '0x402000', 'cursor': 1, 'limit': 1},
        {'scope': 'from', 'address': '0x40100c'},
        {'scope': 'function', 'address': '0x401006'},
        {'scope': 'to', 'address': '0x401013'},
        {'scope': 'to', 'address': '0x402000', 'cursor': 3},
        {'scope': 'function', 'address': '0x402000'},
        {'scope': 'unsupported', 'address': '0x401000'},
        {'scope': 'to', 'address': '0x402000', 'limit': 5001},
    ]
    for request_id, request in enumerate(requests):
        request.setdefault('op', 'references')
        request['id'] = request_id
    inputs = ''.join(json.dumps(request) + '\n' for request in requests)
    replies = [json.loads(line) for line in run_cli('serve', image, '--read-only', input=inputs).splitlines()]
    assert [reply['id'] for reply in replies] == list(range(len(requests)))
    assert 'references' in replies[0]['result']['operations']
    incoming, page, outgoing, function, empty = (reply['result'] for reply in replies[1:6])
    assert incoming['total'] == page['total'] == 2
    assert [(r['address'], r['target_address'], r['kind'], r['width'])
            for r in incoming['references']] == [
                ('0x401000', '0x402000', 'read', 32),
                ('0x401006', '0x402000', 'read', 32),
            ]
    assert page['references'] == incoming['references'][1:]
    assert outgoing['total'] == 1
    assert outgoing['references'][0]['target_address'] == '0x401020'
    assert outgoing['references'][0]['kind'] == 'call'
    assert function['total'] == 4
    assert {r['function_address'] for r in function['references']} == {'0x401000'}
    assert function['references'][:2] == incoming['references']
    assert function['references'][2:3] == outgoing['references']
    assert function['references'][3]['kind'] == 'branch'
    assert empty == {'references': [], 'total': 0}
    assert all(reply['ok'] is False for reply in replies[6:])

    normal_cfg = json.loads(run_cli('cfg', image, '--address', '0x401000', '--json'))
    calls_cfg = json.loads(run_cli('cfg', image, '--address', '0x401000', '--json', '--calls'))
    assert normal_cfg['blocks'] == calls_cfg['blocks']
    assert calls_cfg['edges'][:-1] == normal_cfg['edges']
    assert calls_cfg['edges'][-1] == {
        'from': '0x401000', 'to': '0x401020', 'kind': 'call', 'outside': True, 'case_index': None,
    }
    config = {'id': 1, 'op': 'cfg', 'address': '0x401000', 'calls': True}
    reply = json.loads(run_cli('serve', image, '--read-only', input=json.dumps(config) + '\n'))
    assert reply['ok'] and reply['result'] == calls_cfg


def check_section_coverage(work):
    binary = work / 'sections.elf'
    data = bytearray(reference_image(0x401000))
    # A partly file-backed data mapping, with the first four bytes in RELRO.
    struct.pack_into('<H', data, 56, 3)
    struct.pack_into('<Q', data, 64 + 56 + 40, 16)
    struct.pack_into('<IIQQQQQQ', data, 64 + 112, 0x6474e552, 4, 0x2000,
                     0x402000, 0x402000, 4, 4, 1)
    names = b'\0.cross\0.metadata\0.shstrtab\0'
    names_offset = len(data)
    data += names
    struct.pack_into('<Q', data, 40, len(data))
    struct.pack_into('<HH', data, 60, 4, 3)
    data += bytes(64)
    header = '<IIQQQQIIQQ'
    data += struct.pack(header, names.index(b'.cross'), 1, 6, 0x401020, 0x1020, 0xfec, 0, 0, 1, 0)
    data += struct.pack(header, names.index(b'.metadata'), 1, 0, 0x401000, 0, 4, 0, 0, 1, 0)
    data += struct.pack(header, names.index(b'.shstrtab'), 3, 0, 0, names_offset, len(names), 0, 0, 1, 0)
    binary.write_bytes(data)
    requests = [
        {'op': 'sections_page', 'category': 'mapped', 'grep': '.CROSS'},
        {'op': 'sections_page', 'category': 'unmapped', 'grep': '.metadata'},
        {'op': 'section_details', 'index': 1},
        {'op': 'section_details', 'index': -1},
    ]
    mapped, unmapped, details, invalid = map(json.loads, run_cli(
        'serve', binary, '--read-only', input=''.join(json.dumps(q) + '\n' for q in requests)
    ).splitlines())
    row, = mapped['result']['rows']
    assert row['mapped'] == 34 and row['zero_fill'] == 4 and row['relro'] == 4
    assert row['permissions'] == 'r-x' and row['mapped_permissions'] == 'mixed'
    file_only, = unmapped['result']['rows']
    assert file_only['start'] == '' and file_only['mapped'] == 0 and file_only['available_bytes'] == 4
    view = details['result']
    assert view['row'] == row and view['first_mapped'] == '0x401020' and view['last_mapped'] == '0x40200b'
    assert [(p['start'], p['end'], p['permissions'], p['zero_fill']) for p in view['mappings']] == [
        ('0x401020', '0x401036', 'r-x', 0),
        ('0x402000', '0x402004', 'r--', 0),
        ('0x402004', '0x40200c', 'rw-', 4),
    ]
    assert not invalid['ok']


with tempfile.TemporaryDirectory(prefix='program-diff-', dir=root / 'build') as temporary:
    work = Path(temporary)
    old, new = work / 'old.elf', work / 'new.elf'
    old.write_bytes(data_image(0x401000, bytes(range(1, 9)), 12, 4))
    new.write_bytes(data_image(0x601000, bytes([1, 9, 9, 4, 0, 6, 7, 0]), 13, 6))
    check_bookmarks(work, old, new)
    check_stack_references(work)
    check_register_references(work)
    check_site_references(work)
    check_section_coverage(work)
    before, after = old.read_bytes(), new.read_bytes()
    raw = json.loads(run(old, new, '--json'))
    assert raw['before_file'] == str(old) and raw['after_file'] == str(new)
    assert raw['coordinates'] == 'virtual_address'
    assert raw['compared_bytes'] == 0 and raw['changed_bytes'] == 0
    assert raw['removed_bytes'] == 12 and raw['added_bytes'] == 13
    assert all(row['before'] is None for row in raw['mappings'] if row['status'] == 'added')
    assert all(row['after'] is None for row in raw['mappings'] if row['status'] == 'removed')

    aligned = json.loads(run(old, new, '--relative', '--max-ranges', 1, '--json'))
    assert aligned['coordinates'] == 'mapping_offset'
    assert aligned['compared_bytes'] == 12 and aligned['changed_bytes'] == 4
    assert aligned['removed_bytes'] == 0 and aligned['added_bytes'] == 1
    assert aligned['omitted_byte_ranges'] == 2
    assert aligned['byte_ranges'] == [
        {'start': '0x1', 'length': 2, 'before_address': '0x401001', 'after_address': '0x601001',
         'before_hex': '0203', 'after_hex': '0909'}]
    backed, fill, extra = aligned['mappings']
    assert backed['before']['permissions'] == 'r--' and backed['after']['permissions'] == 'rw-'
    assert backed['after']['file_offset'] == '0x1000'
    assert fill['before']['backing'] == 'zero_fill' and fill['before']['file_offset'] is None
    assert extra['status'] == 'added' and extra['length'] == 1

    window = json.loads(run(old, new, '--relative', '--address', '0x3', '--length', 2, '--json'))
    assert window['start'] == '0x3' and window['end'] == '0x5' and window['metadata'] == []
    assert window['changed_bytes'] == 1 and window['compared_bytes'] == 2
    assert window['byte_ranges'][0]['before_hex'] == '05' and window['byte_ranges'][0]['after_hex'] == '00'
    text = run(old, new, '--relative', '--max-ranges', 0)
    assert 'changed_bytes\t4\n' in text and 'omitted_byte_ranges\t3\n' in text
    assert 'mapping\tadded\t0xc\t1\tnull\t' in text
    absent = json.loads(run(old, new, '--address', '0x1000', '--length', 64, '--json'))
    assert absent['compared_bytes'] == 0 and absent['mappings'] == []
    run(old, new, '--address', '0x3', expect=2)
    run(old, new, '--address', '0xffffffffffffffff', '--length', '1', expect=2)
    run(old, new, '--max-ranges=-1', expect=2)
    assert old.read_bytes() == before and new.read_bytes() == after

    left = Path(f'{old}.fdproj')
    right = work / 'custom.fdproj'
    run_cli('project', 'init', old)
    run_cli('project', 'init', new, '--dir', right)
    left_log = left / 'annotations.jsonl'
    right_log = right / 'annotations.jsonl'
    left_records = [
        {'func': '0x00401000', 'name': 'superseded'},
        {'func': '0x401000', 'name': 'before_name', 'by': 'one'},
        {'func': '0x401002', 'name': 'identical', 'by': 'one'},
        {'line': '0x401003', 'comment': 'was present'},
        {'local': {'func': '0x401000', 'param': 1}, 'name': 'input', 'type': 'uint64_t'},
        {'local': {'func': '0x401000', 'frame': '-0x10'}, 'name': 'scratch'},
        {'global': '0x401008', 'comment': 'before global'},
        {'field': {'struct': 'Scope::Entry', 'offset': '0x8'}, 'comment': 'before field'},
        {'func': '0x400fff', 'name': 'before_origin'},
    ]
    right_records = [
        {'func': '0x601000', 'name': 'after_name', 'sig': 'int after_name(uint64_t value)'},
        {'func': '0x601002', 'name': 'identical', 'by': 'two', 'note': 'new provenance'},
        {'line': '0x601003', 'comment': 'temporarily present'},
        {'line': '0x601003', 'delete': True},
        {'line': '0x601004', 'comment': 'line one\nline two\tend'},
        {'local': {'func': '0x601000', 'param': 1}, 'name': 'value', 'type': 'uint32_t'},
        {'global': '0x601008', 'comment': 'after global'},
        {'field': {'struct': 'Scope::Entry', 'offset': '0x8'}, 'comment': 'after field'},
        {'func': '0x600fff', 'name': 'after_origin'},
    ]
    left_log.write_text(''.join(json.dumps(row) + '\n' for row in left_records))
    right_log.write_text(''.join(json.dumps(row) + '\n' for row in right_records))
    (left / 'types.h').write_text('typedef unsigned int count_t;\n')
    (right / 'types.h').write_text('typedef unsigned long count_t;\n')
    project_files = {p: p.read_bytes() for d in (left, right) for p in d.iterdir()}

    assert 'project' not in json.loads(run(old, new, '--json'))
    run(old, new, '--projects', expect=2)
    run(old, new, '--project', '', expect=2)
    run(old, new, '--source-project', right, '--project', right, expect=2)
    projected = json.loads(run(old, new, '--relative', '--project', right, '--json'))['project']
    assert projected['before'] == str(left) and projected['after'] == str(right)
    assert projected['type_header'] == {
        'before': 'typedef unsigned int count_t;\n', 'after': 'typedef unsigned long count_t;\n',
    }
    changes = {(row['subject'], row['property']): row for row in projected['annotations']}
    assert {key: row['status'] for key, row in changes.items()} == {
        ('func:0x0', 'name'): 'changed',
        ('func:0x0', 'sig'): 'added',
        ('frame:0x0:-0x10', 'name'): 'removed',
        ('func:-0x1', 'name'): 'changed',
        ('line:0x3', 'comment'): 'removed',
        ('line:0x4', 'comment'): 'added',
        ('param:0x0:1', 'name'): 'changed',
        ('param:0x0:1', 'type'): 'changed',
        ('global:0x8', 'comment'): 'changed',
        ('field:Scope::Entry:0x8', 'comment'): 'changed',
    }
    assert changes['func:0x0', 'name']['before'] == {'subject': 'func:0x401000', 'value': 'before_name'}
    assert changes['func:0x0', 'name']['after'] == {'subject': 'func:0x601000', 'value': 'after_name'}
    assert changes['line:0x3', 'comment']['after'] is None
    assert changes['func:0x0', 'sig']['before'] is None
    assert changes['line:0x4', 'comment']['after']['value'] == 'line one\nline two\tend'
    assert changes['param:0x0:1', 'type']['after']['value'] == 'uint32_t'
    limited = json.loads(run(old, new, '--projects', '--project', right, '--relative',
                             '--address', '0', '--length', '3', '--json'))['project']
    assert 'type_header' not in limited
    assert {(row['subject'], row['property']) for row in limited['annotations']} == {
        ('func:0x0', 'name'), ('func:0x0', 'sig'), ('frame:0x0:-0x10', 'name'),
        ('param:0x0:1', 'name'), ('param:0x0:1', 'type'),
    }
    absolute = json.loads(run(old, new, '--source-project', left, '--project', right, '--json'))['project']
    assert {(r['subject'], r['status']) for r in absolute['annotations'] if r['subject'].startswith('global:')} == {
        ('global:0x401008', 'removed'), ('global:0x601008', 'added'),
    }
    same = json.loads(run(new, new, '--source-project', right, '--project', right, '--json'))['project']
    assert same['annotations'] == [] and 'type_header' not in same
    text = run(old, new, '--relative', '--project', right)
    assert 'annotation\tremoved\tline:0x3\tcomment\t{"subject":"line:0x401003","value":"was present"}\tnull' in text
    assert 'type_header\t' in text
    assert {p: p.read_bytes() for d in (left, right) for p in d.iterdir()} == project_files
    assert old.read_bytes() == before and new.read_bytes() == after
    right_log.write_bytes(project_files[right_log] + b'{bad annotation}\n')
    run(old, new, '--project', right, expect=2)
    assert 'project' not in json.loads(run(old, new, '--json'))
    run_cli('project', 'init', new)
    defaults = json.loads(run(old, new, '--projects', '--json'))['project']
    assert defaults['before'] == str(left) and defaults['after'] == f'{new}.fdproj'
    assert defaults['annotations'] and all(row['status'] == 'removed' for row in defaults['annotations'])
    both = json.loads(run(old, new, '--projects', '--references', '--instructions', '--json'))
    assert both['project'] == defaults
    assert both['references'] == {'added': 0, 'removed': 0, 'changes': []}
    assert both['instructions'] == {'added': 0, 'removed': 0, 'changed': 0, 'changes': []}

    original = root / 'tests/fixtures/arm64_fixture.elf'
    data = original.read_bytes()
    assert data.count(b'arm_add\0') == 1
    renamed = work / 'metadata.elf'
    renamed.write_bytes(data.replace(b'arm_add\0', b'sum_add\0'))
    metadata = json.loads(run(original, renamed, '--json'))
    assert metadata['changed_bytes'] == 0 and metadata['mappings'] == []
    # The static symbol table changes, with no dynamic export table in this fixture.
    assert {(row['status'], row['item']['category'], row['item']['name']) for row in metadata['metadata']} == {
        ('added', 'symbol', 'sum_add'), ('removed', 'symbol', 'arm_add'),
    }

    old_code, new_code, rebased = [work / name for name in ('old-code.elf', 'new-code.elf', 'rebased.elf')]
    old_code.write_bytes(reference_image(0x401000))
    rebased.write_bytes(reference_image(0x601000))
    new_code.write_bytes(reference_image(0x601000, 0x1004, 0x30, 0x1b))
    file_alias = work / 'file-alias.elf'
    aliased_bytes = bytearray(old_code.read_bytes())
    struct.pack_into('<Q', aliased_bytes, 64 + 56 + 8, 0x1000)
    file_alias.write_bytes(aliased_bytes)
    offsets = [dict(op='go_to', name=query) for query in ('file(4096)', 'file(0x1001)', 'file(0x2000)')]
    starts, interiors, unmapped = [json.loads(line) for line in run_cli(
        'serve', file_alias, '--read-only', input='\n'.join(map(json.dumps, offsets)) + '\n').splitlines()]
    assert starts['result']['total'] == interiors['result']['total'] == 2
    assert [(hit['address'], hit['function_address']) for hit in starts['result']['matches']] == [
        ('0x401000', '0x401000'), ('0x402000', ''),
    ]
    assert [hit['address'] for hit in interiors['result']['matches']] == ['0x401001', '0x402001']
    assert not unmapped['ok'] and 'no mapped address' in unmapped['error']['message']

    navigator_project = work / 'navigator.fdproj'
    run_cli('project', 'init', old_code, '--dir', navigator_project)
    (navigator_project / 'annotations.jsonl').write_text('\n'.join(map(json.dumps, [
        {'global': '0x402000', 'type': 'uint8_t', 'name': 'first_byte'},
        {'global': '0x402001', 'type': 'uint8_t'},
        {'global': '0x402004', 'type': 'uint8_t', 'name': 'third_byte'},
    ])) + '\n')
    run_cli('bookmark', old_code, 'set', '--dir', navigator_project, '--address', '0x402006',
            '--category', 'review')
    labels = [
        ('LAB_00401018', False, False, None),
        ('LAB_00401018', True, False, '0x401018'),
        ('::lab_0040101?', True, True, '0x401018'),
        ('DAT_*', True, False, '0x402000'),
        ('FUN_00401030', True, False, '0x401030'),
        ('LAB_00401018 + 1', True, False, '0x401019'),
        ('DAT_00402007', True, False, None),
    ]
    requests = [dict(op='go_to', name=query, dynamic_labels=enabled, ignore_case=folded)
                for query, enabled, folded, _ in labels]
    replies = list(map(json.loads, run_cli(
        'serve', old_code, '--no-project', '--read-only',
        input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()))
    assert len(replies) == len(labels)
    for (query, _, _, address), reply in zip(labels, replies):
        if address is None:
            assert not reply['ok'], (query, reply)
        else:
            assert reply['ok'] and reply['result']['total'] == 1, (query, reply)
            assert reply['result']['matches'][0]['address'] == address, (query, reply)

    shadowed = json.loads(run_cli('serve', old_code, '--project', navigator_project, '--read-only',
                                  input=json.dumps(dict(op='go_to', name='DAT_00402000',
                                                       dynamic_labels=True)) + '\n'))
    assert not shadowed['ok']

    destinations = [
        ('instruction', 'next', '0x401000', '0x401018'),
        ('instruction', 'previous', '0x401018', '0x401015'),
        ('function', 'previous', '0x401036', '0x401030'),
        ('data', 'next', '0x402000', '0x402004'),
        ('data', 'previous', '0x402004', '0x402001'),
        ('data', 'next', '0x401036', '0x402000'),
        ('undefined', 'next', '0x402000', '0x402002'),
        ('undefined', 'previous', '0x402004', '0x402003'),
        ('undefined', 'next', '0x402002', '0x402005'),
        ('label', 'next', '0x402000', '0x402004'),
        ('bookmark', 'next', '0x402000', '0x402006'),
        ('bookmark', 'next', '0x402006', None),
        ('bookmark', 'around', '0x402000', None),
    ]
    requests = [dict(op='navigate_unit', category=category, scope=scope, address=address)
                for category, scope, address, _ in destinations]
    navigation = run_cli('serve', old_code, '--project', navigator_project, '--read-only',
                         input='\n'.join(map(json.dumps, requests)) + '\n')
    replies = list(map(json.loads, navigation.splitlines()))
    assert len(replies) == len(destinations)
    for query, reply in zip(destinations, replies):
        category, _, _, expected = query
        if expected is None:
            assert not reply['ok'], (query, reply)
        else:
            assert reply['ok'], (query, reply)
            location, = reply['result']['matches']
            assert location['address'] == expected, (query, reply)
            assert bool(location['function_address']) == (category in ('instruction', 'function'))

    assert 'references' not in json.loads(run(old_code, new_code, '--json'))
    aligned = json.loads(run(old_code, rebased, '--relative', '--references', '--json'))
    assert aligned['changed_bytes'] == 0
    assert aligned['references'] == {'added': 0, 'removed': 0, 'changes': []}
    diff = json.loads(run(old_code, new_code, '--relative', '--references', '--json'))['references']
    assert json.loads(run(old_code, new_code, '--stack-references', '--references',
                          '--relative', '--json'))['references'] == diff
    assert diff['added'] == diff['removed'] == 3
    rows = {(row['status'], row['kind'], row['source']): row for row in diff['changes']}
    assert {key: row['target'] for key, row in rows.items()} == {
        ('removed', 'read', '0x6'): '0x1000',
        ('added', 'read', '0x6'): '0x1004',
        ('removed', 'call', '0xc'): '0x20',
        ('added', 'call', '0xc'): '0x30',
        ('removed', 'branch', '0x13'): '0x18',
        ('added', 'branch', '0x13'): '0x1b',
    }
    read = rows['added', 'read', '0x6']
    assert read['address'] == '0x601006' and read['target_address'] == '0x602004' and read['width'] == 32
    window = json.loads(run(old_code, new_code, '--relative', '--references', '--address', 6,
                            '--length', 1, '--json'))['references']
    assert window == {'added': 1, 'removed': 1,
                      'changes': [row for row in diff['changes'] if row['source'] == '0x6']}
    absolute = json.loads(run(old_code, new_code, '--references', '--address', '0x401006',
                              '--length', 1, '--json'))['references']
    assert absolute['added'] == 0 and absolute['removed'] == 1
    assert absolute['changes'][0]['target'] == '0x402000'
    assert 'references_added\t3\nreferences_removed\t3\nreference\t{' in run(
        old_code, new_code, '--relative', '--references')

    assert 'instructions' not in json.loads(run(old_code, new_code, '--references', '--json'))
    aligned = json.loads(run(old_code, rebased, '--relative', '--instructions', '--references', '--json'))
    assert aligned['instructions'] == {'added': 0, 'removed': 0, 'changed': 0, 'changes': []}
    refs_and_code = json.loads(run(old_code, new_code, '--relative', '--instructions', '--references',
                                   '--address', 0, '--length', 0x15, '--json'))
    assert refs_and_code['references'] == diff
    instructions = refs_and_code['instructions']
    assert instructions['added'] == instructions['removed'] == 0 and instructions['changed'] == 3
    assert [row['start'] for row in instructions['changes']] == ['0x6', '0xc', '0x13']
    load = instructions['changes'][0]
    assert load['status'] == 'changed'
    assert load['before']['address'] == '0x401006' and load['after']['address'] == '0x601006'
    assert load['before']['hex'] == '8b0df40f0000' and load['after']['hex'] == '8b0df80f0000'
    assert load['before']['decoded'] and load['after']['decoded'] and load['after']['size'] == 6
    assert load['after']['mnemonic'] == 'mov' and load['after']['text']
    middle = json.loads(run(old_code, new_code, '--relative', '--instructions', '--address', 8,
                            '--length', 1, '--json'))['instructions']
    assert middle == {'added': 0, 'removed': 0, 'changed': 1, 'changes': [load]}

    split = work / 'split.elf'
    payload = bytearray(old_code.read_bytes())
    payload[0x1018:0x101a] = b'\x90\x90'
    split.write_bytes(payload)
    report = json.loads(run(old_code, split, '--instructions', '--address', '0x401019',
                            '--length', 1, '--json'))['instructions']
    assert report['added'] == 1 and report['removed'] == 0 and report['changed'] == 1
    changed, added = report['changes']
    assert changed['start'] == '0x401018' and changed['status'] == 'changed'
    assert changed['before']['size'] == 2 and changed['after']['size'] == 1
    assert changed['before']['hex'] == '31c0' and changed['after']['hex'] == '90'
    assert added['start'] == '0x401019' and added['before'] is None and added['after']['hex'] == '90'
    assert 'instructions_changed\t1\ninstruction\t{' in run(
        old_code, split, '--instructions', '--address', '0x401019', '--length', 1)

    no_code = work / 'non-executable.elf'
    payload = bytearray(old_code.read_bytes())
    struct.pack_into('<Q', payload, 24, 0)
    struct.pack_into('<I', payload, 68, 4)
    no_code.write_bytes(payload)
    reclassified = json.loads(run(old_code, no_code, '--instructions', '--address', '0x401001',
                                  '--length', 1, '--json'))
    assert reclassified['changed_bytes'] == 0
    removed = reclassified['instructions']
    assert removed['removed'] == 1 and removed['added'] == removed['changed'] == 0
    assert removed['changes'][0]['start'] == '0x401000' and removed['changes'][0]['after'] is None

    old_arm, new_arm = work / 'old-arm.elf', work / 'unknown-arm.elf'
    for path, opcode in [(old_arm, 0xd503201f), (new_arm, 0x04800000)]:
        arm_code = struct.pack('<II', opcode, 0xd65f03c0)
        payload = bytearray(data_image(0x401000, arm_code, len(arm_code), 5))
        struct.pack_into('<H', payload, 18, 183)
        struct.pack_into('<Q', payload, 24, 0x401000)
        path.write_bytes(payload)
    arm = json.loads(run(old_arm, new_arm, '--instructions', '--json'))['instructions']
    assert arm['added'] == arm['removed'] == 0 and arm['changed'] == 1
    assert arm['changes'][0]['before']['decoded']
    assert not arm['changes'][0]['after']['decoded']
    assert arm['changes'][0]['after']['hex'] == '00008004'

    typed = work / 'typed.elf'
    typed.write_bytes(data_image(0x501000, bytes(range(8)), 16, 6))
    left_types, right_types = work / 'left-types.fdproj', work / 'right-types.fdproj'
    for directory, header in [
        (left_types, 'typedef int32_t count_t;\nstruct Record { uint64_t value; };\n'),
        (right_types, 'typedef uint32_t count_t;\nstruct Record { int64_t value; };\n'),
    ]:
        run_cli('project', 'init', typed, '--dir', directory)
        (directory / 'types.h').write_text(header)
        (directory / 'annotations.jsonl').write_text(
            '{"global":"0x501000","type":"count_t"}\n{"global":"0x501008","type":"struct Record"}\n')
    snapshot = {p: p.read_bytes() for directory in (left_types, right_types) for p in directory.iterdir()}
    empty = {'added': 0, 'removed': 0, 'changed': 0, 'changes': []}
    assert 'data' not in json.loads(run(typed, typed, '--json'))
    assert json.loads(run(typed, typed, '--data', '--json'))['data'] == empty
    projects = ('--source-project', left_types, '--project', right_types)
    result = json.loads(run(typed, typed, '--data', *projects, '--json'))
    assert result['changed_bytes'] == 0 and result['project']['annotations'] == []
    assert result['data']['added'] == result['data']['removed'] == 0
    assert result['data']['changed'] == 2
    scalar, record = result['data']['changes']
    assert scalar['start'] == '0x501000' and scalar['layout_changed']
    assert scalar['before']['type'] == scalar['after']['type'] == 'count_t'
    assert scalar['before']['underlying'] == 'int32_t' and scalar['after']['underlying'] == 'uint32_t'
    assert scalar['before']['size'] == scalar['after']['size'] == 4
    assert record['start'] == '0x501008' and record['layout_changed']
    assert record['before'] == record['after'] == {
        'address': '0x501008', 'kind': 'project', 'size': 8, 'type': 'struct Record',
        'underlying': 'struct Record', 'alignment': 8,
    }
    clipped = json.loads(run(typed, typed, '--data', *projects, '--address', '0x50100f',
                             '--length', 1, '--json'))
    assert clipped['data'] == {'added': 0, 'removed': 0, 'changed': 1, 'changes': [record]}
    assert 'type_header' not in clipped['project']
    assert 'data_changed\t2\ndata\t{' in run(typed, typed, '--data', *projects)
    same = json.loads(run(typed, typed, '--data', '--source-project', right_types,
                          '--project', right_types, '--json'))
    assert same['data'] == empty
    assert {p: p.read_bytes() for directory in (left_types, right_types) for p in directory.iterdir()} == snapshot

    scalar_data = work / 'scalar-data.elf'
    payload = struct.pack('<hHHhHHIQf4x', -3, 66, 42, -3, 42, 7, 42, 42, 42.0)
    payload += struct.pack('<300H', *([42] * 300)) + b'\x2a'
    scalar_data.write_bytes(data_image(0x701000, payload, 0x290, 6))
    definitions = work / 'scalar-data.fdproj'
    run_cli('project', 'init', scalar_data, '--dir', definitions)
    (definitions / 'types.h').write_text(
        'enum Mode : uint32_t { Selected = 42 };\n'
        'struct Nested { int16_t delta; uint16_t values[2]; };\n'
        'struct Sample { struct Nested entries[2]; enum Mode mode; uint64_t *ref; float ignored; };\n')
    (definitions / 'annotations.jsonl').write_text('\n'.join(map(json.dumps, [
        {'global': '0x701000', 'name': 'sample', 'type': 'struct Sample'},
        {'global': '0x701020', 'name': 'values', 'type': 'uint16_t[304]'},
        {'global': '0x701280', 'name': 'bss', 'type': 'uint32_t'},
    ])) + '\n')
    queries = [
        {'minimum': '42', 'limit': 3}, {'minimum': '0x2a', 'cursor': 300},
        {'minimum': '-3', 'signed': True}, {'minimum': '42', 'width': 32},
        {'minimum': '0', 'width': 32},
    ]
    requests = (dict(query, op='search_scalars', category='data') for query in queries)
    first, tail, signed, wide, zero = [json.loads(line)['result'] for line in run_cli(
        'serve', scalar_data, '--project', definitions, '--read-only',
        input='\n'.join(map(json.dumps, requests)) + '\n').splitlines()]
    assert first['total'] == tail['total'] == 303
    assert [(hit['address'], hit['text']) for hit in first['matches']] == [
        ('0x701004', 'uint16_t sample.entries[0].values[1]'),
        ('0x701008', 'uint16_t sample.entries[1].values[0]'),
        ('0x70100c', 'enum Mode sample.mode'),
    ]
    assert [hit['text'] for hit in tail['matches']] == [f'uint16_t values[{i}]' for i in range(297, 300)]
    assert all(hit['kind'] == 'data' and hit['operand'] == -1 and hit['data_address'] == '0x701020'
               for hit in tail['matches'])
    assert [hit['address'] for hit in signed['matches']] == ['0x701000', '0x701006']
    assert wide['matches'] == first['matches'][2:] and zero['total'] == 0

print('PASS native bookmarks, program diff, code unit navigation, and defined data scalar search')
