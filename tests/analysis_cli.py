#!/usr/bin/env python3
"""Exercise persisted analysis edits through the CLI and resident transaction API."""
from pathlib import Path
import json
import os
import platform
import re
import select
import shutil
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
exe = Path(os.environ.get('DECOMP_BINARY', root / 'bin' / 'decomp'))
flags = ['--no-debug', '--no-libsig', '--no-strnames', '--no-gap-scan']
mem_error = re.compile(r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|use[- ]after[- ]free|AddressSanitizer', re.I)


def run(*args, expect=0, debug=False):
    active_flags = [flag for flag in flags if not (debug and flag == '--no-debug')]
    result = subprocess.run([str(exe), *map(str, args), *active_flags], capture_output=True,
                            text=True, timeout=120)
    assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr)
    assert not mem_error.search(result.stdout + result.stderr), (result.stdout, result.stderr)
    return result.stdout if expect == 0 else result.stderr


def query(command, binary, *args):
    return json.loads(run(command, binary, *args, '--json'))


def edit(binary, record, *args):
    return query('analysis', binary, '--record', json.dumps(record), *args)


def functions(binary, *args):
    return {row['address']: row for row in query('functions', binary, *args)}


def graph(binary, name):
    return query('cfg', binary, '--function', name)


def instruction_addresses(cfg):
    return {ins['address'] for block in cfg['blocks'] for ins in block['instructions']}


def log_bytes(binary):
    path = Path(str(binary) + '.fdproj') / 'analysis.jsonl'
    return path.read_bytes() if path.exists() else b''


def symbols_of(binary):
    output = subprocess.run(['nm', '-n', str(binary)], check=True,
                            capture_output=True, text=True).stdout
    return {parts[2]: hex(int(parts[0], 16)) for line in output.splitlines()
            if len(parts := line.split()) == 3 and re.fullmatch(r'[0-9a-fA-F]+', parts[0])}


class Resident:
    def __init__(self, binary, *args):
        self.process = subprocess.Popen([str(exe), 'serve', str(binary), *flags, *args],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, bufsize=1)
        self.serial = 0

    def __enter__(self):
        return self

    def request(self, op, **fields):
        self.serial += 1
        request = {'id': self.serial, 'op': op, **fields}
        self.process.stdin.write(json.dumps(request) + '\n')
        self.process.stdin.flush()
        ready, _, _ = select.select([self.process.stdout], [], [], 120)
        assert ready, ('resident request timed out', request)
        line = self.process.stdout.readline()
        assert line, ('resident closed without a reply', request, self.process.poll())
        assert not mem_error.search(line), line
        reply = json.loads(line)
        assert reply['id'] == self.serial, reply
        return reply

    def good(self, op, **fields):
        reply = self.request(op, **fields)
        assert reply['ok'], reply
        return reply

    def __exit__(self, exc_type, exc, traceback):
        if exc_type is not None:
            self.process.kill()
        self.process.stdin.close()
        self.process.stdin = None
        stdout, stderr = self.process.communicate(timeout=120)
        if exc_type is None:
            assert self.process.returncode == 0, (stdout, stderr)
            assert not mem_error.search(stdout + stderr), (stdout, stderr)


# The bytes, symbol boundaries, and calling convention in this fixture are
# intentional. Other architectures have corresponding discovery/lift tests.
if platform.system() != 'Linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
    print('SKIP analysis CLI fixture requires the Linux x86-64 assembler')
    raise SystemExit(0)


assembly = r'''
.text
.globl entry
.type entry,@function
entry:
    ret
.size entry,.-entry

.globl normal
.type normal,@function
normal:
    mov $7,%eax
    ret
.size normal,.-normal

.globl trap
.type trap,@function
trap:
    ud2
.size trap,.-trap

.globl caller_normal,normal_site,normal_after
.type caller_normal,@function
caller_normal:
normal_site:
    call normal
normal_after:
    mov $11,%eax
    ret
.size caller_normal,.-caller_normal

.globl caller_trap,trap_site,trap_after
.type caller_trap,@function
caller_trap:
trap_site:
    call trap
trap_after:
    mov $12,%eax
    ret
.size caller_trap,.-caller_trap

.globl indirect_call
.type indirect_call,@function
indirect_call:
    call *%rdi
    ret
.size indirect_call,.-indirect_call

.globl indirect_jump,jump_a,jump_b,jump_end
.type indirect_jump,@function
indirect_jump:
    jmp *%rdi
jump_a:
    mov $21,%eax
    ret
jump_b:
    mov $22,%eax
    ret
jump_end:
.size indirect_jump,.-indirect_jump

.globl false_split,false_interior,false_end
.type false_split,@function
.type false_interior,@function
false_split:
    nop
false_interior:
    nop
    ret
false_end:
.size false_split,.-false_split
.size false_interior,.-false_interior

.globl custom_storage
.type custom_storage,@function
custom_storage:
    mov %r10,%rax
    add 8(%rsp),%rax
    ret
.size custom_storage,.-custom_storage

.globl custom_caller,custom_site
.type custom_caller,@function
custom_caller:
    sub $8,%rsp
    movq $9,(%rsp)
    mov $6,%r10d
custom_site:
    call custom_storage
    add $8,%rsp
    ret
.size custom_caller,.-custom_caller

.globl rust_begin_unwind,runtime_caller,runtime_after
.type rust_begin_unwind,@function
rust_begin_unwind:
    ret
.size rust_begin_unwind,.-rust_begin_unwind
.type runtime_caller,@function
runtime_caller:
    call rust_begin_unwind
runtime_after:
    mov $13,%eax
    ret
.size runtime_caller,.-runtime_caller

.globl sysv_read,win_caller
.type sysv_read,@function
sysv_read:
    lea 1(%rdi),%rax
    ret
.size sysv_read,.-sysv_read
.type win_caller,@function
win_caller:
    push %rdi
    mov %rcx,%rdi
    call sysv_read
    pop %rdi
    ret
.size win_caller,.-win_caller

.section .rodata
.globl hidden_code,hidden_end
.type hidden_code,@object
hidden_code:
    mov $31,%eax
    ret
hidden_end:
.size hidden_code,.-hidden_code
.p2align 3
.globl case_table
.type case_table,@object
case_table:
    .quad jump_b,jump_a,jump_b
.size case_table,.-case_table
.section .note.GNU-stack,"",@progbits
'''


with tempfile.TemporaryDirectory(prefix='analysis-cli-', dir=root / 'build') as temporary:
    directory = Path(temporary)
    source = directory / 'fixture.s'
    fixture = directory / 'fixture'
    source.write_text(assembly)
    subprocess.run([os.environ.get('CC', 'cc'), '-nostdlib', '-no-pie', '-Wl,-e,entry',
                    str(source), '-o', str(fixture)], check=True, capture_output=True, text=True)
    addresses = symbols_of(fixture)

    def record(kind, name, **fields):
        return {'kind': kind, 'address': addresses[name], **fields}

    def new_project(name):
        binary = directory / name
        shutil.copyfile(fixture, binary)
        run('project', 'init', binary)
        return binary

    # Exact bytes outside executable mappings require both classification and a
    # function seed. The immutable memory-map view must retain the loader flags.
    binary = new_project('classifications')
    initial = query('analysis', binary)
    assert initial['has_project'] and initial['records'] == [] and initial['provenance'] == []
    assert re.fullmatch(r'[0-9a-f]{64}', initial['revision'])
    baseline_functions = functions(binary)
    assert addresses['hidden_code'] not in baseline_functions
    baseline_map = query('memory-map', binary)
    additions = [record('code', 'hidden_code', end=addresses['hidden_end'], by='test analyst', note='reviewed bytes'),
                 record('function', 'hidden_code', end=addresses['hidden_end'], by='test analyst')]
    batch = directory / 'classifications.json'
    batch.write_text(json.dumps(additions))
    dry = query('analysis', binary, '--from', batch, '--dry-run', '--expect-analysis', initial['revision'])
    assert dry['dry_run'] and dry['written'] == 0 and len(dry['records']) == 2
    assert log_bytes(binary) == b'' and functions(binary) == baseline_functions
    saved = query('analysis', binary, '--from', batch, '--expect-analysis', initial['revision'])
    assert saved['written'] == 2 and saved['revision'] != initial['revision']
    assert len(saved['provenance']) == 2 and all(p['by'] == 'test analyst' for p in saved['provenance'])
    assert all('analysis.jsonl:' in p['message'] for p in saved['provenance'])
    assert functions(binary)[addresses['hidden_code']]['source'] == 'analyst'
    hidden = query('decompile', binary, '--address', addresses['hidden_code'])
    assert re.search(r'return \(uint32_t\)\((?:31|0x1f)ULL\)', hidden['text']), hidden['text']
    assert any('reviewed bytes' in note for note in hidden['assumptions'])
    annotations = Path(str(binary) + '.fdproj') / 'annotations.jsonl'
    previous_annotations = annotations.read_bytes()
    run('annotate', binary, 'global', addresses['hidden_code'], '--name', 'wrong_data', '--type', 'uint8_t', expect=2)
    assert annotations.read_bytes() == previous_annotations
    assert query('memory-map', binary) == baseline_map
    assert functions(binary, '--no-project') == baseline_functions
    before = log_bytes(binary)
    error = run('analysis', binary, '--record', json.dumps(record('data', 'hidden_code', end=addresses['hidden_end'])), expect=2)
    assert ('conflict' in error or 'overlap' in error) and log_bytes(binary) == before
    deleted = [record('code', 'hidden_code', delete=True), record('function', 'hidden_code', delete=True)]
    batch.write_text(json.dumps(deleted))
    query('analysis', binary, '--from', batch)
    assert functions(binary) == baseline_functions and query('analysis', binary)['records'] == []

    # A bounded function can replace an incorrect interior loader symbol, and
    # deleting that assertion restores the original discovery result.
    binary = new_project('boundaries')
    baseline = functions(binary)
    assert addresses['false_interior'] in baseline
    edit(binary, record('function', 'false_split', end=addresses['false_end'], note='one routine'))
    bounded = functions(binary)
    assert addresses['false_interior'] not in bounded
    assert bounded[addresses['false_split']]['instructions'] == 3
    before = log_bytes(binary)
    run('analysis', binary, '--record', json.dumps(record('function', 'normal', end=hex(int(addresses['normal'], 16) + 2))), expect=2)
    assert log_bytes(binary) == before
    edit(binary, record('function', 'false_split', delete=True))
    assert functions(binary) == baseline

    binary = new_project('data-subjects')
    edit(binary, record('data', 'normal', end=addresses['trap'], note='these bytes are data'))
    assert addresses['normal'] not in functions(binary)
    run('annotate', binary, 'global', addresses['normal'], '--name', 'reviewed_bytes', '--type', 'uint8_t')
    with Resident(binary, '--read-only') as server:
        named_data = server.good('global_annotations', address=addresses['normal'])['result']
        assert named_data['name'] == 'reviewed_bytes' and named_data['type'] == 'uint8_t'

    # Function and call-site return assertions change actual CFG traversal.
    binary = new_project('returns')
    assert addresses['trap_after'] not in instruction_addresses(graph(binary, 'caller_trap'))
    edit(binary, record('noreturn', 'trap', noreturn=False, note='returns despite trap heuristic'))
    assert addresses['trap_after'] in instruction_addresses(graph(binary, 'caller_trap'))
    edit(binary, record('noreturn', 'trap', delete=True))
    assert addresses['trap_after'] not in instruction_addresses(graph(binary, 'caller_trap'))
    edit(binary, record('noreturn', 'normal', noreturn=True))
    assert addresses['normal_after'] not in instruction_addresses(graph(binary, 'caller_normal'))
    edit(binary, record('noreturn', 'normal', noreturn=False))
    assert addresses['normal_after'] in instruction_addresses(graph(binary, 'caller_normal'))
    signature = {'params': [], 'result': {'register': 'rax', 'bits': 64}}
    edit(binary, record('call_signature', 'trap_site', **signature, noreturn=False, note='site returns'))
    assert addresses['trap_after'] in instruction_addresses(graph(binary, 'caller_trap'))
    assert '\n    return ' in run('ir', binary, '--function', 'caller_trap', '--stage', 'lifted')
    assert not query('decompile', binary, '--function', 'caller_trap')['facts']['contract']['noreturn']
    assert graph(binary, 'trap')['blocks'][0]['end'] == 'trap'
    edit(binary, record('call_signature', 'normal_site', **signature, noreturn=True))
    assert addresses['normal_after'] not in instruction_addresses(graph(binary, 'caller_normal'))
    assert '\n    return ' not in run('ir', binary, '--function', 'caller_normal', '--stage', 'lifted')
    edit(binary, record('call_signature', 'normal_site', delete=True))
    assert addresses['normal_after'] in instruction_addresses(graph(binary, 'caller_normal'))
    assert addresses['runtime_after'] not in instruction_addresses(graph(binary, 'runtime_caller'))
    edit(binary, record('noreturn', 'rust_begin_unwind', noreturn=False, note='reviewed runtime identity'))
    assert addresses['runtime_after'] in instruction_addresses(graph(binary, 'runtime_caller'))
    assert not query('decompile', binary, '--function', 'runtime_caller')['facts']['contract']['noreturn']
    edit(binary, record('noreturn', 'rust_begin_unwind', delete=True))
    assert addresses['runtime_after'] not in instruction_addresses(graph(binary, 'runtime_caller'))

    # A versioned libc import supplies an authenticated noreturn prototype.
    # Its global return correction must survive the later IR contract pass.
    import_source = directory / 'import.s'
    import_source.write_text('''\
.text
.globl import_caller
.type import_caller,@function
import_caller:
    xor %edi,%edi
    call exit@PLT
    mov $42,%eax
    ret
.size import_caller,.-import_caller
.globl got_caller,got_site,local_target
.type got_caller,@function
got_caller:
    xor %edi,%edi
got_site:
    call *exit@GOTPCREL(%rip)
    mov $43,%eax
    ret
.size got_caller,.-got_caller
.type local_target,@function
local_target:
    mov $7,%eax
    ret
.size local_target,.-local_target
.section .note.GNU-stack,"",@progbits
''')
    binary = directory / 'import-returns'
    subprocess.run([os.environ.get('CC', 'cc'), '-nostdlib', '-no-pie', '-Wl,-e,import_caller',
                    str(import_source), '-lc', '-o', str(binary)], check=True, capture_output=True, text=True)
    run('project', 'init', binary)
    imported = next(row for row in query('imports', binary) if row['name'] == 'exit')
    assert imported['version'], imported
    assert any(block['end'] == 'noreturn' for block in graph(binary, 'import_caller')['blocks'])
    edit(binary, {'kind': 'noreturn', 'address': imported['slot'], 'noreturn': False,
                  'by': 'test analyst', 'note': 'reviewed import returns'})
    assert any(block['end'] == 'ret' for block in graph(binary, 'import_caller')['blocks'])
    imported_caller = query('decompile', binary, '--function', 'import_caller')
    assert not imported_caller['facts']['contract']['noreturn']
    assert re.search(r'return \(uint32_t\)\((?:42|0x2a)ULL\)', imported_caller['text']), imported_caller['text']
    assert any('callee assertion' in row['message'] and 'reviewed import returns' in row['message']
               for row in imported_caller['diagnostics'])
    edit(binary, {'kind': 'noreturn', 'address': imported['slot'], 'delete': True})
    import_addresses = symbols_of(binary)
    # Explicit target sets replace the original import-slot identity too. A
    # partial set retains the memory-loaded dynamic target without exit's
    # prototype; an exhaustive singleton resolves to the chosen local function.
    for complete in (False, True):
        edit(binary, {'kind': 'call', 'address': import_addresses['got_site'],
                      'targets': [import_addresses['local_target']], 'complete': complete})
        redirected = query('decompile', binary, '--function', 'got_caller')
        assert redirected['facts']['interface']['calls'][0]['target'] == (
            int(import_addresses['local_target'], 16) if complete else 0)
        assert not redirected['facts']['contract']['noreturn']
        assert any(block['end'] == 'ret' for block in graph(binary, 'got_caller')['blocks'])
        assert not any(call.get('name') == 'exit' for call in redirected['callees'])

    # Candidate calls preserve the dynamic call until the analyst says the
    # singleton is exhaustive. A partial noreturn candidate never cuts a RET.
    binary = new_project('targets')
    for complete in (False, True):
        edit(binary, record('call', 'indirect_call', targets=[addresses['normal']], complete=complete))
        calls = query('cfg', binary, '--function', 'indirect_call', '--calls')
        description = query('decompile', binary, '--function', 'indirect_call')
        edges = [edge for edge in calls['edges'] if edge['to'] == addresses['normal']]
        assert len(edges) == 1 and edges[0]['asserted'] and edges[0].get('complete', False) == complete
        assert 'analyst assertion' in edges[0]['provenance']
        assert description['facts']['interface']['calls'][0]['target'] == (int(addresses['normal'], 16) if complete else 0)
        outgoing = query('callees', binary, '--function', 'indirect_call')
        assert len(outgoing) == 1 and outgoing[0]['target'] == addresses['normal']
        assert outgoing[0]['asserted'] and outgoing[0].get('complete', False) == complete
        assert outgoing[0].get('candidate', False) != complete
        incoming = [row for row in query('callers', binary, '--function', 'normal')
                    if row['function'] == addresses['indirect_call']]
        assert len(incoming) == 1 and incoming[0]['address'] == addresses['indirect_call']
    for complete in (False, True):
        edit(binary, record('call', 'indirect_call', targets=[addresses['trap']], complete=complete))
        cfg = graph(binary, 'indirect_call')
        assert any(block['end'] == 'noreturn' for block in cfg['blocks']) == complete
        assert any(ins['text'].startswith('ret') for block in cfg['blocks'] for ins in block['instructions']) != complete
    for complete in (False, True):
        edit(binary, record('call', 'indirect_call', targets=[addresses['normal'], addresses['trap']], complete=complete))
        description = query('decompile', binary, '--function', 'indirect_call')
        assert description['facts']['interface']['calls'][0]['target'] == 0
        assert any(block['end'] == 'ret' for block in graph(binary, 'indirect_call')['blocks'])
        with Resident(binary, '--read-only') as server:
            links = server.good('call_tree', address=addresses['indirect_call'], scope='outgoing')['result']['links']
            assert {row['target'] for row in links} == {addresses['normal'], addresses['trap']}
            assert all(row['asserted'] and row['candidate'] and row.get('complete', False) == complete for row in links)
            incoming = server.good('call_tree', address=addresses['normal'], scope='incoming')['result']['links']
            matching = [row for row in incoming if row['caller'] == addresses['indirect_call']]
            assert len(matching) == 1 and matching[0]['candidate']
            assert matching[0]['target'] == addresses['normal'] and matching[0].get('complete', False) == complete
    edit(binary, record('call', 'indirect_call', delete=True))
    edit(binary, record('function', 'indirect_jump', end=addresses['jump_end']))
    for complete in (False, True):
        edit(binary, record('jump', 'indirect_jump', targets=[addresses['jump_a'], addresses['jump_b']], complete=complete))
        cfg = graph(binary, 'indirect_jump')
        assert {edge['to'] for edge in cfg['edges']} == {addresses['jump_a'], addresses['jump_b']}
        first = next(block for block in cfg['blocks'] if block['address'] == addresses['indirect_jump'])
        assert first['asserted'] and first.get('complete', False) == complete and first['unresolved'] != complete
        assert 'analyst assertion' in first['provenance']
        assert all(edge['asserted'] and edge.get('complete', False) == complete for edge in cfg['edges'])
        ir = run('ir', binary, '--function', 'indirect_jump', '--stage', 'lifted')
        assert bool(re.search(r'^\s+indirect_jump\b', ir, re.M)) != complete, ir
        assert ('unreachable' in ir) == complete, ir
    edit(binary, record('jump', 'indirect_jump', table=addresses['case_table'], count=3, entry_size=8, complete=True))
    cases = [edge for edge in graph(binary, 'indirect_jump')['edges'] if edge['kind'] == 'table']
    assert all(edge['asserted'] and edge['complete'] and 'analyst assertion' in edge['provenance'] for edge in cases)
    assert [(edge['case_index'], edge['to']) for edge in cases] == [
        (0, addresses['jump_b']), (1, addresses['jump_a']), (2, addresses['jump_b'])]

    # Scalar custom storage must feed real lifting and caller argument analysis,
    # with the source distinguished from a presentation-only signature.
    binary = new_project('signatures')
    custom = record('signature', 'custom_storage', abi='sysv',
                    params=[{'register': 'r10', 'bits': 64, 'name': 'register_value'},
                            {'stack': 8, 'bits': 64, 'name': 'stack_value'}],
                    result={'register': 'rax', 'bits': 64},
                    clobbers=['r10'], by='test analyst', note='custom storage review')
    edit(binary, custom)
    description = query('decompile', binary, '--function', 'custom_storage')
    assert description['signature']['source'] == 'analysis override'
    assert description['signature']['params_list']['status'] == 'asserted'
    assert [(p['name'], p['location'], p['status']) for p in description['signature']['params']] == [
        ('register_value', 'r10', 'asserted'), ('stack_value', 'stack+0x8', 'asserted')]
    assert description['signature']['result']['location'] == 'rax'
    caller = query('decompile', binary, '--function', 'custom_caller')
    # Canonical scalar presentation may wrap each literal in its exact type;
    # continue checking both custom argument values and their storage order.
    literal_suffix = r'(?:ULL|UL|LL|U|L)?'
    expected_args = [rf'(?:{value}{literal_suffix}|\(uint64_t\)\({value}{literal_suffix}\))'
                     for value in (6, 9)]
    assert re.search(r'custom_storage\(\s*' + r'\s*,\s*'.join(expected_args) + r'\s*\)',
                     caller['text']), caller['text']
    assert any('custom storage review' in note for note in caller['assumptions'])
    before = log_bytes(binary)
    invalid = {**custom, 'params': [{'register': 'rsp', 'bits': 64}]}
    run('analysis', binary, '--record', json.dumps(invalid), expect=2)
    assert log_bytes(binary) == before
    # A syntactically valid narrowing still contradicts this function's full
    # 64-bit R10 read. Failed preparation must not publish an optimistic type.
    narrow = {**custom, 'params': [{**custom['params'][0], 'bits': 8}, custom['params'][1]]}
    with Resident(binary) as server:
        initial = server.good('analysis_overrides')
        rejected = server.request('analysis_override', record=narrow,
                                  expect_analysis=initial['result']['revision'])
        assert not rejected['ok'] and rejected['token'] == 0, rejected
        assert log_bytes(binary) == before
        current = server.good('decompile', function='custom_storage')['result']
        assert current['signature']['params'] == description['signature']['params']
    # The caller's asserted ABI does not reinterpret a discovered callee's
    # inferred argument slots. This adapter moves Win64 RCX into SysV RDI.
    edit(binary, record('signature', 'win_caller', abi='win64',
                        params=[{'register': 'rcx', 'bits': 64, 'name': 'win_value'}],
                        result={'register': 'rax', 'bits': 64}, note='mixed ABI caller'))
    mixed = query('decompile', binary, '--function', 'win_caller')
    assert [p['location'] for p in mixed['signature']['params']] == ['rcx']
    called = re.search(r'\bsysv_read\((\w+)\)', mixed['text'])
    assert called, mixed['text']
    aliases = {}
    for destination, value in re.findall(r'^\s*(?:const\s+)?(?:uint64_t\s+)?(\w+)\s*=\s*(\w+)\s*;',
                                         mixed['text'][:called.start()], re.M):
        aliases[destination] = aliases.get(value, value)
    assert aliases.get(called.group(1), called.group(1)) == 'win_value', mixed['text']

    # An indirect import tail call can be an argument-transforming wrapper.
    # The import's asserted inputs apply to its call, not to wrapper entry.
    external_source = directory / 'external.c'
    external_source.write_text('int external(int x) { return x + 1; }\n')
    shared = directory / 'libanalysis_fixture.so'
    subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-fPIC', '-shared',
                    '-Wl,-soname,libanalysis_fixture.so', str(external_source), '-o', str(shared)],
                   check=True, capture_output=True, text=True)
    wrapper_source = directory / 'wrapper.c'
    wrapper_source.write_text('extern int external(int);\n'
                              '__attribute__((noinline)) int wrapper(void) { return external(42); }\n'
                              'int main(void) { return wrapper(); }\n')
    binary = directory / 'import-wrapper'
    subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-fno-plt', '-no-pie', str(wrapper_source),
                    '-L' + str(directory), '-lanalysis_fixture', '-o', str(binary)],
                   check=True, capture_output=True, text=True)
    run('project', 'init', binary)
    external = next(row for row in query('imports', binary) if row['name'] == 'external')
    edit(binary, {'kind': 'signature', 'address': external['slot'], 'abi': 'sysv',
                  'params': [{'register': 'rdi', 'bits': 32, 'name': 'payload'}],
                  'result': {'register': 'rax', 'bits': 32}, 'note': 'reviewed external interface'})
    wrapper = query('decompile', binary, '--function', 'wrapper')
    assert wrapper['signature']['params'] == [] and wrapper['signature']['source'] == 'analysis', wrapper['signature']
    assert wrapper['facts']['interface']['calls'][0]['asserted']
    called = re.search(r'\bexternal\((.*?)\);', wrapper['text'])
    assert called, wrapper['text']
    argument = re.sub(r'\(uint(?:8|16|32|64)_t\)', '', called.group(1)).strip('() ')
    assert re.fullmatch(r'(?:42|0x2a)(?:ULL|UL|LL|U|L)?', argument), wrapper['text']

    # One resident session retains old published state on validation failure,
    # stale CAS, and dry run. Removing/restoring a function invalidates clients.
    binary = new_project('resident')
    with Resident(binary) as server:
        initial = server.good('analysis_overrides')
        assert initial['token'] == 0 and initial['result']['records'] == []
        revision = initial['result']['revision']
        removing = record('data', 'normal', end=addresses['trap'], by='test analyst')
        original_functions = server.good('functions')['result']
        dry = server.good('analysis_override', record=removing, dry_run=True, expect_analysis=revision)
        assert dry['token'] == 0 and dry['result']['written'] == 0 and log_bytes(binary) == b''
        assert server.good('functions')['result'] == original_functions
        bad = server.request('analysis_override', records=[removing,
            record('function', 'normal', end=addresses['trap'])], expect_analysis=revision)
        assert not bad['ok'] and bad['token'] == 0 and log_bytes(binary) == b''
        saved = server.good('analysis_override', record=removing, expect_analysis=revision)
        assert saved['token'] == 1 and saved['result']['written'] == 1
        after = log_bytes(binary)
        stale = server.request('analysis_override', record=record('data', 'normal', delete=True), expect_analysis=revision)
        assert not stale['ok'] and stale['token'] == 1 and log_bytes(binary) == after
        unchanged = server.request('analysis_override', record=record('call', 'normal', targets=[addresses['trap']], complete=True))
        assert not unchanged['ok'] and unchanged['token'] == 1 and log_bytes(binary) == after
        changed = server.good('changes_since', token=0)['result']
        assert addresses['normal'] in changed['removed']
        assert addresses['normal'] not in {row['address'] for row in changed['functions']}
        restored = server.good('analysis_override', record=record('data', 'normal', delete=True),
                               expect_analysis=saved['result']['revision'])
        assert restored['token'] == 2 and restored['result']['records'] == []
        delta = server.good('changes_since', token=1)['result']
        assert addresses['normal'] in {row['address'] for row in delta['functions']}
        assert addresses['normal'] not in delta['removed']
        current = server.good('changes_since', token=2)['result']
        assert current['functions'] == [] and current['removed'] == []
    assert functions(binary) == functions(fixture)

    # Opting out of project input, read-only service mode, and binary identity
    # checks apply to analysis edits as well as their persisted snapshots.
    binary = new_project('access')
    edit(binary, record('noreturn', 'normal', noreturn=True))
    before = log_bytes(binary)
    run('analysis', binary, '--no-project', expect=2)
    with Resident(binary, '--read-only') as server:
        snapshot = server.good('analysis_overrides')['result']
        assert len(snapshot['records']) == 1
        denied = server.request('analysis_override', record=record('noreturn', 'normal', delete=True))
        assert not denied['ok'] and log_bytes(binary) == before
    with Resident(binary, '--no-project') as server:
        snapshot = server.good('analysis_overrides')['result']
        assert not snapshot['has_project'] and snapshot['records'] == []
        denied = server.request('analysis_override', record=record('noreturn', 'normal', delete=True))
        assert not denied['ok'] and log_bytes(binary) == before
    with binary.open('ab') as changed_binary:
        changed_binary.write(b'identity change')
    error = run('functions', binary, '--force', expect=2)
    assert 'original binary identity' in error and log_bytes(binary) == before
    assert functions(binary, '--no-project') == functions(fixture)
    missing = query('analysis', fixture)
    assert not missing['has_project'] and missing['records'] == []
    run('analysis', fixture, '--record', json.dumps(record('noreturn', 'normal', noreturn=True)), expect=2)
    assert not Path(str(fixture) + '.fdproj').exists()

    # Hand-edited, parseable assumptions can be inspected and retracted even
    # when a record no longer binds to its claimed instruction kind.
    binary = new_project('unbound-log')
    path = Path(str(binary) + '.fdproj') / 'analysis.jsonl'
    unbound = record('call', 'normal', targets=[addresses['trap']], complete=True, note='stale site')
    path.write_text(json.dumps(unbound) + '\n')
    assert query('analysis', binary)['records'] == [unbound]
    run('functions', binary, expect=2)
    edit(binary, record('call', 'normal', delete=True))
    assert query('analysis', binary)['records'] == []
    assert functions(binary) == functions(fixture)

    # A stale record must also be repairable when another function already
    # fails analysis. A second, newly introduced failure in the same repair
    # batch still rejects the transaction and leaves the log unchanged.
    binary = new_project('unbound-with-existing-failure')
    path = Path(str(binary) + '.fdproj') / 'analysis.jsonl'
    path.write_text(json.dumps(narrow) + '\n' + json.dumps(unbound) + '\n')
    before = log_bytes(binary)
    retract = record('call', 'normal', delete=True)
    new_failure = record('signature', 'sysv_read',
                         params=[{'register': 'rdi', 'bits': 8}],
                         result={'register': 'rax', 'bits': 64})
    run('analysis', binary, '--record', json.dumps([retract, new_failure]), expect=2)
    assert log_bytes(binary) == before
    dry = edit(binary, retract, '--dry-run')
    assert dry['dry_run'] and dry['records'] == [narrow]
    assert log_bytes(binary) == before
    edit(binary, retract)
    assert query('analysis', binary)['records'] == [narrow]
    remaining_error = run('decompile', binary, '--function', 'custom_storage', expect=2)
    assert 'interface contract' in remaining_error, remaining_error
    assert query('decompile', binary, '--function', 'sysv_read')['structurally_valid']

    # Real DWARF deliberately describes the standard ABI while the analyst
    # corrects this assembly routine's parameter name/type and R11 result. Keep
    # debug loading enabled, then compare emitted C with the native R11 output.
    debug_source = directory / 'debug_storage.c'
    debug_source.write_text(r'''
#include <stdint.h>
__attribute__((naked, noinline, used))
uint64_t debug_storage(uint64_t metadata_name) {
    __asm__("lea 8(%rdi), %r11\n\tmov $17, %eax\n\tret");
}
void entry(void) {}
''')
    debug_object = directory / 'debug_storage.o'
    binary = directory / 'debug_storage'
    compiler = os.environ.get('CC', 'cc')
    subprocess.run([compiler, '-g', '-gdwarf-4', '-O1', '-fno-stack-protector', '-c',
                    str(debug_source), '-o', str(debug_object)],
                   check=True, capture_output=True, text=True)
    subprocess.run([compiler, '-nostdlib', '-no-pie', '-Wl,-e,entry',
                    str(debug_object), '-o', str(binary)],
                   check=True, capture_output=True, text=True)
    run('project', 'init', binary, debug=True)
    debug_address = symbols_of(binary)['debug_storage']
    initial_debug = json.loads(run('decompile', binary, '--function', 'debug_storage',
                                  '--json', debug=True))
    assert 'dwarf signature:' in initial_debug['text'], initial_debug['text']
    explicit_debug = {'kind': 'signature', 'address': debug_address,
                      'params': [{'register': 'rdi', 'class': 'pointer',
                                  'name': 'analyst_pointer'}],
                      'result': {'register': 'r11', 'class': 'pointer'},
                      'note': 'Correct stale ABI metadata'}
    run('analysis', binary, '--record', json.dumps(explicit_debug), debug=True)
    corrected = json.loads(run('decompile', binary, '--function', 'debug_storage',
                               '--verify', '--json', debug=True))
    signature = corrected['signature']
    assert signature['source'] == 'analysis override', signature
    assert signature['params'][0]['name'] == 'analyst_pointer', signature
    assert '*' in signature['params'][0]['type'], signature
    assert signature['result']['location'] == 'r11', signature
    assert '*' in signature['result']['type'], signature
    assert 'dwarf signature:' in corrected['text'], corrected['text']
    emitted = directory / 'debug_storage_emitted.c'
    emitted.write_text('#include "' + str(root / 'ir' / 'prelude.h') + '"\n'
                       '#define debug_storage emitted_debug_storage\n' + corrected['text'] +
                       '\n#undef debug_storage\n' + r'''
uint64_t __entry_register(const char *name) { (void)name; return 0; }
int main(void) {
    unsigned char buffer[64] = {0};
    for (unsigned i = 0; i < 16; ++i) {
        register uintptr_t argument __asm__("rdi") = (uintptr_t)(buffer + i);
        register uintptr_t native_result __asm__("r11");
        __asm__ volatile("call debug_storage"
                         : "=r"(native_result), "+r"(argument)
                         : : "rax", "cc", "memory");
        uintptr_t expected = (uintptr_t)(buffer + i + 8);
        if (native_result != expected ||
            (uintptr_t)emitted_debug_storage(buffer + i) != native_result) return 1;
    }
    return 0;
}
''')
    for level in ['-O0', '-O2']:
        oracle = directory / ('debug_storage_oracle_' + level[1:])
        compiled = subprocess.run([compiler, level, str(emitted), str(debug_object), '-lm',
                                   '-o', str(oracle)], capture_output=True, text=True)
        assert compiled.returncode == 0, (compiled.stdout, compiled.stderr, corrected['text'])
        subprocess.run([str(oracle)], check=True, capture_output=True, text=True)

print('PASS persisted analysis edits, reanalysis, custom storage and resident transactions')
