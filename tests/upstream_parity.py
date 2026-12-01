#!/usr/bin/env python3
"""Exercise exact original corpus sources and an independent native-C oracle."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build' / 'upstream'
SOURCE_HASHES = {
    'm.c': '59e04893726f201b675f3703d2d315c032b948f4244fe82fbc35b997921b96bb',
    'cpp.cpp': 'd1923ef07ba8c63e6655a51e369f4d960def943cda7300d007f6881de9a86a5e',
}
BINARY_HASHES = {
    'm-gcc-O2': '4ad04c7ad1084a4fc653c4d82619e0709faa41fac510e97a5c07f680061fed46',
    'm-gcc-O0': '3bf85dfef1574635dfd2eeeed7457784106e9b940cdb9b2263e7abd9f6a5c3f8',
    'm-gcc-O2-stripped': '8f14a4b9ba22bdf461a7480d3c7153599c539b1d857d4c924dea32c6683ab6a6',
    'cpp-gcc-O2': '807af0bd20b611bb9fee949c9d3cfcdc8900d8a44d24b8f404532fc8a695ce1d',
}
SOURCE_FUNCTIONS = {
    'list_sum', 'list_find', 'kind_name', 'classify', 'sw_sparse', 'fill_buf',
    'avg', 'hash', 'divmod', 'udiv10', 'smod7', 'node_new', 'count_bits',
    'matmul', 'nested', 'apply', 'parse_int', 'main',
}
ORACLE_FUNCTIONS = ['udiv10', 'smod7', 'classify', 'nested', 'count_bits', 'sw_sparse',
                    'list_sum', 'hash', 'divmod', 'parse_int', 'avg', 'matmul']
BOUNDARY_INPUTS = [0, 1, 6, 7, 9, 10, 11, 49, 50, 99, 100, 0x7fffffff, 0x80000000, 0xffffffff]
RANDOM_INPUTS = 10000
COMPARISONS_PER_RUN = len(ORACLE_FUNCTIONS) * (len(BOUNDARY_INPUTS) + RANDOM_INPUTS)
GUEST_ARCHITECTURE = 'x86_64'
ELF_MACHINES = {'x86_64': 62, 'aarch64': 183}
MEMORY_DIAGNOSTIC = re.compile(
    r'double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|double[- ]free|'
    r'use[- ]after[- ]free|invalid\s+(?:pointer\s+)?free|'
    r'AddressSanitizer|LeakSanitizer|MemorySanitizer|'
    r'runtime error:.*(?:out of bounds|misaligned|pointer|overflow)', re.I,
)

# The oracle uses actual host memory for the decompiled stack. All other entry
# registers and undefined flags receive varying values: the source result must
# not depend on that unobservable state. Only known machine operations are
# supplied; unknown effects are rejected before compiling a function.
ORACLE = r'''
_Static_assert(sizeof(void *) == 8 && sizeof(size_t) == 8 && sizeof(long) == 8,
               "the x86-64 source oracle requires an LP64 host");
_Static_assert(sizeof(int) == 4 && sizeof(long long) == 8
               && sizeof(float) == 4 && sizeof(double) == 8,
               "the host scalar layout must match the x86-64 fixture");
_Alignas(16) static unsigned char stack_space[4096];
static uint64_t machine_noise;
// This is a guest compiler-runtime call, not a dependency on the host libgcc.
// Use unsigned arithmetic so every input bit pattern has a defined result.
static int fd_guest_popcountdi2(long long input) {
    uint64_t value = (uint64_t)input;
    value -= (value >> 1) & UINT64_C(0x5555555555555555);
    value = (value & UINT64_C(0x3333333333333333))
          + ((value >> 2) & UINT64_C(0x3333333333333333));
    value = (value + (value >> 4)) & UINT64_C(0x0f0f0f0f0f0f0f0f);
    return (int)((value * UINT64_C(0x0101010101010101)) >> 56);
}
uint64_t __entry_register(const char *name) {
    if (strcmp(name, "rsp") == 0)
        return (uint64_t)(uintptr_t)(stack_space + 2048);
    uint64_t value = machine_noise;
    for (; *name; ++name) value = value * 33 + (unsigned char)*name;
    return value;
}
uint64_t __undef(uint64_t address) { return machine_noise ^ address; }
void __unreachable(void) { abort(); }
#define MEMORY(bits) \
uint64_t __load##bits(uint64_t address) { \
    uint##bits##_t value; \
    memcpy(&value, (const void *)(uintptr_t)address, sizeof(value)); \
    return value; \
} \
void __store##bits(uint64_t address, uint64_t value) { \
    uint##bits##_t narrowed = (uint##bits##_t)value; \
    memcpy((void *)(uintptr_t)address, &narrowed, sizeof(narrowed)); \
}
MEMORY(8)
MEMORY(16)
MEMORY(32)
MEMORY(64)
#undef MEMORY
extern unsigned reference_udiv10(unsigned);
extern int reference_smod7(int);
extern int reference_classify(int);
extern int reference_nested(int, int, int);
extern int reference_count_bits(uint64_t);
extern int reference_sw_sparse(int, int);
struct node { int key; int flags; struct node *next; char name[16]; double w; };
_Static_assert(sizeof(struct node) == 40 && offsetof(struct node, next) == 8
               && offsetof(struct node, name) == 16 && offsetof(struct node, w) == 32,
               "the host node layout must match the x86-64 fixture");
extern int reference_list_sum(struct node *);
extern uint32_t reference_hash(const unsigned char *, size_t);
extern int64_t reference_divmod(int64_t, int64_t, int64_t *);
extern int reference_parse_int(const char *, int *);
extern double reference_avg(const double *, int);
extern void reference_matmul(float *, const float *, const float *, int);
#include <stdio.h>
int main(void) {
    const uint32_t bounds[] = { @BOUNDARY_INPUTS@ };
    const int selectors[] = {-2, 0, 1, 7, 9, 10, 11, 12, 13, 14, 15, 16, 99, 100, 101, 1000, 100000};
    const int switch_values[] = {1, 7, 99, 1000, 100000, -1, -7, -99, -1000, -100000, 0};
    const unsigned boundaries = sizeof(bounds) / sizeof(bounds[0]);
    const unsigned selector_count = sizeof(selectors) / sizeof(selectors[0]);
    const unsigned value_count = sizeof(switch_values) / sizeof(switch_values[0]);
    uint64_t state = UINT64_C(0x13579bdf2468ace0);
    for (unsigned i = 0; i < @RANDOM_INPUTS@ + boundaries; ++i) {
        state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        machine_noise = state ^ UINT64_C(0xfedcba9876543210);
        uint32_t x = i < boundaries ? bounds[i] : (uint32_t)(state >> 32);
        if (udiv10(x) != reference_udiv10(x)) {
            fprintf(stderr, "udiv10(%u) differs\n", x); return 1;
        }
        if (smod7(x) != reference_smod7((int32_t)x)) {
            fprintf(stderr, "smod7(%d) differs\n", (int32_t)x); return 2;
        }
        if ((uint32_t)classify(x) != (uint32_t)reference_classify((int32_t)x)) {
            fprintf(stderr, "classify(%d) differs\n", (int32_t)x); return 3;
        }
        // Keep the original signed addition/multiplication in its defined range.
        int a = (int)(x % 101) - 50;
        int b = (int)((x >> 7) % 101) - 50;
        int c = (int)((x >> 14) % 101) - 50;
        if ((uint32_t)nested(a, b, c) != (uint32_t)reference_nested(a, b, c)) {
            fprintf(stderr, "nested(%d,%d,%d) differs\n", a, b, c); return 4;
        }
        uint64_t bits = i < boundaries ? bounds[i] : state;
        if (count_bits(bits) != reference_count_bits(bits)) {
            fprintf(stderr, "count_bits(%llu) differs\n", (unsigned long long)bits); return 5;
        }
        int selector = selectors[i % selector_count];
        int value = i < selector_count * value_count
            ? switch_values[i / selector_count] : (int)(x % 200001) - 100000;
        if ((uint32_t)sw_sparse(selector, value) != (uint32_t)reference_sw_sparse(selector, value)) {
            fprintf(stderr, "sw_sparse(%d,%d) differs\n", selector, value); return 6;
        }
        struct node nodes[3] = {{0}};
        for (unsigned j = 0; j < 3; ++j) {
            nodes[j].key = (int)((state >> (j * 13)) % 200001) - 100000;
            nodes[j].flags = (int)(machine_noise >> (j * 7));
            nodes[j].next = j < 2 ? &nodes[j + 1] : NULL;
        }
        struct node *head = i % 4 == 0 ? NULL : &nodes[i % 3];
        struct node original_nodes[3];
        memcpy(original_nodes, nodes, sizeof(nodes));
        int reference_sum = reference_list_sum(head);
        int sum = (int32_t)list_sum(@LIST_ARGUMENT@);
        if (sum != reference_sum || memcmp(nodes, original_nodes, sizeof(nodes)) != 0) {
            fprintf(stderr, "list_sum case %u differs\n", i); return 7;
        }
        unsigned char data[32], original_data[32];
        for (unsigned j = 0; j < sizeof(data); ++j)
            data[j] = (unsigned char)((state >> (j % 8) * 8) + j * 17);
        memcpy(original_data, data, sizeof(data));
        size_t length = i % (sizeof(data) + 1);
        if ((uint32_t)hash(data, length) != reference_hash(original_data, length)
            || memcmp(data, original_data, sizeof(data)) != 0) {
            fprintf(stderr, "hash case %u differs\n", i); return 8;
        }
        // Avoid the source's division-by-zero and INT64_MIN/-1 undefined cases.
        int64_t numerator = (int64_t)(state >> 4) - INT64_C(0x0800000000000000);
        int64_t denominator = (int64_t)(x % 2001) - 1000;
        if (denominator == 0) denominator = 1;
        int64_t remainder[3] = {INT64_C(0x123456789abcdef), 123, -456};
        int64_t reference_remainder[3];
        memcpy(reference_remainder, remainder, sizeof(remainder));
        int64_t quotient = divmod(numerator, denominator, &remainder[1]);
        int64_t reference_quotient = reference_divmod(numerator, denominator, &reference_remainder[1]);
        if (quotient != reference_quotient || memcmp(remainder, reference_remainder, sizeof(remainder)) != 0) {
            fprintf(stderr, "divmod case %u differs\n", i); return 9;
        }
        const char *parse_cases[] = {"", " ", "-", "x", " 0", "42", "-2147483647",
            "2147483647", "2147483648", "123x", "000123", "-0", "  -99", "--1"};
        char random_text[40];
        snprintf(random_text, sizeof(random_text), "  %d%s", (int32_t)(x % 2000000001) - 1000000000,
                 i % 2 ? "suffix" : "");
        const char *selected_text = i < sizeof(parse_cases) / sizeof(parse_cases[0]) ? parse_cases[i] : random_text;
        // The recovered signature may omit const. Give each implementation a
        // writable copy and retain the comparison that detects input mutation.
        char text[40], original_text[40];
        strcpy(text, selected_text);
        strcpy(original_text, selected_text);
        int parsed[3] = {1234567, (int32_t)x, -7654321}, reference_parsed[3];
        memcpy(reference_parsed, parsed, sizeof(parsed));
        int reference_status = reference_parse_int(original_text, &reference_parsed[1]);
        int status = (int32_t)parse_int(@PARSE_ARGUMENT@, &parsed[1]);
        if (status != reference_status || memcmp(parsed, reference_parsed, sizeof(parsed)) != 0
            || strcmp(text, original_text) != 0) {
            fprintf(stderr, "parse_int(%s) differs\n", text); return 10;
        }
        double values[8], original_values[8];
        for (unsigned j = 0; j < 8; ++j)
            values[j] = ((int)((state >> (j * 7)) % 2001) - 1000) / 8.0;
        memcpy(original_values, values, sizeof(values));
        // Zero length returns +0.0; negative lengths return -0.0.
        int count = (int)(i % 11) - 2;
        double mean = avg(@AVG_ARGUMENT@, count);
        double reference_mean = reference_avg(original_values, count);
        if (fd_bits64(mean) != fd_bits64(reference_mean)
            || memcmp(values, original_values, sizeof(values)) != 0) {
            fprintf(stderr, "avg case %u (n=%d) differs: %016llx != %016llx\n", i, count,
                    (unsigned long long)fd_bits64(mean), (unsigned long long)fd_bits64(reference_mean)); return 11;
        }
        float matrix_left[64], matrix_right[64];
        float matrix_reference_left[64], matrix_reference_right[64];
        float matrix_emitted_left[64], matrix_emitted_right[64];
        float matrix_expected[68], matrix_actual[68];
        uint64_t matrix_state = machine_noise;
        for (unsigned j = 0; j < 64; ++j) {
            matrix_state = matrix_state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            matrix_left[j] = (float)((int)(matrix_state & 65535) - 32768) / 256.0f;
            matrix_right[j] = (float)((int)((matrix_state >> 32) & 65535) - 32768) / 256.0f;
        }
        memcpy(matrix_reference_left, matrix_left, sizeof(matrix_left));
        memcpy(matrix_reference_right, matrix_right, sizeof(matrix_right));
        memcpy(matrix_emitted_left, matrix_left, sizeof(matrix_left));
        memcpy(matrix_emitted_right, matrix_right, sizeof(matrix_right));
        for (unsigned j = 0; j < 68; ++j)
            matrix_expected[j] = matrix_actual[j] = 1234567.0f + (float)j;
        // Negative/zero sizes leave the destination intact; sizes 1..8 exercise
        // nested loops, scalar FP accumulation, and writes through all indices.
        int dimension = (int)(i % 11) - 2;
        memset(stack_space, (int)(machine_noise & 255), sizeof(stack_space));
        reference_matmul(matrix_expected + 2, matrix_reference_left, matrix_reference_right, dimension);
        matmul(@MATMUL_DESTINATION@, @MATMUL_LEFT@, @MATMUL_RIGHT@, dimension);
        if (memcmp(matrix_expected, matrix_actual, sizeof(matrix_expected)) != 0
            || memcmp(matrix_reference_left, matrix_left, sizeof(matrix_left)) != 0
            || memcmp(matrix_reference_right, matrix_right, sizeof(matrix_right)) != 0
            || memcmp(matrix_emitted_left, matrix_left, sizeof(matrix_left)) != 0
            || memcmp(matrix_emitted_right, matrix_right, sizeof(matrix_right)) != 0) {
            fprintf(stderr, "matmul case %u (n=%d) differs\n", i, dimension); return 12;
        }
    }
    printf("PASS %u independent source/emitted-C comparisons\n", @FUNCTION_COUNT@ * (@RANDOM_INPUTS@ + boundaries));
    return 0;
}
'''


def checked(command, *, cwd=ROOT, timeout=180):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    output = result.stdout + result.stderr
    assert result.returncode == 0, f'{command}\nexit {result.returncode}\n{output}'
    assert not MEMORY_DIAGNOSTIC.search(output), output
    return result.stdout


def tool_command(variable, default):
    value = os.environ.get(variable)
    command = shlex.split(value) if value is not None else list(default)
    assert command, f'{variable} must name a compiler or binutils command'
    return command


def elf_machine(binary, architecture):
    with binary.open('rb') as image:
        header = image.read(20)
    assert len(header) == 20 and header[:6] == b'\x7fELF\x02\x01', (
        f'{binary}: expected little-endian ELF64 for {architecture}')
    machine = struct.unpack_from('<H', header, 18)[0]
    assert machine == ELF_MACHINES[architecture], (
        f'{binary}: expected {architecture} ELF machine {ELF_MACHINES[architecture]}, '
        f'found {machine}; check the guest and host compiler settings')
    return machine


def symbols(binary, nm):
    result = {}
    for line in checked([*nm, '--defined-only', '-n', binary]).splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) == 3 and fields[1] in ('T', 't'):
            result[fields[2]] = int(fields[0], 16)
    return result


def readonly_definitions(binary, code):
    """Back emitted data labels with the original ELF's immutable file bytes.

    The decompiler represents a data label as an extern byte at an address. A
    separate compilation unit allocates the complete backing array, so its
    integer-addressed loads read real input data without changing emitted code.
    Never synthesize table contents from the expected source behavior.
    """
    image = binary.read_bytes()
    assert image[:6] == b'\x7fELF\x02\x01', 'expected little-endian ELF64 fixture'
    phoff = struct.unpack_from('<Q', image, 32)[0]
    phentsize, phnum = struct.unpack_from('<HH', image, 54)
    mappings = []
    for index in range(phnum):
        kind, flags, offset, address, _, filesz, _, _ = struct.unpack_from(
            '<IIQQQQQQ', image, phoff + index * phentsize)
        if kind == 1 and not flags & 2:
            mappings.append((address, offset, filesz))
    declarations = ['#include <stdint.h>']
    for symbol in sorted(set(re.findall(r'extern uint8_t (data_([0-9a-fA-F]+));', code))):
        name, address_text = symbol
        address = int(address_text, 16)
        for start, offset, size in mappings:
            if start <= address < start + size:
                position = offset + address - start
                data = image[position:offset + size]
                assert len(data) == start + size - address, name
                values = ','.join(str(value) for value in data)
                declarations.append(f'uint8_t {name}[] = {{{values}}};')
                break
        else:
            raise AssertionError(f'{name} has no immutable image bytes')
    return '\n'.join(declarations) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'bin' / 'decomp')
    parser.add_argument('--upstream', type=Path, help='pinned fast-decomp checkout')
    parser.add_argument('--reference', type=Path, help='original Rust fast-decomp executable')
    args = parser.parse_args()
    executable = args.binary.resolve()
    host_architecture = platform.machine().lower()
    host_architecture = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(
        host_architecture, host_architecture)
    assert host_architecture in ELF_MACHINES and sys.byteorder == 'little', (
        'the native C oracle requires a little-endian x86_64 or aarch64 host')
    host_cc = tool_command('CC', ['cc'])
    cross_host = host_architecture != GUEST_ARCHITECTURE
    guest_cc = tool_command('DECOMP_UPSTREAM_GUEST_CC',
                            ['x86_64-linux-gnu-gcc'] if cross_host else host_cc)
    guest_cxx = tool_command('DECOMP_UPSTREAM_GUEST_CXX',
                             ['x86_64-linux-gnu-g++'] if cross_host else
                             tool_command('CXX', ['c++']))
    guest_nm = tool_command('DECOMP_UPSTREAM_GUEST_NM',
                            ['x86_64-linux-gnu-nm'] if cross_host else ['nm'])
    guest_strip = tool_command('DECOMP_UPSTREAM_GUEST_STRIP',
                               ['x86_64-linux-gnu-strip'] if cross_host else ['strip'])
    # Preserve the x86 fixture's separate arithmetic operations even on hosts
    # that can contract multiply/add. Explicit fma/fmaf helpers stay fused.
    host_cflags = ['-std=c11', '-ffp-contract=off', '-Werror']
    source = args.upstream / 'scripts' / 'corpus' if args.upstream else ROOT / 'tests' / 'upstream'
    BUILD.mkdir(parents=True, exist_ok=True)
    for name, expected in SOURCE_HASHES.items():
        contents = (source / name).read_bytes()
        assert hashlib.sha256(contents).hexdigest() == expected, f'{source / name}: wrong upstream revision'
        (BUILD / name).write_bytes(contents)
    for level in ['O0', 'O2']:
        checked([*guest_cc, '-' + level, 'm.c', '-o', 'm-gcc-' + level], cwd=BUILD)
        elf_machine(BUILD / ('m-gcc-' + level), GUEST_ARCHITECTURE)
    shutil.copyfile(BUILD / 'm-gcc-O2', BUILD / 'm-gcc-O2-stripped')
    checked([*guest_strip, BUILD / 'm-gcc-O2-stripped'])
    elf_machine(BUILD / 'm-gcc-O2-stripped', GUEST_ARCHITECTURE)
    checked([*guest_cxx, '-O2', 'cpp.cpp', '-o', 'cpp-gcc-O2'], cwd=BUILD)
    elf_machine(BUILD / 'cpp-gcc-O2', GUEST_ARCHITECTURE)
    original_symbols = {name: symbols(BUILD / name, guest_nm)
                        for name in BINARY_HASHES if not name.endswith('stripped')}
    original_symbols['m-gcc-O2-stripped'] = original_symbols['m-gcc-O2']
    report = {'upstream_revision': 'b64727aded1f6bcd60d866de425a349978522f7b',
              'source_hashes': SOURCE_HASHES,
              'guest_architecture': GUEST_ARCHITECTURE, 'host_architecture': host_architecture,
              'toolchains': {'guest_cc': guest_cc, 'guest_cxx': guest_cxx,
                             'guest_nm': guest_nm, 'guest_strip': guest_strip,
                             'host_cc': host_cc, 'host_cflags': host_cflags},
              'binaries': {}, 'checks': [], 'failures': []}

    def attempt(label, action):
        try:
            details = action()
        except (AssertionError, subprocess.SubprocessError, OSError) as error:
            report['failures'].append({'check': label, 'error': str(error)})
            print(f'FAIL {label}\n{error}', file=sys.stderr, flush=True)
        else:
            report['checks'].append({'check': label, 'details': details})
            print(f'PASS {label}', flush=True)

    def corpus_check(name):
        path = BUILD / name
        output = checked([executable, 'selfcheck', path, '--no-project', '--jobs', 2, '--seeds', 2])
        assert 'verification failures: 0' in output, output
        assert 'unknown effects: 0' in output, output
        return output

    def discovery_check(name):
        found = json.loads(checked([executable, 'functions', BUILD / name, '--no-project', '--json']))
        addresses = {int(row['address'], 16) for row in found}
        known = original_symbols[name]
        if name.startswith('cpp'):
            expected = {symbol: address for symbol, address in known.items()
                        if any(part in symbol for part in ('total_area', 'count_words', 'parse_positive', 'safe_parse'))}
            assert len(expected) >= 4, expected
        else:
            assert SOURCE_FUNCTIONS <= known.keys(), known.keys()
            expected = {symbol: known[symbol] for symbol in SOURCE_FUNCTIONS}
        missing = {symbol: hex(address) for symbol, address in expected.items() if address not in addresses}
        assert not missing, f'{name}: source functions not discovered: {missing}'
        return {'discovered': len(found), 'source_symbols_checked': len(expected)}

    for name, expected_hash in BINARY_HASHES.items():
        digest = hashlib.sha256((BUILD / name).read_bytes()).hexdigest()
        report['binaries'][name] = {'sha256': digest, 'matches_upstream_binary': digest == expected_hash,
                                    'architecture': GUEST_ARCHITECTURE,
                                    'elf_machine': elf_machine(BUILD / name, GUEST_ARCHITECTURE)}
        attempt(name + ' selfcheck', lambda name=name: corpus_check(name))
        attempt(name + ' source discovery', lambda name=name: discovery_check(name))
        if args.reference:
            attempt(name + ' Rust reference selfcheck', lambda name=name: checked([
                args.reference.resolve(), 'selfcheck', BUILD / name, '--no-project', '--jobs', 2, '--seeds', 2]))

    # Compile original source independently. Definitions are renamed by the C
    # compiler, leaving its arithmetic/control flow intact as the oracle.
    reference = BUILD / 'reference.o'
    checked([*host_cc, *host_cflags, '-O2', '-Dmain=reference_main',
             *['-D' + name + '=reference_' + name for name in ORACLE_FUNCTIONS],
             '-c', BUILD / 'm.c', '-o', reference])
    report['host_reference_elf_machine'] = elf_machine(reference, host_architecture)

    def arithmetic_check(level):
        code = (ROOT / 'ir' / 'prelude.h').read_text() + '\nstatic int fd_guest_popcountdi2(long long);\n'
        emitted_functions = {}
        for name in ORACLE_FUNCTIONS:
            text = checked([executable, 'decompile', BUILD / ('m-gcc-' + level),
                            '--no-project', '--function', name])
            assert '__unknown(' not in text and '__indirect_jump(' not in text, text
            if name == 'sw_sparse':
                assert '__entry_register("rsi")' not in text, 'switch input must remain an explicit parameter\n' + text
            if name == 'avg':
                assert re.search(r'^double avg\(', text, re.M), 'floating result must remain in the return value\n' + text
            emitted_functions[name] = text
            # Adapt only the guest runtime identifier. The independently built
            # original source retains its real host runtime/instruction path.
            code += re.sub(r'\b__popcountdi2\b', 'fd_guest_popcountdi2', text)

        def pointer_argument(name, expression, argument_index=0):
            # A recovered address can be printed as either a pointer or raw
            # integer bits. Adapt only the harness call to that public signature.
            signature = re.search(r'^\w+ ' + name + r'\(([^)]*)\)', emitted_functions[name], re.M)
            assert signature, emitted_functions[name]
            parameters = signature[1].split(',')
            assert argument_index < len(parameters), emitted_functions[name]
            return f'(uint64_t)(uintptr_t)({expression})' if '*' not in parameters[argument_index] else expression

        code += (ORACLE.replace('@BOUNDARY_INPUTS@', ', '.join('UINT32_C(0x%x)' % x for x in BOUNDARY_INPUTS))
                 .replace('@RANDOM_INPUTS@', str(RANDOM_INPUTS))
                 .replace('@FUNCTION_COUNT@', str(len(ORACLE_FUNCTIONS)))
                 .replace('@LIST_ARGUMENT@', pointer_argument('list_sum', 'head'))
                 .replace('@PARSE_ARGUMENT@', pointer_argument('parse_int', 'text'))
                 .replace('@AVG_ARGUMENT@', pointer_argument('avg', 'values'))
                 .replace('@MATMUL_DESTINATION@', pointer_argument('matmul', 'matrix_actual + 2', 0))
                 .replace('@MATMUL_LEFT@', pointer_argument('matmul', 'matrix_emitted_left', 1))
                 .replace('@MATMUL_RIGHT@', pointer_argument('matmul', 'matrix_emitted_right', 2)))
        emitted = BUILD / ('emitted-' + level + '.c')
        emitted.write_text(code)
        data_source = BUILD / ('image-data-' + level + '.c')
        data_object = data_source.with_suffix('.o')
        data_source.write_text(readonly_definitions(BUILD / ('m-gcc-' + level), code))
        checked([*host_cc, *host_cflags, '-O2', '-c', data_source, '-o', data_object])
        for emitted_level in ['O0', 'O2']:
            binary = BUILD / ('oracle-' + level + '-' + emitted_level)
            checked([*host_cc, *host_cflags, '-' + emitted_level, emitted,
                     reference, data_object, '-lm', '-o', binary])
            elf_machine(binary, host_architecture)
            output = checked([binary])
            assert f'PASS {COMPARISONS_PER_RUN}' in output, output
        return {'source_optimization': level, 'emitted_optimizations': ['O0', 'O2'],
                'functions': ORACLE_FUNCTIONS, 'independent_comparisons': 2 * COMPARISONS_PER_RUN}

    for level in ['O0', 'O2']:
        attempt('native source versus emitted C ' + level, lambda level=level: arithmetic_check(level))
    (BUILD / 'parity-results.json').write_text(json.dumps(report, indent=2) + '\n')
    if report['failures']:
        return 1
    print(f'PASS {len(BINARY_HASHES)} original corpus variants and {4 * COMPARISONS_PER_RUN} independent source/emitted-C comparisons', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
