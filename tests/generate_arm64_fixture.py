#!/usr/bin/env python3
"""Regenerate the checked-in ARM64 ELF with LLVM's independent AArch64 backend.

The normal test suite uses the checked-in fixture and needs no LLVM installation.
Set LLVM_LIBRARY to a libLLVM shared library to regenerate it. The small linker
below accepts only the relocation kinds emitted by this fixture, and fails on
any unresolved symbol or additional relocation kind.
"""
import ctypes as C
import ctypes.util
import os
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build' / 'arm64-generator'
BUILD.mkdir(parents=True, exist_ok=True)


def compile_object():
    library = os.environ.get('LLVM_LIBRARY') or ctypes.util.find_library('LLVM-19')
    if not library:
        raise SystemExit('Set LLVM_LIBRARY to a libLLVM with the AArch64 target enabled')
    llvm = C.CDLL(library)

    def bind(name, result, args):
        fn = getattr(llvm, name)
        fn.restype, fn.argtypes = result, args
        return fn

    ptr, string, integer, size = C.c_void_p, C.c_char_p, C.c_int, C.c_size_t
    for suffix in ['TargetInfo', 'Target', 'TargetMC', 'AsmParser', 'AsmPrinter']:
        bind('LLVMInitializeAArch64' + suffix, None, [])()
    context = bind('LLVMContextCreate', ptr, [])()
    source = (ROOT / 'tests/fixtures/arm64_fixture.ll').read_bytes()
    buffer = bind('LLVMCreateMemoryBufferWithMemoryRangeCopy', ptr,
                  [string, size, string])(source, len(source), b'arm64_fixture')
    module, error, target = ptr(), string(), ptr()
    if bind('LLVMParseIRInContext', integer,
            [ptr, ptr, C.POINTER(ptr), C.POINTER(string)])(
                context, buffer, C.byref(module), C.byref(error)):
        raise RuntimeError(error.value)
    triple = b'aarch64-unknown-linux-gnu'
    if bind('LLVMGetTargetFromTriple', integer,
            [string, C.POINTER(ptr), C.POINTER(string)])(
                triple, C.byref(target), C.byref(error)):
        raise RuntimeError(error.value)
    machine = bind('LLVMCreateTargetMachine', ptr,
                   [ptr, string, string, string, integer, integer, integer])(
                       target, triple, b'generic', b'', 2, 2, 0)
    bind('LLVMSetTarget', None, [ptr, string])(module, triple)
    obj = BUILD / 'fixture.o'
    for kind, path in [(0, BUILD / 'fixture.s'), (1, obj)]:
        if bind('LLVMTargetMachineEmitToFile', integer,
                [ptr, ptr, string, integer, C.POINTER(string)])(
                    machine, module, os.fsencode(path), kind, C.byref(error)):
            raise RuntimeError(error.value)
    bind('LLVMDisposeModule', None, [ptr])(module)
    bind('LLVMDisposeTargetMachine', None, [ptr])(machine)
    bind('LLVMContextDispose', None, [ptr])(context)
    return obj.read_bytes()


def align(value, boundary):
    return (value + boundary - 1) & -boundary


def link_object(obj):
    assert obj[:7] == b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH', obj, 16) == (1, 183)
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    shnum, shstr = struct.unpack_from('<HH', obj, 60)
    sections = [list(struct.unpack_from('<IIQQQQIIQQ', obj, shoff + 64 * n))
                for n in range(shnum)]
    contents = [bytearray(obj[s[4]:s[4] + s[5]]) for s in sections]
    names = contents[shstr]
    got_name = len(names)
    names += b'.got\0'
    sections.append([got_name, 1, 3, 0, 0, 0, 0, 0, 8, 0])
    contents.append(bytearray())
    got_index = len(sections) - 1
    sym_index = next(n for n, s in enumerate(sections) if s[1] == 2)
    symbols = [list(struct.unpack_from('<IBBHQQ', contents[sym_index], n))
               for n in range(0, len(contents[sym_index]), 24)]
    got_symbols = sorted({info >> 32 for s, data in zip(sections, contents)
                          if s[1] == 4 for _, info, _ in struct.iter_unpack('<QQq', data)
                          if info & 0xffffffff in [311, 312]})
    contents[got_index] = bytearray(8 * len(got_symbols))
    cursor = 0x1000
    segments = []
    for n, section in enumerate(sections):
        if not section[2] & 2:
            continue
        cursor = align(cursor, 0x1000)
        section[3], section[4], section[5] = 0x400000 + cursor, cursor, len(contents[n])
        flags = 4 | (2 if section[2] & 1 else 0) | (1 if section[2] & 4 else 0)
        segments.append((1, flags, cursor, section[3], section[3],
                         section[5], section[5], 0x1000))
        cursor += section[5]
    for sym in symbols:
        if 0 < sym[3] < shnum and sections[sym[3]][2] & 2:
            sym[4] += sections[sym[3]][3]
    got = {}
    for n, symbol in enumerate(got_symbols):
        got[symbol] = sections[got_index][3] + 8 * n
        struct.pack_into('<Q', contents[got_index], 8 * n, symbols[symbol][4])
    for section, data in zip(sections, contents):
        if section[1] != 4:
            continue
        destination = contents[section[7]]
        for offset, info, addend in struct.iter_unpack('<QQq', data):
            symbol, kind = info >> 32, info & 0xffffffff
            assert symbols[symbol][3] != 0, f'unresolved symbol {symbol}'
            value = symbols[symbol][4] + addend
            place = sections[section[7]][3] + offset
            word = struct.unpack_from('<I', destination, offset)[0]
            if kind == 261:  # PREL32
                word = (value - place) & 0xffffffff
            elif kind == 283:  # CALL26
                delta = value - place
                assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
                word = (word & 0xfc000000) | ((delta >> 2) & 0x03ffffff)
            elif kind == 311:  # ADR_GOT_PAGE
                delta = ((got[symbol] & -4096) - (place & -4096)) >> 12
                assert -(1 << 20) <= delta < (1 << 20)
                word = (word & ~0x60ffffe0) | ((delta & 3) << 29) | (((delta >> 2) & 0x7ffff) << 5)
            elif kind == 312:  # LD64_GOT_LO12_NC
                word = (word & ~0x003ffc00) | (((got[symbol] & 4095) >> 3) << 10)
            else:
                raise ValueError(f'unsupported fixture relocation {kind}')
            struct.pack_into('<I', destination, offset, word)
        # Relocations have been applied; ET_EXEC contains no relocation sections.
        section[1], section[5] = 0, 0
        data.clear()
    contents[sym_index] = bytearray().join(struct.pack('<IBBHQQ', *s) for s in symbols)
    for n, section in enumerate(sections[1:], 1):
        if section[2] & 2:
            continue
        cursor = align(cursor, max(1, section[8]))
        section[4], section[5] = cursor, len(contents[n])
        cursor += section[5]
    shoff = align(cursor, 8)
    result = bytearray(shoff + 64 * len(sections))
    text_index = next(n for n, s in enumerate(sections) if s[2] & 4)
    struct.pack_into('<16sHHIQQQIHHHHHH', result, 0,
                     b'\x7fELF\x02\x01\x01' + bytes(9), 2, 183, 1,
                     sections[text_index][3], 64, shoff, 0, 64, 56, len(segments),
                     64, len(sections), shstr)
    for n, segment in enumerate(segments):
        struct.pack_into('<IIQQQQQQ', result, 64 + n * 56, *segment)
    for n, (section, data) in enumerate(zip(sections, contents)):
        if n:
            result[section[4]:section[4] + len(data)] = data
        struct.pack_into('<IIQQQQIIQQ', result, shoff + n * 64, *section)
    return result


if __name__ == '__main__':
    output = ROOT / 'tests/fixtures/arm64_fixture.elf'
    output.write_bytes(link_object(compile_object()))
    print(output.relative_to(ROOT))
