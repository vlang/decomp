"""Build quality inputs and obtain independent symbol-table reference facts.

No decompiler is used here. Stripped inputs retain facts from their unstripped
twins. Missing compilers are skips; compiler crashes and malformed inputs are
failures. Symbol tables are partial references, not proof that every executable
byte has been classified. External manifests may provide a stronger reference.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import struct
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCHEMA_VERSION = 1
ARCHITECTURES = {"x86_64", "aarch64"}
FORMATS = {"elf", "pe", "macho"}

CORE = {
    "bench_mix": (["unsigned", "bitwise"], "uint64_t", ["uint64_t"]),
    "bench_divide": (["signed", "division"], "int64_t", ["int64_t"]),
    "bench_compare": (["signed", "comparison"], "int", ["int", "int"]),
    "bench_fill": (["loop", "memory-write", "array"], "uint32_t", ["uint8_t *", "uint32_t", "uint32_t"]),
    "bench_callback": (["indirect-call", "call-effects"], "uint32_t", ["uint32_t (*)(uint32_t)", "uint32_t"]),
    "bench_dot": (["loop", "floating-point", "array"], "double", ["const double *", "const double *", "unsigned"]),
    "bench_increment": (["address-taken"], "uint32_t", ["uint32_t"]),
    "bench_tail": (["tail-call"], "uint64_t", ["uint64_t"]),
    "bench_list": (["loop", "structure", "pointer"], "uint32_t", ["const struct bench_node *"]),
    "bench_count": (["loop", "vectorization", "array"], "uint32_t", ["const uint8_t *", "unsigned", "uint8_t"]),
    "bench_switch": (["switch", "tail-call"], "uint64_t", ["unsigned", "uint64_t", "uint64_t"]),
    "bench_sparse_switch": (["switch", "signed"], "uint32_t", ["int", "uint32_t"]),
    "bench_nested": (["nested-loop", "break", "continue"], "uint32_t", ["const uint32_t *", "uint32_t", "uint32_t"]),
    "bench_switch_continue": (["switch", "continue"], "uint32_t", ["const uint32_t *", "uint32_t"]),
    "bench_irreducible": (["irreducible-flow"], "uint32_t", ["uint32_t", "uint32_t"]),
    "bench_stack": (["stack-variable", "array", "volatile"], "uint64_t", ["uint64_t"]),
    "bench_aggregate": (["aggregate-return", "structure"], "struct bench_pair", ["uint64_t", "uint64_t"]),
    "bench_aggregate_use": (["aggregate-argument", "structure"], "uint64_t", ["struct bench_pair"]),
    "bench_parse": (["loop", "memory-write", "early-return"], "uint32_t", ["const uint8_t *", "uint32_t", "uint32_t *"]),
    "bench_copy_overlap": (["memory-write", "aliasing"], "void", ["uint8_t *", "const uint8_t *", "uint32_t"]),
    "bench_recursive": (["recursion", "direct-call"], "uint32_t", ["uint32_t"]),
}
ORACLES = {"bench_mix", "bench_divide", "bench_compare", "bench_fill", "bench_callback", "bench_dot"}
CPP_TAGS = {
    "bench_cpp_virtual": ["virtual-call", "structure"],
    "bench_cpp_objects": ["constructor", "virtual-call", "stack-variable"],
    "bench_cpp_template": ["template", "array"],
    "bench_cpp_template32": ["template", "array"],
    "bench_cpp_fields": ["structure", "array", "memory-write"],
    "bench_cpp_overloads": ["overload", "direct-call"],
    "bench_cpp_lambda": ["lambda", "loop"],
}
UPSTREAM_C = {
    "list_sum", "list_find", "kind_name", "classify", "sw_sparse", "fill_buf", "avg", "hash",
    "divmod", "udiv10", "smod7", "node_new", "count_bits", "matmul", "nested", "apply", "parse_int", "main",
}


class CorpusError(ValueError):
    """A corpus or reference cannot be used without inventing evidence."""


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def host_architecture():
    value = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(value, value)


def _address(value):
    if isinstance(value, bool):
        raise CorpusError("an address cannot be boolean")
    if isinstance(value, str):
        try:
            value = int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError as error:
            raise CorpusError(f"invalid integer address: {value!r}") from error
    if not isinstance(value, int) or not 0 <= value < 1 << 64:
        raise CorpusError(f"invalid 64-bit address: {value!r}")
    return value


def _slice(data, offset, size):
    if offset < 0 or size < 0 or offset + size > len(data):
        raise CorpusError("truncated binary metadata")
    return data[offset:offset + size]


def _unpack(fmt, data, offset):
    return struct.unpack(fmt, _slice(data, offset, struct.calcsize(fmt)))


def _string(data, offset):
    if not 0 <= offset < len(data):
        raise CorpusError("string offset outside metadata table")
    end = data.find(b"\0", offset)
    if end < 0:
        raise CorpusError("unterminated metadata string")
    return data[offset:end].decode("utf-8", errors="replace")


def _function(name, entry, size=None):
    return {"name": name, "entry": entry, "size": size or None,
            "ranges": [[entry, entry + size]] if size else []}


def binary_identity(binary):
    """Validate target identity without requiring the target's stripped symbols."""
    data = Path(binary).read_bytes()
    if data[:6] == b"\x7fELF\x02\x01":
        machine = _unpack("<H", data, 18)[0]
        architecture = {62: "x86_64", 183: "aarch64"}.get(machine)
        fmt = "elf"
    elif data[:2] == b"MZ":
        offset = _unpack("<I", data, 0x3c)[0]
        if _slice(data, offset, 4) != b"PE\0\0" or _unpack("<H", data, offset + 24)[0] != 0x20b:
            raise CorpusError("expected a PE32+ executable")
        machine = _unpack("<H", data, offset + 4)[0]
        architecture = {0x8664: "x86_64", 0xaa64: "aarch64"}.get(machine)
        fmt = "pe"
    elif data[:4] == b"\xcf\xfa\xed\xfe":
        machine = _unpack("<I", data, 4)[0]
        architecture = {0x1000007: "x86_64", 0x100000c: "aarch64"}.get(machine)
        fmt = "macho"
    else:
        raise CorpusError("unsupported 64-bit little-endian binary format")
    if architecture is None:
        raise CorpusError("binary architecture is not x86-64 or ARM64")
    return architecture, fmt


def _elf_symbols(data):
    header = _unpack("<16sHHIQQQIHHHHHH", data, 0)
    ident, kind, machine, _, _, _, shoff, _, _, _, _, shsize, shnum, _ = header
    if ident[:6] != b"\x7fELF\x02\x01" or kind not in (2, 3) or shsize != 64 or not shnum:
        raise CorpusError("expected ELF64 little-endian executable with section headers")
    arch = {62: "x86_64", 183: "aarch64"}.get(machine)
    if not arch:
        raise CorpusError(f"unsupported ELF machine {machine}")
    sections = [_unpack("<IIQQQQIIQQ", data, shoff + i * shsize) for i in range(shnum)]
    found = {}
    for section in sections:
        _, typ, _, _, offset, length, link, _, _, entsize = section
        if typ != 2:  # Only .symtab; .dynsym is not a complete unstripped twin.
            continue
        if entsize != 24 or length % entsize or link >= len(sections):
            raise CorpusError("invalid ELF symbol table")
        strings = _slice(data, sections[link][4], sections[link][5])
        for pos in range(offset, offset + length, entsize):
            name, info, _, index, value, size = _unpack("<IBBHQQ", data, pos)
            if info & 15 != 2 or not 0 < index < len(sections) or not sections[index][2] & 4:
                continue
            symbol = _string(strings, name)
            if symbol:
                found[(value, symbol)] = _function(symbol, value, size)
    if not found:
        raise CorpusError("ELF reference has no defined executable function symbols")
    return arch, list(found.values()), "elf-symtab-STT_FUNC"


def _pe_symbols(data):
    peoff = _unpack("<I", data, 0x3c)[0]
    if _slice(data, peoff, 4) != b"PE\0\0":
        raise CorpusError("invalid PE signature")
    coff = peoff + 4
    machine, nsections, _, symoff, nsyms, optional_size, _ = _unpack("<HHIIIHH", data, coff)
    arch = {0x8664: "x86_64", 0xaa64: "aarch64"}.get(machine)
    optional = coff + 20
    if not arch or _unpack("<H", data, optional)[0] != 0x20b:
        raise CorpusError("expected x86-64 or ARM64 PE32+")
    base = _unpack("<Q", data, optional + 24)[0]
    sections = []
    for i in range(nsections):
        values = _unpack("<8sIIIIIIHHI", data, optional + optional_size + i * 40)
        sections.append({"rva": values[2], "raw_size": values[3], "offset": values[4],
                         "virtual_size": values[1], "executable": bool(values[9] & 0x20000000)})

    def rva_offset(rva, size=1):
        for section in sections:
            relative = rva - section["rva"]
            if 0 <= relative and relative + size <= section["raw_size"]:
                return section["offset"] + relative
        raise CorpusError("PE RVA has no file-backed bytes")

    found = {}
    if symoff and nsyms:
        stroff = symoff + nsyms * 18
        strsize = _unpack("<I", data, stroff)[0]
        strings = _slice(data, stroff, strsize)
        index = 0
        while index < nsyms:
            name_bytes, value, section_id, typ, storage, aux = _unpack("<8sIhHBB", data, symoff + index * 18)
            name = (_string(strings, struct.unpack("<II", name_bytes)[1])
                    if name_bytes[:4] == b"\0" * 4 else name_bytes.rstrip(b"\0").decode("utf-8", "replace"))
            if 0 < section_id <= len(sections) and sections[section_id - 1]["executable"] and typ & 0x20:
                size = None
                if aux and storage == 2:
                    size = _unpack("<I", data, symoff + (index + 1) * 18 + 4)[0] or None
                address = base + sections[section_id - 1]["rva"] + value
                found[(address, name)] = _function(name, address, size)
            if index + aux >= nsyms:
                raise CorpusError("PE symbol auxiliary records exceed the symbol table")
            index += 1 + aux
    provenance = "pe-coff-function-symbols"
    if not found and optional_size >= 120:
        # MinGW LLD may omit COFF function types. Its export directory still
        # provides independent named starts; it does not provide body extents.
        export_rva, export_size = _unpack("<II", data, optional + 112)
        if export_rva:
            export = _unpack("<IIHHIIIIIII", data, rva_offset(export_rva, 40))
            nfunc, nnames, funcs_rva, names_rva, ords_rva = export[6:11]
            for index in range(nnames):
                name_rva = _unpack("<I", data, rva_offset(names_rva + index * 4, 4))[0]
                ordinal = _unpack("<H", data, rva_offset(ords_rva + index * 2, 2))[0]
                if ordinal >= nfunc:
                    raise CorpusError("PE export ordinal outside address table")
                address_rva = _unpack("<I", data, rva_offset(funcs_rva + ordinal * 4, 4))[0]
                if export_rva <= address_rva < export_rva + export_size:
                    continue  # Forwarded export, not executable code.
                if any(s["executable"] and s["rva"] <= address_rva < s["rva"] + max(s["raw_size"], s["virtual_size"])
                       for s in sections):
                    name = _string(data, rva_offset(name_rva))
                    address = base + address_rva
                    found[(address, name)] = _function(name, address)
            provenance = "pe-export-function-starts"
    if not found:
        raise CorpusError("PE reference has no executable function symbols or exports")
    return arch, list(found.values()), provenance


def _macho_symbols(data):
    magic, cpu, _, _, ncmds, _, _, _ = _unpack("<IIIIIIII", data, 0)
    arch = {0x1000007: "x86_64", 0x100000c: "aarch64"}.get(cpu)
    if magic != 0xfeedfacf or not arch:
        raise CorpusError("expected x86-64 or ARM64 little-endian Mach-O64")
    symbols = None
    starts_blob = None
    text_base = None
    instruction_sections = set()
    section_index = 1
    cursor = 32
    for _ in range(ncmds):
        command, length = _unpack("<II", data, cursor)
        if length < 8:
            raise CorpusError("invalid Mach-O load command size")
        _slice(data, cursor, length)
        if command == 0x19:
            segment = _unpack("<II16sQQQQiiII", data, cursor)
            if segment[2].rstrip(b"\0") == b"__TEXT":
                text_base = segment[3]
            for i in range(segment[9]):
                section = _unpack("<16s16sQQIIIIIIII", data, cursor + 72 + i * 80)
                if section[8] & (0x80000000 | 0x400):
                    instruction_sections.add(section_index)
                section_index += 1
        elif command == 2:
            symbols = _unpack("<IIIIII", data, cursor)[2:]
        elif command == 0x26:
            _, _, offset, size = _unpack("<IIII", data, cursor)
            starts_blob = _slice(data, offset, size)
        cursor += length
    starts = set()
    if starts_blob is not None and text_base is not None:
        value, shift, address = 0, 0, text_base
        for byte in starts_blob:
            value |= (byte & 0x7f) << shift
            if byte & 0x80:
                shift += 7
                if shift >= 64:
                    raise CorpusError("Mach-O function-start delta overflows")
                continue
            if value == 0:
                break
            address += value
            starts.add(address)
            value, shift = 0, 0
    if symbols is None:
        raise CorpusError("Mach-O reference has no symbol table")
    symoff, nsyms, stroff, strsize = symbols
    strings = _slice(data, stroff, strsize)
    found = {}
    for index in range(nsyms):
        name, typ, section, _, value = _unpack("<IBBHQ", data, symoff + index * 16)
        if typ & 0xe0 or typ & 0x0e != 0x0e or section not in instruction_sections:
            continue
        if starts and value not in starts:
            continue
        symbol = _string(strings, name)
        if symbol.startswith("_"):
            symbol = symbol[1:]
        if symbol:
            found[(value, symbol)] = _function(symbol, value)
    named_starts = {entry for entry, _ in found}
    for address in starts - named_starts:
        found[(address, f"sub_{address:x}")] = _function(f"sub_{address:x}", address)
    if not found:
        raise CorpusError("Mach-O reference has no executable function symbols")
    return arch, list(found.values()), "macho-function-starts-and-symbols" if starts else "macho-code-symbols"


def read_reference(binary):
    """Read independent function starts and only genuinely recorded body sizes."""
    data = Path(binary).read_bytes()
    if data[:4] == b"\x7fELF":
        fmt, (arch, functions, source) = "elf", _elf_symbols(data)
    elif data[:2] == b"MZ":
        fmt, (arch, functions, source) = "pe", _pe_symbols(data)
    elif data[:4] == b"\xcf\xfa\xed\xfe":
        fmt, (arch, functions, source) = "macho", _macho_symbols(data)
    else:
        raise CorpusError("unsupported reference binary format")
    return {"architecture": arch, "format": fmt, "reference": {
        "source": source, "complete": False,
        "limitation": "Linker metadata identifies these functions; unlabelled code, thunks and padding are not an exhaustive negative reference.",
        "functions": sorted(functions, key=lambda row: (row["entry"], row["name"])),
    }}


def _decorate(reference, family):
    for row in reference["functions"]:
        name = row["name"]
        row.update(selected=False, address_taken=False, tags=[], oracle=None)
        if family == "core" and name in CORE:
            tags, result, parameters = CORE[name]
            row.update(selected=True, address_taken="address-taken" in tags, tags=tags,
                       oracle=name if name in ORACLES else None,
                       expected_signature={"return_type": result, "parameters": parameters})
        elif family == "objects" and name in CPP_TAGS:
            row.update(selected=True, tags=CPP_TAGS[name])
        elif family == "upstream-c" and name in UPSTREAM_C:
            row.update(selected=True, tags=["hosted", "runtime-library"])
        elif family == "upstream-cpp" and (name == "main" or any(
                value in name for value in ("total_area", "count_words", "parse_positive", "safe_parse", "clamp_sum"))):
            row.update(selected=True, tags=["hosted", "cpp-runtime", "exceptions", "containers"])
        elif family == "scale" and name.startswith("bench_scale_"):
            row.update(selected=True, tags=["scale", "call-graph"])


def matrix(profile="quick"):
    """Return every requested case, including configurations with missing tools."""
    if profile not in {"quick", "full"}:
        raise CorpusError("profile must be quick or full")
    host = host_architecture()
    native_format = "macho" if platform.system() == "Darwin" else "elf"
    targets = [(compiler, host, native_format) for compiler in ("gcc", "clang")]
    if profile == "full":
        targets = [("clang", arch, fmt) for arch in ("x86_64", "aarch64") for fmt in ("elf", "pe", "macho")]
        targets += [("gcc", arch, "elf") for arch in ("x86_64", "aarch64")]
    result = []
    for compiler, architecture, fmt in targets:
        for family, language in (("core", "c"), ("objects", "c++")):
            for opt in (["O0", "O2"] if profile == "quick" else ["O0", "O2", "O3"]):
                symbols = ["debug", "stripped"]
                if profile == "full" and fmt == "elf" and opt == "O2":
                    symbols.append("stripped-no-unwind")
                for symbol_mode in symbols:
                    result.append({"family": family, "language": language, "compiler": compiler,
                                   "architecture": architecture, "format": fmt, "opt": opt, "symbols": symbol_mode})
    if profile == "full":
        for compiler in ("gcc", "clang"):
            for family, language in (("upstream-c", "c"), ("upstream-cpp", "c++"), ("scale", "c")):
                for symbol_mode in ("debug", "stripped"):
                    result.append({"family": family, "language": language, "compiler": compiler,
                                   "architecture": host, "format": native_format, "opt": "O2", "symbols": symbol_mode})
    for spec in result:
        spec["id"] = "-".join(spec[key] for key in ("family", "compiler", "architecture", "format", "opt", "symbols"))
    return result


def _command(value):
    return shlex.split(value) if isinstance(value, str) else list(map(str, value))


def _toolchain(spec, compilers):
    compiler, arch, fmt = spec["compiler"], spec["architecture"], spec["format"]
    key = compiler + ("_cxx" if spec["language"] == "c++" else "")
    executable = ("g++" if key == "gcc_cxx" else "clang++" if key == "clang_cxx" else compiler)
    if compiler == "gcc" and arch != host_architecture():
        executable = f"{arch}-linux-gnu-{executable}"
        key = f"{arch}_{key}"
    command = _command(compilers.get(key, executable))
    if not command or shutil.which(command[0]) is None:
        return None, f"compiler unavailable: {command[0] if command else key}"
    linker = None
    if compiler == "clang":
        linker = shutil.which("ld64.lld" if fmt == "macho" else "ld.lld")
        if linker is None and not (fmt == "macho" and platform.system() == "Darwin" and arch == host_architecture()):
            return None, f"linker unavailable: {'ld64.lld' if fmt == 'macho' else 'ld.lld'}"
    elif fmt != "elf":
        return None, "GCC format matrix supports ELF; use Clang for PE or Mach-O"
    return {"command": command, "linker": linker}, None


def _compile_command(spec, source, binary, chain, work):
    command = list(chain["command"])
    arch, fmt = spec["architecture"], spec["format"]
    hosted = spec["family"].startswith("upstream-")
    if spec["compiler"] == "clang":
        target = (f"{arch}-linux-gnu" if fmt == "elf" else f"{arch}-w64-windows-gnu" if fmt == "pe"
                  else f"{'arm64' if arch == 'aarch64' else arch}-apple-macos11")
        command += [f"--target={target}"]
        if chain["linker"]:
            command += [f"--ld-path={chain['linker']}"]
    command += [f"-{spec['opt']}", "-g", "-ffp-contract=off", "-fno-lto", "-fno-stack-protector",
                f"-ffile-prefix-map={ROOT}=.", f"-ffile-prefix-map={work}=.",
                "-std=c++17" if spec["language"] == "c++" else "-std=c11"]
    if not hosted:
        command += ["-nostdlib", "-ffreestanding", "-fno-builtin"]
        if spec["language"] == "c++":
            command += ["-fno-exceptions", "-fno-rtti"]
    if fmt == "elf":
        command += ["-fno-pie", "-no-pie", "-Wl,--build-id=none"]
        if not hosted:
            command += ["-static", "-Wl,-e,entry"]
    elif fmt == "pe":
        command += ["-Wl,--entry,entry", "-Wl,--subsystem,console", "-Wl,--no-insert-timestamp", "-Wl,--export-all-symbols"]
    else:
        command += ["-Wl,-no_uuid"]
        if not hosted:
            command += ["-Wl,-e,_entry", "-Wl,-platform_version,macos,11.0,11.0"]
    return command + [str(source), "-o", str(binary)]


def _strip_tool(spec):
    candidates = []
    arch, fmt = spec["architecture"], spec["format"]
    if fmt == "elf":
        # Prefer the target's binutils for ELF. LLVM 19 rejects GNU ld's
        # zero-sized trailing LOAD segment in the ARM64 C++ fixtures, even
        # though that segment does not reference any file bytes.
        candidates += [f"{arch}-linux-gnu-strip"]
        if arch == host_architecture() and platform.system() != "Darwin":
            candidates.append("strip")
        candidates.append("llvm-strip")
    elif fmt == "pe":
        candidates += ["llvm-strip", f"{arch}-w64-mingw32-strip"]
    else:
        candidates.append("llvm-strip")
        if platform.system() == "Darwin":
            candidates.append("strip")
    return next((shutil.which(value) for value in candidates if shutil.which(value)), None)


def _run(command, timeout, cwd):
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=timeout,
                            env={**os.environ, "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"})
    if result.returncode:
        raise CorpusError(f"command exited {result.returncode}: {shlex.join(command)}\n{result.stdout}\n{result.stderr}")
    return result.stdout, result.stderr


def _scale_source(path, count=256):
    lines = ["/* Deterministic generated scale corpus; inspect the saved source. */",
             "typedef unsigned long long u64;", "static volatile u64 input;", "static volatile u64 sink;"]
    for i in range(count):
        previous = f"bench_scale_{i - 1}(value ^ {i}ULL)" if i else "value"
        lines.append(f"__attribute__((noinline)) u64 bench_scale_{i}(u64 value) {{ "
                     f"u64 x = {previous}; return (x * {2 * i + 3}ULL) ^ (x >> {(i % 31) + 1}); }}")
    lines.append(f"void entry(void) {{ sink = bench_scale_{count - 1}(input); }}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def build_corpus(work, profile="quick", compilers=None, timeout=120):
    """Build a deterministic matrix and retain all skips/failures as report rows."""
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    compilers = compilers or {}
    output = {"schema_version": SCHEMA_VERSION, "profile": profile, "cases": [], "skipped": [], "failures": [],
              "environment": {"host_architecture": host_architecture(), "system": platform.system(),
                              "python": platform.python_version(), "source_date_epoch": "0"}}
    sources = {"core": HERE / "corpus" / "core.c", "objects": HERE / "corpus" / "objects.cpp",
               "upstream-c": ROOT / "tests" / "upstream" / "m.c", "upstream-cpp": ROOT / "tests" / "upstream" / "cpp.cpp"}
    if profile == "full":
        sources["scale"] = _scale_source(work / "scale.c")
    cache = {}
    versions = {}
    for spec in matrix(profile):
        chain, unavailable = _toolchain(spec, compilers)
        if unavailable:
            output["skipped"].append({**spec, "status": "skipped", "reason": unavailable})
            continue
        strip = _strip_tool(spec) if spec["symbols"] != "debug" else None
        if spec["symbols"] != "debug" and strip is None:
            output["skipped"].append({**spec, "status": "skipped", "reason": f"strip tool unavailable for {spec['architecture']} {spec['format']}"})
            continue
        key = tuple(spec[field] for field in ("family", "compiler", "architecture", "format", "opt"))
        try:
            if key not in cache:
                directory = work / "-".join(key)
                directory.mkdir(parents=True, exist_ok=True)
                binary = directory / "debug.bin"
                source = sources[spec["family"]].resolve()
                command = _compile_command(spec, source, binary, chain, work)
                compiler_key = tuple(chain["command"])
                if compiler_key not in versions:
                    versions[compiler_key] = _run([*chain["command"], "--version"], timeout, work)[0].strip()
                stdout, stderr = _run(command, timeout, directory)
                (directory / "build.log").write_text(stdout + stderr, encoding="utf-8")
                facts = read_reference(binary)
                if facts["architecture"] != spec["architecture"] or facts["format"] != spec["format"]:
                    raise CorpusError("compiler output does not match requested architecture/format")
                _decorate(facts["reference"], spec["family"])
                if not any(row["selected"] for row in facts["reference"]["functions"]):
                    raise CorpusError("unstripped reference has no selected benchmark functions")
                missing = (set(CORE) if spec["family"] == "core" else set(CPP_TAGS) if spec["family"] == "objects" else set()) - {
                    row["name"] for row in facts["reference"]["functions"]}
                if missing:
                    raise CorpusError(f"fixture compiler omitted expected functions: {sorted(missing)}")
                build = {"command": command, "cwd": str(directory), "compiler_version": versions[compiler_key],
                         "source_sha256": {str(source): sha256(source)}, "unstripped_sha256": sha256(binary),
                         "environment": {"LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"}}
                cache[key] = {"binary": binary, "source": source, "facts": facts, "build": build}
            original = cache[key]
            binary = original["binary"]
            build = copy.deepcopy(original["build"])
            if spec["symbols"] != "debug":
                stripped = binary.with_name(spec["symbols"] + ".bin")
                shutil.copyfile(binary, stripped)
                command = [strip, "--strip-all"]
                if spec["format"] == "macho" and Path(strip).name == "strip":
                    command = [strip, "-S", "-x"]
                if spec["symbols"] == "stripped-no-unwind":
                    command += ["--remove-section=.eh_frame", "--remove-section=.eh_frame_hdr"]
                command.append(str(stripped))
                _run(command, timeout, stripped.parent)
                binary = stripped
                build["strip_command"] = command
            case = {**spec, "status": "built", "binary": str(binary), "source": str(original["source"]),
                    "sources": [str(original["source"])], "sha256": sha256(binary),
                    "reference": copy.deepcopy(original["facts"]["reference"]), "build": build}
            output["cases"].append(case)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            output["failures"].append({**spec, "status": "failed", "reason": str(error)})
    (work / "corpus.json").write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    return output


def load_manifest(path):
    """Load caller-supplied, hash-pinned binaries and independently supplied facts.

    Paths are resolved relative to the manifest. No URL is downloaded and no build
    command is executed. References may be partial; complete=true is reserved for
    independently exhaustive annotations, not an exported decompiler database.
    Unknown expectation fields (CFG, locals, types) are preserved for scorers.
    """
    path = Path(path).resolve()
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != SCHEMA_VERSION:
        raise CorpusError("manifest schema_version must be 1")
    if not isinstance(document.get("cases"), list):
        raise CorpusError("manifest cases must be an array")
    result = {**document, "cases": [], "skipped": document.get("skipped", []), "failures": document.get("failures", [])}
    seen = set()
    for original in document["cases"]:
        if not isinstance(original, dict):
            raise CorpusError("manifest cases must contain objects")
        row = copy.deepcopy(original)
        identifier = row.get("id")
        if (not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", identifier)
                or identifier in seen):
            raise CorpusError("manifest case IDs must be unique safe filename components")
        seen.add(identifier)
        if row.get("architecture") not in ARCHITECTURES or row.get("format") not in FORMATS:
            raise CorpusError(f"{identifier}: architecture/format must identify a supported target")
        if not isinstance(row.get("binary"), str) or not row["binary"]:
            raise CorpusError(f"{identifier}: binary must name a local file")
        binary = (path.parent / row["binary"]).resolve()
        if not binary.is_file():
            raise CorpusError(f"{identifier}: binary is missing: {binary}")
        digest = row.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or sha256(binary) != digest.lower():
            raise CorpusError(f"{identifier}: binary SHA-256 mismatch or missing hash")
        row["binary"], row["sha256"] = str(binary), digest.lower()
        architecture, fmt = binary_identity(binary)
        if architecture != row["architecture"] or fmt != row["format"]:
            raise CorpusError(f"{identifier}: binary identity does not match manifest architecture/format")
        reference = row.get("reference")
        if not isinstance(reference, dict) or not isinstance(reference.get("source"), str) or not reference["source"]:
            raise CorpusError(f"{identifier}: reference.source must describe independent provenance")
        if type(reference.get("complete")) is not bool or not isinstance(reference.get("functions"), list):
            raise CorpusError(f"{identifier}: reference needs explicit complete boolean and functions array")
        entries = set()
        for function in reference["functions"]:
            if not isinstance(function, dict) or not isinstance(function.get("name"), str):
                raise CorpusError(f"{identifier}: functions need names and entry addresses")
            if "entry" not in function:
                raise CorpusError(f"{identifier}: function entry address is missing")
            function["entry"] = _address(function["entry"])
            identity = (function["entry"], function["name"])
            if identity in entries:
                raise CorpusError(f"{identifier}: duplicate reference function {identity}")
            entries.add(identity)
            size = function.get("size")
            if size is not None and (type(size) is not int or size < 0 or function["entry"] + size >= 1 << 64):
                raise CorpusError(f"{identifier}: invalid function size")
            ranges = function.get("ranges", [[function["entry"], function["entry"] + size]] if size else [])
            if not isinstance(ranges, list):
                raise CorpusError(f"{identifier}: function ranges must be an array")
            checked_ranges = []
            for interval in ranges:
                if not isinstance(interval, list) or len(interval) != 2:
                    raise CorpusError(f"{identifier}: a function range requires start and exclusive end")
                start, end = map(_address, interval)
                if start >= end or checked_ranges and start < checked_ranges[-1][1]:
                    raise CorpusError(f"{identifier}: function ranges must be ordered, positive and disjoint")
                checked_ranges.append([start, end])
            if checked_ranges and not any(start <= function["entry"] < end for start, end in checked_ranges):
                raise CorpusError(f"{identifier}: function entry is outside its ranges")
            function["ranges"] = checked_ranges
            function.setdefault("selected", True)
            function.setdefault("address_taken", False)
            function.setdefault("tags", [])
            if type(function["selected"]) is not bool or type(function["address_taken"]) is not bool:
                raise CorpusError(f"{identifier}: selected and address_taken must be boolean")
        if "source" in row:
            if not isinstance(row["source"], str):
                raise CorpusError(f"{identifier}: source must name a local file")
            source = (path.parent / row["source"]).resolve()
            if not source.is_file():
                raise CorpusError(f"{identifier}: source is missing: {source}")
            row["source"] = str(source)
        row["sources"] = [str((path.parent / value).resolve()) for value in row.get("sources", [])]
        if any(not Path(value).is_file() for value in row["sources"]):
            raise CorpusError(f"{identifier}: source list contains a missing file")
        hashes = row.get("build", {}).get("source_sha256")
        if hashes is not None:
            if not isinstance(hashes, dict):
                raise CorpusError(f"{identifier}: build.source_sha256 must map source paths to hashes")
            normalized_hashes = {}
            for source_name, expected in hashes.items():
                source_path = (path.parent / source_name).resolve()
                if not source_path.is_file() or not isinstance(expected, str) or sha256(source_path) != expected.lower():
                    raise CorpusError(f"{identifier}: source SHA-256 mismatch or missing source: {source_name}")
                normalized_hashes[str(source_path)] = expected.lower()
            row["build"]["source_sha256"] = normalized_hashes
        for key in ("language", "compiler", "opt", "symbols", "family"):
            row.setdefault(key, "external")
        row.setdefault("status", "provided")
        result["cases"].append(row)
    return result
