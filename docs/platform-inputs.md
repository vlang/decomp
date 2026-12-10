# Firmware inputs and native extensions

Decomp can open raw firmware, Intel HEX, and Motorola S-record files through the
CLI and the V library API. These inputs use the existing x86-64 and AArch64
processors. The loader requires the analyst to supply the processor; a container
format does not identify its instruction set.

Compiled V hosts can also register versioned loader and analyzer callbacks.
Registered loaders participate in opening an image, and analyzers contribute
validated function and symbol hints before discovery. The stock CLI does not
load external scripts or shared libraries.

## Quick start

The following six bytes encode an x86-64 function that returns 42:

```sh
python3 - <<'PY'
from pathlib import Path
Path('answer.bin').write_bytes(bytes.fromhex('b8 2a 00 00 00 c3'))
PY

./bin/decomp info answer.bin --format raw --arch x86_64 --base 0x1000
./bin/decomp decompile answer.bin --format raw --arch x86_64 \
  --base 0x1000 --address 0x1000 --no-gap-scan --no-libsig --no-debug
```

The entry defaults to the raw image's base. Use `--entry` when execution starts
at another mapped address. A base and entry of zero are valid and remain real
addresses throughout discovery.

The same payload can be represented by this Intel HEX file:

```text
:06100000B82A000000C345
:0400000500001000E7
:00000001FF
```

Save it as `answer.hex`, then run:

```sh
./bin/decomp memory-map answer.hex --format ihex --arch x86_64 --json
./bin/decomp decompile answer.hex --format ihex --arch x86_64 \
  --address 0x1000 --no-gap-scan --no-libsig --no-debug
```

The type-05 record supplies the entry address. If a valid HEX file has no start
record, add `--entry 0x1000`; the EOF record is still required. HEX addresses are
absolute, so do not pass `--base`.

This equivalent S-record file supplies a data record, a count, and a termination
entry:

```text
S1091000B82A000000C341
S5030001FB
S9031000EC
```

```sh
./bin/decomp functions answer.srec --format srec --arch x86_64
```

## Input options

The same input options are accepted by analysis commands, `serve`, and project
commands that open the image. Supply them consistently when reopening firmware.

| Option | Meaning |
| --- | --- |
| `--format auto` | Default. Detect native executable headers, a leading `:` for Intel HEX, or a leading `S0`/`S1`/`S2`/`S3` for S-records. Raw bytes are never guessed. |
| `--format raw` | Treat the file as one flat payload. Requires `--arch` and `--base`. |
| `--format ihex` | Parse Intel HEX records. Requires `--arch`. |
| `--format srec` | Parse Motorola S-records. Requires `--arch`. |
| `--arch x86_64` | Use the existing x86-64 processor; `amd64` is an alias. |
| `--arch aarch64` | Use the existing AArch64 processor; `arm64` is an alias. |
| `--base ADDRESS` | Virtual address of raw byte zero. Accepted only for raw input. |
| `--entry ADDRESS` | Explicit entry address, overriding a valid start record when present. Must lie in loaded bytes. |
| `--abi ABI` | Calling convention for the selected processor; see below. |
| `--byte-order little` | The supported byte order for these two implemented processors. Other values are errors. |

Addresses accept decimal or `0x` hexadecimal notation and must fit an unsigned
64-bit value. Use hexadecimal without ambiguity when copying addresses from a
memory map. AArch64 entry addresses must be aligned to four bytes.

| Processor | Default ABI | Other accepted ABIs |
| --- | --- | --- |
| `x86_64` / `amd64` | `sysv` | `win64`, `darwin` |
| `aarch64` / `arm64` | `aapcs64` | `darwin_arm64`, `windows_arm64` |

An incompatible processor/ABI combination is an error. The ABI controls the
existing argument, return, and library models; selecting one does not reproduce
a board's operating system, startup code, or peripherals.

For native ELF64, PE32+, and Mach-O64 inputs, leave `--format` at `auto` and let
the executable header select the target. Firmware target options are rejected
on a native auto-detected image instead of silently overriding its header.
Explicit format selectors named `elf`, `pe`, and `macho` are not implemented.

Auto-detection examines the first bytes of the file. Use an explicit text format
for a file with leading whitespace. Once selected, the text parsers accept blank
lines and surrounding whitespace on records.

## Sparse memory and address ranges

Raw input creates one read/execute mapping backed by the whole file. HEX and
S-record data records are sorted by virtual address. Adjacent records join into
one mapping, and separated records remain separate mappings. An isolated record
near the top of an address space does not allocate the gap below it. For text
firmware, `image_base` is the lowest loaded address, while `entry` is the chosen
start address and may be elsewhere.

Overlapping records are rejected, including identical duplicate data. Gaps are
unmapped: reading through a gap fails instead of supplying invented zero bytes.
The common image model distinguishes an unmapped gap from explicit zero-fill in
a mapping whose memory size exceeds its backing size. Raw and text firmware
loaders create only mappings backed by supplied bytes; they do not infer RAM,
BSS, stacks, or memory-mapped devices.

All mapping ranges must fit the address space, have a backing range within
`Image.data`, and satisfy `file_size <= size`. The common reader can cross
adjacent mappings, but every requested byte must be mapped. Scalar image reads
use little-endian order. The address fields in a text record are decoded as
numbers and do not change the payload's instruction byte order.

The built-in firmware mappings are read/execute because the files do not carry
reliable code/data permissions. Use explicit
[analysis overrides](analysis-overrides.md) to exclude data ranges or add
function boundaries. These corrections affect discovery; they do not change
loader memory permissions. `--no-gap-scan` is useful when the entry and explicit
function hints should be the initial discovery seeds.

### Parser checks

The [firmware parser](../image/firmware.v) rejects malformed framing, invalid
hexadecimal digits, wrong byte counts, bad checksums, and overflowing data
ranges before exposing an image.

Intel HEX accepts data, EOF, extended segment, start segment, extended linear,
and start linear records (types `00` through `05`). It requires an EOF record,
rejects records after EOF, rejects multiple start records, and requires zero
control-record addresses. A data record must remain within its 64 KiB address
window and the format's 32-bit data address space. A start segment record is
converted to a linear address; it does not enable 16-bit x86 decoding. The field
and checksum reference is [Arm/Keil's Intel HEX documentation][intel-hex].

Motorola input accepts `S0`, one consistent data width from `S1`/`S2`/`S3`, optional
`S5`/`S6` count records, and the matching `S9`/`S8`/`S7` termination. Declared
counts must match the preceding data records. Repeated counts, data after a
count, mixed data widths, mismatched termination widths, and records after
termination are rejected. A missing termination requires an explicit `--entry`.
The field and record reference is the [SRecord maintainer's format manual][srec].

Text input is limited to 256 MiB. Intel HEX permits at most one million nonempty
data records; S-record input permits at most one million data records. Parsing
retains the original source and the compact decoded backing in memory. The file
APIs read the source into memory; they are not streaming loaders. These guards
bound accepted inputs, but are not a promise that a file near the limits will be
cheap to analyze.

## Source bytes and project identity

`Image.data` is the backing buffer used by virtual memory mappings. For native
executables and raw firmware it is the original file. For HEX and S-record input
it contains only decoded payload bytes, ordered by address. For a custom loader
it is the backing returned by that loader.

Use these APIs when a caller needs the original source:

```v
source := img.source_bytes() // Independent copy of the exact opened file.
size := img.source_size()    // Original file size, without copying it.
identity := img.input_identity()
```

Project SHA-256 binds the original source bytes, including text record order,
whitespace, and checksums. Two text files with identical decoded bytes can
therefore have different source identities. For text and custom formats,
`file_offset`, `file_span`, and `file_offset_to_va` refer to offsets in
`Image.data`; they are not character offsets into the source text. Use virtual
addresses for payload inspection and `source_bytes()` for source-file identity.

New projects also record `input_identity`, a separate deterministic SHA-256 of
the interpretation: format, custom loader name, processor, ABI, byte order,
image base, entry, entry presence, and mapping ranges and permissions. Custom
loaders additionally bind the actual decoded backing, so changing a loader's
transformation cannot reuse a project under the same loader name. Equivalent
architecture aliases and explicit defaults produce the same identity.

```sh
./bin/decomp project init answer.bin --format raw --arch x86_64 --base 0x1000
./bin/decomp decompile answer.bin --format raw --arch x86_64 \
  --base 0x1000 --address 0x1000
```

Reopening that project at a different base, entry, or ABI is rejected, including
with `--force`. Create a separate project for a different interpretation and
review any annotations transferred to it. The fingerprint records the binding;
it does not automatically restore command-line options or install extensions.

Existing native executable projects without `input_identity` remain readable.
Firmware and custom-loader projects require the key. An old or manually created
unbound firmware project is rejected rather than silently adopted or rewritten
on read.

Embedding applications should initialize projects with the same binding:

```v
source := img.source_bytes()
identity := img.input_identity()
project.init_with_input_identity(&binary_path, &project_path, &source, &identity)!
```

`pipeline.open` and `pipeline.analysis_project` validate this binding before
using project overlays. A host that calls `project.load` directly must likewise
call `p.validate_input_identity(&identity, img.requires_input_identity())`.
The interpretation key covers loading, not every discovery preference or
analyzer implementation; function bindings and analysis validation remain
separate checks.

## Opening through the V API

The public input options are defined in [`image/firmware.v`](../image/firmware.v):

```v
options := image.LoadOptions{
    format: 'raw'
    architecture: 'aarch64'
    abi: 'aapcs64'
    base: 0x80000000
    has_base: true
    entry: 0x80000100
    has_entry: true
}
img := image.open_with_options('firmware.bin', &options)!
```

`has_base` and `has_entry` distinguish omitted values from explicit zeroes.
`image.parse_with_options(bytes, &options)` opens an owned byte array through the
same logic. The existing `image.open` and `image.parse` APIs remain native
executable loaders; use the options APIs for firmware.

For discovery and decompilation, place the options in `pipeline.Options.input`
and call `pipeline.open(&path, &options)`. The CLI's input flags map to these
fields. Options, including extension registrations, are retained by a session
and cloned for validated reanalysis and reopening.

## Registering a loader and analyzer

[`image.LoaderRegistry`](../image/extensions.v) accepts named loader callbacks
at `image.loader_api_version` (currently `1`).
[`pipeline.Extensions`](../pipeline/extensions.v) owns that registry and accepts
analyzer callbacks at `pipeline.analyzer_api_version` (currently `1`). Both
registries reject duplicate names and incompatible API versions. Names use
lowercase letters, digits, hyphens, and underscores. Built-in loader selectors
are reserved.

A loader is selected explicitly by `LoadOptions.format`. The stock CLI has no
external callback registrations, so `--format wrapped` works only in a host
that registers a loader with that name. Registration does not add automatic
format probing.

Here is a complete host that recognizes a four-byte `WRAP` header, opens its
payload as raw x86-64, and supplies a name for the sample function before
discovery. Save it as `firmware_host.v` at the repository root:

```v
module main

import image
import os
import pipeline

fn wrapped_loader(data []u8, options &image.LoadOptions) !image.Image {
    if data.len < 4 || data[..4].bytestr() != 'WRAP' {
        return error('expected a WRAP header')
    }
    return image.parse_with_options(data[4..].clone(), &image.LoadOptions{
        ...options
        format: 'raw'
    })
}

fn name_answer(img &image.Image) !pipeline.AnalyzerOutput {
    if img.arch != .x86_64 { return pipeline.AnalyzerOutput{} }
    bytes := img.bytes_at(img.entry, 6) or { return pipeline.AnalyzerOutput{} }
    if bytes != [u8(0xb8), 42, 0, 0, 0, 0xc3] {
        return pipeline.AnalyzerOutput{}
    }
    return pipeline.AnalyzerOutput{
        functions: [image.FunctionHint{
            address: img.entry
            size: 6
            name: 'answer_from_extension'
        }]
        diagnostics: ['recognized the sample answer function']
    }
}

fn run_example() ! {
    if os.args.len != 2 { return error('usage: firmware_host FILE') }
    path := os.args[1]
    mut extensions := pipeline.Extensions{}
    extensions.loaders.register(image.LoaderExtension{
        name: 'wrapped'
        api_version: image.loader_api_version
        load: wrapped_loader
    })!
    extensions.register_analyzer(pipeline.AnalyzerExtension{
        name: 'sample-names'
        api_version: pipeline.analyzer_api_version
        analyze: name_answer
    })!
    options := pipeline.Options{
        input: image.LoadOptions{
            format: 'wrapped'
            architecture: 'x86_64'
            base: 0x1000
            has_base: true
        }
        extensions: extensions
        no_project: true
        gap_scan: false
        no_debug: true
        no_string_names: true
        libsig: pipeline.LibsigOptions{ off: true }
    }
    session := pipeline.open(&path, &options)!
    name := ''
    index := session.select(&name, session.img.entry, true)!
    result := session.decompile(index)!
    println(result.text)
}

fn main() {
    run_example() or {
        eprintln(err)
        exit(1)
    }
}
```

Create the wrapper and run the host with the repository's V toolchain:

```sh
python3 - <<'PY'
from pathlib import Path
Path('answer.wrapped').write_bytes(b'WRAP' + bytes.fromhex('b8 2a 00 00 00 c3'))
PY
v -ownership run firmware_host.v answer.wrapped
```

### Loader contract

The callback receives the original source and options, and returns an `Image`
with decoded backing and explicit mappings. The registry retains its own copy
of the original source, sets `format` to `extension`, and records `loader_name`.
It validates mapping overlap, overflow, backing bounds, ABI compatibility,
section bounds, executable entry addresses, and executable function-hint starts
before discovery can use the result. Loader errors abort the open.

A standalone host can use `registry.open(path, &options)` or
`registry.parse(bytes, &options)` without running analyzers or the full pipeline.
The callback may delegate to a built-in parser, as above. A custom loader is
still responsible for its format's own checksums, record invariants, and the
meaning of the metadata it supplies.

### Analyzer contract

An analyzer receives a borrowed image and returns `AnalyzerOutput` containing
`functions`, `symbols`, and `diagnostics`. Analyzers run in registration order
after loading and before discovery. Each can inspect hints from earlier
analyzers. Errors abort opening; an analyzer cannot return more than 100,000
items in any output category.

Function starts must be executable and aligned for AArch64. Nonempty function
ranges and symbol ranges must remain inside their mapping. Function hints are
marked with `source: 'extension:NAME'`, symbol bindings with `extension:NAME`,
and diagnostic strings are retained as prefixed image warnings. Tables are
sorted before discovery. Existing discovery rules decide how competing hints
are used; the API does not guarantee that a later hint replaces an earlier name.

## Current scope and validation

This work adds formats and extension points around the implemented processors.
It does not add ARM32/Thumb, MIPS, RISC-V, 8051, or Motorola instruction semantics.
Unsupported architectures and big-endian targets produce errors. There is no
processor-registration API, external instruction-description language, script
runtime, dynamic plugin loader, UI-extension API, or firmware configuration
dialog in the desktop workbench.

Callbacks are trusted native V code compiled into their host. Version checks
and returned-data validation provide API compatibility and checked inputs; they
do not sandbox callbacks or impose an execution timeout. Loader/analyzer
registration is an embedding API, not a promise of compatibility with another
tool's plugin format.

The regression tests are in [`image/firmware_test.v`](../image/firmware_test.v),
[`image/input_identity_test.v`](../image/input_identity_test.v), and
[`pipeline/firmware_test.v`](../pipeline/firmware_test.v). They cover malformed
records and checksums, sparse high addresses, overlaps, target and entry errors,
the zero entry address, source and interpretation identities, rejection of
changed project base/ABI even with `force`, and a registered loader/analyzer
that changes discovery and decompilation and survives options cloning.

[intel-hex]: https://www.keil.com/support/docs/1584/_hlp_hexfile.htm
[srec]: https://srecord.sourceforge.net/man/man5/srec_motorola.5.html
