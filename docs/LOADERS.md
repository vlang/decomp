# Firmware loading and loader extensions

Decomp can load raw firmware, Intel HEX, and Motorola S-record files into its
existing x86-64 and AArch64 analysis pipeline. These inputs use the same
discovery, disassembly, lifting, decompilation, memory search, and project
annotations as executable containers. A loader does not supply the instruction
semantics of another processor: supported targets remain little-endian 64-bit
x86 and ARM.

## Select an interpretation explicitly

```sh
./bin/decomp loaders --json
./bin/decomp info firmware.bin --loader raw --arch aarch64 --base 0x80000000
./bin/decomp decompile firmware.bin --loader raw --arch aarch64 \
    --base 0x80000000 --entry 0x80000100 --address 0x80000100
./bin/decomp memory-map firmware.hex --loader ihex --arch x86_64 --json
./bin/decomp bytes firmware.srec --loader srec --arch aarch64 \
    --address 0x80000000 --length 64
```

The normal `auto` loader recognizes ELF64, PE32+, and Mach-O64/fat containers.
It never treats an unrecognized file as raw machine code. `elf`, `pe`, and
`macho` explicitly require that container format. Firmware requires both
`--loader raw|ihex|srec` and `--arch x86_64|aarch64`.

| Option | Meaning |
| --- | --- |
| `--base VA` | Start VA for raw bytes. For HEX/S-records, an unsigned additive offset applied to every encoded data address and start address. Defaults to zero. |
| `--entry VA` | Absolute entry VA after rebasing; overrides an encoded start address. Zero is a valid explicit VA. Must be mapped executable memory, and aligned to four bytes for AArch64. |
| `--permissions r|rw|rx|rwx` | Permissions for every loaded range; defaults to `rx`. A data-only mapping (`r` or `rw`) has no discovered entry and rejects an explicit `--entry`. |
| `--abi NAME` | Defaults to `sysv` for x86-64 or `aapcs64` for AArch64. x86-64 also accepts `win64` and `darwin`; AArch64 also accepts `darwin_arm64` and `windows_arm64`. Incompatible processor/ABI pairs are errors. |

Without a start record or explicit entry, the first executable mapped byte
becomes the entry and a warning reports that assumption. Use `--no-gap-scan`
when you want discovery to begin only from supplied evidence rather than
searching all executable bytes for additional functions. Code/data and function
analysis overrides remain available through projects.

HEX and S-record addresses are **byte addresses**, regardless of the device
that originally produced the file. A 16-bit address field or big-endian address
encoding in an ASCII record does not imply a 16-bit or big-endian processor.
The data bytes remain in the exact recorded order.

## Sparse memory and source identity

Records are sorted by address and adjacent ranges are joined. An instruction
can cross an adjacent record boundary. Holes remain unmapped; the loader never
allocates or silently fills an address-space gap. Overlaps are errors, including
repeated records with identical data, so order cannot decide which bytes win.
Address arithmetic and rebases are checked for overflow.

For text formats, the analysis backing store contains decoded bytes packed in
mapping order. `memory-map` file offsets identify offsets in that decoded
backing store, not character offsets in the original text file. `info` reports
the original source file's length. Project SHA-256 identities use the original
file, including its record order, header, whitespace, and checksum text.

```sh
./bin/decomp project init firmware.hex --loader ihex --arch x86_64 --base 0x1000
./bin/decomp annotate firmware.hex func 0x1000 --comment 'Boot entry' \
    --loader ihex --arch x86_64 --base 0x1000
./bin/decomp decompile firmware.hex --address 0x1000 \
    --loader ihex --arch x86_64 --base 0x1000
```

Firmware projects also store `loader.json`, a canonical versioned description
of the loader, target, ABI, base, effective entry and permissions. Reopening a
project with a different interpretation fails, including with `--force`.
Repeat the same loading flags for subsequent commands; a project never guesses
the processor from its saved annotations. Checkpoints include this configuration
with the source-bound project state.

## Supported records and rejection rules

Intel HEX supports data (`00`), EOF (`01`), extended segment (`02`), start
segment (`03`), extended linear (`04`) and start linear (`05`) records. Extended
address records affect subsequent data records. A start-segment address is
`(CS << 4) + IP`; a start-linear address is the complete 32-bit value. Start
addresses receive the same additive rebase as data, before an optional absolute
`--entry` override.

Motorola S-records support `S0` headers, `S1`/`S2`/`S3` data, optional `S5`/`S6`
data-record counts, and `S9`/`S8`/`S7` termination/start records. A count must
equal the preceding data-record count. A termination record must match the
widest data-address record in the file. A zero termination address is a real
entry VA; use `--entry` when a producer used zero as an unspecified start.

Both formats validate framing, hexadecimal digits, exact byte counts, checksum,
metadata record lengths, and EOF/termination. Empty lines and surrounding
whitespace are accepted. Comments, unknown vendor records, empty data records,
duplicate/conflicting starts, duplicate count/header records, data after a
count/termination record, and missing terminators are rejected. Intel records
that cross a 64 KiB offset boundary and S-records that wrap their address width
are rejected instead of choosing a producer-specific wrap interpretation.

Each firmware source is limited to 64 MiB and 1,000,000 records; at most 65,536
disjoint mapped ranges are accepted. Individual records accept their format's
full one-byte count range. These bounds do not depend on the largest encoded
address.

The field encodings follow the [Keil Intel HEX reference](https://www.keil.com/support/docs/1584/_hlp_hexfile.htm),
[Microchip HEX specification](https://onlinedocs.microchip.com/oxy/GUID-C3F66E96-7CDD-47A0-9AB7-9068BADB46C0-en-US-4/GUID-DF9E479D-6BA8-49E3-A2A5-997BBA49D34D.html),
and [Keysight S-record reference](https://www.keysight.com/zz/en/assets/9022-00284/miscellaneous/HowDoIInterpretHEX.htm).
Decomp deliberately enforces the stricter rejection rules above instead of
emulating the permissive import modes of particular programming utilities.

## Native source-level extension API

`image.loader_api_version` is `1`. `image.loader_catalogue()` describes the
built-in loaders and supported architectures. Existing callers retain
`image.open(path)` and `image.parse(bytes)` for automatic native-container
loading. Configurable callers use:

```v
options := image.LoadOptions{
    loader: 'raw'
    arch: 'aarch64'
    base: 0x80000000
    permissions: 'rx'
}
img := image.open_with_options(path, &options)!
```

A native extension can supply a `LoaderDecoder` callback to
`image.parse_using(bytes, &options, decoder)`. It returns an owned `image.Image`;
use `Format.custom` for a new format. Before the image is exposed, the host
validates mapping and section extents, file backing, overlap, processor/ABI
compatibility, executable entries and AArch64 entry alignment, then sorts the
tables. The callback must preserve original input in `source_data` if it builds
a different backing store, and set `load_spec` if interpreting bytes requires
external configuration. For project identities use `img.source_bytes()`, and
use the loader-configuration verification helpers with saved projects.

This is a compile-time V API, not a dynamic plugin host or processor
specification language. COFF objects, dyld caches, 32-bit processors, RISC-V,
MIPS, PowerPC, big-endian execution, segmented address spaces, and named memory
overlays remain separate work.

## Validation

`image/firmware_test.v` exercises known record vectors, sparse/adjacent mappings,
zero entry addresses, source identity, all supported address/count forms,
malformed records, overlap, rebase overflow and custom-loader validation.
`tests/firmware_cli.py` uses hand-encoded x86-64 and AArch64 return functions to
check actual discovery/decompilation plus source-bound project annotations and
loader-configuration mismatch rejection. It runs without executing the target
machine code on the host.
