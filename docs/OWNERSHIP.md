# Ownership in the V port

The normal build enables V's ownership checker with `-ownership`. This is part of
the implementation contract, not an optional lint. The tested compiler source
revision is [`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`](https://github.com/vlang/v/commit/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4).
The supported toolchain applies the checked-in map allocation compatibility
patch to that revision before bootstrapping. Its aggregate ownership, borrowing,
and default `IClone` support is documented in
[V's ownership guide at the pinned revision](https://github.com/vlang/v/blob/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4/doc/ownership.md).

## Owners and borrows

Ownership is inferred from fields containing strings, arrays, and maps. The main
owners are:

| Owner | Owned storage | How later stages access it |
| --- | --- | --- |
| `image.Image` | File bytes, mappings, sections, symbols, imports, and function hints | Borrowed `&image.Image` parameters |
| `discover.Program` | Discovered functions and their graphs | Borrowed `&discover.Program` and `&discover.Function` parameters |
| `discover.Function` | Decoded instructions, blocks, calls, references, and diagnostics | Borrowed while lifting; the graph is not consumed |
| `ir.Function` | Instruction and block arenas, call/effect metadata, and notes | `&ir.Function` for readers and `mut ir.Function` for passes |
| `ir.Presentation` | Asserted display names, fields, type hints and call presentation | Borrowed during rendering; never changes the IR |
| `pipeline.Prepared` | Whole-program contracts, demand/type/class facts, declarations and data indices | Borrowed by repeated renders and resident queries |
| `pipeline.Result` / `DecompileDescription` | Rendered text, verification and structured description facts | Borrowed serialization; each result owns its strings and arrays |
| `project.Project` / `TypeLibrary` | Assertions, provenance, declarations and type/layout arenas | Borrowed validation and explicit independent bound-library clones |
| Native name parsers | Bounded name/type arenas and substitution dictionaries | Integer child IDs; borrowed serializers |

`ir.Inst`, `ir.Term`, and value IDs contain scalar fields and are copyable.
Instructions do not contain per-expression strings or reference-counted nodes.
The arrays and text metadata surrounding them have a single owning aggregate.
The IR uses integer IDs to reference instructions and blocks, so editing an arena
does not create dangling pointers into a reallocated array.

Constructors return an owner by value. Discovery and analysis fill owned result
aggregates through mutable helper parameters before returning them. Borrowed
readers do not take ownership: `ir.verify`, `ir.control_flow`, `ir.emit`, and
`ir.emit_with` can be called repeatedly with the same function. The interpreter borrows its initial
register array and memory map, explicitly clones both, and returns its own final
state. Tests use `Function.clone()` when they need an independent before/after
copy. `implements IClone` requests the compiler's aggregate clone support; plain
assignment is not a substitute for that independent copy in ownership mode.

Borrowed map/array contents are copied explicitly when they must be retained in
another owner. Taking an owning map entry by value can move the entry, so code
must not treat such a lookup as an unrestricted shared reference. A reference to
an array field is indexed through its array value when necessary; a pointer is
not a license for unchecked indexing.

Read-only lookup loops also preserve the borrow. With the pinned compiler,
iterating owning `discover.Function` entries by value can deep-clone their
instructions, strings, blocks and edges before examining a single address.
`lift.callee_name` instead borrows `&program.functions[index]`, and demand
address maps read scalar address fields directly by index. Returned names are
still explicitly cloned into the caller's owner. Generated-C inspection and
complete-result comparisons verify that these lookups avoid the full graph
copies without changing names, contracts or emitted text.

## Resident and parser boundaries

A resident server owns its `Session`, its retained `Prepared` facts, and a map of
function text hashes and change generations. Read requests borrow those facts.
A refresh constructs and validates a complete replacement before moving its
owners into the active server. It retains no full function-text cache. The
full refresh path recomputes all facts and confirms all text hashes; unchanged
texts keep their prior change generation. Dependency-checked comment and local
name edits instead publish independently owned annotation facts and recompute
only the affected functions' text hashes. Signature, type, shared-name, and
analysis changes retain the full path. Both paths preserve unchanged functions'
change generations.

Project annotations use a bounded native JSON arena so numeric subject indices,
sizes and offsets retain their exact spelling and integer value. The service
borrows the raw request when extracting annotation subtrees, and clones it for
its independently owned request envelope. Name parsers similarly own one arena
with integer references, and borrow it for full/short rendering. Neither design
retains pointers into arrays that may grow.

## Garbage collection and C interoperation

The application keeps V's default garbage collector enabled. Ownership checking
and garbage collection address different parts of this program: the former
checks moves and borrows in application code and arranges owned cleanup; the
latter also handles allocations inside standard-library code. The documented V
ownership mode leaves ordinary standard-library function bodies under their
normal value semantics. Consequently, `-gc none` is not a supported claim of
leak-free execution here, especially for a resident session.

The instruction decoder's C boundary is confined to `x86/decode.c.v` and the
vendored Zydis adapter. The decoder borrows the input bytes for the duration of
the call and copies decoded operands/text into the returned V instruction. No
binary-derived pointer is retained by C after that call. The scalar FMA
interpreter also calls C `fmaf` for correctly rounded binary32 results; it passes
only scalar values. Demanglers, project JSON parsing, discovery, analyses and the
rest of the pipeline use V-owned containers. The emitted C prelude is output
data; it is not the implementation of the decompiler.

## Build and verification

### Prepare the pinned compiler

From the Decomp repository root, these POSIX shell commands reproduce the CI
compiler preparation and map growth smoke test:

```sh
git init .tools/v
git -C .tools/v remote add origin https://github.com/vlang/v.git
git -C .tools/v fetch --depth 1 origin bcc7f9b287e07a8f2dbaaeed4b01c659445840a4
git -C .tools/v checkout --detach FETCH_HEAD
python3 tests/toolchain/prepare_v.py .tools/v
make -C .tools/v -j2
.tools/v/v version

mkdir -p build/toolchain
.tools/v/v -prealloc -cc cc \
  -o build/toolchain/map_growth tests/toolchain/map_growth.v
./build/toolchain/map_growth
```

Keep the ordinary `v` driver in the prepared V checkout so it can find the
corresponding standard library and compiler tools. For an already prepared checkout,
`python3 tests/toolchain/prepare_v.py .tools/v --verify-only` verifies the patch
without modifying it. Repeating preparation on the exact patched source is also
supported. The script rejects a different revision, an unexpected patch checksum,
modified affected source files, and a partially applied patch. Source fingerprints
use canonical LF text so the same checks work with Windows CRLF checkouts.

On Windows, the [platform workflow](../.github/workflows/platform.yml) applies the
same patch, bootstraps with `makev.bat -gcc`, and uses ordinary `v.exe` with
`-cc gcc` for the map test and subsequent platform builds. The
[main regression workflow](../.github/workflows/ci.yml) and platform workflow both
run this preparation before their application checks.

### Compiler compatibility patch

The pinned [`v_realloc` implementation](https://github.com/vlang/v/blob/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4/vlib/builtin/allocation.c.v)
allocates a new block and copies the requested **new** size in its `prealloc`
branch. When a map grows its metadata allocation, that copy can read beyond the
old block. Large ownership AST scans reached this path in `reserve_metas`.
That function immediately clears the entire metadata table and rebuilds it
from the map's stored keys, so retaining the old metadata serves no purpose.

The audited [compatibility patch](../tests/toolchain/v-prealloc-map.patch) makes
`reserve_metas` allocate fresh metadata storage under `prealloc`, in both
[`map.v`](https://github.com/vlang/v/blob/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4/vlib/builtin/map.v)
and [`map_d_v3_backend.v`](https://github.com/vlang/v/blob/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4/vlib/builtin/map_d_v3_backend.v).
The existing zeroing and reconstruction remain in place. The arena path allocates
the same new block as before and skips the invalid copy; the ordinary allocator
path retains its existing `v_realloc` call. Ownership analysis and compiler
diagnostics are unchanged. This is a scoped repair to map metadata growth.

The patch SHA-256 is:

```text
bee98dfc799e5b2c5cc1571b68b6b03914ff8b949ede681ed9cc021a85dab053
```

[`prepare_v.py`](../tests/toolchain/prepare_v.py) pins that checksum and the
before/after fingerprints of both source files. The
[`map_growth.v` smoke test](../tests/toolchain/map_growth.v) inserts one million
integer keys, crossing the first uncached rehash at approximately 839,000 keys,
checks every value, deletes and reinserts a sample at stride 997, and checks all
values again. Compiling this test with `-prealloc` exercises the affected runtime
path independently of the compiler's ownership AST traversal.

The ordinary
[pinned compiler launcher](https://github.com/vlang/v/blob/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4/cmd/v/v.v)
automatically builds its optional ownership helper when `-ownership` is requested.
That helper is built from the same prepared checkout with
`-d ownership -gc none -prealloc`: the define includes the checker and the other
flags select the helper's arena allocator. Applying the patch before the initial
`make` covers both the ordinary compiler and this automatically built helper.
Those allocator flags apply to the compiler executable; Decomp's core application
build retains its default garbage collector.

### Application checks

Select the patched ordinary driver explicitly for each Make invocation:

```sh
make V="$PWD/.tools/v/v"
make V="$PWD/.tools/v/v" check
make V="$PWD/.tools/v/v" test
```

Use this same ordinary driver for platform tests and the desktop UI build. It
dispatches core `-ownership` compilations to the ownership helper and runs stock
tools and UI compilation with ordinary V semantics. With the pinned compiler,
invoking `fmt` through an executable compiled with ownership support tries to
ownership-check stock `vfmt` and fails with moved-value errors.

`make` supplies `-ownership`; `make check` also runs the ownership type checker
and formatter verification. `tests/run.py` first builds the CLI once, checks that
an intentionally invalid aggregate move is rejected, then compiles each
`_test.v` file with ownership enabled, runs its executable, and runs CLI
integration checks. Runtime double-free/use-after-free diagnostics fail the
runner even if a process exits successfully. It does not silently retry a failed
ownership build without the flag.

Every process in the test runner receives an isolated temporary compiler cache
that is removed afterward. For a workspace with little free disk,
`DECOMP_TEST_LOW_DISK=1 make test` also removes successful test executables. It
runs the same ownership checks and semantic tests.

The per-file runner avoids a limitation observed with the pinned compiler:
`v -ownership test ...` attempts to build the stock `vtest` tool itself with
ownership and encounters moved-value errors inside that tool. Individual
ownership test executables compile and run. A direct focused invocation is:

```sh
mkdir -p build/tests
.tools/v/v -ownership -cc cc -o build/tests/ir ir/ir_test.v
./build/tests/ir
```

A separately built ownership-enabled compiler such as `v-decomp` can also run
focused core compilations with `-ownership`. Keep the ordinary driver selected
for the shared Make, platform, formatter, and UI commands. `-d ownership` is the
feature used to build the helper; the public checking switch for Decomp's core
builds is `-ownership`. An additional `-d ownership` on those invocations is
unnecessary.

The checks cover move-aware repeated borrowing, independent aggregate clones,
deterministic rendering, IR verification and before/after interpretation,
instruction semantics, malformed image handling, and CLI behavior. They do not
establish complete parity with every upstream Rust pass or prove absence of all
memory-management defects.
