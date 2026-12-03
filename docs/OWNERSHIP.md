# Ownership in the V port

The normal build enables V's ownership checker with `-ownership`. This is part of
the implementation contract, not an optional lint. The tested compiler source
revision is [`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`](https://github.com/vlang/v/commit/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4).
Use the reviewed [bootstrap and map allocation correction](COMPILER_BUILD.md)
for reproducible large ownership builds. That correction changes the compiler's
metadata allocation, not the ownership contract or diagnostics.
Use a compiler with the aggregate ownership, borrowing, and default `IClone`
support documented in [V's ownership guide](https://github.com/vlang/v/blob/master/doc/ownership.md).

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
current refresh implementation recomputes all facts and confirms all text
hashes; unchanged texts keep their prior change generation.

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

From the repository root, with the intended V executable on `PATH`:

```sh
make
make check
make test
```

To select a checkout explicitly:

```sh
make V=/absolute/path/to/v/v
make V=/absolute/path/to/v/v check
make V=/absolute/path/to/v/v test
```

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
v -ownership -cc cc -o build/tests/ir ir/ir_test.v
./build/tests/ir
```

When using a separately built ownership-enabled compiler executable directly,
the corresponding local development command is
`v_ownership -d ownership -cc cc -o build/tests/ir ir/ir_test.v`.
The normal `v -ownership` driver remains the public build entry point.

The checks cover move-aware repeated borrowing, independent aggregate clones,
deterministic rendering, IR verification and before/after interpretation,
instruction semantics, malformed image handling, and CLI behavior. They do not
establish complete parity with every upstream Rust pass or prove absence of all
memory-management defects.
