# Platform work: implemented scope and remaining breadth

This implementation addresses the five platform tracks in section 6 of the
Ghidra-parity review. It adds concrete workflows to the existing decompiler and
workbench. It is not a claim of complete Ghidra parity.

| Track | Implemented | Remaining breadth |
|---|---|---|
| Debugging | Reusable LLDB DAP module; launch/PID attach/remote server; instruction breakpoints and watchpoints; step/run-to; threads, frames, registers and variables; state edits; address correlation; bounded persistent captured-state traces | More debugger backends; remote deployment/authentication; continuous instruction tracing and reverse execution; automated native UI rendering tests |
| Emulation | Stateful register-form IR session; machine/IR stepping; execution budgets; breakpoints; register/data edits; restoreable checkpoints; exact intrinsics and explicit external-call models | Recursive whole-program execution, OS/environment modeling, execution from arbitrary captured debugger contexts, instruction re-lifting after code patches |
| Loaders | Checked raw, Intel HEX and Motorola S-record loaders with sparse mappings, source identity and project configuration binding; validated source-level loader callback | Additional CPU lifters, 32-bit and big-endian execution, segmented/overlay address spaces, COFF, dyld caches and other container families |
| Projects and shared types | Binary-bound immutable revisions; property-aware three-way merge; explicit conflict choices; optimistic revision checks; recoverable multi-file publication; ABI-labelled type archives | Full persisted editable analysis database, arbitrary memory block editing, server-managed live collaboration and user/account permissions |
| Version tracking | Persistent accepted/rejected/corrected one-to-one decisions; reviewed decisions in comparison; versioned structural feature indexes and ranked similarity candidates | Cross-ISA/compiler-normalized semantic similarity, large collection service, GUI match review and arbitrary instruction-level annotation transfer |
| Extensions and scale | Versioned Python resident client; local analyzer proposals with validation/provenance; checked loader callbacks; dependency-limited refresh for local names/comments; native desktop CI matrix | Dynamic processor/analyzer/UI plugin loading, processor specification language, fully incremental interprocedural analysis and large-corpus latency qualification |

## Try the workflows

```sh
# Firmware requires an explicit processor; its bytes never guess the target.
./bin/decomp loaders --json
./bin/decomp decompile firmware.bin --loader raw --arch aarch64 \
  --base 0x80000000 --entry 0x80000000 --address 0x80000000

# Explicit project checkpoints can be exchanged and merged.
./bin/decomp project init build/demo
./bin/decomp platform checkpoint build/demo --by analyst --out base.fdrev.json
./bin/decomp platform history build/demo

# Interactive emulation reads JSON requests on stdin.
./bin/decomp emulate build/demo --function main --state initial.json

# Local analyzer preview; add --apply only to save its validated proposal.
python3 sdk/run_analyzer.py examples/extensions/large_functions.json build/demo
```

Detailed formats and command sequences are in [LOADERS.md](LOADERS.md),
[PROJECT_PLATFORM.md](PROJECT_PLATFORM.md), [DEBUGGER.md](DEBUGGER.md),
[EMULATION.md](EMULATION.md), and [EXTENSIONS.md](EXTENSIONS.md).

## Resident edit invalidation

Writable resident sessions retain their prepared machine facts. A validated
function/instruction/global comment edit or parameter/frame rename now updates
the bound presentation snapshot without reloading executable metadata or
rerunning whole-program preparation.
Only actual readers are re-decompiled to confirm output hash changes: owning
functions for local subjects, functions containing a commented instruction, and
functions referring to a commented global.

Function/global renames, prototypes, type changes, field edits (including
comments), loader changes and analysis overrides retain the full preparation
path. Field comments are stored in the bound type library and shared declaration
text, so they must be rebuilt together. Other changes can affect identifier
collisions, type unification or interprocedural fixed points.
Before an edit or a revision request, the resident checks the on-disk source
identity, loader configuration and project content against its retained state.
Changed source bytes or external annotation/type/analysis edits require a
reload. An unfinished project transaction prevents edits until recovery.
`reload` always reloads the image. Effective no-op edits
do not appear in `changes_since`, even when their log/provenance changes.

`refresh_stats` returns `mode`, `prepared`, `decompiled` and `reused` counts for
the last update. `tests/incremental_cli.py` verifies that a comment in a two-
function program re-decompiles one function and prepares none, compares its
text against a fresh process, and checks rename/field-comment fallback and stale
source/project edit guards.
These counts establish the executed work; they are not a large-program latency
benchmark. A dependency index for global fixed points remains future work.

## Validation gates

`make check` checks ownership and formatting. `make test` discovers the new
debugger/image/lift/IR/project/pipeline V tests and runs the new firmware,
platform, emulation, incremental and extension CLI suites with the existing
semantic tests. `make extension-test` runs the Python protocol/timeout tests.
`make host-test` runs the portable platform workflows against a built CLI.

The desktop CI workflow pins both V and ui2. It builds native CLI/workbench
binaries on Linux, macOS and Windows, runs the portable workflows, and compiles
and runs debugger protocol/state tests. The original Linux x86-64/ARM64 semantic
matrix remains intact. A configured gate is not evidence that a particular
unrun host build passed. Fake-adapter tests exercise protocol ordering and
error handling; they do not substitute for testing a real LLDB target on each
supported host.
