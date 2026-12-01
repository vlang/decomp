# Port status and module map

Reference: fast-decomp `b64727aded1f6bcd60d866de425a349978522f7b`.

The native V implementation translates algorithms across all 18 upstream crates.
Owned arenas, scalar IDs, borrows and explicit clones adapt Rust's representation
to V ownership. It does not invoke the Rust decompiler. The earlier small port
omitted entire analysis/optimization stages; these now reach ordinary CLI,
export and resident decompilation. Source-line counts do not establish parity.

| Upstream | V implementation | Ported behavior |
| --- | --- | --- |
| `fd-core` | `image`, `discover`, `ir` models | Addresses, ranges, owned graphs/arenas, effects, provenance and ABI models |
| `fd-image` | `image` | ELF64/PE64/Mach-O/fat, relocations/RELRO, PLT targets, unwind/LSDA/SEH/EH3/EH4, funclets and toolchain evidence |
| `fd-x86` | `x86`, `lift` | Zydis decoding, scalar/flag lifters, REP strings, SSE/AVX, vector intrinsics and explicit unknown effects |
| `fd-discover` | `discover` | Staged recovery, boundaries/depth, blocks, noreturn/tail/import/thunk evidence, table proofs/fallbacks and funclet exclusions |
| `fd-ir` | `ir` | Global SSA, phi SCCs, effect-aware operands, CFG/dominance checks, bitvector semantics and concrete/trace interpreters |
| `fd-opt` | `ir/optimize.v`, `simplify_*.v`, `known.v`, `control_*.v` | Epoch scheduling, arithmetic/division rewrites, known bits/widths, immutable folding, CSE/DCE, CFG recovery, threading, join splitting and rollback |
| `fd-analysis` | `analysis` | Frame lattice, escapes/liveness, promotion, canaries/balance, interfaces/variadics/returns/tails, contracts, field/array/record constraints and unification |
| `fd-structure` | `ir/regions_*.v`, `ir/cfg.v` | Union-find/CSR forest, dominance/postdominance, loops/switches, irreducible flow, short circuits, tail copies and goto fallback |
| `fd-emit` | `ir/ast*.v`, `ir/emit*.v`, `ir/regions_emit.v` | Phi destruction, assignment checks, local coalescing, guarded-loop rotation, independent AST interpreter, typed fields/locals, enums/constants, virtual calls and C helpers |
| `fd-names` | `metadata/name_*.v`, `metadata/debugstr*.v`, `debuginfo`, pipeline name adapters | Itanium/MSVC/Rust legacy/v0, runtime-string naming, DWARF 2–5 and debug/PDB name adapters, format normalization and overload/collision handling |
| `fd-data` | `dataindex`, `pipeline/data*.v` | UTF-8/UTF-16 strings, code/data xrefs, global provenance, grouped accesses, declarations and export tables |
| `fd-classes` | `metadata/class*.v`, `pipeline/class*.v` | RTTI/hierarchies, primary/secondary vtables, VTT exclusions, structors/allocation evidence, object/vptr flow, methods and virtual calls |
| `fd-libdata` | `libdata`, pipeline metadata/constant adapters | Platform catalogues, recursive types/records, signed-128-bit catalogue constants, flags, identity/variadic rules and helpers |
| `fd-libid` | `libid` including `pdb*.v`, `pipeline/libsig.v`, `cmd/decomp/libsig.v` | Native PDB/MSF/CodeView, signature format/hash, code/data/call matching, archive/PDB builds, merge/filter/info/match/truth and seven MSVC databases |
| `fd-project` | `project`, pipeline annotation/type adapters | Checked JSON, size/SHA-256/quick hash, fingerprints, six subjects, declarations/ABI layouts, callbacks, provenance and compaction |
| `fd-pipeline` | `pipeline` | Prepared facts, SCC/tail fixed points, caller demand, class/type worklists, library/debug evidence, display safeguards, export and descriptions |
| `fd-cli` | `cmd/decomp` | Documented commands, libsig tools, projects, resident state/generations/change reports and MCP read tools |
| `fd-testkit` | Module tests, `tests`, `lift/testdata` | Effect traces, generated CFGs, stage checks, native CPU oracles, independent ASTs, emitted-C and CLI integration |

## Architecture scope

The current V implementation supports x86-64 and little-endian ARM64 (A64)
images in ELF64, PE64 and Mach-O formats. ARM64 is an extension beyond the
pinned x86-64 Rust reference: its native V decoder in `arm64`, lifters in
`lift/arm64*.v`, and architecture-specific discovery feed the shared SSA,
analysis, statement AST, export, project and service workflows. ABI selection
uses AAPCS64 for ELF, Apple ARM64 for Mach-O and Windows ARM64 for PE.

The original Rust corpus remains evidence about x86-64 translation. Separate
ARM64 decoder, IR, ABI, image, project and CLI checks cover the added target;
the instruction boundary and host-specific native CPU oracle are described in
[SUPPORTED_INSTRUCTIONS.md](../SUPPORTED_INSTRUCTIONS.md#arm64-aarch64) and
[PARITY.md](PARITY.md).

## Evidence boundaries

Machine facts, library identities, likely names and project assertions have
different authority. Identity-bound imports can supply ABI contracts. Name-only
prototypes supply presentation hints; recognized types require matching machine
parameter shapes. Project signatures/fields do not change machine widths or call
effects. Runtime helper assumptions retain likely evidence.

Frames track entry-relative values, alignment, dynamic frames, escapes, liveness,
callee effects and canaries. Promotion handles scalar slots up to 64 bits;
wide/overlapping slots remain memory. Typed accesses preserve widths and bits.
Candidate jump tables check actual targets. Heuristic or incomplete tables
retain an unresolved fallback; proven immutable tables with exhaustive
successors use an unreachable default, matching upstream's switch lifting.
Irreducible flow retains transfers; unresolved calls retain conservative effects.
Likely argument hiding is withdrawn when it would discard computations.

The AST has an independent executable tape, assignment checks and effect traces.
Assignment dataflow uses dense columns for values read by checked statements,
so eliminated stable instruction IDs do not inflate its matrices. The
intersection/union equations, ordered read checks and matrix bound are retained.
Emitted-C tests separately exercise fields, floating bits, signed boundaries,
loops, class layouts and result pairs. They do not prove arbitrary output is a
complete recompilable translation unit.

## Remaining differences

* **Decoder and representation:** Zydis replaces iced-x86 for x86-64; ARM64 uses
  a native V decoder. V arenas and scalar lane IDs change IR dumps, names and
  some diagnostics. The x86 instruction fingerprints use Zydis vocabulary.
  Scalar IR values are limited to 64 bits; upstream has
  first-class values up to 512 bits. Vector semantics use scalar lanes, so wide
  simplifications operate on a different representation. Output byte
  compatibility is not claimed.
* **Storage and scheduling:** optimization retains stable IDs and `nop`
  tombstones, rebuilding some use lists and owned caches instead of reproducing
  upstream's compaction and reusable scratch/spare storage. Discovery uses
  sparse maps over 64-bit addresses and sequential internal worklists. Import
  and global names are cached per preparation and return owned strings, rather
  than using the source packed-name arena and allocation-free lookup contract.
  Export parallelism is retained. Bench/selfcheck reuse one preparation across
  bounded output batches; profiling found substantial repeated work in the
  former per-batch preparation. A substantial performance gap remains on the
  measured medium input, so performance parity is not claimed.
  The [Ghidra benchmark](GHIDRA_BENCHMARK.md)
  measures a separate, small ELF corpus.
* **Instruction boundary:** unsupported x87/MMX/EVEX-AVX512/XOP and other forms
  remain explicit unknowns; some AES and reciprocal operations are opaque
  intrinsics. ARM64 pointer authentication, SVE/SME, exclusive/LSE atomics,
  FP16/FP128 arithmetic and unlisted NEON/system forms also remain explicit
  unknowns. Exact forms, FP assumptions and CPU skips are documented in
  [SUPPORTED_INSTRUCTIONS.md](../SUPPORTED_INSTRUCTIONS.md). REP zero-count
  address-size behavior retains the source CPU premise, with known host
  differences reported by tests.
* **Execution model:** static code, the platform ABI and sequential memory are
  assumed. x86 LOCK operations and ARM64 ordered barriers do not simulate a
  concurrent-memory model. FP modeling uses the default control environment,
  without arbitrary exception delivery or rounding state.
* **Debug data:** readers recover supported ranges, names, types and signatures;
  they are not complete DWARF location-expression interpreters or source debuggers.
* **Image metadata:** the original Mach-O fixture checks import slots, stubs and
  function classification. V does not mirror the original `Import.defined_at`
  field. No decompiler consumer was found in the pinned original, but complete
  metadata API/schema compatibility is not claimed.
* **Project compatibility:** native metadata additionally binds SHA-256. The
  quick hash matches upstream, but arbitrary upstream project/fingerprint
  migrations are not guaranteed compatible. Project constant expressions use
  checked signed 64-bit arithmetic; catalogue constants use signed 128-bit data.
* **Resident refresh:** prepared facts persist between requests. Validated
  replacement state and output hashes track actual changed functions across
  generations. Refresh reanalyzes/renders the whole program; dependency-driven
  incremental recomputation and its performance have not been reproduced.
* **Validation scope:** native instruction, scalar rewrite, generated graph,
  parser grammar, emitted-C and CLI regressions are included. Four original
  small-corpus variants and a committed upstream Mach-O fixture have repeatable
  parity checks; see [PARITY.md](PARITY.md). The recorded `a92a828` run predates
  ARM64 integration: it passed 83 native suites and four CLI suites and completed
  eight medium x86-64 inputs with zero verification failures. Those medium
  results comprise seven strict passes and Lua with 23 explicitly qualified x87
  unknowns shared with the original. This historical record does not validate
  the combined ARM64 integration or an ARM64 host. See
  [VALIDATION.md](VALIDATION.md) and [the result record](validation-record.json)
  for exact source/input identities, skipped samples and original-test limits.
  Seventeen entries in the original 29-entry corpus remain unperformed; they
  represent 16 additional distinct executables. No full corpus or performance
  parity is claimed.
* **Runtime:** ownership checking and the default GC are the supported setup;
  there is no `-gc none` guarantee. CI is configured for Linux x86-64 and ARM64
  hosts; the historical validation record above covers Linux x86-64. Reading
  PE/Mach-O is distinct from validating Windows/macOS host builds.

## Checks

`make check` runs ownership checking and formatter verification. `make test`
compiles each V test separately with `-ownership`, rejects allocator diagnostics
even on exit 0, and runs seven CLI integration suites, including the cross-host
ARM64 fixture and the original x86-64 source oracle. Individual compilation
avoids reliance on a V test-driver build that may itself lack ownership support.
A deliberately invalid fixture must fail with a use-after-move diagnostic.

`selfcheck`/`--verify` report structural validity, concrete matches/skips,
modeled effect-trace matches/limits, AST comparisons and frame checks separately.
A skipped or step-limited run is not a complete equivalence match. All checks
are bounded tests, not proofs.
