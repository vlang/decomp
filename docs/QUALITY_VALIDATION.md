# Quality benchmark implementation validation

This record describes validation of the new benchmark on **2 December 2026**,
based on Decomp `f1670e1b8eb076dc1dcfb225a6d9fa6e33caaafa`. It is **not a
completed Decomp/Ghidra comparison**: the pinned V compiler failed while building
the current Decomp CLI. The machine-readable scope, identities, counts, and
artifact hashes are in [quality-validation.json](quality-validation.json).

## Harness and corpus checks

`make quality-test` passed **80 tests**. These include real C compilation and
execution, deliberately incorrect returns/memory/callback traces, source-hash
changes, missing implementations, timeouts and process cleanup, discovery
pagination, malformed/truncated exports, incomplete references, CFG block
splitting, repeat failures, baseline population changes, and stale human reviews.

The quick corpus built **12 inputs** on the available Linux x86-64 host: eight
GCC C/C++ variants and four authored x86/ARM64 ELF fixtures. Eight requested Clang
variants were explicitly skipped because that toolchain was unavailable. The
full compiler matrix separately built **20 of 116 requested configurations**,
with 96 explicit toolchain skips and zero build failures. These include the
hosted C/C++ workloads and the 256-function scale input. The four authored flow
cases do not require a compiler and are added separately by the full runner.

Independent `readelf`/`objdump` checks verified the authored ELF symbol sizes,
x86 block edges, and jump-table displacements. ARM branch-immediate checks
verified the authored branch and address-taken targets. Symbol-stripped twins
retain the same mapped bytes as their unstripped inputs.

## Real Ghidra validation

The Java exporter compiled and ran against the official **Ghidra 12.2** release
with **Temurin JDK 25.0.5.1+2**. Both downloaded archives were verified against
their official SHA-256 digests. No system installation was changed.

The final runner invocation used five inputs, two fresh-process repetitions,
64 source-oracle inputs per function and emitted optimization, and the required
comparison/behavior gates. All Ghidra workflows completed, and their repeated
quality counts agreed.

| Input | Ghidra discovery matched / independent reference | Selected unmarked pseudocode | Independent CFG edges matched |
| --- | ---: | ---: | ---: |
| Core GCC x86-64 ELF `O2`, debug | 22/23 | 21/21 | Unmeasured: no compiled CFG answer key |
| Authored x86-64 ELF, symbols | 8/8 | 7/7 | 19/19 |
| Authored x86-64 ELF, stripped | 8/8 | 7/7 | 19/19 |
| Authored ARM64 ELF, symbols | 7/7 | 6/6 | 14/14 |
| Authored ARM64 ELF, stripped | 7/7 | 6/6 | 14/14 |

All four authored-flow inputs had zero extra or missing CFG edges after the
documented normalization of harmless fallthrough block splits. They also had
zero false discovered functions against the complete authored inventories.
The compiled C reference inventory is partial, so its false-positive count
remains unmeasured.

For the compiled C input, all six independent source-oracle functions passed:
**768/768 comparisons** per fresh-process repetition (six functions × 64 inputs
× emitted `O0`/`O2`). There were zero mismatches, failed executions, or skipped
planned samples. The two repetitions executed 1,536 comparisons in total; the
headline score deliberately retains the 768-sample population rather than
counting repeated deterministic inputs as additional breadth. Seventeen other
reference functions remain behaviorally unmeasured.

The core export contained 355 instruction sites, with zero classified unknown
or opaque sites. That observation does not independently validate every
instruction form. Human readability review and live Decomp edit latency were
not performed.

Live integration found and fixed two harness problems: Ghidra's recovered
callback typedef needed its exact scalar declaration for compilation, and its
listing split a switch-dispatch block differently from the authored reference.
The fixes add a type declaration and conservative CFG normalization; they do
not rewrite emitted function bodies or implement unknown effects. High-level
switch/default metadata is retained separately from raw machine CFG edges.

## Decomp build blocker observed during this run

The repository-pinned V revision
`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4` failed compiling the current CLI with
`-ownership -no-parallel -cc gcc`. The compiler reported invalid memory access
in `ownership_collect_synthetic_drop_types` and `VMapData` rehashing. Rebuilding
that same compiler without preallocation, with both no-GC and Boehm-GC compiler
configurations, reached the same failure. Ownership mode was retained, and no
production source or compiler implementation was modified.

Consequently, every Decomp measurement in the final report is explicitly
skipped. The runner returned **exit status 1** because `--require-comparison`
correctly rejected the missing Decomp workflows. The independent behavior gate
passed for the executed Ghidra subset. This failed comparison gate is expected
evidence of the build limitation, not a passing parity claim.

Subsequent platform work supplies a checked-in, fingerprint-verified compiler
[compatibility patch](OWNERSHIP.md#compiler-compatibility-patch) for that map
metadata allocation path, and the complete CLI builds with ownership enabled
under the prepared compiler. That later build does not change any measurement
or skipped execution recorded in this report; a new comparison run is required
to obtain Decomp quality evidence for the updated revision.

The new CI workflow tests the harness independently on both Linux host
architectures. Its manual comparison job retains the pinned compiler and
Ghidra identities, gates, and failure artifacts. No remote CI result is claimed
by this local validation record. See [QUALITY_BENCHMARK.md](QUALITY_BENCHMARK.md)
for commands and the measurement contract.
