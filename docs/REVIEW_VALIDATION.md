# Review follow-up: implementation and validation

Recorded **3 December 2026**. This work addresses the review's first five
tracks: correctness/build reliability, analyst corrections, instruction
semantics on existing targets, debug/type recovery, and reproducible quality
measurement. **Point 6 is excluded**: this is not a full debugger, additional
processor platform, collaborative database, or extension-ecosystem delivery.

## Revision and evidence identity

The initial measurements used a **modified working tree based on
`1056b9cf174c6e0e771f8b65f367c02389f2c5c0`**. They are not measurements of
unchanged `main`. Reports retain the base revision, dirty-tree status, tracked
diff digest, harness digests, binary/reference hashes, settings and tool
identities. Untracked additions are identified in the status; that status alone
is not a content hash of every new source file.

The first production executable measured here has SHA-256:

```text
29e701c06cf0970e6b77f7cb1cd14838a8e0728f9a6ee3f861eef8fddded7e89
```

Its strict comparison is preserved in the
[Decomp baseline](../tests/quality/canary/decomp-baseline.json) and
[comparison baseline](../tests/quality/canary/comparison-baseline.json).
These were derived from an executed report, with paths normalized and the
source-report digest retained. Subsequent changes must compare against these
frozen expectations; regenerating them is not a substitute for fixing a
regression. Raw local reports are
`build/quality-final-canary/report.json` and
`build/quality-production-expanded/report.json`.

The final measurements used implementation commit
`1bb74ab8f4aeee497ede1330695ac57331edf472`. The only untracked file at
measurement time was this validation document. The final production binary,
built with `-ownership -prod -cc gcc`, has SHA-256:

```text
597eeb2986d0d88233107c471be7e454d4e11a07f90802d67336b4e80eb52fc9
```

Its reports are `build/quality-final-verified/report.json` and
`build/quality-production-expanded-final/report.json`. The final strict run
passed all five gates, compared all 12 input/tool pairs with the frozen
baseline, and found **zero regressions or incomparable pairs**. A separate
check of its six Decomp rows against the Decomp-only baseline also passed.

## 1. Compiler reliability and correctness gates

The [compiler build](COMPILER_BUILD.md) pins V to
`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4` and its C bootstrap to
`3f67d2da1a2a220fc0a9ca0ec5ca735230f460cc`. A fresh build succeeded with the
reviewed [map allocation correction](../tools/v-patches/map-rehash-prealloc.patch).
The original crash occurred inside V while ownership code generation grew a
visited-node map. Its preallocated reallocation copied a new, larger byte count
from a smaller old metadata buffer immediately before clearing that data.
Fresh zeroed metadata avoids that invalid copy without weakening ownership.

The protected-page regression fails on the uncorrected allocation path and
passes with the correction. It grows and checks 4,096 entries using the V3
backend; the legacy implementation receives the same source correction.
The setup also builds the default Boehm collector archive from the pinned V
source. A non-production `-ownership` smoke program allocates in the main and
a spawned thread, forces collection, and verifies retained values. Both fresh
bootstrap checks passed; their logs are retained in the compiler directory.
No moving runtime download or application GC bypass is required.

The recorded `make check` passed ownership checking of the CLI and repository
format verification. The negative moved-value fixture was rejected as required.
The full test runner also treats allocator diagnostics as failures even when a
process returns zero. All **131 ownership-compiled V suites** have passing
results: 128 passed the initial complete traversal, and three corrected suites
passed focused reruns. The initial failures were a stale x87 width assertion,
an incorrectly initialized synthetic SSA fixture, and ownership of bytes in an
older override fixture. The two extended SIMD suites were additionally rerun
after EOR3 was added. These local V suites used TCC after ownership checking;
the production build and emitted-C oracles used GCC. CI separately runs the
complete suite with its normal host C compiler on Linux x86-64 and ARM64.

All **eight CLI suites** passed against the final production binary: general
integration, ARM64 integration, library signatures, project subjects,
annotation transfer, program differences, upstream parity and analyst edits.
The analyst-edit suite needed one textual expectation updated for canonical
`uint64_t` argument casts; the expected values/order and native checks remain
unchanged. The independent quality harness also passed **91 tests**.

The upstream CLI suite checked four hash-bound original corpus variants and
passed **480,672 independent source/emitted-C comparisons**. Its behavioral
population is 12 selected functions from `m.c`, each with 14 boundary and
10,000 deterministic random inputs, across source O0/O2 and emitted O0/O2.
That is selected-workload evidence, not completion of the entire upstream
corpus or all C++ behavior.

## 2. Analyst control and safe reanalysis

[Analysis overrides](analysis-overrides.md) cover function entries/bounds,
code/data ranges, returning/nonreturning behavior, indirect call/jump targets,
jump-table assertions, and function/call-site scalar storage conventions.
They are binary-bound assumptions with provenance in `analysis.jsonl`.

The edit path validates the resulting model before publishing an atomic log
replacement. Dry runs and rejected edits preserve the saved log and resident
token; revision checks reject stale writers. Repairing an old assumption may
exclude only the assumptions explicitly replaced or retracted from the
comparison baseline. New assumptions cannot excuse their own failures.
The expanded register bank also reaches the override parser and effect checks:
all 309 valid x86 effect names fit a complete clobber declaration, while input
size remains bounded by the shared register count.

## 3. Concrete instruction semantics and independent checks

The [instruction table](../SUPPORTED_INSTRUCTIONS.md) is the exact support
contract. x86 now models 32 ZMM registers, eight opmasks, selected EVEX forms,
MMX, VSIB gathers/scatters, and complete physical x87 values. ARM's existing
register IDs remain unchanged. Register sets, analysis storage widths, names,
caller effects and x87 result fragments were audited across these boundaries.

| Independent x86 fixture | Recorded cases | Integration checked |
| --- | ---: | --- |
| MMX | 77 forms × 24 = **1,848** | CPU results against original and optimized IR |
| Opmask | 53 × 24 = **1,272** | Register values and defined arithmetic flags |
| EVEX | 271 × 12 = **3,252** | All destination bits, masks, memory, source aliases; IR, AST and representative emitted C |
| VSIB gather/scatter | 64 × 12 = **768** | Signed/overlapping indices, disabled invalid addresses, mask clearing, memory, IR/AST/emitted C |
| x87 instructions | 105 × 24 = **2,520** | Physical 80-bit values, TOP/tags, defined status, memory, RAX/EFLAGS and checked AST |

The whole-instruction x87 suite also passed **96 native-backed emitted-C
cases**, including 384 returned value/status checks and full memory comparisons.

The [x87 runtime](X87_RUNTIME.md) uses integer-based Berkeley SoftFloat extF80
operations, retaining precision, rounding and exception state. Its separate
oracle passed **196,817 comparisons**: 196,800 native hardware comparisons and
17 independently specified portable vectors. Those 17 vectors also passed on
an AArch64 executable under QEMU. All five x86 instruction-fixture generators
reproduced their committed C sources byte-for-byte with LLVM 19.

**x87 status qualification:** 48 instruction cases, covering four FCOMI/FUCOMI
variants with prior C1 set, observe C1 preserved on the AuthenticAMD validation
host. Intel and AMD manuals specify C1=0, which the implementation follows.
Only that bit is excluded in those 48 comparisons; all other state is compared,
the fixture reports the qualification, and a separate regression checks the
documented-zero premise. These are not 2,520 complete native-status matches.
No such exclusion applies to the arithmetic-runtime oracle.

ARM scalar LSE validation covers **10,240 cases across 160 forms**, plus
**1,760 emitted-C cases at both O0 and O2**. Additional SIMD recovery covers
**2,016 cases across 126 forms**, with **8,064 emitted-C limb checks**. This
includes the measured EOR3 gap: 128 cases across eight register-alias forms,
plus 32 portable emitted-C checks. A QEMU target without SHA3 safely ran the
1,888 baseline cases and skipped native execution of those 128 SHA3 cases;
the portable semantic checks remain available.
Local AArch64 oracle records came from independently compiled executables under
QEMU, not native ARM hardware. PAC operations retain exact dependencies and
ordered effects; concrete authentication is unavailable without keys and a
runtime model. Exclusive reservations, unlisted x87/EVEX forms, and other
documented gaps remain explicit rather than becoming fabricated semantics.

## 4. Debug information and recovered output

[Debug recovery](DEBUG_RECOVERY.md) adds validated ELF debug companions,
compressed DWARF, Mach-O/dSYM identity checks, cross/type-unit references and
supported split DWARF. Local-variable locations retain PC intervals and pieces;
unsupported expressions remain unknown. PDB handling preserves Windows LLP64
widths and supported location ranges, gaps and callback types.

Pipeline integration uses supported scalar signatures and proven local
locations in emitted output. A callback prototype affects an indirect call only
when SSA proves the target is the unchanged incoming callback parameter;
analyst interface assertions take precedence. Arbitrary aggregate/vector ABI
reconstruction and general optimized-variable recovery are not claimed merely
because additional metadata can now be read.

## 5. Maintained quality measurements

The frozen [canary](../tests/quality/canary/README.md) contains two GCC O2 ELF
inputs and four authored flow inputs across x86-64/ARM64, including stripped
flow twins. Decomp and Ghidra 12.2 completed every required workflow in two
fresh-process repetitions. Six source-oracle functions per compiled input
check returns, memory writes/canaries, ordered callback calls/arguments, and
floating-point result bits at emitted O0 and O2.

The headline is **6,144/6,144 comparisons per tool per repetition**:
two inputs × six functions × 256 inputs × two emitted optimizations.
Across both tools and both repetitions, **24,576/24,576 planned comparisons
executed and matched**, with zero mismatches, execution failures or skipped
planned samples. Repeating deterministic samples does not increase breadth.
The emitted C and independent original C run on the host; this is distinct
from native target-instruction execution.

| First production canary metric | Decomp | Ghidra |
| --- | ---: | ---: |
| Independent reference entries found | 75/75 | 74/75 |
| Selected pseudocode responses | 68/68 | 68/68 |
| Marked responses | 0 | 0 |
| Authored CFG edges matched | 66/66 | 66/66 |
| Unknown instruction sites | 0 | 0 |
| Explicit opaque sites | 2 | 0 |

The two Decomp opaque sites retain PAC dependencies in authored fixtures and
are not counted as executed source-oracle evidence. Reference-entry-assisted
pseudocode retrieval is separate from unassisted discovery. Compiled symbol
inventories are partial, so unmatched discoveries are not automatically false
positives.

The full build produced **120 inputs: 116 compiler configurations plus four
authored flow fixtures**, with zero build failures or toolchain skips. Building
120 inputs does not mean measuring every one. The final expanded production
run measured **26 inputs**, returned **815/815 selected outputs**, and matched
**5,632/6,144 planned behavioral samples**. The other **512 samples were
explicitly skipped** for four PE/Mach-O callback functions without an executable
recovered interface. There were no executed mismatches or execution failures;
this broader run does not satisfy the strict complete-behavior gate.

The final expanded report has **811 unmarked and four marked outputs**, with
**zero unknown, two opaque and zero unclassified instruction sites** among
11,564 observed sites. The initial report's EOR3 marker is resolved. The four
remaining marked outputs are unproven ARM C++ virtual tail dispatches; their
targets remain explicit unresolved transfers. The two opaque sites are the
authored PAC cases. All four previously timed-out C++/scale cases finished
within the unchanged 30-second request and 240-second workflow limits; the
slowest final decompile request was approximately 14.4 seconds.

Readability review, complete compiled CFG answer keys, and analyst-edit latency
remain unmeasured. See the
[benchmark contract](QUALITY_BENCHMARK.md) for population and skip accounting.

## Completion record

| Gate | Current recorded status |
| --- | --- |
| Complete ownership V suite | **PASS:** all 131 suites have passing results, including three corrected focused reruns and the later expanded SIMD checks |
| Eight CLI integration suites | **PASS:** all eight against the final production binary; the analyst-edit text expectation was corrected and rerun |
| Whole-instruction x87 emitted C | **PASS:** 96 native-backed cases, 384 returned value/status checks, and memory comparisons |
| Final production identity and frozen-baseline comparison | **PASS:** final digest above; 12 input/tool pairs comparable, zero regressions, stable repeated quality and 24,576/24,576 matched samples |
| Expanded report after measured EOR3 correction | **MEASURED:** 26/26 workflows, 815/815 outputs, zero unknown sites; four unresolved virtual dispatches and 512 behavioral skips remain explicit |

This record reports local evidence. It does not establish remote CI outcomes,
full instruction coverage, full-corpus behavioral correctness, or Ghidra
platform parity.
