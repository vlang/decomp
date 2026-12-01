# Validation against the original implementation

**Tested application source `a92a828` passed all 83 native V suites, all seven
production gates, and the normal-CI application build plus all four CLI suites.
The same workload of 480,672 source/emitted-C function comparisons passed in
both application configurations.** The exact-source final audit has no
findings. All eight selected medium inputs completed with zero verification
failures: seven strict zero-unknown passes and Lua with 23 unknown x87 effects
shared by the original. Lua's raw strict result remains false.

The latest correction removes nonsemantic bitmap padding from the assignment
solver's top state. A reverse-layout regression passed at `84b898e`, failed
at the first projection revision `1ceb828`, and passes with the corrected
mask at `a92a828`. Earlier full gates and corpus observations remain recorded
under their actual revisions; they are separate from the final-source results.

This report records completed validation through 2026-12-01. Its companion
[structured record](validation-record.json) retains exact commands, source and
artifact hashes, selected results, and historical observations. Evidence paths
are relative to the V repository; paths beginning with `../` refer to adjacent
validation artifacts. The tested application revision below remains the
validation target when this report is added in a later documentation commit.

## Source and toolchain identity

| Item | Exact revision or identity |
| --- | --- |
| User-supplied V baseline | `a2a2bdf31b8977e491cfd9fea9d2ce47d79fbecd` |
| Tested V application source | `a92a82817d5f1bf4e30885f3ecc4b0fa6ca6b47f` |
| Tested source tree | `06e5d9d62ec4e697f0192e2e103cc83b24bec8ef` |
| First assignment-projection checkpoint | `1ceb8280faafd907ea833b2780ddc5f1e09ca571` |
| Original Rust reference | `b64727aded1f6bcd60d866de425a349978522f7b` |
| Pinned V compiler source | `bcc7f9b287e07a8f2dbaaeed4b01c659445840a4` |
| Tested production binary | `bin/decomp-prod-a92a828` |
| Tested production SHA-256 | `2e9a0b15762df3508ffd5f348494e8678c8bcdd360ea44bda857872881762421` |
| Tested normal-CI binary | `bin/decomp-ci-default-a92a828` |
| Tested normal-CI SHA-256 | `27ccc458480b37ca5120ba035e3a5b85ac6d6b62b931824a390266e48cd8c4cf` |
| Original Rust test toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |

Application and native tests use the actual `-ownership` compiler flag. The
production command uses `-ownership -prod -cc gcc`; the normal-CI application
configuration uses `-ownership -cc cc -cflags '-pipe -g0'`. Default GC remains
enabled. Allocator diagnostics cause failure even after a successful process
exit, and the negative fixture must reject use after move. These are tested
contracts, not a proof of every memory-management property.

Evidence: `Makefile`, `tests/run.py`, `docs/OWNERSHIP.md`,
`build/production-a92a828.json`, `build/ci-default-a92a828.json`,
`build/validation-audit-a92a828-final.json`, and
`../upstream-recovery/summary.json`.

## Current-source validation matrix

| Gate at exact source `a92a828` | Recorded result |
| --- | --- |
| Focused assignment suite | **All eight tests passed**, retaining the six projection regressions and adding the reverse chain plus 63/64/65-column boundaries |
| Same reverse-chain fixture across checker versions | `84b898e` passes; `1ceb828` reaches the 10,000-pass cap; corrected `a92a828` passes |
| Production application build | **Passed**, `-ownership -prod -cc gcc` |
| Ownership and formatting check | **Passed**, `make check` with pinned V |
| Negative move fixture | **Rejected as required**, expected compiler exit 1 |
| Four production CLI suites | **All four passed** |
| Independent original-source/emitted-C workload | **480,672 function comparisons passed in each application configuration**; these are repeated executions of the same workload |
| Native V suite inventory | **83 of 83 unique suites passed**, with exact inventory and source/compiler provenance verified |
| Normal-CI application build and four CLI suites | **Build and all four suites passed** |
| Eight selected medium inputs | **All eight completed with zero verification failures**: seven strict passes and Lua with 23 shared x87 unknowns; Lua retains `passed: false` |

The four CLI suites are `tests/integration.py`, `tests/libsig_integration.py`,
`tests/project_subjects.py`, and `tests/upstream_parity.py`. The independent
byte-count regression checks bench and selfcheck against exported function
bodies plus one shared header. The final audit verifies all 83 unique suites,
three completed native shards, compiler/ownership provenance, completion
markers and allocator checks, without missing, repeated or cross-revision
results. Normal-CI validation separately rebuilds the application and reruns
its four CLI suites; it does not duplicate the native count. The production
executable and oracle report were restored afterward.

Current evidence: `build/validation-audit-a92a828-final.json`,
`build/a92a828-tests/part-{0,1,2}.json`, `build/production-a92a828.json`,
`build/ci-default-a92a828.json`, their command logs, and
`build/assignment-padding-probe/evidence.json`. The final audit SHA-256 is
`1002ece8f7125cda9bf53c150fb3b0e660e9938fde53a6edb7ff5121ffd7fc2d`.

### Historical checkpoints

The earlier `489a006` and `84b898e` checkpoints each completed 82 native suites;
`1ceb828` completed 83. Their earlier gate and oracle manifests remain
versioned under their actual revisions in workspace evidence. The structured
record preserves historical medium observations and focused probes alongside
the final repository gates. `84b898e` exposed the full SQLite O3
assignment-bound failure and a distro timeout. `1ceb828` corrected the size
problem and passed O3, Os and O0, but a subsequent padding regression required
the fresh `a92a828` validation. Earlier observations are not added to the
selected coverage count or substituted for any final-source result.

Evidence: the versioned repository audits and production/normal-CI manifests,
`../corpus-validation/1ceb828-medium-summary-partial.json`, and the historical
observations retained by `../corpus-validation/final-medium-summary.json`.

## Confirmed corrections since the supplied baseline

These changes respond to reproduced failures or direct comparisons with the
pinned original. Permanent tests retain counterexamples and, where applicable,
negative cases that must remain conservative.

| Area | Corrected behavior | Source and permanent regression |
| --- | --- | --- |
| Narrow tail arguments and preserved registers | Use the callee's read width for a narrow tail argument; unchanged same-register phi arms preserve their register while computed arms remain observable. | `analysis/interface_check.v`, `analysis/interface_test.v`, fortified fixture in `tests/integration.py` |
| Floating-point bits | Preserve the original's NaN selection, payload, sign, quieting, invalid-result and conversion behavior in the evaluator and emitted helpers. | `ir/float.v`, `ir/prelude.h`, `ir/float_parity_test.v` |
| Merged return state | Keep return-register snapshots observable before interface recovery. The original O0 `avg` fixture must retain its XMM result instead of returning the integer loop counter. | `ir/optimize.v`, `ir/ssa_test.v`, `tests/upstream_parity.py` |
| Return-use accounting and join splitting | A return snapshot is a full-width consumer and a nonlocal exit value escapes. This prevents unsafe phi narrowing, deletion of a returned safe quotient, and invalid dominance after join splitting; genuinely unobserved values remain removable. | `ir/values.v`, `ir/control_undo.v`, `ir/ssa_test.v`, `ir/control_recovery_test.v` |
| Large-function definite assignment | Project the dataflow domain onto values actually read by checked statements, retaining original IDs for validation and diagnostics. Keep join, loop, ordering, unreachable-read and resource-bound semantics; reject invalid reads even when no valid domain columns exist. | `ir/ast_assigned.v`, six tests in `ir/ast_assigned_test.v`, exact `sqlite3VdbeExec` probe |
| Assignment top-state padding | Restrict every top state to valid compact columns so unused bits cannot consume the fixed-point iteration budget. Keep entry zero, full words intact and both resource limits unchanged. | `ir/ast_assigned.v`, reversed-chain and 63/64/65-column tests in `ir/ast_assigned_test.v` |
| Continue through a switch | A plain continue targets the nearest loop, skipping switch scopes. Continue across an inner loop still requires a label. This corrected four real Lua verification failures without weakening other transfer checks. | `ir/regions_verify.v`, `ir/regions_test.v`; original `fd-structure/src/verify.rs` and `tests/shapes.rs::switch_in_loop_continue_and_break` |
| Zero-count shifts and rotations | Preserve flags and operand reads, suppress the spurious memory store, and retain required zero-extension for a 32-bit register destination. | `lift/scalar.v`, `lift/extended.v`, `lift/extended_test.v` |
| Exhaustive immutable tables | Use an unreachable default only after a proven table has all successors represented. Mutable, heuristic and incomplete tables retain the dynamic fallback. | `lift/lift.v`, `lift/tables_test.v`, original-source `sw_sparse` oracle |
| Table scan budgets | A limit of 1,024 scanned entries is not proof of a selector bound. A real mask-proven 1,024-entry table is still accepted. This deliberately retains conservative behavior at an unsound edge also found in the pinned original. | `discover/table_proof.v`, `lift/tables_test.v` |
| Mach-O metadata | Match stubs to actual pointer slots, reuse dyld imports, classify executable symbols by instruction sections, and avoid invented slot-zero matches when a stub cannot be decoded. | `image/macho.v`, `image/macho_parity_test.v`, original committed ARM64 fixture under `image/testdata/` |
| Unsupported x87 state | Retain all eight floating roots plus control/status/tag roots as conservative inputs and outputs. Preserve the old RAX dependency for `fnstsw ax`; memory stores retain a read dependency. Arithmetic remains explicitly unknown. | `thirdparty/zydis/decomp_adapter.h`, `x86/model.v`, `x86/decode.c.v`, `lift/lift.v`, `lift/lift_test.v`; original `fd-x86/src/cx.rs` |
| Other unsupported instructions | Retain original conservative supplements for state save/restore, EMMS/FEMMS/MMX, partial-register writes, memory writes, and system-call ABI effects. Existing concrete handlers continue to dispatch normally. | `lift/lift.v`, exact-encoding regressions in `lift/lift_test.v`; original `fd-x86/src/cx.rs` |
| Reused program preparation | Prepare the complete program once for bench/selfcheck and reuse immutable facts across bounded output batches. | `cmd/decomp/main.v`, `pipeline/parallel.v`, `pipeline/parallel_test.v` |
| Borrowed metadata lookup | Avoid deep-cloning complete discovered function graphs when a lookup only needs an address or name. | `lift/lift.v`, `pipeline/demand.v`, `docs/OWNERSHIP.md`; generated-C and 181-function complete-result comparisons under `../profile-results/lua/` |
| Shared declaration accounting | Standalone results keep their type declarations; export continues writing one shared `types.h` referenced by function output. Bench/selfcheck intentionally omit repeated declarations from each batch result and count the shared declarations once. | `cmd/decomp/main.v`, `pipeline/parallel.v`, `pipeline/parallel_test.v`, `tests/integration.py` |
| Ownership-safe fixture reuse | Explicitly clone fixture bytes retained across an owning file write in the project-name test. | `pipeline/project_names_test.v`, commit `d1679f5` |

The main correction groups were committed as `62ffa83`, `010cfc3`, `30327a2`,
`144d2af`, `078b69b`, `1d4e51d`, `84b898e`, `1ceb828`, and `a92a828`. `docs/PARITY.md` records the
permanent regression map in the repository.

### Historical projection proof at `1ceb828`

The previous full SQLite O3 run rejected `sqlite3VdbeExec` at `0xf0590` because
one statement-dataflow matrix exceeded the existing 128 MiB limit. The pinned
original passed its same-byte O3 input with no verification or internal
errors. V sized its matrices by every stable instruction ID plus every local,
including instruction slots retained after optimization. The original's
assignment checker operates over printed AST variables.

The correction keeps one column for each valid value read by a statement that
the checker examines. Projection onto those columns commutes with both
intersection at joins and union with definitions, so the retained values have
the same must-analysis equations and fixed-point result. Definitions from all
blocks still contribute to the existing unreachable-read policy. Entry state,
loop iteration, statement ordering, raw-ID validation, diagnostic ordering and
the resource guard remain unchanged. An empty valid domain now still reaches
the read checks, fixing a separately reproduced invalid-ID acceptance.

The focused probe uses the exact original O3 bytes, native-image lift,
entry-fact optimization, structuring, AST lowering, and an explicit AST check.
It does not run whole-program preparation or concrete execution. Its
instrumented checker differs from the committed checker only by a dimensions
log; the remaining copied IR sources match. Before and after have identical
statement dimensions:

| Exact `sqlite3VdbeExec` measurement | Value |
| --- | ---: |
| Stable instruction IDs / locals | 249,444 / 19,802 |
| Raw value domain / actually read values | 269,246 / 87,731 |
| Statements / statement blocks | 167,645 / 4,805 |
| Old bytes per matrix | 161,717,080 |
| Projected bytes per matrix | 52,701,240 |
| Unchanged bytes allowed per matrix | 134,217,728 |

The old probe failed with the production diagnostic in 81.248 seconds; the
corrected probe exited 0 in 83.709 seconds. The corrected log records both the
checker invoked during lowering and the explicit final check, so it did not
skip verification. The bound remains per matrix: incoming, outgoing,
generated and auxiliary storage are separate allocations. The observed peak
RSS was 1,013,060 KiB after the correction; this single probe is not a general
performance claim.

Six permanent tests cover sparse instruction/local IDs, one-arm and both-arm
joins, the first loop iteration, unreachable reads and definitions anywhere,
invalid reads in an empty domain, and RHS obligations for unused results with
ordered diagnostics. The sparse-domain and empty-domain tests failed before;
all six passed afterward with `-ownership`, and allocator diagnostics were
clean. The exact input SHA-256 is
`9860730e7ae67dd2b76519e1ef44d567c71e33c98a652c08b62e321f34deea5d`.

Evidence: `build/assignment-probe/evidence.json`, its source/binary/log hashes,
`build/assignment-probe/raw-{before,after}.{json,log}`,
`build/assignment-probe/test-{before,after}-{compile,run}.log`, and the original
`../upstream-fast-decomp/crates/fd-emit/src/assigned.rs`. The separate full
production O3 result at `1ceb828` confirms that first correction in the complete
pipeline. The final `a92a828` O3 rerun has now also passed all 1,575 functions
with zero unknown effects and zero verification failures.

### Padding correction at `a92a828`

Projection preserves the equations for queried bits, but the first
implementation still initialized unused bits in the final word to one. On a
reverse-layout chain those padding bits changed one block per sweep after
entry cleared them, potentially exhausting the unchanged iteration limit even
when the queried assignment state was settled.

The exact fixture evaluates all 64 raw values at entry, reads only value zero,
and traverses 10,002 jump blocks laid out opposite execution order. Every
block is reachable. The same 10,068-statement fixture produced:

| Checker | Result | Run seconds |
| --- | --- | ---: |
| Original raw-domain `84b898e` | Pass | 0.032 |
| First compact-domain `1ceb828` | Failure: did not settle in 10,000 passes | 15.158 |
| Corrected `a92a828` | Pass | 0.033 |

The correction builds top from valid compact bits only, clones it into both
initial flow matrices and nonentry states, and retains an all-zero entry.
Zero columns and complete 64-bit words avoid invalid indexing and shifts;
partial words mask only unused bits. Generated definitions and intersections
preserve that zero-padding invariant. The 10,000-pass limit and 128 MiB
per-matrix guard are unchanged, so genuine excessive propagation still fails.

The suite now has eight passing test functions: the previous six, the reversed
chain, and positive/missing-last-definition cases with exactly 63, 64 and 65
queried values. The after suite ran in 0.064 seconds with pinned ownership/GCC;
the same isolated fixture passed separately and allocator diagnostics were
clean. Formatting and diff checks passed. These focused timings are diagnostic
observations, not a performance-parity claim.

Evidence: `build/assignment-padding-probe/evidence.json`, its exact source
snapshots, `comparison.json`, `after.json`, and their compile/run logs. The
historical `1ceb828` projection proof is retained unchanged; frozen copies of
its two tracked source files allow its hashes to remain verifiable after the
new correction. The generator records the historical projection and current
padding proofs in separate fields.

### Other focused evidence

The x87 regressions failed before the state correction and passed afterward,
alongside decoder and vector tests. The general unknown-fallback regressions
reproduced missing saved-state inputs, MMX status/tag effects, partial RAX
inputs, and syscall inputs before their correction. Focused lift, vector and
extended-vector suites passed afterward with ownership enabled. A final
formatting pass expanded test literals and optional commas; the completed
82-suite `84b898e` sweep includes those formatted regressions.

The shared-header integration regression failed before its correction with
`186328 != 162850`. The independent export contained 161,732 bytes of function
text and a 1,118-byte type header across 22 functions. The 23,478-byte excess is
exactly 21 redundant copies of that header. The corrected batch suite compiled
with pinned ownership/GCC and passed, retaining all result facts, verification,
errors and body text. The completed `84b898e`, `1ceb828`, and current
`a92a828` production integrations pass this byte-count oracle for bench and selfcheck.

Evidence: `build/semantic-parity/x87-regression-before.log`,
`build/semantic-parity/x87-*-{compile,run}.log`,
`build/unknown-fallback/before-run.log`,
`build/unknown-fallback/focused-results.json`,
`build/unknown-fallback/final-format.json`,
`build/semantic-parity/shared-declarations-before.log`,
`build/semantic-parity/shared-declarations-parallel_test-{compile,run}.log`, and
`build/production-a92a828-integration.py.log`.

## Independent C oracles and small original inputs

The current `a92a828` production and normal-CI runs both passed the same
four-input workload and 480,672 function comparisons. The versioned reports
below preserve those two application configurations without adding their
repeated executions into a larger coverage count.

The committed `tests/upstream/m.c` and `cpp.cpp` are hash-checked copies from the
pinned original. The four input variants are `m-gcc-O0`, `m-gcc-O2`,
`m-gcc-O2-stripped`, and `cpp-gcc-O2`. In both final `a92a828` application
configurations, all four small binary hashes matched the original corpus
records, and every selfcheck and source-symbol discovery check passed.

The emitted functions `udiv10`, `smod7`, `classify`, `nested`, `count_bits`,
`sw_sparse`, `list_sum`, `hash`, `divmod`, `parse_int`, `avg`, and `matmul` were
compiled and compared against independently compiled original C at O2. The
four configurations cross decompilation input binaries built at O0/O2 with
emitted C compiled at O0/O2. The fixed workload totals
**12 × 10,014 × 4 = 480,672 function comparisons per run**. The completed
production and normal-CI executions repeat the same cases; they do not
increase that coverage count. The oracle checks observable results and
relevant memory effects, including output guards, unchanged inputs,
floating-point bits and matrix storage. It supplies real stack storage and
original immutable bytes, varies otherwise unobservable state, and rejects
unknown effects or unresolved indirect transfers in these particular oracles. Inputs avoid undefined
operations in the original C.

This is independent observable-behavior evidence for those functions. It is
distinct from IR-before/after agreement or a successful structural selfcheck,
and it does not cover every recovered function.

Evidence: `tests/upstream/README.md`, `tests/upstream_parity.py`,
`build/production-a92a828-upstream_parity.py.log`,
`build/ci-default-a92a828-upstream_parity.py.log`, and these versioned reports:

| Oracle report | SHA-256 |
| --- | --- |
| `build/upstream/parity-results-production-a92a828.json` | `5f211657f124e29085930e0ffcc99ce79cb36cd5eab66570b3d8163c58947945` |
| `build/upstream/parity-results-ci-default-a92a828.json` | `0b5edac93177c89ce7442e2d24cfece3ab4fe12887ec71c58c8557943c47b249` |

Both versioned `a92a828` reports have no failures. The unversioned
`build/upstream/parity-results.json` was restored to the production result;
the named reports preserve each configuration without relying on that mutable
path. Both command logs record the same 480,672 successful function comparisons.

## Original Rust test outcome

All **106 original test executables** were accounted for without changing the
original source or tests: 99 targets completed successfully and seven targets
reported failures. Their aggregate output was:

| Original Rust result | Count and interpretation |
| --- | --- |
| Reported passed tests | **1,084**, including **39 corpus-dependent early returns** whose missing-input paths did not exercise the corpus checks |
| Failed tests | **44**, all recorded failures originating from refusal of `PTRACE_TRACEME` in the environment |
| Ignored tests | **11**, not executed |
| Documentation tests | **6 passed, 0 failed, 2 ignored**, across 17 documentation-test targets |

The 44 native-execution failures remain failed results; they are not relabeled
as semantic passes. Likewise, the 39 conditional early returns and ignored
tests are not counted as completed corpus validation. Separate V native and C
oracles provide their own evidence but do not substitute for those unexecuted
original checks.

Evidence: `../upstream-recovery/summary.json`, its per-target JSON/log files,
`../upstream-tests.log`, `../upstream-test-targets.json`, and
`../upstream-doc-tests.log`.

## Medium validation at final source `a92a828`

All eight completed runs use production SHA-256
`2e9a0b15762df3508ffd5f348494e8678c8bcdd360ea44bda857872881762421`,
jobs=2, seeds=2 and a 4 GiB address-space limit. All eight exited 0, retained
unchanged executable/input hashes, and reported no runtime allocator
diagnostics or verification failures. Seven are strict zero-unknown passes;
Lua retains its explicit qualification and raw `passed: false` result.
Every row below comes from a terminal observation at the exact final source.

| Input | V functions | Unknown effects | Verification failures | Matched / skipped samples | Output bytes | Wall seconds | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `sqlite-gcc-O2-distro` | 2,236 | 0 | 0 | 299 / 4,173 | 248,511,302 | 777.986 | Strict pass |
| `sqlite-gcc-O2` | 1,681 | 0 | 0 | 298 / 3,064 | 202,946,553 | 571.952 | Strict pass |
| `sqlite-gcc-O2-stripped` | 1,647 | 0 | 0 | 304 / 2,990 | 201,819,317 | 474.863 | Strict pass |
| `lua-gcc-O2` | 786 | **23** | 0 | 50 / 1,522 | 35,014,104 | 84.130 | Completed; **strict result false**, qualified below |
| `minigzip-gcc-O2` | 181 | 0 | 0 | 90 / 272 | 10,171,719 | 16.009 | Strict pass |
| `sqlite-gcc-O3` | 1,575 | 0 | 0 | 302 / 2,848 | 289,266,712 | 606.861 | Strict pass |
| `sqlite-gcc-Os` | 1,952 | 0 | 0 | 366 / 3,538 | 133,096,312 | 318.521 | Strict pass |
| `sqlite-gcc-O0` | 2,679 | 0 | 0 | 504 / 4,854 | 149,251,490 | 362.700 | Strict pass |

The distro and O3 limits were 1,200 seconds; the other completed inputs used
600 seconds. The final distro completion therefore does not erase or relabel
its earlier 600-second timeout. These elapsed times are validation observations,
not controlled performance comparisons. The O3 result accounts for all 3,150
sample slots: the formerly rejected function's two samples are explicit skips,
not additional successful concrete comparisons.

Seven of these eight input hashes match the original catalogue. The local distro
input, SHA-256
`292a8b64dc792bd887ea3966e6b5d3a4ade883f02a829ad1bcd8972deb967606`,
differs from the catalogue and was supplied identically to both implementations.
Discovery counts differ: for example, the reference checked 778 Lua and 1,538
O3 SQLite functions, versus 786 and 1,575 here. Complete discovery parity is
not claimed. The JSON reference summary retains every corresponding count.

Evidence: the eight named JSON/log pairs under
`../corpus-validation/a92a828-production/`,
`../corpus-validation/medium-reference-summary.json`, and the completed
`../corpus-validation/final-medium-summary.json` (SHA-256
`6271adc98b4e45eab2c413025a9a72fa2ca541cf081c73fdccd89e3cddf7053c`).

### Lua's shared x87 qualification

The final production capture retains unknown effects at exactly the same 23
instruction addresses as the original: six in `math_fmod`, six in `luaV_modf`,
and eleven in `luaV_execute`. These are eight `fld`, four `fprem`, four `fnstsw`
and seven `fstp` operations. All seven actual encodings are covered by the
permanent native effect-contract tests, whose fixture hash is unchanged from
the recorded comparison with the original Rust IR.

The CLI dump does not expose effect tables. The evidence is **fresh production
address equality plus tested opcode-effect contracts**, with the earlier
contract comparison explicitly linked by hash. Concrete x87 arithmetic remains
unsupported in both implementations; the raw strict `passed: false` result is
unchanged. This qualification does not turn skips or unknowns into matches.

Evidence: `../corpus-validation/a92a828-production/lua-x87-parity-qualification.json`,
`../corpus-validation/a92a828-production/lua-x87-ir-capture.json`,
`../corpus-validation/lua-x87-rust-summary.json`, and the prior effect comparison
named and hashed by the final qualification manifest.

### Historical observations retained separately

At `84b898e`, SQLite O3 failed the assignment matrix bound at `0xf0590`; its
rejected function received no execution samples. The distro input timed out
after 600.067 seconds with an empty log and no summary. Those remain failed
and unvalidated observations. At `1ceb828`, O3, Os and O0 completed strict
passes, but the later padding regression required another exact-source sweep.
The older `489a006` O0 pass also remains historical.

Detailed counts, diagnostics, times, input/executable hashes and statuses remain
in the versioned JSON manifests under the three earlier checkpoint directories
and in `../corpus-validation/1ceb828-medium-summary-partial.json`. The final
structured record retains these as prior observations without adding them to
coverage or substituting them for any of the eight final-source results.

### Output size and performance interpretation

The old SQLite selfcheck reported 5,193,733,140 output bytes. The old code
actually allocated and counted a copy of the whole-program type declarations
inside every function result; export already wrote those declarations once to
`types.h`. The independent small-fixture oracle above proves this duplication
mechanism. On the same O0 input and the same 2,679 discovered functions,
the final `a92a828` run reported 149,251,490 bytes, a decrease of 5,044,481,650
bytes; the earlier `1ceb828` run reported the same corrected count. This is
consistent with removing the repeated whole-program header; the header was
not separately captured from that large run. It does not exclude remaining
body-size differences. Final ordinary and stripped O2 runs counted
202,946,553 and 201,819,317 bytes, respectively, on different input binaries.

The original Rust SQLite benchmark counted 8,842,443 bytes in a bounded
single-worker run. Its null sink counts final function text and excludes the
common type declarations entirely, whereas the corrected V counter includes
those declarations once. The counters have different scopes and are not an
output-byte parity assertion.

The metadata-borrowing correction was separately checked against complete
results for all 181 minigzip functions: contracts and emitted text were
identical. Generated-C inspection verified removal of the unwanted graph
clones. That supports the particular optimization, not broad performance
parity with Rust.

Evidence: `../corpus-validation/489a006-production/sqlite-gcc-O0.log`,
`../corpus-validation/a92a828-production/sqlite-gcc-O0.{json,log}`,
`../corpus-validation/1ceb828-production/sqlite-gcc-O0.{json,log}`,
`../corpus-validation/sqlite-output-size/small-fixture-before.json`,
`../corpus-validation/sqlite-output-size/rust-bench.json`,
`../profile-results/lua/minigzip-equivalence.json`, and
`../profile-results/lua/generated-c-comparison.json`.

## Remaining validation scope

The original selfcheck inventory contains **29 entries: 17 source builds,
six big release inputs and six MSVC release entries**. The selected inventory
here is the **12 GCC-built variants**, comprising four small and eight medium
inputs. Eleven match the catalogued hashes; the distro SQLite variant differs
and is compared using identical local bytes in both implementations. Result
status remains separate from input inventory.

The following **17 entries remain unperformed acquisition and validation
work**. Two OpenTTD paths name the same executable hash, leaving **16 additional
distinct executables** under the prescribed release choices.

| Remaining entry | Original recipe or release |
| --- | --- |
| `small/m-clang-O2` | Optional Zig 0.17.1 Linux cross-build |
| `small/m-pe-O2.exe` | Optional Zig 0.17.1 Windows GNU cross-build |
| `bin/sqlite-clang-O2` | Optional Zig 0.17.1 Linux cross-build |
| `bin/sqlite-pe-O2.exe` | Optional Zig 0.17.1 Windows GNU cross-build |
| `bin/lua-pe-O2.exe` | Optional Zig 0.17.1 Windows GNU cross-build |
| `big/godot-win64.exe` | Godot 4.3 Windows x64 release |
| `big/openttd-msvc.exe` | OpenTTD 14.1 Windows x64 release |
| `big/ninja-msvc-nortti.exe` | Ninja 1.12.1 Windows release |
| `big/node` | Linux x64 Node release; original measured v24.22.2 |
| `big/bun` | Linux x64 Bun release; original measured 1.3.11 |
| `big/zig` | Linux x64 Zig release; original measured 0.17.1 |
| `msvc/openttd-14.1/openttd.exe` | Same OpenTTD executable as the big entry |
| `msvc/openrct2-0.5.7/openrct2.exe` | OpenRCT2 0.5.7 Windows symbols release |
| `msvc/gzdoom-4.7.1/gzdoom.exe` | GZDoom 4.7.1 Windows release |
| `msvc/sumatrapdf-3.6.1/SumatraPDF-3.6.1-64.exe` | SumatraPDF 3.6.1 Windows release |
| `msvc/obs-studio-33.0.3/obs64.exe` | OBS Studio 33.0.3 Windows release |
| `msvc/obs-studio-33.0.3/obs-browser-page.exe` | Second executable from the same OBS release |

This scope check did not establish download or host blockers. Static analysis
of these PE files does not require Windows or a local MSVC compiler, and the
original no-debug routine does not require their optional PDBs. Several big
inputs have roughly 94,000–189,000 functions in the original's measurements;
their V runtime and memory requirements remain unmeasured. The committed
ARM64 Mach-O metadata fixture and sidecar PDB files are outside the 29-entry
x86-64 selfcheck count.

Scope evidence: original `../upstream-fast-decomp/docs/STATUS.md`,
`../upstream-fast-decomp/docs/CONTRIBUTING.md`,
`../upstream-fast-decomp/scripts/selfcheck_all.sh`,
`../upstream-fast-decomp/scripts/corpus/build.sh`,
`../upstream-fast-decomp/scripts/corpus/fetch_msvc.py`, and
`../corpus-native-build.log`.

The full original corpus, ignored deep sweeps and ptrace-dependent checks
remain outside completed validation. The exercised cases do not prove
arbitrary emitted code equivalent to arbitrary binary input.

Wide vectors retain the port's 64-bit-lane representation. Unsupported x87,
MMX and other encoding families remain explicit unknown effects where the
coverage document says so; conservative state-effect parity is not concrete
execution support. The ARM64 Mach-O fixture validates metadata only, not ARM64
execution. V's import model also does not mirror the original
`Import.defined_at` field. No decompiler consumer of that field was found in
the pinned reference; the Mach-O fixture establishes its tested mappings, not
complete metadata API or schema parity. See `image/image.v` and the original
`../upstream-fast-decomp/crates/fd-image/src/types.rs`. Resident refresh still
recomputes the whole program. Default-GC ownership validation does not
establish a leak-free `-gc none` mode. Full output-byte, performance and
platform-host parity remain unclaimed.

The final evidence selection binds all repository gates and all eight medium
observations to `a92a828` and the exact executable hashes above. The structured
record preserves the `84b898e` O3 failure and distro timeout, `1ceb828` corpus
passes, and before/after assignment probes under their actual sources. Its
assembly checks reject missing, progress-only or mixed-source final selections
and retain null metrics as unreported, not zero.

Implementation scope: [regression map](PARITY.md), [port report](PORTING.md),
[ownership boundaries](OWNERSHIP.md), and
[supported instructions](../SUPPORTED_INSTRUCTIONS.md). The
[structured validation record](validation-record.json) contains the complete
selected observations and their provenance.
