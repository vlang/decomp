# Behavioral parity checks

The reference implementation is fast-decomp
[`b64727aded1f6bcd60d866de425a349978522f7b`](https://github.com/DimitriFourny/fast-decomp/tree/b64727aded1f6bcd60d866de425a349978522f7b).
The V compiler is pinned to
[`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`](https://github.com/vlang/v/commit/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4).
Both the application and native V tests require `-ownership`.

Passing the V suite alone does not establish equivalence with the original.
The checks below combine upstream cases, original binary fixtures, native
instruction execution, structural checks, independent IR/AST execution and
compilation of emitted C against the original C source.

The completed run at `a92a82817d5f1bf4e30885f3ecc4b0fa6ca6b47f` predates ARM64
integration. It passed 83 native suites and four CLI suites on Linux x86-64;
[VALIDATION.md](VALIDATION.md) and [validation-record.json](validation-record.json)
retain its exact source and input hashes, gate results and qualifications. That
historical record also covers eight medium x86-64 inputs and keeps earlier
failed or incomplete runs separately. It does not establish results for the
combined ARM64 integration or the ARM64 host runner.

## Architecture coverage

The pinned Rust reference and original-source corpus oracle cover x86-64.
The V implementation additionally supports ARM64 through its native decoder,
lifters and AAPCS64, Apple ARM64 and Windows ARM64 ABI handling. See
[PORTING.md](PORTING.md#architecture-scope) and
[SUPPORTED_INSTRUCTIONS.md](../SUPPORTED_INSTRUCTIONS.md#arm64-aarch64) for
the supported forms and explicit unknown effects.

ARM64 checks are separate from equivalence with the pinned Rust implementation.
The LLVM-produced [`arm64_fixture.elf`](../tests/fixtures/arm64_fixture.elf)
exercises the complete pipeline through `pipeline/arm64_test.v` and
[`tests/arm64_integration.py`](../tests/arm64_integration.py) on either host.
Its CLI checks cover discovery, verification, register/stack arguments,
floating results, stripped input, project annotations, signatures, exports,
resident services and MCP. `lift/arm64_test.v` also contains a native CPU
oracle for integer, SIMD and scalar floating-point instructions that runs on
ARM64 Linux and explicitly skips on other hosts.
CI is configured for both Linux x86-64 and ARM64; the historical report above
remains unchanged while the combined source is validated separately.

ARM64 floating-point lowering uses the modeled default FPCR environment
(`AH=0`, `DN=0`). Invalid arithmetic produces the positive default NaN;
signaling operands take priority over quiet NaNs, and fused arithmetic checks
the addend before its multiplicands within each group. The fused
zero-times-infinity case and the sign operations of negated instructions retain
their separate rules. These follow Arm's `FPDefaultNaN`, `FPProcessNaNs`,
`FPProcessNaNs3` and `FPMulAdd`
[instruction pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html).
Scalar and NEON lane corrections are represented in the lifted IR, so the
interpreter and emitted C use the guest's rules on either host. A same-width
floating conversion preserves both the normalized bits and floating-result
evidence used by interface recovery. FPCR changes remain outside the modeled
environment, as documented in the supported-instruction report.

## Reproduced translation regressions

| Area | Failure before the correction | Required behavior and permanent regression |
| --- | --- | --- |
| Narrow tail-call arguments | A fortified `__printf_chk` PLT thunk failed contract verification because a 32-bit argument was checked as a 64-bit read. | Tail arguments use the callee's read width. Separately preserved outputs still observe their full width. `analysis/interface_test.v` and the fortified fixture in `tests/integration.py` cover both boundaries. |
| Conditional register preservation | A return phi combining an unchanged entry register with a defined result was incorrectly treated as a read of the entry value. | Unchanged same-register phi arms preserve the register; computed arms remain observable. Positive and negative cases live in `analysis/interface_test.v`. |
| x86 floating-point bits | FMA selected a different NaN operand on the host, and emitted rounding left a signaling NaN unquieted. | The shared V evaluator and C helpers follow the pinned x86 reference's first-NaN, payload, quieting, invalid-result and conversion rules. `ir/float_parity_test.v` checks raw bits and executes compiled C helpers. |
| ARM64 floating-point bits | Shared x86 arithmetic imposed the negative indefinite NaN and x86 operand priority on ARM64 scalar and NEON operations. | ARM64 lowering applies its default-NaN, signaling-payload and fused-operation rules before the result is observed. `lift/arm64_float_nan_test.v` checks raw bits through IR, optimization, AST and compiled emitted C, plus floating-result recovery. The native ARM oracle supplies independent hardware cases when run on ARM64 Linux. |
| Emitted concatenation width | Packing two 32-bit lanes shifted a 32-bit C expression by 32, producing undefined behavior and failing compilation with `-Werror`. | Widen the high operand before shifting, as the pinned Rust emitter does. `ir/emitted_c_test.v` executes compiled concatenations with nonzero high bits, and the ARM64 NaN regressions check emitted NEON lanes. |
| Merged return state | The unoptimized original `avg` function emitted an integer loop counter instead of its floating-point result because dead-code elimination discarded the merged XMM return value before interface recovery. | Return-register snapshots remain observable to optimization. `ir/ssa_test.v` preserves the merged value, and the original-source `avg` oracle checks the emitted result's bits, including negative zero. |
| Return-use accounting | A full-width returned phi could be narrowed to an 8-bit consumer, and a safe quotient observed only by the return snapshot could be deleted. Join splitting could also invalidate dominance of a value observed only at an exit. | Return snapshots count as full-width uses and nonlocal exit values count as escaping. `ir/ssa_test.v` and `ir/control_recovery_test.v` check retained values and the corresponding genuinely unobserved cases that remain eligible for optimization. |
| Switches inside loops | Four functions in the original Lua input failed region verification because an ordinary `continue` through an intervening switch was incorrectly required to have a label. | Continue targets the nearest loop, skipping switch scopes; break still targets the nearest loop or switch. `ir/regions_test.v` ports the original switch-in-loop shape, executes every case through the independent AST, and keeps a negative test for a missing label across an inner loop. |
| Assignment-check capacity | SQLite O3's `sqlite3VdbeExec` exceeded the assignment check's matrix limit because eliminated stable instruction IDs still consumed dataflow columns. An empty value arena also bypassed an invalid-read check. | Track dense columns for values actually read by checked statements, retaining the same intersection/union solver and memory bound. Clear unused padding bits so they cannot delay convergence. `ir/ast_assigned_test.v` covers sparse high instruction/local IDs, incomplete joins, loop entry, unreachable text, unused RHS reads, invalid IDs, diagnostic order, reverse-layout chains and word boundaries. |
| Zero-count shifts | A masked-zero immediate shift of memory emitted a store that the original lifter omitted. | Retain the operand read and flags, omit the memory write, and retain 32-bit register zero-extension. `lift/extended_test.v` covers shifts, rotations, carry rotations and double shifts. |
| Unsupported x87 effects | Decoder access sets omitted parts of upstream's conservative x87 state. `fnstsw ax` also lost its old-RAX input, and memory `fstp` lost a memory-read dependency. | The historical source-parity gate preserved the complete conservative x87 contract. Subsequent concrete x87 handlers retain 80-bit significands/sign-exponents, TOP/tags and control/status; `lift/x87_test.v` checks them against native instructions. Unlisted transcendental/BCD forms keep the fallback, now including both limbs of each register, with exact-encoding bounds in `lift/lift_test.v`. |
| Other opaque effects | Decoder operands alone omitted saved/restored state, MMX status/tag changes, preserved parts of register writes, and system-call ABI effects. | The unknown fallback retains the original state supplements for save/restore families, unsupported MMX/3DNow! forms, partial register writes, memory writes and system calls. Concrete MMX/opmask/EVEX/VSIB handlers now cover the forms listed in `SUPPORTED_INSTRUCTIONS.md`; their native regressions are separate from these conservative fallback checks. |
| Proven switches | `sw_sparse` retained an unresolved jump after its table had been proved exhaustive; its second parameter and result were consequently lost. | Immutable proved tables with every successor represented use an unreachable default, matching upstream. Heuristic, mutable and incomplete tables keep the dynamic fallback. `lift/tables_test.v` and the independently compiled `sw_sparse` corpus oracle cover these cases. |
| Table scan budgets | An unbounded selector with 1,024 plausible entries was mistaken for an exhaustive table, so entry 1,024 reached an unreachable terminator instead of the dynamic continuation. | A scan budget is not a selector proof. `discover/table_proof.v` keeps capped scans heuristic; `lift/tables_test.v` checks the missing entry and separately accepts a real 1,024-entry mask bound. This conservative correction also avoids an unsound edge in the pinned original. |
| Mach-O imports and symbols | The committed upstream fixture produced 21 duplicate/disconnected imports instead of eight pointer slots; the executable header was classified as a function. | Reuse dyld bindings, attach stubs to their decoded slots before symbolic fallback, and classify functions by instruction sections. `image/macho_parity_test.v` also checks ARM64 stub encodings and prevents undecodable stubs from resolving to an unrelated slot-zero binding. |

The sparse-switch regression demonstrates why a successful `selfcheck` is
insufficient by itself: a conservative unresolved fallback can agree with
another stage while still losing information present in the original output.
The native C oracle checks the externally observable function result as well.

The assignment check projects its bitsets onto queried values. Projection
commutes with predecessor intersection and definition union, so removing unused
columns preserves each retained value's assignment state. Reads still precede
their statement's definition, entry state remains empty, and unreachable-text
checking retains definitions from anywhere in the tape. Invalid reads are
reported in statement order, including when the valid queried domain is empty.
Unused bits in the final bitmap word remain zero. A regression with 64 values
defined at entry, one queried value and 10,002 reverse-ordered jumps catches
padding that would otherwise consume the 10,000-pass budget despite all real
assignment state already being known. Positive and negative tests at 63, 64
and 65 queried values protect the last valid bit and full-word boundaries.
The existing 128-MiB limit applies to each dense matrix, not to the combined
memory footprint of its three matrices and auxiliary storage.

## Repeatable gates

```sh
make V=/path/to/pinned/v check
make V=/path/to/pinned/v test
make -B V=/path/to/pinned/v all
./bin/decomp selfcheck build/integration/fixture --no-project --jobs 2 --seeds 1
./bin/decomp selfcheck tests/fixtures/arm64_fixture.elf --no-project --jobs 2 --seeds 1
```

`make check` runs ownership checking and formatting verification. `make test`
discovers every native `*_test.v` suite, compiles each with ownership, checks a
negative use-after-move fixture, rejects allocator diagnostics even on exit
status zero, and runs these seven CLI suites:

1. `tests/integration.py`: decompilation, verification, serial/parallel export,
   fortified imports, projects, resident updates, MCP, stripped and malformed
   input.
2. `tests/arm64_integration.py`: the cross-host LLVM ARM64 fixture and the
   architecture-specific CLI, project, signature, export and service checks.
3. `tests/libsig_integration.py`: native signature building, matching, merging
   and related command behavior.
4. `tests/project_subjects.py`: project subjects and resident generation/change
   behavior.
5. `tests/project_transfer.py`: project comparison, annotation and type transfer,
   and validation of transfer plans.
6. `tests/program_diff.py`: executable, project, data and reference differences.
7. `tests/upstream_parity.py`: original x86-64 corpus inputs and independent emitted-C
   execution, described below.

For storage-constrained environments, `DECOMP_TEST_LOW_DISK=1 make test`
removes a native test executable after it passes. It does not change which
tests run or their assertions.

`bench` and `selfcheck` prepare the complete program once and reuse those facts
across bounded batches of 64 outputs, as export and resident workflows do. The
native `pipeline/parallel_test.v` suite checks complete serial/parallel result
equality across a batch boundary, immutability of retained facts, empty batches,
and isolated per-function errors. This removes measured duplicate preparation;
it does not establish performance parity with the original implementation.

Bench/selfcheck render function bodies without repeating the common type
declarations and count those declarations once. The prior path copied the same
whole-program header into every function result. `tests/integration.py` checks
the byte count against independently exported bodies plus one `types.h`, while
the parallel suite checks that omitting the shared declarations leaves result
facts, verification, errors and body text unchanged. Standalone decompilation
still includes its declarations; export still writes them separately. This
output counter is therefore not byte-compatible with the original Rust
benchmark, whose null sink excludes common type declarations entirely.

Three repeatedly invoked metadata lookups also use borrowed entries or scalar
field reads instead of value iteration over owned discovered functions. Under
the pinned ownership compiler, the previous loops cloned complete function
graphs. Generated C confirms those copies are absent after the correction;
complete results, contracts and emitted text for all 181 discovered minigzip
functions compare identically between the two forms. See `OWNERSHIP.md` for the
borrowing boundary.

## Original small-corpus inputs

The source fixtures in [`tests/upstream`](../tests/upstream/README.md) are
unchanged, hash-checked copies from the pinned original. The suite builds these
x86-64 inputs independently of the host executing the emitted-C oracle:

| Input | Construction |
| --- | --- |
| `m-gcc-O0` | Original `m.c`, compiled with `-O0` |
| `m-gcc-O2` | Original `m.c`, compiled with `-O2` |
| `m-gcc-O2-stripped` | Stripped copy of the `-O2` binary |
| `cpp-gcc-O2` | Original `cpp.cpp`, compiled with `-O2` |

All four hashes reproduce upstream's recorded binaries with Debian GCC
14.2.0-19. Other compilers may produce different bytes, so the test obtains
source-function addresses independently with `nm` rather than assuming a
particular compiler's addresses. It records whether each binary hash matches
the upstream reference.

Every discovered function is selfchecked, and original source-function
discovery is checked independently. The emitted `udiv10`, `smod7`, `classify`,
`nested`, `count_bits`, `sw_sparse`, `list_sum`, `hash`, `divmod`, `parse_int`,
`avg` and `matmul` functions are compiled at both `-O0` and `-O2` for both source
optimization levels. Their results and relevant memory effects are compared
with independently compiled original source over boundary and deterministic
random inputs. The harness supplies real stack storage and original immutable
image bytes; it varies otherwise unobservable register state and rejects
unknown effects and unresolved indirect transfers in these functions. Memory
oracles include null and nonempty lists, binary byte buffers, signed division
and its stored remainder, parsing successes and errors with guarded output
storage, floating averages with positive, zero and negative lengths, and matrix
multiplication with dimensions from -2 through 8. The matrix oracle gives the
source and emitted implementations separate input copies, verifies that both
leave them unchanged, and compares the complete destination including guards
before and after it. Inputs avoid undefined operations in the original C.
Floating results and matrix storage are compared by bits. The fixed default
workload makes 480,672 independent function comparisons
over the four source/emitted optimization combinations.

To run this suite separately, optionally with the original implementation:

```sh
python3 tests/upstream_parity.py
python3 tests/upstream_parity.py \
  --upstream /path/to/fast-decomp-at-b64727a \
  --reference /path/to/original/fast-decomp
```

The optional source directory must have the expected source hashes. The
reference executable must be built from the pinned original. The JSON report
at `build/upstream/parity-results.json` includes binary hashes, successful
checks, failures and independent execution counts. These optional arguments
do not change the default suite's requirement to pass its own independent
oracles.

The original committed ARM64 Mach-O fixture is separately preserved under
[`image/testdata`](../image/testdata/README.md). Its metadata is checked;
its machine code is never executed.

The original Lua input contains 23 x87 instructions in `math_fmod`, `luaV_modf`
and `luaV_execute`. The pinned Rust implementation also lifts those same 23
instruction addresses as unknown effects. Comparing their effect contracts
revealed the x87 correction above. Those historical results measured a shared
unknown-effect boundary; they do not validate the subsequently added concrete
x87 handlers. Current x87 scope and independent instruction/runtime evidence
are tracked in [instruction coverage](../SUPPORTED_INSTRUCTIONS.md#x87-extended-precision-and-mmx)
and [the runtime notes](X87_RUNTIME.md).

## Scope of the claim

These gates establish the tested behaviors under the documented machine and
ABI premises. They do not prove arbitrary decompiler output equivalent to
the input program. Concrete samples requiring unavailable memory or external
models remain explicitly skipped; they must not be counted as matches.

The four small inputs are the repeatable gate's subset of the original external
29-entry corpus. The historical validation report adds eight medium inputs;
17 entries representing 16 additional distinct executables remain unperformed.
The complete corpus and deep ignored upstream sweeps have not been validated.
Full output-byte, wide-vector representation, platform-host and performance
parity remain separate from these behavioral tests. See
[`PORTING.md`](PORTING.md) and
[`SUPPORTED_INSTRUCTIONS.md`](../SUPPORTED_INSTRUCTIONS.md).
