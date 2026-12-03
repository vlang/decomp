# Maintained decompiler-quality benchmark

[`tests/quality/run.py`](../tests/quality/run.py) measures Decomp and Ghidra on
the same inputs while keeping function discovery, pseudocode availability,
independent execution, and human review separate. It produces a JSON report,
a Markdown scorecard, and raw evidence for each tool, input, and repetition.
There is no aggregate “Ghidra parity percentage.”

The older [nine-function comparison](GHIDRA_BENCHMARK.md) remains a historical
record of its particular headless workflows. Its recorded response counts and
timings are not results from this suite. Adding this harness establishes a
measurement process; it does not establish current-main correctness or Ghidra
quality parity without running and reviewing the resulting evidence.

[Implementation validation](QUALITY_VALIDATION.md) preserves the original local
harness checks and compiler failure. The [continuous canary](../tests/quality/canary/README.md)
records the subsequent executable comparison and its acceptance policy.

## Run the benchmark

Run commands from the repository root. Use a new or empty output directory for
each invocation: the runner refuses to overwrite previous evidence.

The harness uses Python 3.10 or later and its standard library. Build Decomp using
the repository's normal build instructions. Compiler and linker availability
controls which corpus configurations can be built; missing toolchains are
recorded as skips. Native behavioral execution additionally needs a C compiler
and a little-endian x86-64 or ARM64 host with an LP64 C data model.

### A quick Decomp run

```sh
python3 tests/quality/run.py \
  --profile quick \
  --decomp ./bin/decomp \
  --out build/quality-quick \
  --require-decomp
```

The quick profile requests native C and C++ inputs from GCC and Clang, at `-O0`
and `-O2`, with debug information and with symbols stripped. It also adds four
authored ELF flow fixtures covering both supported architectures. When Ghidra
is not configured, its results remain explicit skipped rows.

Use `--tool decomp` for an explicitly Decomp-only run, or repeat `--tool` to
select tools. The default still records both tools, including unavailable-tool
rows. A required comparison cannot omit a tool.

### Continuous correctness canary

The frozen [canary manifest](../tests/quality/canary/corpus.json) contains GCC
`O2` x86-64 and ARM64 inputs, their original source hashes, independent symbol
references, and four authored flow fixtures. Both Linux host jobs execute the emitted C against separately
compiled source on these same binary bytes. The dedicated comparison job also
runs pinned Ghidra on every push and pull request.

```sh
python3 tests/quality/run.py \
  --decomp ./bin/decomp --tool decomp \
  --manifest tests/quality/canary/corpus.json \
  --repeats 2 --samples 256 \
  --require-decomp --require-complete-behavior --fail-on-behavior-failure \
  --baseline tests/quality/canary/decomp-baseline.json --fail-on-regression \
  --out build/quality-canary
```

For the two-tool gate, omit `--tool decomp`, provide `--ghidra`, replace
`--require-decomp` with `--require-comparison`, and use
`tests/quality/canary/comparison-baseline.json`. A missing result, unexecuted
planned sample, behavior failure, changed input/reference, nonrepeatable quality
result, or measured regression fails acceptance. Timing remains descriptive.

The broader quick/full corpus remains an exploratory measurement. Manual
workflow dispatch runs it after the strict canary and retains its skips and
unknown effects. Its permissive recording policy does not weaken the continuous
canary. Updating frozen inputs or baselines requires an explicit reviewed change;
CI never regenerates its own expectations.

### A two-tool comparison

Point `GHIDRA_HEADLESS` at an installed Ghidra headless launcher:

```sh
GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless \
python3 tests/quality/run.py \
  --profile quick \
  --decomp ./bin/decomp \
  --repeats 3 \
  --out build/quality-comparison \
  --require-comparison
```

`--ghidra /path/to/analyzeHeadless` is equivalent. `GHIDRA_HOME` is also supported;
the runner then uses its `support/analyzeHeadless` launcher. Use the Java runtime
required by that Ghidra installation. The Java exporter records the actual
Ghidra version. A missing launcher, script error, timeout, or incomplete export
does not become a successful comparison.

### Full matrix, more samples, and edit latency

```sh
python3 tests/quality/run.py \
  --profile full \
  --decomp ./bin/decomp \
  --ghidra /opt/ghidra/support/analyzeHeadless \
  --samples 1024 \
  --seed 0x13579bdf2468ace0 \
  --repeats 3 \
  --measure-edits \
  --out build/quality-full \
  --require-comparison
```

The full matrix requires more than the host compiler to complete. The builder
looks for GCC/G++, Clang/Clang++, LLD (`ld.lld` and `ld64.lld`), native or cross
GCC toolchains, and suitable strip tools. ELF inputs prefer target-specific or
native GNU strip, with `llvm-strip` as a fallback; PE and Mach-O prefer
`llvm-strip`. Clang builds
use explicit target triples. Cross-target freestanding fixtures need no target
standard library; hosted runtime fixtures need their normal native libraries.
An installed compiler that fails to build a requested input is a **build
failure**, distinct from an unavailable-toolchain skip.

Use `--timeout` to bound an entire analysis/export workflow and
`--function-timeout` to bound individual function operations and native-oracle
compilation/execution. Defaults are 240 and 30 seconds. `--max-functions N`
bounds the selected functions exported by each tool; omitted entries remain
visible in the report. `--case` accepts repeatable case-ID shell globs:

```sh
python3 tests/quality/run.py \
  --profile full \
  --case 'core-*-elf-O2-*' \
  --case 'flow-*' \
  --out build/quality-selected
```

Case filtering happens after the requested corpus build. To avoid rebuilding,
or to compare an exact frozen collection of binaries, use a manifest.

### Build inputs without either decompiler

```sh
python3 tests/quality/run.py \
  --profile full \
  --build-only \
  --out build/quality-inputs
```

This writes `corpus.json`, binaries, compiler commands, source and binary
hashes, and all build omissions. It performs no decompiler analysis and makes no
quality claim. Reuse the generated manifest for a later run:

```sh
python3 tests/quality/run.py \
  --manifest build/quality-inputs/corpus.json \
  --case 'core-*-elf-O2-*' \
  --case 'flow-*' \
  --out build/quality-frozen \
  --require-comparison
```

### Test the harness

```sh
python3 -m unittest discover -s tests/quality -p 'test_*.py' -v
```

The tests include malformed and partial tool responses, paging and timeouts,
corpus metadata validation, score denominators, and deliberate source-oracle
failures. Native-oracle tests check wrong return values, memory corruption,
extra callback calls, missing implementations, and nontermination. `readelf`
and `objdump`, when installed, independently check the authored ELF symbols,
sizes, x86 instruction boundaries, and CFG answer key. ARM64 branch targets are
checked by reading their encoded immediates against explicit expected offsets.
These are tests of the benchmark infrastructure, not reported Decomp/Ghidra
quality results.

## Corpus and input diversity

The quick profile requests **16 compiler-built configurations plus four authored
flow cases**. The full profile requests **116 compiler-built configurations plus
four authored flow cases**. These are requested configuration counts, not claims
that every host has built or measured all of them. `corpus.json` records built
cases, skips, and failures separately.

| Family | Purpose | Requested variants |
| --- | --- | --- |
| `core` | 21 maintained C functions: signed and unsigned arithmetic, floating point, arrays and linked structures, memory writes, direct/indirect/tail calls, dense and sparse switches, nested loops, switch/continue, irreducible flow, recursion, stack storage, and aggregate interfaces | GCC and Clang; both architectures and ELF/PE/Mach-O where supported by the matrix; `O0`, `O2`, `O3`; debug and stripped variants |
| `objects` | Seven named C++ wrapper targets plus emitted methods: virtual calls, object construction, templates, fields, overloads, and lambdas | Same freestanding compiler/target/optimization matrix as `core`; exceptions and RTTI disabled for these freestanding inputs |
| `upstream-c`, `upstream-cpp` | Existing repository corpus with hosted runtime calls; C++ containers and exception-related code | Full profile; native GCC and Clang; `O2`; debug and stripped |
| `scale` | Deterministically generated chain of 256 non-inlined functions | Full profile; native GCC and Clang; `O2`; debug and stripped |
| `flow` | Exact authored function inventories and block edges; conditional branches, loops, tail transfers, irreducible flow, address-taken discovery, x86 switch table, and intentional unsupported-form probes | x86-64 and ARM64 ELF, each with symbols and stripped; no compiler needed |

Clang supplies the full-profile ELF, PE, and Mach-O matrix for x86-64 and ARM64.
GCC supplies ELF builds for both architectures. Optimized ELF `core` and
`objects` cases also include a stripped variant with `.eh_frame` and
`.eh_frame_hdr` removed. Hosted and generated scale fixtures use the host's
native architecture and format.

The 256-function scale input is a controlled workload, not a substitute for
measuring a large real application. The external manifest path is intended for
maintained application and runtime collections, with pinned input hashes and
documented provenance. The harness does not download upstream applications or
silently substitute synthetic inputs for unavailable ones.

## What each dimension measures

| Dimension | Recorded evidence | Qualification |
| --- | --- | --- |
| Function discovery | Matched and missed reference entries, unmatched discoveries, duplicate entries, address-taken targets, and byte-range coverage | False-function counts require a complete independent reference inventory; a symbol table alone is partial truth |
| Instruction semantics | Instruction forms, exact bytes and text, static frequency, unknown sites, opaque operations, and unclassified sites | Successful decoding and the absence of markers do not prove instruction semantics |
| Behavioral correctness | Separately compiled original-source versus emitted-C execution, with per-input logs and explicit failures/skips | Currently six selected scalar C functions; no universal execution claim |
| Control-flow recovery | Matched/missing edges, extra edges for complete references, unresolved blocks, edge kinds, and switch metadata | Exact comparisons use authored or externally supplied CFG evidence; a tool's own graph is not its reference answer |
| Type and variable recovery | Parameter counts, return/parameter type spelling and widths, pointer types, and optional expected stack-variable facts | No inferred equivalence of aggregate layouts; missing evidence remains unavailable |
| Readability | Tokens, lines, casts, generated identifiers, control-flow keywords, and hash-bound human reviews | Lexical indicators are not readability scores; unfilled review templates are not evidence |
| Scale | Cold workflow time, discovery time, repeated decompilation latency, sampled RSS, and optional edit-to-output latency | Workflow and host qualifications are retained; Ghidra project work is included |
| Input diversity | Compiler/version/command, architecture, format, optimization, metadata state, language/family, and omitted configurations | Matrix breadth is reported alongside successful measurements, not implied from requested cases |

### Unassisted discovery and boundaries

Decomp first pages through the resident `functions` API without supplying
reference entries. Ghidra completes ordinary automatic analysis and exports its
function database before reading the reference-entry filter. The exporter does
not create functions or import source prototypes. Only after this snapshot do
the adapters select exact already-discovered entries for decompilation.

A pseudocode response for a containing function is not accepted as a response
for a missed entry. Reference aliases at the same address count as one discovered
entry. Incomplete or failed discovery is labeled partial; unseen entries in
that situation are not asserted to be definitive misses.

Compiler-built inputs obtain entries from their unstripped twin's executable
function metadata. ELF uses `STT_FUNC` symbols and recorded sizes. PE uses COFF
function symbols when available, with an export-table fallback for independent
starts. Mach-O uses function-start records and code symbols. Formats that do not
record a reliable function size leave it unknown; the harness does not invent
an end from the next symbol.

Byte ranges use an exclusive end and can contain holes. Boundary metrics report
undercovered and overcovered bytes where both sides supply ranges. Alignment
padding or disagreements between compiler symbol extents and recovered blocks
remain visible differences requiring interpretation.

The authored flow fixtures have a complete inventory: unused bytes are padding,
and blocks and edges are specified independently of either tool. Those inputs
can support false-function and exact CFG accounting. Ordinary application symbol
tables cannot establish that every unmatched discovered thunk or unlabeled entry
is false.

### Instruction forms and unsupported effects

Adapters retain instruction addresses, encodings, operand metadata, and exact
bytes/text. Form frequency is **static frequency within exported functions**,
not execution frequency from profiling. Decomp's lifted IR and diagnostics help
identify unknown instruction sites. Named intrinsics include their name and
whether a portable model exists in the lifted IR export. Operations requiring
an external model remain in Decomp's opaque-site counts; older exports without
this evidence are marked as unclassified intrinsics. A portable model label
does not establish independent validation or make unsupported operands valid.
Ghidra's p-code export distinguishes
unimplemented instructions from opaque `CALLOTHER` operations. Failure to obtain
semantic classification is recorded as unclassified, not supported.

These observations help prioritize actual forms in a corpus. They do not replace
independent instruction-level semantics tests. A successful internal
transformation check is retained as internal evidence and is not counted as a
native-source execution comparison.

### Independent behavioral checks

[`behavior.py`](../tests/quality/behavior.py) compiles the original C source into
a separate native reference object. Function names are changed by compiler
definitions solely to permit linking reference and emitted implementations in
one test executable. The original function bodies are not derived from IR or
rewritten to match the decompiler. The source hash must agree with the recorded
build digest when one is supplied.

| Source function | Independently compared observables |
| --- | --- |
| `bench_mix` | Full 64-bit unsigned return value |
| `bench_divide` | Signed 64-bit return, including negative and boundary inputs |
| `bench_compare` | Signed comparisons, equality, and 32-bit return value |
| `bench_fill` | Return checksum, every destination byte, and surrounding canaries |
| `bench_callback` | Return value, number and order of callback invocations, and callback arguments |
| `bench_dot` | Double return bits and preservation of both input arrays |

The default seed is `0x13579bdf2468ace0`. Boundary inputs precede a deterministic
generated sequence. `--samples N` means N inputs **per function per emitted-C
optimization**. Emitted C is built at both `O0` and `O2`, so six completely
executed functions at the default 256 samples contribute **3,072 comparisons for
one input/tool pair**, before fresh-process repetitions. Repetitions do not
multiply the headline sample denominator.

The caller may adapt a recovered pointer parameter to an integer address
parameter. Decomp's known scalar prelude and concrete host-memory loads/stores
are supplied; Ghidra's supported scalar aliases, its recovered
`_func_u32_u32` callback prototype, and `CONCAT`/`SUB` operations are supplied
explicitly. The callback alias declares a type and supplies no implementation.
Unused entry-register values and stack bytes vary with the
seed. The harness does not implement unknown instructions or invent missing
external-call results. Unknown/opaque effects, unavailable output, incompatible
prototypes, and unavailable host tools are explicit skips. Emitted C that needs
an unavailable implementation is a compilation failure. A floating result
without a supported `double` return signature is not silently reinterpreted.

Every selected oracle function retains its planned denominator even if it is
not executed. The report separates matched inputs, actual mismatches, attempted
inputs that crash or time out, and planned inputs never attempted. Raw `QINPUT`,
`QPASS`, and first-mismatch records preserve sample indexes and generated state
for replay. Functions with no implemented oracle are `unmeasured`, with no
invented planned sample count.

The floating workload uses finite exact fractions. NaNs, floating exceptions,
vector/aggregate ABIs, arbitrary external calls, C++ behavior, and observables
not named above remain outside this execution subset. Finite successful inputs
are evidence for those inputs, not a proof for every input or every original
instruction form.

### Types, variables, and analyst review

Source expectations are supplied for the maintained C interfaces. Type
normalization recognizes equivalent scalar spellings and the target's `long`
width; it does not turn an unknown-width type into a recovered signed or
unsigned type. Structure layout, array shape, and field semantics require
additional explicit evidence. External manifests can include expected stack
variables. A missing signature does not remove expected variables from the
denominator.

`review-template.json` contains representative function entries, binary hashes,
and pseudocode hashes. Reviewers fill in their identity, review time, ratings
from 1 to 5, notes, and an optional count of actual analyst corrections. Review
the same difficult functions in both tools. Supply completed reviews with
`--reviews completed-reviews.json`. Reviews for different binary bytes or changed
pseudocode are rejected as stale. Blank templates remain unreviewed.

### Timing, memory, and edits

Cold workflow time includes process launch, automatic analysis, pseudocode, IR,
CFG, and instruction export. Ghidra additionally creates and deletes a temporary
project and runs one analysis worker. These are complete workflow timings, not
isolated decompiler-kernel timings.

Warm latency is a second decompilation request in the same resident session or
Ghidra decompiler instance. Only successful repeated requests enter latency
statistics; failed or changed output remains in the raw observation. Fresh
process repetitions produce distributions for cold time and memory. The first
run provides headline quality/sample counts; all repetitions retain their own
results and instability information.

On Linux, RSS is sampled every 20 ms across the launched process group, including
Ghidra's Java child. The reported peak is a sampled aggregate high-water mark:
it can miss short spikes, and shared pages may be counted more than once.
Unsupported hosts report unavailable memory measurements, not zero memory use.

`--measure-edits` copies the binary into a disposable directory, creates a new
Decomp project, decompiles a function, changes its comment, and measures mutation
and refresh plus the first subsequent decompilation. It verifies that the comment
is visible and records changed-function information. This is a presentation-edit
workload, not a measurement of all analysis overrides or evidence of incremental
reanalysis. It does not edit the supplied binary/project. An equivalent Ghidra
edit workflow is currently unmeasured. Adjacent external debug files are not
copied into the disposable edit input.

## External application manifests

`--manifest` replaces the built-in corpus and can be repeated to combine
collections with unique case IDs. Binary paths are relative to the manifest
unless absolute. Binary hashes and architecture/format are validated before a
case is used. Source paths and supplied source hashes are validated as well.

This illustrative schema describes an independently reviewed application
function. Replace the example addresses, paths, sizes, and digest placeholders
with actual evidence; the placeholders intentionally are not runnable hashes.

```json
{
  "schema_version": 1,
  "cases": [
    {
      "id": "application-gcc-x86_64-elf-O2-stripped",
      "binary": "inputs/application.stripped",
      "sha256": "<actual 64-character SHA-256>",
      "architecture": "x86_64",
      "format": "elf",
      "language": "c",
      "compiler": "record the compiler and version",
      "opt": "O2",
      "symbols": "stripped",
      "reference": {
        "source": "Unstripped twin symbols plus independently reviewed blocks; retain the twin and its hash",
        "complete": false,
        "functions": [
          {
            "name": "parse_record",
            "entry": "0x401120",
            "size": 96,
            "ranges": [["0x401120", "0x401180"]],
            "selected": true,
            "address_taken": true,
            "tags": ["switch", "stack-variable"],
            "expected_signature": {
              "return_type": "int",
              "parameters": ["const uint8_t *", "uint64_t"]
            },
            "stack_variables": [
              {"offset": -32, "size": 16}
            ],
            "cfg": {
              "source": "Independently audited instruction blocks, review record ABC",
              "complete": false,
              "edges": [
                {"from": "0x401120", "to": "0x401140"},
                {"from": "0x401120", "to": "0x401160"}
              ]
            }
          }
        ]
      },
      "build": {
        "command": ["gcc", "-O2", "-g", "application.c", "-o", "application"],
        "compiler_version": "retain actual compiler version output",
        "unstripped_sha256": "<actual unstripped-twin SHA-256>"
      }
    }
  ]
}
```

Use `reference.complete: true` only when the reference establishes a complete
positive and negative function inventory. A CFG's `complete` flag is separate:
a partial function inventory may still contain a fully audited individual CFG.
Edges identify **block-start addresses**, not the address of the branch
instruction. Extra edges are counted as incorrect only for a complete CFG
reference. Sizes may be null/omitted when genuinely unknown; ranges may list
multiple disjoint intervals.

Tools can split the same straight-line instruction sequence into different
listing blocks. Before comparing edges, the scorer contracts an unreferenced
block only when it has one predecessor and that predecessor has only a
fallthrough successor. It preserves branches, loops, reference targets, and
blocks with another incoming edge, and records every contraction. High-level
switch/default metadata remains separate from raw machine CFG edges.

Expected stack-variable facts can include `offset`, `size`, `name`, and `type`.
Specify only independently known facts and use the same entry-stack coordinate
convention as the exported evidence. Every supplied field must match; a missing
field is not guessed from another variable. A manifest establishes reference
claims and provenance, not proof of those claims: independent review of the
reference remains necessary.

For the six supported native-source oracles, retain `source`, `sources`, and
`build.source_sha256` from the generated manifest, plus the appropriate
function's `oracle` ID. Supplying an arbitrary application's source does not
automatically create an executable oracle. Adding one requires an explicit
independent driver and regressions that demonstrate detection of wrong behavior.

## Artifacts and acceptance gates

| Artifact | Contents |
| --- | --- |
| `corpus.json` | Exact case manifest; build omissions; compiler/source/input provenance |
| `report.json` | Environment, revision and harness hashes, tool identity, measurement contract, all scored case/tool results, baseline comparison, and gates |
| `scorecard.md` | Readable results with prominent unknown effects, skipped evidence, and qualifications |
| `review-template.json` | Hash-bound human-review records to complete |
| `results/<case>/<tool>/run-N/export/` | Discovery snapshot, pseudocode, function JSON, IR where available, process logs, and timing/memory observations |
| `results/<case>/<tool>/run-N/behavior/` | Reference object, generated harnesses, compiler commands/output, per-input execution logs, and first-failure evidence |
| `results/<case>/<tool>/run-N/result.json` | Complete metrics for that repetition, including behavioral failure and skip accounting |

The runner records defects by default so an initial baseline can expose existing
gaps. A successful recording run is not a correctness verdict. Corpus build
failures still produce a failing exit status. Invalid input/configuration is an
error. Choose explicit gates according to the purpose of a CI job:

| Flag | Acceptance condition |
| --- | --- |
| `--require-decomp` | Required Decomp workflows complete, including discovery |
| `--require-comparison` | Both Decomp and Ghidra workflows complete; an unavailable tool cannot pass |
| `--require-full-matrix` | No requested corpus configurations are skipped or fail to build |
| `--fail-on-behavior-failure` | No selected source-oracle function has a reference/compilation/execution/comparison failure; skips remain visible |
| `--require-complete-behavior` | A nonempty planned execution population exists and all planned samples match; skips prevent acceptance |
| `--fail-on-regression` | A supplied baseline is comparable and its quality measurements do not regress |

For baseline comparisons, reuse the exact binaries rather than assuming a
different compiler or SDK produces identical inputs:

```sh
python3 tests/quality/run.py \
  --manifest build/quality-frozen/corpus.json \
  --out build/quality-candidate \
  --baseline build/quality-frozen/report.json \
  --fail-on-regression
```

The baseline comparison requires the same measurement contract, including
sample count, seed, limits, timeouts, emitted-C optimizations, and edit setting.
Each case/tool pair must also have matching binary and reference hashes. Changed
inputs, changed reference evidence, added/removed populations, and unavailable
measurements are distinguished from measured quality changes. Keep compiler,
tool, and harness identity from the report when interpreting a comparison.

The version-2 measurement contract also compares function identities: newly
missing entries, lost or newly marked outputs, worse body boundaries, lost type
matches, and new missing/extra CFG edges fail even if another function improves
by the same amount. Aggregate scores cannot offset those regressions.

Baseline gates compare quality evidence; they do not enforce noisy timing
thresholds across different hosts. Review cold/warm latency and memory together
with host details, workload size, missing exports, and tool failures. Establish
performance budgets separately on a controlled machine after the collection
is representative of the applications being supported.
