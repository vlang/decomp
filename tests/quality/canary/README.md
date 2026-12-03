# Continuous quality canary

These frozen GCC `O2` ELF inputs exercise the existing x86-64 and ARM64 targets.
The original source is [`../corpus/core.c`](../corpus/core.c). `corpus.json`
binds each binary and source to a SHA-256 digest and records the compiler,
command, target, and independent symbol inventory. The inventory is partial;
functions outside it are not automatically counted as false discoveries.

Four additional frozen flow fixtures contain independently authored function
inventories and CFG edges for both architectures, with symbols and stripped.
Their generator is [`../flow.py`](../flow.py). They measure discovery, boundaries,
address-taken functions, switches, loops, tail calls, and irreducible flow. Their
instruction behavior is not counted as independently executed source evidence.

The source oracles check six functions: integer mixing and division, signed
comparison, bounded memory writes with canaries, indirect callback returns and
ordered calls, and floating-point dot products. The remaining corpus functions
still contribute discovery, instruction, type, and output measurements, but
their behavior is explicitly unmeasured.

Every gate uses 256 deterministic inputs per oracle at emitted-C `O0` and `O2`,
with two fresh decompiler processes. Repetitions do not increase the headline
sample population. The emitted C runs on the host against separately compiled
original C. This checks recovered behavior for both target binaries; it is not
a claim that every instruction was executed on native target hardware.

## Acceptance

The ownership workflow runs the Decomp gate on Linux x86-64 and ARM64. The
quality workflow runs the Decomp/Ghidra gate on each push and pull request using
the pinned official Ghidra release. Both require:

- Every required discovery/export workflow to finish.
- Every planned behavioral sample to execute and match.
- Every input and reference hash to match the reviewed baseline.
- No regression in the measured discovery, unknown effects, control flow,
  type recovery, output availability, or behavioral counts.
- Repeated quality counts to agree.

Raw exports, compiler commands, oracle results, failure logs, and scorecards are
retained as CI artifacts. Unknown effects are not stubbed out. An all-skipped
execution is a failure. Runtime and memory measurements are reported but are not
compared across different hosts as pass/fail thresholds.

Discovery, boundaries, output status, type counts, and CFG regressions are also
checked by function address. An improvement in one function cannot conceal a
new failure in another with the same aggregate score.

See [the benchmark guide](../../../docs/QUALITY_BENCHMARK.md) for commands.

## Updating the collection

Keep the baseline unchanged for ordinary implementation fixes. A deliberate
corpus expansion or sampling-policy change must include new independent evidence
and a reviewed baseline update. Never generate expectations inside the job that
checks them. In particular, do not remove a failing function, oracle, or input to
make the gate pass.

To rebuild an input, use its compiler version and command from `corpus.json`;
`<repository>` identifies the checkout and `<workspace>` the tool installation.
The builder is `tests/quality/corpus.py`; the relevant full-matrix cases are
`core-gcc-x86_64-elf-O2-debug` and `core-gcc-aarch64-elf-O2-debug`. Record the new
binary/source hashes, preserve the independent references, and run both tools
with the same seed, sample counts, and timeouts before proposing a new baseline.
Compiler rebuilds are not assumed to produce the same bytes.
