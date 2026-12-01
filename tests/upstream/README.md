# Original small corpus fixtures

`m.c` and `cpp.cpp` are unchanged copies of `scripts/corpus/m.c` and
`scripts/corpus/cpp.cpp` from
[fast-decomp at b64727aded1f6bcd60d866de425a349978522f7b](https://github.com/DimitriFourny/fast-decomp/tree/b64727aded1f6bcd60d866de425a349978522f7b).
They are covered by the upstream MIT notice retained in the repository's
[`LICENSE`](../../LICENSE).

| Source | SHA-256 |
| --- | --- |
| `m.c` | `59e04893726f201b675f3703d2d315c032b948f4244fe82fbc35b997921b96bb` |
| `cpp.cpp` | `d1923ef07ba8c63e6655a51e369f4d960def943cda7300d007f6881de9a86a5e` |

`python3 tests/upstream_parity.py` builds the original four GCC small-corpus
variants, checks every discovered function, checks source-function discovery
against `nm`, and compiles twelve selected emitted functions as C. Their results
and memory effects are compared against independently compiled original source
over signed and unsigned boundary cases and deterministic random inputs.
The checks include guarded outputs, unchanged input buffers, floating averages,
and matrix multiplication with separate input copies and bit-exact output
comparisons. Both source optimization levels and both emitted-C optimization
levels are exercised, for 480,672 independent function comparisons by default.

`--upstream PATH` can supply the pinned original checkout instead of these
copies; its source hashes must match. `--reference PATH` additionally runs the
original Rust CLI's selfcheck on the same binaries. Neither option is needed by
the default test suite. The generated `build/upstream/parity-results.json`
records the guest and host architectures, compiler/binutils commands, each
binary's hash and ELF machine, check output, and independent execution counts.

## Host and guest toolchains

The four inputs remain x86-64 Linux ELF binaries on both x86-64 and ARM64
Linux hosts. The harness checks their ELF machine before analysis. It compiles
the original source reference and emitted C for the host, checks that their
ELF machine matches the host, and executes all 480,672 comparisons natively.
The guest binaries are only analyzed, so this suite does not require an
emulator. The separate ARM64 integration and native CPU tests cover ARM64
guest semantics.

`CC` selects the native host C compiler and defaults to `cc`. Guest tools can
be configured independently with these environment variables:

| Variable | Default on x86-64 | Default on ARM64 |
| --- | --- | --- |
| `DECOMP_UPSTREAM_GUEST_CC` | `CC` or `cc` | `x86_64-linux-gnu-gcc` |
| `DECOMP_UPSTREAM_GUEST_CXX` | `CXX` or `c++` | `x86_64-linux-gnu-g++` |
| `DECOMP_UPSTREAM_GUEST_NM` | `nm` | `x86_64-linux-gnu-nm` |
| `DECOMP_UPSTREAM_GUEST_STRIP` | `strip` | `x86_64-linux-gnu-strip` |

Each value accepts a command with shell-style quoted arguments. On ARM64,
keep `CC` pointed at the native compiler and use the guest variables for
cross-compilation. Ubuntu ARM64 runners need `gcc-x86-64-linux-gnu`,
`g++-x86-64-linux-gnu`, `binutils-x86-64-linux-gnu`, and
`libc6-dev-amd64-cross`; the last package supplies the guest C headers and
libraries even when recommended packages are disabled.

Host reference and emitted-C builds use `-ffp-contract=off` to preserve the
separate multiply/add operations in the x86 matrix fixture across hosts.
This leaves explicit `fma`/`fmaf` helpers fused and does not change the guest
fixture build recipe. The harness maps emitted `__popcountdi2` calls to a
private portable C helper, leaving the original-source reference's host
runtime or instructions independent. It checks the required LP64/scalar and
node layouts and provides aligned backing memory for the x86 stack.

The four binary hashes match upstream `scripts/corpus/SHA256SUMS` when built
with Debian GCC 14.2.0-19. Other compiler versions may generate different
binaries; the checks intentionally use discovered symbol addresses rather than
assuming addresses or requiring a particular compiler's binary hash. These
four fixtures are a subset of the external upstream corpus.
