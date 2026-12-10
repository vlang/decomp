# Provenance

The project is a V translation/adaptation of
[DimitriFourny/fast-decomp](https://github.com/DimitriFourny/fast-decomp), pinned
for this port to `b64727aded1f6bcd60d866de425a349978522f7b`.
The original MIT notice is retained in the repository's `LICENSE`.

The image/debug parsers, discovery, SSA and optimizations, frame/interface/type
analyses, regions, statement lowering, library recognition, names and pipeline
are native V translations/adaptations. Owned arenas, scalar IDs and borrowed
inputs adapt Rust's representation to V ownership. No Rust decompiler runtime
or executable is invoked. The CLI demonstration fixture is copied from
upstream `crates/fd-cli/tests/project_fixture.c`. Library declaration data is
preserved under `libdata/data` with its separate attribution notices. Seven
upstream MSVC signature databases are retained under `libid/data/msvc`.
Scalar rewrite and name regression fixtures preserve upstream cases. Native
Rust/MSVC grammar compatibility fixtures retain their dependencies' MIT notices
under `thirdparty/licenses`. The V
module map and substantive differences are documented in `PORTING.md`.

The unchanged original `scripts/corpus/m.c` and `cpp.cpp` are retained under
`tests/upstream` for reproducible corpus and independent emitted-C checks.
The original ARM64 Mach-O loader fixture and its C source are retained under
`image/testdata`; it is read as metadata and never executed. Both directories
document their pinned provenance and hashes. Additional regression cases port
the original floating-point NaN rules, zero-count shift effects, exhaustive
switch lifting and Mach-O import/stub relationships.

The decoder dependency is Zydis 4.1.1 at
`a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`, with Zycore at
`0b2432ced0884fd152b471d97ecf0258ff4d859f`. The generated amalgamation and a small
adapter live in `thirdparty/zydis`; that directory contains both MIT notices and
the reproducible generator. All decompiler logic outside instruction decoding
is implemented in V; scalar fused multiply-add uses the host C math operation
to preserve single rounding. The emitted C helper prelude and native C/C++ test oracles are
separate from that production dependency.

The V compiler used to validate ownership support is
`vlang/v` at `bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`. The CI workflow pins
that source revision and applies the checked-in
[map metadata compatibility patch](../tests/toolchain/v-prealloc-map.patch)
before bootstrapping the compiler. The patch's digest, source fingerprints,
regression, and rationale are documented in [OWNERSHIP.md](OWNERSHIP.md#compiler-compatibility-patch).
CI always enables the ownership checker for the application and its core V tests.
