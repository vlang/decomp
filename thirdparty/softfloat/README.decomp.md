# SoftFloat subset used by Decomp

This directory contains a small, byte-for-byte subset of Berkeley SoftFloat
Release 3e, using its `8086` specialization. The source is pinned to
[`ucb-bar/berkeley-softfloat-3` at `afdc157e71f0d97508301ac0965defead49c679b`](https://github.com/ucb-bar/berkeley-softfloat-3/tree/afdc157e71f0d97508301ac0965defead49c679b).
The original BSD-3-clause terms are preserved in `COPYING.txt` and in the source
files. `manifest.json` records all 63 upstream paths and their Git blob SHA-1s.
Upstream files must not be reformatted or edited in place.

The subset supplies extF80 arithmetic, square root, rounding, comparison,
integer/binary32/binary64 conversion and the integer primitives these use.
Decomp does not vendor the complete SoftFloat implementation or use host
`double`/`long double` as the x87 arithmetic model.

## Generated files

Run from the repository root:

```sh
python3 thirdparty/softfloat/amalgamate.py
python3 thirdparty/softfloat/amalgamate.py --check
```

The generator first checks each source's Git blob hash, including Git's
`blob <length>\0` header. It then gives private symbols a `fd_sf_` prefix and
internal linkage, selects portable 64-bit primitives, and uses thread-local
rounding/exception state. These are integration changes; upstream integer
arithmetic is retained. Whitespace is normalized only in the generated copy.

`x87_rounding.h` observes the upstream extF80 rounding routine at a safe
exponent to distinguish unmasked exact-tiny and overflow exceptions. It does
not replace the original masked result. `x87_wrapper.h` adds x87 control-word
handling, flag/condition reporting, raw-format classification, FSCALE and the
FPREM/FPREM1 algorithms. These two files are Decomp MIT-licensed code.

The result is `ir/x87_runtime.h` and an identical embedded copy after the
`BEGIN GENERATED X87 RUNTIME` marker in `ir/prelude.h`. The prelude is therefore
self-contained when copied to a temporary directory and compiled with an
ordinary C11 compiler. Put unrelated prelude additions **before** that marker.
The generated file contains the original notices for every included upstream
source. `--check` verifies both generated copies without writing files.

See [the x87 runtime contract and tests](../../docs/X87_RUNTIME.md) for supported
operations, exception handling, reproducible validation and scope limits.
