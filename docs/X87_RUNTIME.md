# x87 arithmetic runtime

Decomp represents an x87 value with its complete 64-bit explicit-integer-bit
significand and 16-bit sign/exponent. Arithmetic is performed by integer-based
Berkeley SoftFloat extF80 code plus an x87 wrapper; the implementation never
converts an x87 value to binary64 in order to calculate it. The same helper is
used by the IR interpreter, constant folding and emitted C. Instruction-level
TOP, tags, physical register state and memory effects are handled separately
by `lift/x87.v`.

## Supported arithmetic contract

The pure runtime operations are:

| Operation | Inputs | Result components |
| --- | --- | --- |
| Add, subtract, multiply, divide | Two significand/sign-exponent pairs, control word | Significand, sign/exponent, status |
| Square root and round to integer | One pair, control word | Significand, sign/exponent, status |
| FSCALE, FPREM, FPREM1 | Two pairs, control word | Significand, sign/exponent, status |
| Load binary32/binary64 or signed integer16/32/64 | Source bits, control word | Significand, sign/exponent, status |
| Store binary32/binary64 or signed integer16/32/64 | One pair, control word | Destination bits, status |
| Truncating integer16/32/64 conversion | One pair, control word | Destination bits, status |
| Compare / quiet compare | Two pairs, control word, quiet flag | C0/C2/C3 comparison bits, status |
| Tag classification | One pair | Valid, zero or special tag |

Status contains newly raised IE, DE, ZE, OE, UE and PE flags. Arithmetic and
conversions also report the defined C1 rounding indication. Remainders instead
report quotient bits through C0/C1/C3, and C2 says another partial reduction is
needed. The helper marks ES and B when a newly raised exception is unmasked.

Add/subtract/multiply/divide/square root use the control word's 24-, 53- or
64-bit significand precision, while retaining the x87 extended exponent range.
All four rounding directions are modeled. Instructions that ignore precision
control continue to do so; reserved PC=01 is rejected for the affected basic
arithmetic operations. Binary32/64 stores round to the destination precision.
Integer conversions use signed width-specific indefinite results for masked
invalid operations; FISTTP conversion explicitly truncates.

The wrapper distinguishes zeros, subnormals, pseudo-denormals, infinities,
quiet/signaling NaNs and unsupported unnormal encodings. Pseudo-denormals are
canonicalized numerically while preserving the required operand exception.
Unsupported inputs produce masked indefinite results and invalid status.
NaN quieting and payload selection use SoftFloat's 8086 specialization.
Zero-divisor exceptions take priority over a denormal dividend, matching the
native FDIV regression in the instruction-state oracle.

Unmasked underflow is checked against the rounded significand with an
unbounded exponent, including **exact tiny results**. IEEE underflow flags
alone would miss these cases. A small observer evaluates the same upstream
rounding routine at a safe exponent, without changing its ordinary result.
For unmasked floating memory-store overflow/underflow, precision and C1 are
cleared as required. An unmasked denormal operand stops before lower-priority
result exceptions.

### Exception handling boundary

The lifter tests pending/new unmasked exceptions and traps before committing
an ordinary destination, stack pop or memory write. Execution therefore does
not silently continue through an unmasked exception. This is a conservative
decompiler/interpreter boundary: it does not reproduce delayed `#MF` delivery,
operating-system signal handling, or the exponent-biased register destination
available to an x87 exception handler. The ordinary result bits returned with
an unmasked exception are not committed by the lifter.

### Remainders and scale

FSCALE truncates the second operand toward zero and changes the first
operand's exponent at full ext80 precision. Its special-value cases are
handled explicitly.

FPREM uses a truncated quotient; FPREM1 uses the nearest even quotient. Both
use exact integer division of normalized significands. For an exponent gap of
64 or more, the helper chooses a deterministic partial reduction of 32 bits,
within Intel's permitted implementation-dependent range of 32–63. C2 remains
set until the operation completes. Intermediate results and undefined
condition bits need not match a particular CPU's choice of reduction size;
the differential test iterates both implementations to completion and checks
the final exact remainder and defined quotient conditions.

## Integration and source provenance

`ir/x87_runtime.c.v` provides the V binding. Each intrinsic has an explicit
argument count and tuple width. Malformed operands and reserved control modes
return an error even when an evaluator allows abstract models for other
opaque operations. They cannot become a seeded placeholder result.

Emitted C projects tuple values with `fd_x87_value`. Each projection
recomputes the pure operation from its explicit arguments. No mutable result
token, hidden heap allocation or external implementation is needed. SoftFloat
modes and flags are thread-local and saved/restored by the wrapper, so calls
do not leak settings to another helper evaluation. The emitted prelude
contains the complete implementation and needs only standard C11 headers.

Upstream is pinned to
[`afdc157e71f0d97508301ac0965defead49c679b`](https://github.com/ucb-bar/berkeley-softfloat-3/tree/afdc157e71f0d97508301ac0965defead49c679b),
with the original BSD-3-clause license retained. The 63-file manifest verifies
upstream Git blob hashes before generation. Decomp's generator namespaces the
51 selected functions and adds only the documented wrapper/rounding observer.
See [vendor integration notes](../thirdparty/softfloat/README.decomp.md).

## Reproducible validation

The checked-in independent C oracle is `ir/testdata/x87_runtime_native.c`.
It executes actual x87 instructions using raw 80-bit memory operands and
captures status before a subsequent store can change C1. It does not use the
IR interpreter or generated expression as its expected result.

```sh
python3 thirdparty/softfloat/amalgamate.py --check
cc -std=c11 -O2 ir/testdata/x87_runtime_native.c -o /tmp/x87-runtime
/tmp/x87-runtime
```

Recorded on x86-64 with GCC 14:

| Check | Comparisons | Result |
| --- | ---: | --- |
| Portable, independently specified bit-pattern vectors | 17 | Passed |
| Native masked operations across three precision modes and four rounding modes | 153,600 | Passed |
| Native status with each exception mask individually cleared | 43,200 | Passed |
| Total | **196,817** | **Passed** |

The masked matrix covers arithmetic, conversions, comparison, scale and
completed remainders, including special encodings and deterministic randomized
normal values. The unmasked matrix checks arithmetic and floating memory-store
status with exact/inexact tiny values, large values, zero and denormal inputs.
It reads status with a non-waiting instruction and clears pending exceptions
before any later waiting instruction; no signal handler is used.

The same source cross-compiled with GCC 14 for ARM64 and executed under
qemu-aarch64 passes the **17 portable vectors**; native x87 assembly is compiled
only on x86. This confirms that those expected ext80 bits do not depend on
the host's `long double` representation. The vectors include a significand
bit that binary64 cannot retain, directed rounding, exception priority,
unmasked exact-tiny results, conversion, scale and both remainders.

`ir/x87_runtime_test.v` runs the C oracle, checks V evaluation, and compiles
emitted tuple projections as standalone C. `lift/x87_test.v` adds separate
instruction/state comparisons using the raw-byte native CPU fixture. Those
instruction tests check integration of stack state, tags, status, memory and
integer flags, rather than relying solely on the arithmetic helper.

The recorded instruction-state run compares 2,520 cases. On the tested
AuthenticAMD host, 48 cases for FCOMI/FCOMIP/FUCOMI/FUCOMIP retain a previously
set C1 bit even though the documented instruction semantics clear it. The
lifter follows the documented clear-to-zero behavior. Those 48 comparisons
exclude **only bit 9**; the fixture separately reports the qualification and
still checks the other status bits, TOP, tags, physical values, memory and
integer flags. A raw-state probe and a portable documented-zero regression
are retained. This qualification does not apply to the 196,817 arithmetic
runtime comparisons above. See [instruction coverage](../SUPPORTED_INSTRUCTIONS.md)
for the exact encodings and primary manual references.

## Scope

These tests validate the listed runtime and instruction forms, not every x87
encoding or input. Transcendental instructions, packed BCD and unimplemented
environment save/restore forms remain explicit unknown effects. General
80-bit source-language ABI/signature recovery is separate work. The generated
SoftFloat configuration targets Decomp's current little-endian hosts; this
change does not add a big-endian host port or an analyst-facing emulator.

Authoritative references:

- [SoftFloat Release 3e interface and arithmetic documentation](https://www.jhauser.us/arithmetic/SoftFloat-3/doc/SoftFloat.html).
- [Intel SDM Volume 1](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf), x87 data formats, rounding and exception handling.
- [Intel SDM Volume 2A](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf), FDIV, FST, FSCALE, FPREM and FPREM1 instruction definitions.
