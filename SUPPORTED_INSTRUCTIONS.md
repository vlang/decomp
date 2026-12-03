# Instruction coverage and execution model

The x86-64 decoder accepts encodings supported by the vendored Zydis 4.1.1
decoder. ARM64 uses a native V decoder for little-endian A64 instructions.
The V lifters implement the families listed below. Decoding an instruction
does not imply that the lifter implements its semantics.

Data instructions outside these families remain explicit `unknown` effects with
the decoder's register and memory access sets. Optimization retains those
effects. Ordinary concrete interpretation stops with an error on an unknown
effect. Equivalence checks can instead use seeded effect models to compare
transformations without claiming to execute the unknown hardware semantics.
Unsupported control transfers remain unresolved, trapping, or dependent on an
undefined condition. The source-family audit is against fast-decomp commit
`b64727aded1f6bcd60d866de425a349978522f7b`. Named processor intrinsics
have the separate execution contract described below.

## ARM64 (AArch64)

The loader selects ARM64 from ELF `EM_AARCH64`, PE machine `0xaa64`, or Mach-O
`CPU_TYPE_ARM64`. Instructions are four bytes and must be aligned. ARM64 has
its own register bank: X0–X30, SP, NZCV, and two 64-bit IR lanes per V0–V31.
W-register writes clear the upper 32 bits. Register 31 is interpreted as SP or
the zero register according to the encoding; writes to XZR/WZR are discarded.

| Family | Implemented forms |
| --- | --- |
| Integer movement and addresses | `ADR`, `ADRP`, `MOVZ`, `MOVN`, `MOVK`, register/immediate aliases |
| Arithmetic and flags | `ADD`, `ADDS`, `SUB`, `SUBS`, `ADC`, `ADCS`, `SBC`, `SBCS`; immediate, shifted and extended-register sources; `CMP`, `CMN` aliases |
| Logical and conditional | `AND`, `ANDS`, `ORR`, `ORN`, `EOR`, `EON`, `BIC`, `BICS`; `CSEL`, `CSINC`, `CSINV`, `CSNEG`, `CCMP`, `CCMN`; all NZCV conditions |
| Multiply and divide | `MADD`, `MSUB`, signed/unsigned long multiply-add/subtract, `SMULH`, `UMULH`, `SDIV`, `UDIV` and aliases |
| Bit manipulation | Variable shifts/rotate; `UBFM`, `SBFM`, `BFM`, `EXTR` and aliases; `CLZ`, `CLS`, `RBIT`, `REV16`, `REV32`, `REV` |
| Memory | Integer and FP/SIMD loads/stores of 8–128 bits, signed loads, literal loads, unsigned/scaled and unscaled offsets, register offsets with extension/shift, pre/post-index writeback, pairs and non-temporal pairs; acquire/release transfers retain sequential value effects |
| Control flow | `B`, `BL`, `BR`, `BLR`, `RET`, conditional `B`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`; traps and unresolved transfers remain explicit |
| Pointer authentication | Register, zero-modifier and implicit-register `PAC`/`AUT`, `XPACI`/`XPACD`, `PACGA`; authenticated `BRAA/B`, `BLRAA/B` and zero forms, `RETAA/B`; ordered named operations retain exact pointer/modifier dependencies and require a runtime authentication model |
| Scalar LSE atomics | 8-/16-/32-/64-bit `LDADD`, `LDCLR`, `LDEOR`, `LDSET`, `LDSMAX`, `LDSMIN`, `LDUMAX`, `LDUMIN`, `SWP`, `CAS`, including acquire/release variants and discarded-result store aliases; concrete IR/AST memory effects and emitted-C atomic helpers |
| Scalar floating point | FP32/FP64 arithmetic, square root, absolute/negate, min/max and number variants, comparisons, select, fused multiply-add/subtract variants, `FMOV`, `SCVTF`, `UCVTF`, `FCVT`, `FCVTZS`, `FCVTZU`, and `FRINTN/M/P/Z/I/X` |
| NEON integer and floating lanes | 64-/128-bit movement and bitwise operations; integer add/subtract/multiply, comparisons, min/max; FP32/64 arithmetic, comparisons and min/max; immediate moves and bitwise operations; immediate shifts; signed/unsigned `SSHLL`/`USHLL` and upper-half forms; integer `ADDV` reductions |
| NEON lane movement | Vector and scalar `DUP` (including the `MOV Dd, Vn.D[index]` alias), `UMOV`, `SMOV`, `INS`, `EXT`, `ZIP1/2`, `UZP1/2`, `TRN1/2`, `REV16/32/64`, `CNT`, and `TBL`/`TBX` with one to four table registers |
| System and hints | `MRS`/`MSR` NZCV; `DMB`, `DSB`, `ISB`, and `YIELD` as ordered intrinsics; `NOP` and branch-target hints |

The implementation preserves ARM-specific arithmetic behavior: unsigned
subtraction carry means **no borrow**, signed/unsigned division by zero yields
zero, and signed minimum divided by −1 yields the signed minimum. Bitfield
wraps, sign extension, writeback addresses and W-register zero extension are
explicit IR operations. Pair loads/stores calculate both addresses from the
original base before applying writeback.

Calls use AAPCS64, Apple ARM64, or Windows ARM64 register sets. X8 is retained
as a possible indirect-result pointer, and a callee may clobber X30. A normal
`RET` does not adjust SP. The analysis accounts for eight integer and eight
FP argument registers, incoming stack arguments starting at offset zero,
homogeneous FP aggregates, indirect large aggregates, Darwin fixed-argument
stack packing, and Windows ARM64 variadic floating arguments in general
registers. Project `long double` layouts distinguish AAPCS64 quad precision
from Apple's and Windows' double precision.

The floating-point model assumes the default FP environment, as for AMD64.
Scalar and NEON NaN results follow the
[ARM64 rules](docs/PARITY.md#architecture-coverage) for that environment.
FPCR/FPSR changes and unsupported system-register accesses remain opaque.
Barriers retain ordering in the IR trace but do not simulate multicore memory
ordering. Scalar LSE evaluation performs one naturally aligned operation on
ordinary memory; emitted C uses native atomic operations with the encoded
acquire/release order. The interpreter does not schedule concurrent threads or
model device memory. Pointer authentication retains ordered named operations,
authenticated call targets, and return checks, without inventing keys, address
configuration, or authentication success. These operations remain explicitly
unmodelled in concrete execution and quality accounting.

Scalar exclusive loads/stores and `CLREX` decode with bounded register and
memory dependencies but remain unlifted reservation effects; no successful
`STXR` result is assumed. Exclusive pairs, `CASP`, other unlisted LSE forms,
SVE/SME, cryptographic instructions other than the listed EOR3 operation,
FP16/FP128 arithmetic, unlisted NEON forms,
`FRINTA`, and unimplemented rounded FP-to-integer variants remain explicit unknown effects.
Unsupported words conservatively read/write the ARM register bank and memory;
they cannot silently disappear during optimization.

Scalar lane copies clear higher vector bits. Widening shifts read the original
low or high source half before writing any destination limb, including when
the registers overlap; signed widening extends before shifting. Integer
horizontal sums wrap at the destination element width and clear higher bits.
The FEAT_SHA3 `EOR3 Vd.16B,Vn.16B,Vm.16B,Va.16B` form performs exact 128-bit
three-input XOR, capturing every source before writing an aliased destination.
`lift/arm64_vector_recovery_test.v` checks 126 independently assembled forms
with 16 input states each (2,016 records), plus both output limbs through
emitted C at `O0` and `O2` (8,064 checks). The native oracle runs on ARM64 Linux;
independently executed records can also be supplied through
`DECOMP_ARM64_VECTOR_CASES`. The local cross-host
qualification used a GCC-built AArch64 executable under QEMU, not ARM hardware.
Hardware without FEAT_SHA3 explicitly skips the 128 EOR3 native cases; portable
EOR3 result, register-preservation, aliasing and emitted-C checks still run.

Tests combine LLVM-assembled words, expected mathematical results, original
and optimized IR, and independently executed statement ASTs. The checked-in
LLVM ELF fixture exercises the complete pipeline on either host. On ARM64
Linux, a native CPU oracle additionally checks 520 cases: 168 integer/NZCV,
division and SIMD cases, 220 scalar floating-point cases and 132 NEON
floating-point cases. It compares hardware with lifted IR, optimized IR and
statement AST, and reports a skip on other hosts. Unknown
effects and unmodelled calls are reported as skipped concrete samples, never
as hardware-semantic matches. The scalar LSE oracle additionally compares
160 instruction forms over 10,240 input cases against native AArch64 execution
(or QEMU on a host with the cross tools), then checks optimized IR, statement
AST, and 1,760 emitted-C cases at both `-O0` and `-O2`. Pointer-authentication
tests check independently assembled encodings, exact dependencies, preserved
effects and refusal to fabricate concrete authentication results.

ABI references: [AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst),
[Apple ARM64](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms),
and [Windows ARM64](https://learn.microsoft.com/en-us/cpp/build/arm64-windows-abi-conventions).

## AMD64 integer instructions

Unless a row specifies otherwise, the supported forms use general-purpose
registers, immediates, or ordinary memory operands at the instruction's legal
8-, 16-, 32-, or 64-bit width. Register slices, including AH/BH/CH/DH and the
zero extension of 32-bit writes, are represented explicitly.

| Family | Implemented mnemonics and restrictions |
| --- | --- |
| Data movement | `mov`, `movzx`, `movsx`, `movsxd`, `lea`, `movbe`, `xlat`, register and memory `xchg` |
| Conditional movement | `cmovcc`, `setcc`, including condition-code aliases |
| Arithmetic | `add`, `adc`, `sub`, `sbb`, `cmp`, `inc`, `dec`, `neg` |
| Bitwise | `and`, `or`, `xor`, `test`, `not`; 32-/64-bit `bswap` |
| Multiplication | One-operand `mul`/`imul`, two- and three-operand `imul`; BMI2 `mulx` |
| Division | `div`, `idiv`, with the full AX, DX:AX, EDX:EAX, or RDX:RAX numerator and explicit divide-by-zero/quotient-overflow errors |
| Shifts and rotates | `shl`/`sal`, `shr`, `sar`, `rol`, `ror`, `rcl`, `rcr`, `shld`, `shrd`; BMI2 `shlx`, `shrx`, `sarx`, `rorx` |
| Bit scans and counts | `bsf`, `bsr`, `tzcnt`, `lzcnt`, `popcnt` |
| Bit tests | `bt`, `bts`, `btr`, `btc`; memory forms require 64-bit address size and include signed register bit indices |
| Additional BMI | `andn`, `blsi`, `blsmsk`, `blsr`, `bextr`, `bzhi`, `pdep`, `pext` |
| Independent carry chains | ADX `adcx`, `adox` |
| Conditional and multiple writes | `xadd`, `cmpxchg`, `cmpxchg8b`, `cmpxchg16b`, including overlapping register operands and memory addresses that use a written register |
| Accumulator extension | `cbw`, `cwde`, `cdqe`, `cwd`, `cdq`, `cqo` |
| Stack | `push`, `pop`; 64-bit `leave` and nested `enter` |
| Flag control | `clc`, `stc`, `cmc`, `cld`, `std`, `lahf`, `sahf` |
| No data effect | `nop`, `endbr32`, `endbr64` |

Arithmetic flags are individual IR values. Architecturally undefined flags or
results use explicit undefined values; they are not assigned an arbitrary
constant. For example, BSF/BSR of zero leave the result undefined, and 16-bit
SHLD/SHRD with a masked count greater than 16 leave the result undefined.
Undefined values can remain in an unobserved register, but using one for a
branch, return, memory address, or trapping operation fails interpretation.

Source-supported LOCK forms and memory XCHG preserve sequential value, flag,
and memory effects. CMPXCHG16B includes its alignment check. The IR does not
model inter-thread atomicity or memory ordering. Undefined 16-bit BSWAP and
unimplemented 16-bit ENTER/LEAVE forms remain unknown.

Additional handlers cover CRC32C, FS/GS base reads/writes, and source-supported
prefetch/cache-flush hints. Non-temporal stores retain their memory effect;
cache and timing behavior is outside this execution model.

## String instructions

MOVS, STOS, LODS, SCAS and CMPS support byte/word/dword/qword operands,
32-/64-bit address sizes, the direction flag, and REP/REPE/REPNE variants.
Repetition lowers to explicit IR loops with count, pointer, comparison flags,
early termination and memory effects. FS/GS-overridden strings remain unknown,
matching the upstream semantic scope.

The upstream Haswell premise for zero-count, 32-bit-address REP operations is
preserved: RCX is zero-extended, with MOVS/STOS also zero-extending their
relevant pointers. Some newer processors preserve their high halves on this
zero-iteration path. The native tests isolate 80 such premise cases; the other
880 string cases compare the complete modeled state directly to the CPU.

## Control flow

The recovered control-flow graph represents direct and indirect calls, direct
jumps, condition-code branches, `jrcxz`/`jecxz`, `loop`, `loope`, `loopne`, and
returns. Calls retain a call site and ABI clobber sets. Known trap instructions
end a block with a trap. Indirect transfers retain a runtime target. Heuristic
or incomplete jump tables retain an unresolved fallback. A proven immutable
table with every successor recovered has an unreachable default, as upstream
does; the runtime target comparisons remain in place.

These are decompiler-level operations. A call is not interpreted as a real
process call or as a hardware push of a return address, and RET advances RSP by eight bytes plus
its optional immediate adjustment before the IR return terminator. The evaluator requires a separate model
for external calls. Candidate call arguments and inferred result registers are
analysis evidence, not recovered source-language types.

## x87 extended precision and MMX

x87 data uses eight **physical** 80-bit registers, each represented by a 64-bit
explicit-integer-bit significand and a 16-bit sign/exponent. Logical `ST(i)` is
selected using the status word's TOP field. Control, status and full tag words
are independent state. Values are never narrowed to binary64 to perform an x87
operation. Arithmetic uses the vendored Berkeley SoftFloat Release 3e core and
an x87-specific wrapper in `ir/x87_runtime.h`; the evaluator and emitted C use
the same portable, integer-based implementation. The source manifest, exception
policy and independent runtime validation are documented in
[the x87 runtime notes](docs/X87_RUNTIME.md).

| Family | Implemented forms |
| --- | --- |
| Stack movement | `FLD` register and m32/m64/m80; `FST`/`FSTP` register and legal floating-memory forms; `FLD1`, `FLDZ`, `FXCH`, `FFREE`, `FFREEP`, `FINCSTP`, `FDECSTP` |
| Integer conversion | `FILD` m16/m32/m64; legal `FIST`, `FISTP`, `FISTTP` widths; indefinite integer results for masked invalid conversions |
| Arithmetic | Register/memory `FADD`, `FSUB`, `FSUBR`, `FMUL`, `FDIV`, `FDIVR`, their popping forms and integer-memory variants; `FSQRT`, `FRNDINT`, `FSCALE`, `FPREM`, `FPREM1`, `FCHS`, `FABS` |
| Comparisons | `FCOM`, `FCOMP`, `FCOMPP`, `FUCOM`, `FUCOMP`, `FUCOMPP`, `FCOMI`, `FCOMIP`, `FUCOMI`, `FUCOMIP`, integer-memory comparisons and `FTST` |
| Environment | `FLDCW`, `FNSTCW`, `FNSTSW`, `FNCLEX`, `FNINIT`, `FNOP`, `FWAIT` |
| MMX movement | `MOVD`, `MOVQ`, `MOVQ2DQ`, `MOVDQ2Q`, `PMOVMSKB`, `PINSRW`, `PEXTRW`, `EMMS` |
| MMX arithmetic | Packed add/subtract, byte/word signed and unsigned saturation, equality/signed-greater comparisons, legal min/max/average forms, multiplication/high products, multiply-add, absolute/sign, SAD, horizontal operations and shifts |
| MMX rearrangement | Legal packing and low/high interleave forms, `PSHUFW`, `PSHUFB`, `PALIGNR`, and packed bitwise operations |

x87 honors the control word's 24/53/64-bit significand precision and four
rounding modes, including exponent range and NaN payload/quieting behavior.
Status updates include exception flags and the defined rounding/stack condition
bits. Empty-stack reads and full-stack pushes retain their masked indefinite
results and stack-fault status. An unmasked pending/new exception stops concrete
interpretation before an ordinary destination, pop or store is committed. Exact
deferred `#MF` delivery and operating-system exception recovery are outside this
model. Architecturally undefined condition bits are retained; differential
tests compare the fields defined by each instruction.
Partial remainders use the architecturally permitted 32-bit reduction step and
set C2 until completion; different processors can use a different permitted
partial step, so native remainder comparisons check completed results and
quotient condition bits.

`FCOMI`/`FCOMIP`/`FUCOMI`/`FUCOMIP` use the **documented C1=0 premise** from
[Intel SDM, Volume 2A, FCOMI](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=979)
and [AMD APM, Volume 5, FUCOMI](https://docs.amd.com/api/khub/documents/w13cmcpL4f9MCT4WPN6eDg/content#page=349).
The validation host reports `AuthenticAMD` and preserves a previously set C1:
the [isolated raw-byte probe](lift/testdata/fcomi_state_native.c) reads status
`0x3200` immediately before and after `db f1`. Consequently **48 of the 2,520
x87 instruction cases are qualified for that one status bit**; all their other
register, tag, exception, memory and EFLAGS results are still compared. The
native oracle reports that qualification explicitly. A separate portable
regression checks the documented zero-C1 behavior. These 48 cases must not be
reported as complete native-status matches on AMD hardware.

MMX aliases the physical x87 significands. MMX writes set their corresponding
high word to `0xffff`; MMX execution sets the tags to valid and TOP to zero.
`EMMS` empties the tags and resets TOP while preserving the other status bits,
as specified in Intel SDM Volume 3A's *Effects of MMX Instructions on x87 FPU
State* table. The raw-byte state oracle samples status immediately before and
after `EMMS`.

Unlisted x87 forms, including transcendental functions, packed BCD and environment
save/restore instructions, remain explicit unknown effects. Reserved precision
control encodings are rejected by concrete execution. Recovery of an inferred
80-bit function return signature is still a separate ABI/type-recovery task.
3DNow!/FEMMS, XOP and MVEX remain unsupported.

## SSE and AVX

The source dispatch audit accounts for all 565 mnemonic alternatives in
`sem_vec.rs`. The following families support legacy SSE encodings and their legal VEX forms,
including 256-bit forms where the ISA provides them. These legacy/VEX handlers
operate on XMM0–15/YMM0–15; selected EVEX forms use the separate AVX-512 path
documented below.

Vectors are represented as independent 64-bit IR values. Legacy SSE writes
preserve all higher YMM/ZMM bits; VEX writes clear bits above the encoded vector
length through bit 511. Scalar register moves,
scalar memory loads, and three-operand VEX merges have separate behavior.

| Family | Implemented mnemonics; `v` prefixes are accepted for the corresponding VEX forms |
| --- | --- |
| Packed movement | `movups`, `movaps`, `movupd`, `movapd`, `movdqu`, `movdqa` |
| Scalar movement | `movss`, `movsd`, `movd`, `movq`, including GPR/vector and memory transfers |
| Bitwise | `pxor`, `pand`, `pandn`, `por`, `xorps`, `xorpd`, `andps`, `andpd`, `andnps`, `andnpd`, `orps`, `orpd` |
| Packed integer addition/subtraction | `paddb`, `paddw`, `paddd`, `paddq`, `psubb`, `psubw`, `psubd`, `psubq` |
| Packed integer multiplication | `pmullw`, `pmulld` |
| Packed comparisons | `pcmpeqb`, `pcmpeqw`, `pcmpeqd`, `pcmpeqq`, `pcmpgtb`, `pcmpgtw`, `pcmpgtd`, `pcmpgtq` |
| Packed minimum/maximum | `pminub`, `pminuw`, `pminud`, `pminsb`, `pminsw`, `pminsd`; corresponding `pmax` forms |
| Packed average | `pavgb`, `pavgw` |
| Immediate shuffle | `pshufd`, `pshuflw`, `pshufhw`, independently within each 128-bit half |
| Interleave | `punpcklbw`, `punpcklwd`, `punpckldq`, `punpcklqdq`, `punpckhbw`, `punpckhwd`, `punpckhdq`, `punpckhqdq`, `unpcklps`, `unpcklpd`, `unpckhps`, `unpckhpd` |
| Floating-point arithmetic | `add`, `sub`, `mul`, `div`, `sqrt`, `min`, `max` with `ss`, `sd`, `ps`, or `pd` suffixes |
| Floating-point flag comparisons | `comiss`, `ucomiss`, `comisd`, `ucomisd` |
| Integer to scalar floating point | `cvtsi2ss`, `cvtsi2sd`, with signed 32- or 64-bit integer inputs |
| Scalar floating-point conversion | `cvtss2sd`, `cvtsd2ss` |
| Scalar floating point to integer | `cvtss2si`, `cvtsd2si`, `cvttss2si`, `cvttsd2si`, with signed 32- or 64-bit results |
| Packed conversion | `cvtdq2ps`, `cvtps2dq`, `cvttps2dq`, `cvtps2pd`, `cvtdq2pd`, `cvtpd2ps`, `cvtpd2dq`, `cvttpd2dq` |
| Saturation and packing | Signed/unsigned byte/word saturating add/subtract, `packsswb/dw`, `packuswb/dw`, all source `pmovsx*`/`pmovzx*` widening forms |
| Integer multiplication and horizontal operations | `pmulhw/huw/udq/dq`, `pmaddwd/ubsw`, `pmulhrsw`, `psadbw`, `phaddw/d/sw`, `phsubw/d/sw`, `pabsb/w/d`, `psignb/w/d` |
| Packed shifts | `psllw/d/q`, `psrlw/d/q`, `psraw/d`, `pslldq/psrldq`, `vpsllvd/q`, `vpsrlvd/q`, `vpsravd` |
| Permutations and blends | `shufps/pd`, `pshufb`, `palignr`, immediate/variable blends, `vpermilps/pd`, `vpermq`, `vpermpd`, `vperm2f128/i128` |
| Broadcasts and lane transfers | Scalar/integer broadcasts, `vbroadcastf128/i128`, `vinsertf128/i128`, `vextractf128/i128`, `pinsr*`, `pextr*`, `insertps/extractps` |
| Additional movement | Non-temporal moves, `lddqu`, half-vector moves, duplicate-lane moves, `movmskps/pd`, `pmovmskb` |
| Floating-point horizontal operations | `haddps/pd`, `hsubps/pd`, `addsubps/pd` |
| Floating-point comparisons and rounding | `cmpps/pd/ss/sd`, all legal VEX predicates, `roundps/pd/ss/sd` |
| Fused arithmetic | FMA 132/213/231 forms, add/subtract/negated/alternating variants, with one rounding |
| Vector tests and state | `ptest`, `vtestps/pd`, `vzeroupper`, `vzeroall`, `ldmxcsr`, `stmxcsr` |

Aligned packed moves include an explicit alignment check. Memory accesses are
split into scalar lanes; the interpreter provides a byte-addressed memory map,
not virtual-memory page permissions or hardware exception restart behavior.

### Floating-point assumptions

Floating-point operations use raw IEEE binary32/binary64 bits with the default
round-to-nearest, ties-to-even mode, masked exceptions, and no DAZ/FTZ. LDMXCSR records the control write and a diagnostic that arithmetic still
uses the default-rounding premise. STMXCSR retains control bits and undefined
exception-status bits. ROUND immediates select their explicit modes; MXCSR-directed
rounding uses the default premise. Dynamic exception flags and unmasked traps
are not modeled. Do not use these handlers as evidence of exact
behavior for programs that change their floating-point environment.

SSE minimum/maximum select the second operand for equal or unordered inputs,
preserving its zero sign and NaN payload. Invalid floating-point-to-integer
conversions produce the architecture's indefinite integer value under the
masked-exception assumption. Floating-point IR operations are deliberately
excluded from constant folding. Arithmetic, FMA, square root, rounding and
width conversion use upstream's explicit NaN payload and quieting rules in
both the evaluator and emitted C. Bit-pattern regressions check those rules;
they do not exhaust every host floating-point corner case.

The pipeline recovers scalar register and stack parameters and refines return
candidates using exit facts and caller demand. Supported project signatures
also provide SysV/Win64 placement for record arguments. Full inferred vector
and aggregate prototypes remain limited. Unknown external calls invalidate
volatile vector lanes; the integer call result is not assigned to XMM0. The raw
lifter's initial return candidate remains a heuristic rather than a recovered
source prototype.

## Selected EVEX/AVX-512 and VSIB forms

All 32 vector registers have independent scalar limbs through 512 bits, and
K0–K7 are independent 64-bit opmask registers. Register storage, unknown-effect
bounds, caller clobbers, analysis contracts and reserved emitted-C names use
these same roots. The ARM64 bank keeps its existing identifiers.

| Family | Implemented forms |
| --- | --- |
| Opmasks | Legal-width `KMOV`, `KAND`, `KANDN`, `KOR`, `KXOR`, `KXNOR`, `KADD`, `KNOT`, `KSHIFT`, `KUNPCK`, `KTEST`, `KORTEST`; narrow writes clear higher K bits |
| EVEX movement | `VMOVUPS/APS/UPD/APD`, `VMOVDQU8/16/32/64`, `VMOVDQA32/64`, scalar `VMOVSS/SD`, scalar/integer broadcasts |
| EVEX integer operations | Packed add/subtract and saturating byte/word variants, low/high multiply, signed/unsigned min/max, average, absolute, bitwise operations, uniform/variable shifts and rotates |
| EVEX floating point | FP32/64 packed/scalar add/subtract/multiply/divide/square-root/min/max under the SSE/AVX environment premise above |
| EVEX comparisons | Integer equality/greater and signed/unsigned immediate predicates; FP comparison predicates; mask-register destinations and write masks |
| VSIB gather | AVX2 VEX and AVX-512 EVEX `VPGATHERDD/DQ/QD/QQ`, `VGATHERDPS/DPD/QPS/QPD` |
| VSIB scatter | EVEX `VPSCATTERDD/DQ/QD/QQ`, `VSCATTERDPS/DPD/QPS/QPD` |

Legal 128-/256-/512-bit widths are selected by the encoding. Merge and zero masks,
scalar upper-lane copies, broadcasts, and clearing of bits above the destination
width are explicit. Register operands are sampled before writes, including a
broadcast or uniform shift count that aliases the destination. Masked memory
elements lower to guarded control flow: disabled elements do not evaluate a
load/store. Gathers/scatters sign-extend VSIB indices, apply scale/displacement
and address-size rules, and clear the mask on normal completion. Overlapping
scatter stores follow increasing element order.

The memory model reports an error for an enabled unmapped access. It does not
model page permissions, partially completed hardware exception frames, or
resumption of a faulted gather/scatter. EVEX embedded rounding modes other than
round-to-nearest remain unsupported. EVEX FMA/conversion/permutation/compress/
expand/ternary-logic families and every form not listed above still use explicit
unknown effects; this is not a claim of complete AVX-512 ISA coverage.

`lift/modern_vector_test.v` compares 77 MMX forms, 53 opmask forms, 271 EVEX forms
and 64 VSIB forms with independently assembled native CPU instructions. It also
checks optimized IR, statement AST execution and compiled emitted C, including
masked unavailable memory, signed/overlapping indices and source aliases.
Native AVX-512 suites report an explicit skip when the host lacks the required
features; the portable semantic regressions still run.

## Named processor intrinsics

The source intrinsic mechanism is represented by an explicit token and typed
result projections. Pure intrinsics participate in SSA, use analysis, CSE and
DCE; impure intrinsics retain their ordering. PDEP, PEXT, CRC32C, PSHUFB and
PCLMULQDQ have exact scalar implementations and native CPU comparisons.

AESENC/AESENCLAST/AESDEC/AESDECLAST/AESIMC/AESKEYGENASSIST and reciprocal or
reciprocal-square-root approximations retain named pure operations with exact
operand widths, scalar merge and upper-half behavior. They require an external
implementation for ordinary execution. CPUID, RDTSC/RDTSCP, XGETBV,
RDRAND/RDSEED, PAUSE and LFENCE/MFENCE/SFENCE retain named ordered effects and
their result/register/flag contracts.

The equivalence oracle supplies matching deterministic tuples for matching pure
inputs and matching ordered observations for impure intrinsics. This checks
transformations without inventing hardware behavior for opaque operations.

## Remaining unknown forms and effect bounds

Unlisted x87 and EVEX forms, MVEX, XOP, 3DNow!, transactional execution,
privileged state transitions, system calls and port I/O remain explicit unknowns
or control-transfer terminators. The decoder retains their available access
metadata. The concrete MMX/opmask/VSIB and selected x87/EVEX handlers above extend
the original translated source-family scope; decoding other forms does not
establish semantic support for them.

The unknown x87 fallback follows the original's coarse state contract: every
such instruction reads and writes all eight floating significands, their
sign/exponent words, and the control, status and tag roots. Partial general-register writes also depend on
the old root value, and an opaque x87 memory write also carries a memory-read
dependency. This prevents optimization from treating unmodeled stack rotation,
status changes or memory effects as absent. This fallback remains distinct from
the concrete x87 handlers listed above.

The fallback also retains the original's implicit state bounds for the
FXSAVE/XSAVE and restore families, unsupported MMX/3DNow! forms and FEMMS, and
the system-call ABI. Opaque AVX-512 state invalidates its concrete extended
vector and mask limbs as well as retaining the historic conservative root.
For all opaque instructions, partial register writes depend on their preserved
input, and memory writes carry a conservative read dependency. These bounds
are checked with exact instruction encodings; the instructions remain unknown
unless a separate concrete handler implements them.

## Validation

The tests are built with V ownership checking. `make test V=/path/to/v` builds
the CLI and runs the repository test runner. The runner compiles test files
directly under ownership so testing does not depend on the V distribution's
test-runner implementation itself compiling under ownership.

The instruction tests include these native CPU differential oracles:

| Oracle | Native cases (required CPU features are checked) | Compared state |
| --- | --- | --- |
| [Scalar oracle](lift/testdata/extended_native.c) and [V tests](lift/extended_test.v) | 24 instruction forms × 48 deterministic cases = 1,152 cases | Participating GPRs and all architecturally defined arithmetic flags |
| [Vector oracle](lift/testdata/vector_native.c) and [V tests](lift/vectors_test.v) | 127 instruction forms × 12 deterministic cases = 1,524 cases | All 256 destination bits, affected memory, RAX, and arithmetic flags |
| [Additional scalar oracle](lift/testdata/scalar_extra_native.c) and [tests](lift/scalar_extra_test.v) | 15 forms × 84 inputs = 1,260 cases | BMI, CRC32C, LAHF/SAHF registers and defined flags |
| [Scalar memory oracle](lift/testdata/scalar_memory_native.c) and [tests](lift/scalar_extra_test.v) | 19 forms × 12 inputs = 228 cases | CMPXCHG8B/16B, MOVBE, XLAT, ENTER and memory |
| [String tests](lift/strings_test.v) | 960 cases | Count, pointers, accumulator, flags and memory; 80 cases apply the source zero-count premise |
| [Vector intrinsic oracle](lift/testdata/intrinsic_vector_native.c) and [tests](lift/intrinsic_vector_test.v) | 704 cases | PSHUFB and PCLMULQDQ; additional tests cover opaque intrinsic contracts |
| [Additional SIMD tests](lift/vectors_extra_test.v) | 1,205 encoding/immediate/form cases × 8 inputs = 9,640 cases | Packed arithmetic, saturation, shifts, permutations, comparisons, rounding and FMA |
| [MMX oracle](lift/testdata/mmx_native.c) and [modern vector tests](lift/modern_vector_test.v) | 77 forms × 24 inputs = 1,848 cases | Packed results, before/after optimization; separate raw-byte oracle checks EMMS TOP |
| [Opmask oracle](lift/testdata/opmask_native.c) | 53 forms × 24 inputs = 1,272 cases | K-register values and defined flags |
| [EVEX oracle](lift/testdata/evex_native.c) | 271 forms × 12 inputs = 3,252 cases | All 512 destination bits, K0/K1, memory, merge/zero and source aliases; IR, optimized IR, AST and representative emitted C |
| [VSIB oracle](lift/testdata/gather_native.c) | 64 forms × 12 inputs = 768 cases | Gather/scatter data, masks and memory, signed/overlapping indices and disabled invalid addresses; IR, optimized IR, AST and emitted C |
| [x87 instruction oracle](lift/testdata/x87_native.c) and [tests](lift/x87_test.v) | 105 forms × 24 inputs = 2,520 cases; 48 AMD C1-premise cases separately qualified | Full modeled 80-bit physical registers, TOP/tags, defined control/status fields, memory, RAX and EFLAGS; original/optimized IR and checked AST, plus 96 native-backed emitted-C cases |

Each case is decoded and lifted, interpreted, optimized, and interpreted again.
The V tests compare the native result and check that optimization preserves
register and memory results. The sources contain the exact instruction bytes
used by the oracle. CPU feature checks skip unavailable native portions; the
V-only semantic tests continue to run. These cases are representative regression coverage,
not exhaustive ISA validation.

Additional focused tests cover invalid/truncated decoding, RIP-relative and SIB
addresses, segment effects, implicit operands, call/jump targets, vector upper
lane writes, ABI access sets, signed memory bit indices, byte-register division,
division traps, overlapping XADD addresses, undefined double-shift results,
NaN comparisons, and rejection of unsupported EVEX forms without partial IR.
The scalar IR tests also exercise conversion boundaries and quotient overflow.

## Implementation references

- [Decoder model](x86/model.v), [decoder adapter](x86/decode.c.v), and
  [vendored dependency provenance](thirdparty/zydis/README.md).
- [Core lifter](lift/lift.v), [scalar helpers](lift/scalar.v), and
  [extended integer semantics](lift/extended.v).
- [Vector semantics](lift/vectors.v), [conversions](lift/vector_convert.v),
  and [additional SIMD dispatch](lift/vectors_extra.v).
- [String loops](lift/strings.v), [scalar additions](lift/scalar_extra.v),
  and [named intrinsic lowering](lift/intrinsics.v).
- [x87 stack/state](lift/x87.v), [exact ext80 runtime](docs/X87_RUNTIME.md),
  [MMX](lift/mmx.v), [opmasks](lift/opmask.v), [EVEX](lift/evex.v), and
  [VSIB memory operations](lift/gather.v).
- [IR evaluator](ir/eval.v) and [optimizer](ir/optimize.v).

The emitted text is analysis-oriented pseudocode with explicit machine-state
helpers. It is not a promise of recompilable C or recovery of the original
program's types, declarations, or source structure.
