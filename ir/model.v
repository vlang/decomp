// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Scalar, function-local IR adapted from fast-decomp's fd-ir.
module ir

pub enum Abi {
	sysv
	win64
	aapcs64
	darwin_arm64
	windows_arm64
}

pub const register_count = 444

pub enum Form {
	registers
	ssa
	unthreaded
}

pub enum UndefKind {
	arbitrary
	uninitialized
	clobber
}

pub enum Op {
	nop
	constant
	undef
	copy
	entry_reg
	phi
	copy_in
	copy_out
	get_reg
	set_reg
	add
	sub
	mul
	mul_hi_u
	mul_hi_s
	udiv
	sdiv
	urem
	srem
	udiv_wide
	urem_wide
	sdiv_wide
	srem_wide
	fadd
	fsub
	fmul
	fdiv
	fsqrt
	ffma
	fround
	feq
	flt
	fle
	funordered
	sitofp
	fconvert
	fptosi_trunc
	fptosi_round
	band
	bor
	bxor
	shl
	lshr
	ashr
	rol
	ror
	umin
	umax
	smin
	smax
	neg
	bit_not
	eq
	ne
	ult
	ule
	ugt
	uge
	slt
	sle
	sgt
	sge
	zext
	sext
	trunc
	extract
	insert
	concat
	select
	add_carry
	add_overflow
	sub_borrow
	sub_overflow
	load
	store
	call
	intrinsic
	intrinsic_result
	unknown
	trap_if
	bswap
	ctz
	clz
	popcount
	parity
}

// Inst is deliberately copyable: no heap-owned data is allocated per instruction.
// An instruction's index in Function.insts is its value ID. a/b/c are value IDs;
// imm is a constant, extract/insert offset, or call/effect site index.
pub struct Inst {
pub mut:
	op         Op
	bits       int = 64
	a          int = -1
	b          int = -1
	c          int = -1
	imm        u64
	reg        int = -1
	address    u64
	note       int = -1
	undef_kind UndefKind
}

pub enum TermKind {
	unset
	jump
	branch
	ret
	tail_call
	indirect_jump
	trap
	unreachable
	invalid
}

pub struct Term {
pub mut:
	kind           TermKind
	cond           int = -1
	value          int = -1
	target         int = -1
	other          int = -1
	target_address u64
	site           int = -1
	address        u64
	note           int = -1
}

pub struct Block implements IClone {
pub mut:
	address      u64
	instructions []int
	term         Term
	// SSA values of machine registers at the block's exit; -1 means unavailable.
	register_out []int
}

pub struct PhiInput {
pub:
	pred  int
	value int
}

pub struct Phi implements IClone {
pub mut:
	block  int
	inputs []PhiInput
}

pub struct StackParameter {
pub:
	offset i64 // Relative to the callee entry stack pointer.
	bits   int
}

pub struct CallSite implements IClone {
pub mut:
	abi          Abi
	has_abi      bool
	name         string
	target       u64
	slot         u64
	indirect     int = -1
	args         []int
	arg_regs     []int
	stack_params []StackParameter
	writes       []int
	clobbers     []int
	// A known empty effect set means the callee preserves every machine register.
	// Without a contract, an empty writes list expands to the ABI defaults.
	effects_known   bool
	no_return       bool
	return_asserted bool
	reads_memory    bool = true
	writes_memory   bool = true
	likely          bool = true
	// An asserted prototype may return in a nondefault scalar register.
	result_reg int = -1
	asserted   bool
	provenance string
	// Register snapshot immediately before the call, indexed by register root.
	state []int
}

pub fn (site &CallSite) effective_result_register(abi Abi) int {
	return if site.result_reg >= 0 {
		site.result_reg
	} else {
		result_register(site.effective_abi(abi))
	}
}

pub fn (site &CallSite) effective_abi(fallback Abi) Abi {
	return if site.has_abi { site.abi } else { fallback }
}

// written_registers includes result writes and unconstrained clobbers. An
// absent contract uses the ABI's volatile set; a known empty contract preserves.
pub fn (site &CallSite) written_registers(abi Abi) []int {
	if !site.effects_known && site.writes.len == 0 && site.clobbers.len == 0 {
		return caller_saved_registers(site.effective_abi(abi))
	}
	mut result := site.writes.clone()
	for reg in site.clobbers { if reg !in result { result << reg } }
	return result
}

// Unknown instructions remain explicit effects. The decoder supplies the smallest
// known register/memory access sets; unknown is never treated as a pure no-op.
pub struct EffectSite implements IClone {
pub mut:
	name          string
	reads         []int
	writes        []int
	reads_memory  bool
	writes_memory bool
	state         []int
}

// Named opaque operations preserve explicit arguments and result types. Wide
// machine values use low-to-high scalar limbs, as the rest of this IR does.
pub struct IntrinsicSite implements IClone {
pub mut:
	name        string
	args        []int
	result_bits []int
	pure        bool
}

pub struct Function implements IClone {
pub mut:
	name        string
	address     u64
	abi         Abi
	entry       int
	insts       []Inst
	blocks      []Block
	notes       []string
	calls       []CallSite
	effects     []EffectSite
	intrinsics  []IntrinsicSite
	params      []int
	result_bits int = 64
	form        Form
	phis        []Phi
	local_bits  []int
}

pub fn new_function(name string, address u64, abi Abi) Function {
	return Function{ name: name, address: address, abi: abi }
}

pub fn (mut f Function) add_block(address u64) int {
	id := f.blocks.len
	f.blocks << Block{ address: address }
	return id
}

pub fn (mut f Function) append(block int, inst Inst) int {
	assert block >= 0 && block < f.blocks.len
	id := f.insts.len
	f.insts << inst
	f.blocks[block].instructions << id
	return id
}

pub fn (mut f Function) set_term(block int, term Term) {
	assert block >= 0 && block < f.blocks.len
	f.blocks[block].term = term
}

pub fn (mut f Function) add_note(text string) int {
	id := f.notes.len
	f.notes << text
	return id
}

pub fn (mut f Function) add_call(site CallSite) int {
	id := f.calls.len
	f.calls << site
	return id
}

pub fn (mut f Function) add_effect(site EffectSite) int {
	id := f.effects.len
	f.effects << site
	return id
}

pub fn (mut f Function) add_intrinsic(site IntrinsicSite) int {
	index := f.intrinsics.len
	f.intrinsics << site
	return index
}

pub fn (op Op) arity() int {
	return match op {
		.copy, .copy_out, .set_reg, .neg, .bit_not, .zext, .sext, .trunc, .extract,
		.load, .trap_if, .bswap, .ctz, .clz, .popcount, .parity, .fsqrt, .fround,
		.intrinsic_result,
		.sitofp, .fconvert, .fptosi_trunc, .fptosi_round {
			1
		}
		.add, .sub, .mul, .mul_hi_u, .mul_hi_s, .udiv, .sdiv, .urem, .srem,
		.band, .bor, .bxor, .shl, .lshr, .ashr, .rol, .ror, .umin, .umax, .smin, .smax,
		.eq, .ne, .ult, .ule, .ugt, .uge, .slt, .sle, .sgt, .sge,
		.insert, .concat, .store, .fadd, .fsub, .fmul, .fdiv, .feq, .flt, .fle, .funordered {
			2
		}
		.select, .add_carry, .add_overflow, .sub_borrow, .sub_overflow,
		.udiv_wide, .urem_wide, .sdiv_wide, .srem_wide, .ffma {
			3
		}
		else { 0 }
	}
}

pub fn (op Op) is_float() bool {
	return op in [.fadd, .fsub, .fmul, .fdiv, .fsqrt, .ffma, .fround, .feq, .flt, .fle, .funordered,
		.sitofp, .fconvert, .fptosi_trunc, .fptosi_round]
}

pub fn (op Op) has_value() bool {
	return op !in [.nop, .copy_out, .set_reg, .store, .unknown, .trap_if]
}

pub fn (op Op) is_pure() bool {
	return op !in [.nop, .copy_in, .copy_out, .get_reg, .set_reg, .load, .store, .call, .intrinsic,
		.unknown, .trap_if]
}

pub fn (op Op) may_trap() bool {
	return op in [.udiv, .sdiv, .urem, .srem, .udiv_wide, .urem_wide, .sdiv_wide, .srem_wide, .load,
		.store, .call, .intrinsic, .unknown, .trap_if]
}

pub fn (f &Function) instruction_is_pure(id int) bool {
	i := f.insts[id]
	return if i.op == .intrinsic { f.intrinsics[int(i.imm)].pure } else { i.op.is_pure() }
}

pub fn (f &Function) instruction_may_trap(id int) bool {
	i := f.insts[id]
	return if i.op == .intrinsic { !f.intrinsics[int(i.imm)].pure } else { i.op.may_trap() }
}

pub fn (inst &Inst) operand(index int) int {
	return match index {
		0 { inst.a }
		1 { inst.b }
		2 { inst.c }
		else { -1 }
	}
}

pub fn (f &Function) live_instructions() int {
	mut count := 0
	for inst in f.insts {
		if inst.op != .nop { count++ }
	}
	return count
}

pub fn register_name(reg int) string {
	if reg >= 236 && reg < 300 { return 'zmm${(reg - 236) / 4}_${4 + (reg - 236) % 4}' }
	if reg >= 300 && reg < 428 { return 'zmm${16 + (reg - 300) / 8}_${(reg - 300) % 8}' }
	if reg >= 428 && reg < 436 { return 'k${reg - 428}' }
	if reg >= 436 && reg < 444 { return 'x87_r${reg - 436}_hi' }
	if reg >= 134 && reg < 165 { return 'x${reg - 134}' }
	if reg >= 170 && reg < 234 {
		return 'v${(reg - 170) / 2}_${if reg % 2 == 0 { 'lo64' } else { 'hi64' }}'
	}
	if reg >= 165 && reg < 170 { return ['sp', 'n', 'z', 'c', 'v'][reg - 165] }
	if reg == 234 { return 'fpcr' }
	if reg == 235 { return 'fpsr' }
	if reg >= 70 && reg < 134 {
		n := (reg - 70) / 4
		lane := (reg - 70) % 4
		return match lane {
			0 { 'xmm${n}_lo64' }
			1 { 'xmm${n}_hi64' }
			2 { 'ymm${n}_hi_lo64' }
			else { 'ymm${n}_hi_hi64' }
		}
	}
	if reg >= 23 && reg < 39 { return 'xmm${reg - 23}' }
	if reg >= 39 && reg < 55 { return 'ymm${reg - 39}_hi' }
	if reg >= 58 && reg < 66 { return 'st${reg - 58}' }
	return match reg {
		0 { 'rax' }
		1 { 'rcx' }
		2 { 'rdx' }
		3 { 'rbx' }
		4 { 'rsp' }
		5 { 'rbp' }
		6 { 'rsi' }
		7 { 'rdi' }
		8 { 'r8' }
		9 { 'r9' }
		10 { 'r10' }
		11 { 'r11' }
		12 { 'r12' }
		13 { 'r13' }
		14 { 'r14' }
		15 { 'r15' }
		16 { 'cf' }
		17 { 'pf' }
		18 { 'af' }
		19 { 'zf' }
		20 { 'sf' }
		21 { 'of' }
		22 { 'df' }
		55 { 'mxcsr' }
		56 { 'fs_base' }
		57 { 'gs_base' }
		66 { 'x87_cw' }
		67 { 'x87_sw' }
		68 { 'x87_tw' }
		69 { 'avx512_state' }
		else { 'reg_${reg}' }
	}
}

pub fn register_bits(reg int) int {
	if reg >= 436 && reg < 444 { return 16 }
	if reg >= 166 && reg <= 169 { return 1 }
	if reg in [234, 235] { return 32 }
	if reg >= 16 && reg <= 22 { return 1 }
	if reg >= 23 && reg < 55 { return 128 }
	if reg == 55 { return 32 }
	if reg >= 58 && reg < 66 { return 64 }
	if reg >= 66 && reg < 69 { return 16 }
	if reg == 69 { return 512 }
	return 64
}

pub fn argument_registers(abi Abi) []int {
	if abi.is_arm64() { return []int{len: 8, init: 134 + index} }
	return if abi == .win64 { [1, 2, 8, 9] } else { [7, 6, 2, 1, 8, 9] }
}

pub fn caller_saved_registers(abi Abi) []int {
	if abi.is_arm64() {
		mut out := []int{len: 18, init: 134 + index}
		// x18 is reserved by Darwin and Windows, and platform-defined by AAPCS64.
		if abi == .aapcs64 { out << 152 }
		out << 164 // BL/BLR overwrite the link register.
		for reg in 166 .. 170 { out << reg }
		for n in 0 .. 32 {
			if n < 8 || n >= 16 { out << 170 + 2 * n }
			out << 171 + 2 * n // Only the low 64 bits of v8-v15 are preserved.
		}
		out << 235
		return out
	}
	mut out := if abi == .win64 {
		[0, 1, 2, 8, 9, 10, 11, 16, 17, 18, 19, 20, 21]
	} else {
		[0, 1, 2, 6, 7, 8, 9, 10, 11, 16, 17, 18, 19, 20, 21]
	}
	for n in 0 .. 16 {
		if abi == .sysv || n < 6 {
			out << 70 + n * 4
			out << 71 + n * 4
		}
		out << 72 + n * 4
		out << 73 + n * 4
	}
	for reg in 58 .. 66 { out << reg }
	out << 67
	out << 68
	out << 69
	// AVX-512 upper limbs, high vector registers, opmasks and x87 high words
	// are caller-saved under the supported x86-64 ABIs.
	for reg in 236 .. register_count { out << reg }
	return out
}

pub fn candidate_argument_registers(abi Abi) []int {
	mut out := argument_registers(abi)
	for n in 0 .. vector_argument_count(abi) { out << vector_register(abi, n) }
	return out
}

// Registers an unresolved tail transfer must preserve or pass to its callee.
pub fn tail_registers(abi Abi) []int {
	mut out := candidate_argument_registers(abi)
	if abi.is_arm64() {
		out << callee_saved_registers(abi)
		out << 142 // x8 carries an indirect aggregate result address.
		out << 164 // A tail transfer preserves the caller's return address.
		out << 165
		return out
	}
	for reg in [3, 4, 5, 12, 13, 14, 15, 22] { if reg !in out { out << reg } }
	if abi == .win64 {
		for reg in [6, 7] { if reg !in out { out << reg } }
		for n in 6 .. 16 {
			out << 70 + n * 4
			out << 71 + n * 4
		}
	}
	return out
}
