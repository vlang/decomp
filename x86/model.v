// Copyright (c) 2026 The V decomp contributors.
// Decoder-independent x86-64 instruction model. All sizes are in bits, except length.
module x86

pub enum Flow {
	next
	call
	indirect_call
	jump
	indirect_jump
	conditional_jump
	ret
	trap
	stop
}

pub enum OperandKind {
	none
	reg
	imm
	memory
	pointer
}

pub enum Encoding {
	legacy
	threednow
	xop
	vex
	evex
	mvex
}

pub enum ShiftKind {
	none
	lsl
	lsr
	asr
	ror
}

pub enum ExtendKind {
	none
	uxtb
	uxth
	uxtw
	uxtx
	sxtb
	sxth
	sxtw
	sxtx
}

pub struct Memory {
pub:
	segment      Register
	base         Register
	index        Register
	scale        int
	displacement i64
	absolute     u64
	has_absolute bool
	// A resolved offset is still useful when FS/GS makes the linear address
	// non-constant. In that case absolute holds the offset before the segment base.
	has_constant_offset bool
	address_width       int
	address_only        bool
	// AArch64 address update and register-offset semantics.
	writeback    bool
	post_index   bool
	index_shift  int
	index_extend ExtendKind
}

pub struct Operand {
pub:
	kind              OperandKind
	width             int
	element_width     int
	reg               Register
	immediate         u64
	is_signed         bool
	is_relative       bool
	mem               Memory
	read              bool
	write             bool
	conditional_read  bool
	conditional_write bool
	visible           bool
	shift_kind        ShiftKind
	shift             int
	extend            ExtendKind
}

// Instruction owns its textual representation and operands. Analysis borrows it with &Instruction.
pub struct Instruction implements IClone {
pub:
	// Common instruction transport; architecture-specific metadata is explicit.
	is_arm64        bool
	arm_unknown     bool
	word            u32
	arm_condition   int = -1
	sets_flags      bool
	address         u64
	length          int
	mnemonic        string
	text            string
	operands        []Operand
	visible_count   int
	flow            Flow
	target          u64
	has_target      bool
	read_regs       RegSet
	write_regs      RegSet
	flags_read      u32
	flags_written   u32
	flags_undefined u32
	reads_memory    bool
	writes_memory   bool
	x87             bool
	operand_width   int
	address_width   int
	rep             bool
	repne           bool
	locked          bool
	encoding        Encoding
	// Zydis AVX metadata: opmask zero/merge mode, broadcasts and embedded
	// rounding must survive decoding; they are semantic operands, not text.
	vector_length int
	mask_register Register
	mask_mode     int
	broadcast     int
	rounding      int
	sae           bool
	// Offsets and encoded sizes in bytes; used to mask link-dependent fields.
	displacement_offset int
	displacement_size   int
	immediate_offset    int
	immediate_size      int
}

pub fn (ins &Instruction) next_address() u64 {
	return ins.address + u64(ins.length)
}

pub fn (ins &Instruction) is_terminator() bool {
	return ins.flow in [.jump, .indirect_jump, .conditional_jump, .ret, .trap, .stop]
}

pub fn (ins &Instruction) is_padding() bool {
	return ins.mnemonic in ['nop', 'int3']
}

// constant_memory_address returns an absolute memory address, including RIP-relative addresses.
pub fn (ins &Instruction) constant_memory_address() ?u64 {
	for operand in ins.operands {
		if operand.kind == .memory && operand.mem.has_absolute {
			return operand.mem.absolute
		}
	}
	return none
}
