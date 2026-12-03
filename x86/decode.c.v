module x86

#flag -I @VMODROOT/thirdparty/zydis
#flag -DZYDIS_STATIC_BUILD
#flag -DZYCORE_STATIC_BUILD
#flag -DZYDIS_DISABLE_ENCODER
#flag -DZYDIS_DISABLE_SEGMENT
#flag @VMODROOT/thirdparty/zydis/Zydis.o
#include "decomp_adapter.h"

struct C.fd_x86_operand {
	kind                int
	width               int
	reg                 int
	segment             int
	base                int
	index               int
	scale               int
	element_width       int
	read                int
	write               int
	conditional_read    int
	conditional_write   int
	visible             int
	is_signed           int
	is_relative         int
	has_absolute        int
	has_constant_offset int
	address_only        int
	immediate           u64
	absolute            u64
	displacement        i64
}

struct C.fd_x86_instruction {
	length              int
	count               int
	visible_count       int
	category            int
	operand_width       int
	address_width       int
	rep                 int
	repne               int
	locked              int
	encoding            int
	vector_length       int
	mask_reg            int
	mask_mode           int
	broadcast           int
	rounding            int
	sae                 int
	displacement_offset int
	displacement_size   int
	immediate_offset    int
	immediate_size      int
	flags_read          u32
	flags_written       u32
	flags_undefined     u32
	mnemonic            [32]char
	text                [256]char
	operands            [10]C.fd_x86_operand
}

fn C.fd_x86_decode(bytes &u8, count u64, address u64, out &C.fd_x86_instruction) int

// decode borrows bytes only for this call. Zydis validates instruction length and encodings;
// the returned instruction owns all text and operands and cannot refer into the byte buffer.
pub fn decode(bytes &[]u8, address u64) !Instruction {
	if bytes.len == 0 { return error('no bytes at 0x${address:x}') }
	mut raw := C.fd_x86_instruction{}
	if C.fd_x86_decode(bytes.data, u64(bytes.len), address, &raw) == 0 {
		return error('invalid or truncated x86-64 instruction at 0x${address:x}')
	}
	return from_raw(&raw, address)
}

fn checked_register(n int) Register {
	if n < 0 || n > int(Register.uif) { return .none }
	// The bounds above constrain this to the pinned contiguous Zydis register enum.
	return unsafe { Register(n) }
}

fn from_raw(raw &C.fd_x86_instruction, address u64) Instruction {
	mnemonic := copy_c_text(&raw.mnemonic[0])
	text := copy_c_text(&raw.text[0])
	mut operands := []Operand{cap: raw.count}
	mut reads := RegSet{}
	mut writes := RegSet{}
	mut reads_memory := false
	mut writes_memory := false
	mut target := u64(0)
	mut has_target := false
	for i in 0 .. raw.count {
		op := raw.operands[i]
		kind := match op.kind {
			1 { OperandKind.reg }
			2 { OperandKind.imm }
			3 { OperandKind.memory }
			4 { OperandKind.pointer }
			else { OperandKind.none }
		}
		reg := checked_register(op.reg)
		base := checked_register(op.base)
		index := checked_register(op.index)
		segment := checked_register(op.segment)
		if kind == .reg {
			if op.read != 0 { reads.add_register(reg) }
			if op.write != 0 { writes.add_register(reg) }
			// VEX/EVEX writes clear upper vector lanes even for a 128-bit destination.
			if op.write != 0 && raw.encoding in [3, 4] && int(reg) >= int(Register.xmm0) && int(reg) <= int(Register.zmm31) {
				number := (int(reg) - int(Register.xmm0)) % 32
				for lane in reg.width() / 64 .. 8 { writes.insert(vector_lane_root(number, lane)) }
				if number < 16 && reg.width() == 128 { writes.insert(root_ymm0h + number) }
			}
		}
		if kind == .memory {
			reads.add_register(base)
			reads.add_register(index)
			if op.address_only == 0 && segment in [.fs, .gs] { reads.add_register(segment) }
			if op.address_only == 0 {
				reads_memory = reads_memory || op.read != 0
				writes_memory = writes_memory || op.write != 0
			}
		}
		if op.is_relative != 0 && op.has_absolute != 0 {
			target = op.absolute
			has_target = true
		}
		operands << Operand{
			kind:              kind
			width:             op.width
			element_width:     op.element_width
			reg:               reg
			immediate:         op.immediate
			is_signed:         op.is_signed != 0
			is_relative:       op.is_relative != 0
			mem:               Memory{ segment: segment, base: base, index: index, scale: op.scale, displacement: op.displacement, absolute: op.absolute, has_absolute: op.has_absolute != 0, has_constant_offset: op.has_constant_offset != 0, address_width: raw.address_width, address_only: op.address_only != 0 }
			read:              op.read != 0
			write:             op.write != 0
			conditional_read:  op.conditional_read != 0
			conditional_write: op.conditional_write != 0
			visible:           op.visible != 0
		}
	}
	reads.add_flags(raw.flags_read)
	writes.add_flags(raw.flags_written | raw.flags_undefined)
	if mnemonic in ['vzeroupper', 'vzeroall'] {
		for n in 0 .. 16 {
			writes.insert(root_ymm0h + n)
			if mnemonic == 'vzeroall' { writes.insert(root_xmm0 + n) }
			for lane in (if mnemonic == 'vzeroall' { 0 } else { 2 }) .. 8 {
				writes.insert(vector_lane_root(n, lane))
			}
		}
	}
	mut flow := match raw.category {
		1 {
			if has_target { Flow.call } else { Flow.indirect_call }
		}
		2 {
			if has_target { Flow.jump } else { Flow.indirect_jump }
		}
		3 { Flow.conditional_jump }
		4 {
			if mnemonic == 'ret' { Flow.ret } else { Flow.stop }
		}
		else { Flow.next }
	}
	if mnemonic in ['hlt', 'ud0', 'ud1', 'ud2', 'int3', 'int1'] { flow = .trap }
	if mnemonic == 'int' && operands.len > 0 && operands[0].immediate == 0x29 { flow = .trap }
	if mnemonic == 'xbegin' { flow = .conditional_jump }
	return Instruction{
		address:             address
		length:              raw.length
		mnemonic:            mnemonic
		text:                text
		operands:            operands
		visible_count:       raw.visible_count
		flow:                flow
		target:              target
		has_target:          has_target
		read_regs:           reads
		write_regs:          writes
		flags_read:          raw.flags_read
		flags_written:       raw.flags_written
		flags_undefined:     raw.flags_undefined
		reads_memory:        reads_memory
		writes_memory:       writes_memory
		x87:                 raw.category == 6
		operand_width:       raw.operand_width
		address_width:       raw.address_width
		rep:                 raw.rep != 0
		repne:               raw.repne != 0
		locked:              raw.locked != 0
		vector_length:       raw.vector_length
		mask_register:       checked_register(raw.mask_reg)
		mask_mode:           raw.mask_mode
		broadcast:           raw.broadcast
		rounding:            raw.rounding
		sae:                 raw.sae != 0
		displacement_offset: raw.displacement_offset
		displacement_size:   raw.displacement_size
		immediate_offset:    raw.immediate_offset
		immediate_size:      raw.immediate_size
		encoding:            match raw.encoding {
			1 { Encoding.threednow }
			2 { Encoding.xop }
			3 { Encoding.vex }
			4 { Encoding.evex }
			5 { Encoding.mvex }
			else { Encoding.legacy }
		}
	}
}

fn copy_c_text(text &char) string {
	// The adapter zeroes both fixed buffers and writes at most capacity - 1 bytes.
	// Copying here ensures the returned string outlives the automatic C buffer.
	return unsafe { cstring_to_vstring(text) }
}
