// SPDX-License-Identifier: MIT
module arm64

import x86

fn (mut d Decoded) memory_transfer(mem x86.Memory, vector bool, size int, opcode int, unscaled bool) bool {
	mut transfer_bits := 8 << size
	mut register_bits := if size == 3 { 64 } else { 32 }
	mut load := opcode != 0
	mut name := ''
	if vector {
		if opcode >= 2 {
			if size != 0 { return false }
			transfer_bits = 128
		}
		register_bits = transfer_bits
		load = opcode & 1 != 0
		name = if load { 'ldr' } else { 'str' }
	} else {
		if opcode == 0 {
			name = match size {
				0 { 'strb' }
				1 { 'strh' }
				else { 'str' }
			}
		} else if opcode == 1 {
			name = match size {
				0 { 'ldrb' }
				1 { 'ldrh' }
				else { 'ldr' }
			}
		} else {
			if size == 3 || (opcode == 3 && size >= 2) { return false }
			register_bits = if opcode == 2 { 64 } else { 32 }
			name = match size {
				0 { 'ldrsb' }
				1 { 'ldrsh' }
				else { 'ldrsw' }
			}
		}
	}
	if unscaled {
		name = if name.starts_with('ldr') { 'ldur' + name[3..] } else { 'stur' + name[3..] }
	}
	d.mnemonic = name
	rt := if vector {
		vector_reg(d.word & 31, register_bits)
	} else {
		gpr(d.word & 31, register_bits, false)
	}
	d.operands = [reg_operand(rt, !load, load),
		x86.Operand{ kind: .memory, width: transfer_bits, mem: mem, read: load, write: !load, visible: true }]
	// Writeback with an overlapping base is constrained unpredictable, except
	// when the base is SP. Keep it explicit rather than choosing an ordering.
	if mem.writeback && !vector && mem.base != .arm_sp && mem.base.root() == rt.root() {
		d.unknown = true
	}
	return true
}

fn (mut d Decoded) memory() bool {
	w := d.word
	vector := w & 0x04000000 != 0
	size := int(w >> 30)
	opcode := int((w >> 22) & 3)
	rn := (w >> 5) & 31
	if w & 0x3b000000 == 0x18000000 {
		literal_opcode := int(w >> 30)
		if literal_opcode == 3 { return false }
		transfer_bits := if vector {
			32 << literal_opcode
		} else if literal_opcode == 1 {
			64
		} else {
			32
		}
		register_bits := if !vector && literal_opcode == 2 { 64 } else { transfer_bits }
		d.mnemonic = if !vector && literal_opcode == 2 { 'ldrsw' } else { 'ldr' }
		address := pc_offset(d.address, signed_offset((w >> 5) & 0x7ffff, 19) * 4)
		d.operands = [
			reg_operand(if vector {
				vector_reg(w & 31, register_bits)
			} else {
				gpr(w & 31, register_bits, false)
			}, false, true),
			x86.Operand{ kind: .memory, width: transfer_bits, mem: x86.Memory{ absolute: address, has_absolute: true, has_constant_offset: true, address_width: 64 }, read: true, visible: true },
		]
		return true
	}
	if w & 0x3b000000 == 0x39000000 {
		scale := if vector && opcode >= 2 { 4 } else { size }
		mem := x86.Memory{ base: gpr(rn, 64, true), displacement: i64((w >> 10) & 4095) << scale, address_width: 64 }
		return d.memory_transfer(mem, vector, size, opcode, false)
	}
	if w & 0x3b200000 == 0x38000000 {
		mode := (w >> 10) & 3
		if mode == 2 && vector { return false }
		mem := x86.Memory{
			base:          gpr(rn, 64, true)
			displacement:  signed_offset((w >> 12) & 511, 9)
			address_width: 64
			writeback:     mode in [
				u32(1),
				3,
			]
			post_index:    mode == 1
		}
		if !d.memory_transfer(mem, vector, size, opcode, mode == 0) { return false }
		if mode == 2 {
			// Unprivileged loads/stores have ordinary sequential memory semantics;
			// privilege checking is outside the decompiler's memory model.
			d.mnemonic = if d.mnemonic.starts_with('ldr') {
				'ldtr' + d.mnemonic[3..]
			} else {
				'sttr' + d.mnemonic[3..]
			}
		}
		return true
	}
	if w & 0x3b200c00 == 0x38200800 {
		option := (w >> 13) & 7
		if option !in [u32(2), 3, 6, 7] { return false }
		scale := if vector && opcode >= 2 { 4 } else { size }
		shift := if w & 0x1000 != 0 { scale } else { 0 }
		mem := x86.Memory{
			base:          gpr(rn, 64, true)
			index:         gpr((w >> 16) & 31, if option in [
				u32(2),
				6,
			] {
				32
			} else {
				64
			}, false)
			scale:         1 << shift
			address_width: 64
			index_shift:   shift
			index_extend:  if option == 3 {
				x86.ExtendKind.none
			} else {
				extend_kind(option)
			}
		}
		return d.memory_transfer(mem, vector, size, opcode, false)
	}
	if w & 0x3a000000 == 0x28000000 {
		load := w & 0x00400000 != 0
		mode := (w >> 23) & 3
		if size == 3 || (!vector && size == 1 && (!load || mode == 0)) { return false }
		transfer_bits := if vector {
			32 << size
		} else if size == 2 {
			64
		} else {
			32
		}
		register_bits := if !vector && size == 1 { 64 } else { transfer_bits }
		d.mnemonic = if !vector && size == 1 {
			'ldpsw'
		} else if mode == 0 {
			if load { 'ldnp' } else { 'stnp' }
		} else {
			if load { 'ldp' } else { 'stp' }
		}
		mem := x86.Memory{
			base:          gpr(rn, 64, true)
			displacement:  signed_offset((w >> 15) & 127, 7) * (transfer_bits / 8)
			address_width: 64
			writeback:     mode in [
				u32(1),
				3,
			]
			post_index:    mode == 1
		}
		rt := if vector {
			vector_reg(w & 31, register_bits)
		} else {
			gpr(w & 31, register_bits, false)
		}
		rt2 := if vector {
			vector_reg((w >> 10) & 31, register_bits)
		} else {
			gpr((w >> 10) & 31, register_bits, false)
		}
		d.operands = [reg_operand(rt, !load, load), reg_operand(rt2, !load, load),
			x86.Operand{ kind: .memory, width: transfer_bits, mem: mem, read: load, write: !load, visible: true }]
		if (load && rt == rt2) || (mem.writeback && !vector && mem.base != .arm_sp && (mem.base.root() == rt.root() || mem.base.root() == rt2.root())) {
			d.unknown = true
		}
		return true
	}
	// Single-register acquire/release loads and stores. Ordering remains outside
	// the sequential IR model, just as for x86 LOCK operations.
	if w & 0x3ffffc00 in [u32(0x08dffc00), 0x089ffc00] {
		load := w & 0x00400000 != 0
		name := if load { 'ldar' } else { 'stlr' }
		d.mnemonic = name + if size == 0 {
			'b'
		} else if size == 1 {
			'h'
		} else {
			''
		}
		reg := gpr(w & 31, if size == 3 { 64 } else { 32 }, false)
		d.operands = [reg_operand(reg, !load, load),
			x86.Operand{ kind: .memory, width: 8 << size, mem: x86.Memory{ base: gpr(rn, 64, true), address_width: 64 }, read: load, write: !load, visible: true }]
		return true
	}
	return false
}
