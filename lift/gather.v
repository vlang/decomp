// SPDX-License-Identifier: MIT
// VSIB gather/scatter accesses are guarded independently. As for ordinary loads,
// the IR models sequential values and faults, not resumable hardware exceptions.
module lift

import ir
import x86

fn gather_address(mut f ir.Function, block int, op &x86.Operand, index int, address u64) int {
	m := &op.mem
	mut base := constant(mut f, block, u64(m.displacement), 64, address)
	if m.base != .none {
		base = binary(mut f, block, .add, base, fit(mut f, block, read_register(mut f, block, m.base, address), 64, false, address), 64, address)
	}
	scaled := binary(mut f, block, .mul, fit(mut f, block, index, 64, true, address), constant(mut f, block, u64(m.scale), 64, address), 64, address)
	mut result := binary(mut f, block, .add, base, scaled, 64, address)
	if m.address_width == 32 {
		result = fit(mut f, block, fit(mut f, block, result, 32, false, address), 64, false, address)
	}
	if m.segment in [.fs, .gs] {
		result = binary(mut f, block, .add, result, read_root(mut f, block, m.segment.root(), 64, address), 64, address)
	}
	return result
}

fn lift_gather_scatter(mut f ir.Function, block int, ins &x86.Instruction) ?int {
	if ins.encoding !in [.vex, .evex] || ins.locked || ins.rep || ins.repne || ins.visible_count != 3 {
		return none
	}
	name := &ins.mnemonic
	if *name !in ['vpgatherdd', 'vpgatherdq', 'vpgatherqd', 'vpgatherqq', 'vgatherdps', 'vgatherdpd',
		'vgatherqps', 'vgatherqpd', 'vpscatterdd', 'vpscatterdq', 'vpscatterqd', 'vpscatterqq',
		'vscatterdps', 'vscatterdpd', 'vscatterqps', 'vscatterqpd'] {
		return none
	}
	scatter := name.contains('scatter')
	evex := ins.encoding == .evex
	if scatter && !evex { return none }
	data := &ins.operands[if scatter { 2 } else { 0 }]
	mem := &ins.operands[if scatter {
		0
	} else if evex {
		2
	} else {
		1
	}]
	mask_op := &ins.operands[if evex { 1 } else { 2 }]
	if data.kind != .reg || vector_number(data.reg) < 0 || mem.kind != .memory || vector_number(mem.mem.index) < 0 || mask_op.kind != .reg {
		return none
	}
	if evex && (!is_opmask(mask_op.reg) || mask_op.reg == .k0 || ins.mask_mode != 2) { return none }
	if !evex && vector_number(mask_op.reg) < 0 { return none }
	index_bits := if name.contains('gatherq') || name.contains('scatterq') { 64 } else { 32 }
	data_bits := if name.ends_with('q') || name.ends_with('pd') { 64 } else { 32 }
	count := if data.reg.width() / data_bits < mem.mem.index.width() / index_bits {
		data.reg.width() / data_bits
	} else {
		mem.mem.index.width() / index_bits
	}
	address := ins.address
	index_op := x86.Operand{ kind: .reg, reg: mem.mem.index, width: mem.mem.index.width() }
	indices := read_vector(mut f, block, &index_op, mem.mem.index.width(), address)
	data_values := if scatter {
		read_vector(mut f, block, data, data.reg.width(), address)
	} else {
		[]int{}
	}
	mask := if evex { read_root(mut f, block, mask_op.reg.root(), 64, address) } else { -1 }
	masks := if evex {
		[]int{}
	} else {
		read_vector(mut f, block, mask_op, mask_op.reg.width(), address)
	}
	mut current := block
	for element in 0 .. count {
		enabled := if evex {
			f.append(current, ir.Inst{ op: .extract, bits: 1, a: mask, imm: u64(element), address: address })
		} else {
			value := vector_element(mut f, current, &masks, element, data_bits, address)
			f.append(current, ir.Inst{ op: .extract, bits: 1, a: value, imm: u64(data_bits - 1), address: address })
		}
		active := synthetic_block(mut f)
		next := synthetic_block(mut f)
		f.set_term(current, ir.Term{ kind: .branch, cond: enabled, target: active, other: next, address: address })
		index := vector_element(mut f, active, &indices, element, index_bits, address)
		pointer := gather_address(mut f, active, mem, index, address)
		if scatter {
			value := vector_element(mut f, active, &data_values, element, data_bits, address)
			binary(mut f, active, .store, pointer, value, data_bits, address)
		} else {
			value := unary(mut f, active, .load, pointer, data_bits, address)
			evex_write_element(mut f, active, data, element, data_bits, value, address)
		}
		f.set_term(active, ir.Term{ kind: .jump, target: next, address: address })
		current = next
	}
	zero := constant(mut f, current, 0, 64, address)
	if evex {
		opmask_write(mut f, current, mask_op.reg, zero, address)
	} else {
		for lane in 0 .. 8 {
			set_root(mut f, current, lane_root(vector_number(mask_op.reg), lane), zero, 64, address)
		}
	}
	if !scatter {
		// The qword-index/dword-data forms have fewer data elements than the
		// physical XMM/YMM destination. All unused high bits are cleared.
		for element in count .. 512 / data_bits {
			evex_write_element(mut f, current, data, element, data_bits, fit(mut f, current, zero, data_bits, false, address), address)
		}
	}
	return current
}
