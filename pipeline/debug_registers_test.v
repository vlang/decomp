// SPDX-License-Identifier: MIT
module pipeline

import ir
import libid
import x86

fn register_local_range(reg int, start u64, end u64) libid.DebugLocation {
	return libid.DebugLocation{ start: start, end: end, pieces: [libid.DebugPiece{ kind: .register, register: reg }] }
}

fn test_register_local_bindings_use_bounded_unambiguous_ranges() {
	mut f := ir.new_function('reuse', 0x1000, .sysv)
	block := f.add_block(0x1000)
	input := f.append(block, ir.Inst{ op: .entry_reg, bits: 64, reg: x86.root_rdi })
	step := f.append(block, ir.Inst{ op: .constant, bits: 64, imm: 3 })
	mut values := []int{}
	mut instructions := []x86.Instruction{}
	for i in 0 .. 5 {
		address := u64(0x1000 + i * 4)
		id := f.append(block, ir.Inst{ op: .add, bits: 64, a: input, b: step, address: address })
		f.append(block, ir.Inst{ op: .set_reg, bits: 64, a: id, reg: x86.root_rdx, address: address })
		values << id
		instructions << x86.Instruction{ address: address, length: 4 }
	}
	f.append(block, ir.Inst{ op: .set_reg, bits: 64, a: values.last(), reg: x86.root_rbx, address: 0x1010 })
	word := libid.DebugType{ kind: .integer, bits: 64 }
	info := libid.DebugName{
		locals: [
			libid.DebugLocal{ name: 'first', scalar: word.clone(), locations: [register_local_range(1, 0x1004, 0x1008)] },
			libid.DebugLocal{ name: 'second', scalar: word.clone(), locations: [register_local_range(1, 0x1008, 0x1015)] },
			libid.DebugLocal{ name: 'overlap', scalar: word.clone(), locations: [register_local_range(1, 0x100b, 0x100f)] },
			libid.DebugLocal{ name: 'other', scalar: word.clone(), locations: [register_local_range(3, 0x1014, 0x1015)] },
		]
	}
	calls := map[int]ir.PresentedCall{}
	assignments := debug_register_assignments(&f, &info, .dwarf)
	f.insts[assignments[1].id].op = .nop
	bindings := debug_register_bindings(&f, &info, &instructions, &assignments, .dwarf, &calls)
	assert bindings == {
		values[0]: 0
		values[1]: 1
		values[3]: 1
		values[4]: -1
	}
}

fn test_codeview_scalar_registers_match_their_width_and_bank() {
	assert debug_location_register(331, .win64, 64, .pdb)? == x86.root_rdx
	assert debug_location_register(19, .win64, 32, .pdb)? == x86.root_rdx
	assert debug_location_register(19, .win64, 64, .pdb) == none
	assert debug_location_register(5, .win64, 8, .pdb) == none // AH is not the low byte of RAX.
	assert debug_location_register(252, .win64, 64, .pdb)? == ir.vector_register(.win64, 8)
	assert debug_location_register(58, .windows_arm64, 64, .pdb)? == x86.arm_x0 + 8
	assert debug_location_register(81, .windows_arm64, 64, .pdb)? == ir.stack_register(.windows_arm64)
	assert debug_location_register(101, .windows_arm64, 32, .pdb)? == ir.vector_register(.windows_arm64, 1)
	assert debug_location_register(101, .windows_arm64, 64, .pdb) == none
}
