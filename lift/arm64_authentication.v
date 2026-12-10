// SPDX-License-Identifier: MIT
module lift

import ir
import x86

fn lift_arm64_pointer_authentication(mut f ir.Function, block int, ins &x86.Instruction) bool {
	if !ins.mnemonic.starts_with('pac') && !ins.mnemonic.starts_with('aut') && !ins.mnemonic.starts_with('xpac') {
		return false
	}
	result := arm64_authentication(mut f, block, ins, true)
	arm64_write_register(mut f, block, ins.operands[0].reg, result, ins.address)
	return true
}

// Keys, address-size configuration and authentication faults require a
// processor model. Preserve the operation even when its result is unused.
fn arm64_authentication(mut f ir.Function, block int, ins &x86.Instruction, use_result bool) int {
	mut args := []int{cap: ins.operands.len}
	for operand in ins.operands {
		args << arm64_read_register(mut f, block, operand.reg, ins.address)
	}
	results := emit_intrinsic(mut f, block, 'arm64_${ins.mnemonic}', args, if use_result {
		[64]
	} else {
		[]int{}
	}, false, ins.address)
	return if use_result { results[0] } else { -1 }
}

fn arm64_authenticated_transfer(ins &x86.Instruction) bool {
	return ins.mnemonic in ['braa', 'brab', 'braaz', 'brabz', 'blraa', 'blrab', 'blraaz', 'blrabz',
		'retaa', 'retab']
}
