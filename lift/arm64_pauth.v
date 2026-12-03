// SPDX-License-Identifier: MIT
// Authentication is an ordered operation with explicit pointer/modifier inputs.
// Runtime keys, address layout, and authentication failures are never guessed.
module lift

import ir
import x86

fn arm64_pauth_name(name &string) string {
	return match *name {
		'paciasp', 'paciaz', 'pacia1716', 'paciza' { 'pacia' }
		'pacibsp', 'pacibz', 'pacib1716', 'pacizb' { 'pacib' }
		'autiasp', 'autiaz', 'autia1716', 'autiza' { 'autia' }
		'autibsp', 'autibz', 'autib1716', 'autizb' { 'autib' }
		'pacdza' { 'pacda' }
		'pacdzb' { 'pacdb' }
		'autdza' { 'autda' }
		'autdzb' { 'autdb' }
		'xpaclri' { 'xpaci' }
		'pacia', 'pacib', 'pacda', 'pacdb', 'autia', 'autib', 'autda', 'autdb', 'xpaci', 'xpacd',
		'pacga' {
			name.clone()
		}
		else { '' }
	}
}

fn lift_arm64_pauth(mut f ir.Function, block int, ins &x86.Instruction) bool {
	name := arm64_pauth_name(&ins.mnemonic)
	if name.len == 0 || ins.operands.len == 0 { return false }
	mut args := []int{}
	start := if name == 'pacga' { 1 } else { 0 }
	for operand in ins.operands[start..] {
		args << arm64_read_operand(mut f, block, &operand, 64, ins.address)
	}
	values := emit_intrinsic(mut f, block, 'arm64_${name}', args, [64], false, ins.address)
	arm64_write_register(mut f, block, ins.operands[0].reg, values[0], ins.address)
	return true
}

fn arm64_authenticated_branch(ins &x86.Instruction) bool {
	return ins.mnemonic in ['braa', 'brab', 'braaz', 'brabz', 'blraa', 'blrab', 'blraaz', 'blrabz']
}

fn arm64_branch_target(mut f ir.Function, block int, ins &x86.Instruction) int {
	if ins.operands.len == 0 { return -1 }
	value := arm64_read_operand(mut f, block, &ins.operands[0], 64, ins.address)
	if !arm64_authenticated_branch(ins) { return value }
	modifier := arm64_read_operand(mut f, block, &ins.operands[1], 64, ins.address)
	key_b := ins.mnemonic in ['brab', 'brabz', 'blrab', 'blrabz']
	values := emit_intrinsic(mut f, block, if key_b { 'arm64_autib' } else { 'arm64_autia' }, [
		value,
		modifier,
	], [64], false, ins.address)
	return values[0]
}

fn arm64_authenticated_return(mut f ir.Function, block int, ins &x86.Instruction) {
	if ins.mnemonic !in ['retaa', 'retab'] { return }
	// RETAA/B authenticates a local branch target; it does not write X30. Keep
	// the authentication/return check even though the source result is X0/V0.
	link := arm64_read_operand(mut f, block, &ins.operands[0], 64, ins.address)
	modifier := arm64_read_operand(mut f, block, &ins.operands[1], 64, ins.address)
	emit_intrinsic(mut f, block, 'arm64_${ins.mnemonic}', [link, modifier], [], false, ins.address)
}
