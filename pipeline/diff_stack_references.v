// SPDX-License-Identifier: MIT
module pipeline

import analysis
import discover
import image
import lift
import project
import x86

struct StackOperands {
	read  int = -1
	write int = -1
}

fn stack_operands(ins &x86.Instruction) StackOperands {
	mut read := -1
	mut write := -1
	for index, op in ins.operands {
		if index >= ins.visible_count { break }
		if op.kind != .memory || op.mem.address_only || op.mem.has_absolute { continue }
		if op.read { read = if read == -1 { index } else { -2 } }
		if op.write { write = if write == -1 { index } else { -2 } }
	}
	return StackOperands{ read: read, write: write }
}

fn (mut scan ReferenceScan) stack_references(img &image.Image, program &discover.Program) ! {
	for function in program.functions {
		mut operands := map[u64]StackOperands{}
		for ins in function.instructions {
			if !scan.includes(ins.address) { continue }
			found := stack_operands(&ins)
			if found.read >= 0 || found.write >= 0 { operands[ins.address] = found }
		}
		if operands.len == 0 { continue }
		mut lifted := lift.static_function(img, program, &function)!
		accesses := analysis.entry_stack_references(mut lifted) or {
			return error('stack references at ${diff_address(function.address)}: ${err.msg()}')
		}
		for access in accesses {
			found := operands[access.address] or { continue }
			index := if access.store { found.write } else { found.read }
			// A direction with no unique explicit operand can be an implicit
			// push, pop, or call effect in the lifted representation.
			if index < 0 { continue }
			scan.record_stack_reference(function.address, &access, index)
		}
	}
}

fn (mut scan ReferenceScan) record_stack_reference(function u64, access &analysis.StackReference, index int) {
	row := DiffReference{
		source:           diff_address_relative(access.address, scan.origin)
		address:          diff_address(access.address)
		kind:             if access.store { 'stack-write' } else { 'stack-read' }
		width:            access.size * 8
		function:         diff_address_relative(function, scan.origin)
		function_address: diff_address(function)
		stack_offset:     project.signed_hex(access.offset)
		stack_area:       access.area.str()
		operand:          index
	}
	key := '${row.source}:${row.kind}:${row.function}:${row.stack_offset}:${row.stack_area}:${row.width}:${index}'
	scan.rows[key] = row
}
