// SPDX-License-Identifier: MIT
module pipeline

import analysis
import discover
import image
import ir
import lift
import x86

struct RegisterOperandSite {
	address u64
	operand int
	reg     x86.Register
	root    int
	width   int
}

fn zeroing_register_operands(ins &x86.Instruction) bool {
	if !ins.is_arm64 && ins.visible_count == 2 && ins.mnemonic in ['xor', 'sub', 'pxor', 'xorps',
		'xorpd'] {
		a, b := ins.operands[0], ins.operands[1]
		return a.kind == .reg && b.kind == .reg && a.reg == b.reg
	}
	if ins.is_arm64 && ins.visible_count == 3 && ins.mnemonic in ['eor', 'sub', 'subs'] {
		a, b := ins.operands[1], ins.operands[2]
		return a.kind == .reg && b.kind == .reg && a.reg == b.reg && b.shift == 0 && b.extend == .none
	}
	return false
}

fn (scan &ReferenceScan) register_operand_sites(function &discover.Function, abi ir.Abi) []RegisterOperandSite {
	mut sites := []RegisterOperandSite{}
	for ins in function.instructions {
		if !scan.includes(ins.address) || zeroing_register_operands(&ins) { continue }
		for index, op in ins.operands {
			if index >= ins.visible_count { break }
			if op.kind != .reg || !op.read || op.width <= 0 || op.width > 64 { continue }
			mut root := op.reg.root()
			if !abi.is_arm64() && root >= x86.root_xmm0 && root < x86.root_xmm0 + 16 {
				root = ir.vector_register(abi, root - x86.root_xmm0)
			}
			if !ir.is_integer_register(root) && !ir.is_vector_register(root) { continue }
			sites << RegisterOperandSite{ address: ins.address, operand: index, reg: op.reg, root: root, width: op.width }
		}
	}
	return sites
}

fn operand_register_input(f &ir.Function, reads &[]ir.RegisterRead, site &RegisterOperandSite) ?ir.RegisterInput {
	mut input := ?ir.RegisterInput(none)
	for read in *reads {
		if read.register != site.root { continue }
		entry := f.register_input(read.value, site.reg.low_bit(), site.width) or { return none }
		if previous := input {
			if previous != entry { return none }
		}
		input = entry
	}
	return input
}

fn (mut scan ReferenceScan) register_references(img &image.Image, program &discover.Program) ! {
	for function in program.functions {
		sites := scan.register_operand_sites(&function, image_abi(img))
		if sites.len == 0 { continue }
		mut lifted := lift.static_function(img, program, &function)!
		reads := ir.build_ssa_register_reads(mut lifted) or {
			return error('register references at ${diff_address(function.address)}: ${err.msg()}')
		}
		mut by_site := map[u64][]ir.RegisterRead{}
		for read in reads {
			if scan.includes(read.address) { by_site[read.address] << read }
		}
		for site in sites {
			matching := by_site[site.address].clone()
			input := operand_register_input(&lifted, &matching, &site) or { continue }
			slot := analysis.argument_slot(lifted.abi, input.register)
			if slot < 0 { continue }
			scan.record_register_reference(function.address, &site, input, slot)
		}
	}
}

fn (mut scan ReferenceScan) record_register_reference(function u64, site &RegisterOperandSite, input ir.RegisterInput, slot int) {
	row := DiffReference{
		source:           diff_address_relative(site.address, scan.origin)
		address:          diff_address(site.address)
		kind:             'register-read'
		width:            site.width
		function:         diff_address_relative(function, scan.origin)
		function_address: diff_address(function)
		operand:          site.operand
		register:         site.reg.str()
		entry_register:   ir.register_name(input.register)
		entry_bit:        input.low_bit
		argument_slot:    slot
	}
	key := '${row.source}:${row.kind}:${row.function}:${row.register}:${row.entry_register}:${input.low_bit}:${row.width}:${site.operand}:${slot}'
	scan.rows[key] = row
}
