// Library declarations are conditional interface evidence, not effect proofs.
module pipeline

import ir
import libdata

pub struct ImportRow {
pub:
	name        string
	library     string
	version     string
	slot        string
	stub        string
	declaration string
	family      string
	header      string
	status      string
}

pub fn (s &Session) imports(filter &string) []ImportRow {
	mut rows := []ImportRow{}
	for item in s.img.imports {
		if filter.len > 0 && !item.name.to_lower().contains(filter.to_lower()) { continue }
		mut declaration := ''
		mut family := ''
		mut header := ''
		mut status := 'unknown interface'
		if index := s.library.lookup_index(&item.name, &item.library) {
			prototype := &s.library.prototypes[index]
			declaration = prototype.declaration()
			family = prototype.family.clone()
			header = prototype.header.clone()
			status = if item.library.len > 0 {
				'library interface (assumed)'
			} else {
				'name-only interface hint'
			}
		}
		rows << ImportRow{ name: item.name.clone(), library: item.library.clone(), version: item.version.clone(), slot: '0x${item.slot:x}', stub: '0x${item.stub:x}', declaration: declaration, family: family, header: header, status: status }
	}
	return rows
}

fn contract_registers(prototype &libdata.Prototype, abi ir.Abi) ?[]int {
	if prototype.variadic || prototype.swift || prototype.return_type.kind in [.array, .record] {
		return none
	}
	if (prototype.return_type.kind == .floating && prototype.return_type.bits !in [32, 64]) || (prototype.return_type.kind == .integer && prototype.return_type.bits > 64) {
		return none
	}
	mut result := []int{}
	integer_args := ir.argument_registers(abi)
	mut integer_index := 0
	mut float_index := 0
	for index, param in prototype.params {
		if param.typ.kind == .floating && param.typ.bits !in [32, 64] { return none }
		if param.typ.kind !in [.integer, .pointer, .floating] { return none }
		if param.typ.kind == .integer && param.typ.bits > 64 { return none }
		if abi == .win64 {
			if index >= integer_args.len { return none }
			result << if param.typ.kind == .floating {
				ir.vector_register(abi, index)
			} else {
				integer_args[index]
			}
		} else if param.typ.kind == .floating {
			if float_index >= 8 { return none }
			result << ir.vector_register(abi, float_index)
			float_index++
		} else {
			if integer_index >= integer_args.len { return none }
			result << integer_args[integer_index]
			integer_index++
		}
	}
	return result
}

fn (s &Session) refine_imports(mut f ir.Function) {
	for i in 0 .. f.calls.len {
		target := f.calls[i].target
		slot := f.calls[i].slot
		mut index := -1
		if slot != 0 {
			index = s.contract_targets[slot] or { -1 }
		} else if target != 0 {
			index = s.contract_targets[target] or { -1 }
		}
		if index < 0 { continue }
		prototype := &s.library.prototypes[index]
		if roots := contract_registers(prototype, f.abi) {
			mut args := []int{}
			mut complete := true
			for reg in roots {
				mut found := false
				for j, root in f.calls[i].arg_regs {
					if root == reg && j < f.calls[i].args.len {
						args << f.calls[i].args[j]
						found = true
						break
					}
				}
				if !found {
					complete = false
					break
				}
			}
			if complete {
				f.calls[i].args = args
				f.calls[i].arg_regs = roots.clone()
			}
		}
		declaration := prototype.declaration()
		note := f.add_note('library interface (assumed): ${declaration}; ${prototype.header}')
		for id in 0 .. f.insts.len {
			if f.insts[id].op == .call && int(f.insts[id].imm) == i { f.insts[id].note = note }
		}
		// Even a correctly resolved declaration does not authenticate its library
		// or provide a machine-effect model. Calls retain the full ABI clobbers.
		f.calls[i].likely = true
	}
}
