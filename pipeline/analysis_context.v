// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// ABI placement and type adapters from fd-pipeline/resolver.rs and context.rs.
module pipeline

import analysis
import ir
import libdata
import project

struct AnalysisInputs implements IClone {
mut:
	prototypes           map[u64]analysis.Prototype
	site_prototypes      map[u64]analysis.Prototype
	site_prototype_types map[u64]analysis.PrototypeTypes
	debug_calls          map[u64]DebugCallSignature
	prototype_types      map[u64]analysis.PrototypeTypes
	own                  map[u64]analysis.Prototype
	own_types            map[u64]analysis.PrototypeTypes
	recognised           map[u64]PlacedPrototype
	prototype_indices    map[u64]int
	helper_targets       map[u64]bool
	strings              map[u64]string
	image_addresses      map[u64]bool
	records              []analysis.LibraryRecord
	stack                analysis.StackContext
	vtable_classes       map[u64]int
	rtti_classes         map[u64]int
	class_sizes          map[int]u32
	class_bases          []analysis.ClassInheritance
	allocators           map[u64]bool
	constructors         map[u64]int
	this_classes         map[u64]int
	function_indices     map[u64]int
}

struct ScalarParameter implements IClone {
	name  string
	class analysis.ValueClass
	bits  int
	type_ analysis.CType
}

struct PlacedPrototype implements IClone {
	prototype analysis.Prototype
	types     analysis.PrototypeTypes
}

fn scalar_library_type(cat &libdata.Catalogue, typ &libdata.DataType, records &map[int]int) ?(analysis.ValueClass, int, analysis.CType) {
	if typ.kind == .pointer {
		return analysis.ValueClass.pointer, 64, analysis.CType{ kind: .pointer, record: scalar_library_record(cat, typ, records) }
	}
	if typ.kind == .integer && typ.bits > 0 && typ.bits <= 64 {
		return analysis.ValueClass.int_, typ.bits, analysis.CType{ kind: .int_, signed: typ.signed }
	}
	if typ.kind == .floating && typ.bits in [32, 64] {
		return analysis.ValueClass.float_, typ.bits, analysis.CType{ kind: .float_ }
	}
	return none
}

fn place_prototype(abi ir.Abi, name &string, params &[]ScalarParameter, result analysis.ResultShape, result_class analysis.ValueClass, result_type analysis.CType, variadic bool, rule analysis.VariadicRule, rule_parameter int, noreturn bool, identity bool) PlacedPrototype {
	ints := ir.argument_registers(abi)
	vec_count := ir.vector_argument_count(abi)
	mut integer_count := 0
	mut vector_count := 0
	mut stack := ir.stack_argument_offset(abi)
	mut placed := []analysis.ProtoParam{}
	mut ctypes := []analysis.CType{}
	mut reads := analysis.RegisterSet{}
	for param in *params {
		mut reg := -1
		if abi == .win64 {
			position := if integer_count > vector_count { integer_count } else { vector_count }
			integer_count = position + 1
			vector_count = position + 1
			if position < 4 {
				reg = if param.class == .float_ {
					ir.vector_register(abi, position)
				} else {
					ints[position]
				}
			}
		} else if param.class == .float_ && !(abi == .windows_arm64 && variadic) {
			if vector_count < vec_count { reg = ir.vector_register(abi, vector_count) }
			vector_count++
		} else {
			if integer_count < ints.len { reg = ints[integer_count] }
			integer_count++
		}
		if reg < 0 && abi == .darwin_arm64 {
			alignment := i64(if param.bits >= 64 {
				8
			} else if param.bits >= 32 {
				4
			} else if param.bits >= 16 {
				2
			} else {
				1
			})
			stack = (stack + alignment - 1) & ~(alignment - 1)
		}
		loc := if reg >= 0 {
			analysis.Location{ reg: reg }
		} else {
			analysis.Location{ kind: .stack, offset: stack }
		}
		if reg >= 0 {
			reads.insert(reg)
		} else {
			stack += if abi == .darwin_arm64 { i64((param.bits + 7) / 8) } else { i64(8) }
		}
		placed << analysis.ProtoParam{ loc: loc, bits: param.bits, class: param.class, name: param.name.clone() }
		ctypes << param.type_
	}
	if variadic {
		if abi != .darwin_arm64 {
			for i := integer_count; i < ints.len; i++ { reads.insert(ints[i]) }
			if abi != .windows_arm64 {
				for i := vector_count; i < vec_count; i++ {
					reads.insert(ir.vector_register(abi, i))
				}
			}
		}
		if abi == .sysv { reads.insert(0) }
	}
	defaults := analysis.opaque_contract(abi)
	mut writes := defaults.writes
	mut clobbers := defaults.clobbers
	if identity {
		writes = analysis.RegisterSet{}
		if result.kind == .value { writes.insert(result.reg) }
		for reg in ir.caller_saved_registers(abi) { clobbers.insert(reg) }
		clobbers = clobbers.difference(writes)
	}
	return PlacedPrototype{
		prototype: analysis.Prototype{
			abi:            abi
			has_abi:        true
			name:           name.clone()
			params:         placed
			variadic:       variadic
			rule:           rule
			rule_parameter: rule_parameter
			flags_mask:     if abi in [.win64, .windows_arm64] {
				u64(0x100)
			} else if abi == .darwin_arm64 {
				u64(0x200)
			} else {
				u64(0x40 | 0x410000)
			}
			result:         result
			result_class:   result_class
			noreturn:       noreturn
			lifted:         identity
			reads:          reads
			writes:         writes
			clobbers:       clobbers
			evidence:       if identity {
				analysis.Evidence.proven
			} else {
				analysis.Evidence.likely
			}
		}
		types:     analysis.PrototypeTypes{ params: ctypes, result: result_type, has_result: result.kind == .value }
	}
}

fn library_prototype(cat &libdata.Catalogue, proto &libdata.Prototype, records &map[int]int, abi ir.Abi, identity bool) ?PlacedPrototype {
	if proto.swift { return none }
	mut params := []ScalarParameter{}
	for parameter in proto.params {
		class, bits, ctype := scalar_library_type(cat, &parameter.typ, records)?
		params << ScalarParameter{ name: parameter.name.clone(), class: class, bits: bits, type_: ctype }
	}
	mut result := analysis.ResultShape{
		kind:     .void_
		evidence: if identity {
			analysis.Evidence.proven
		} else {
			analysis.Evidence.likely
		}
	}
	mut result_class := analysis.ValueClass.int_
	mut result_type := analysis.CType{}
	if proto.return_type.kind != .void_type {
		class, bits, ctype := scalar_library_type(cat, &proto.return_type, records)?
		result = analysis.ResultShape{
			kind:     .value
			reg:      if class == .float_ {
				ir.vector_result_register(abi)
			} else {
				ir.result_register(abi)
			}
			bits:     bits
			evidence: if identity {
				analysis.Evidence.proven
			} else {
				analysis.Evidence.likely
			}
		}
		result_class = class
		result_type = ctype
	}
	rule := match proto.arg_rule.kind {
		.printf_format { analysis.VariadicRule.printf }
		.scanf_format { analysis.VariadicRule.scanf }
		.open_flags { analysis.VariadicRule.open_flags }
		else { analysis.VariadicRule.none_ }
	}
	return place_prototype(abi, &proto.name, &params, result, result_class, result_type, proto.variadic, rule, proto.arg_rule.param, proto.noreturn, identity)
}

fn scalar_project_type(lib &project.TypeLibrary, type_id int) ?(analysis.ValueClass, int, analysis.CType) {
	id := lib.strip(type_id)
	if id < 0 { return none }
	typ := &lib.types[id]
	if typ.kind == .pointer {
		inner := lib.strip(typ.target)
		record := if inner >= 0 && lib.types[inner].kind == .record {
			lib.types[inner].record
		} else {
			-1
		}
		return analysis.ValueClass.pointer, 64, analysis.CType{ kind: .pointer, record: record }
	}
	if typ.kind == .enumeration {
		if typ.record < 0 || typ.record >= lib.enums.len { return none }
		return scalar_project_type(lib, lib.enums[typ.record].underlying)
	}
	if typ.kind in [.integer, .boolean] && typ.bits > 0 && typ.bits <= 64 {
		return analysis.ValueClass.int_, typ.bits, analysis.CType{ kind: .int_, signed: typ.signed }
	}
	if typ.kind == .floating && typ.bits in [32, 64] {
		return analysis.ValueClass.float_, typ.bits, analysis.CType{ kind: .float_ }
	}
	return none
}

fn (s &Session) analysis_inputs() !AnalysisInputs {
	mut result := AnalysisInputs{}
	s.fill_analysis_inputs(mut result)!
	return result
}

fn (s &Session) fill_analysis_inputs(mut inputs AnalysisInputs) ! {
	for index in 0 .. s.program.functions.len {
		inputs.function_indices[s.program.functions[index].address] = index
	}
	abi := image_abi(&s.img)
	// Project record IDs remain the first IDs, followed by the library records
	// that selected prototypes actually reference. Both use one type-tag arena.
	for record in s.types.records {
		mut fields := []analysis.TypeRecordField{}
		for field in record.fields {
			mut bits := 0
			if _, width, _ := scalar_project_type(&s.types, field.type_id) { bits = width }
			if field.offset <= 0xffffffff {
				fields << analysis.TypeRecordField{ name: field.name.clone(), offset: u32(field.offset), bits: bits }
			}
		}
		inputs.records << analysis.LibraryRecord{
			name:   record.name.clone()
			size:   u32(if record.size <= 0xffffffff {
				record.size
			} else {
				u64(0)
			})
			fields: fields
		}
	}
	mut own_ids := map[u64]int{}
	mut recognised_ids := map[u64]int{}
	s.static_library_prototypes(mut own_ids, mut recognised_ids)
	mut wanted := map[int]bool{}
	for _, id in s.contract_targets { if id >= 0 { wanted[id] = true } }
	for _, id in own_ids { wanted[id] = true }
	for _, id in recognised_ids { wanted[id] = true }
	records := s.library_records(&wanted, mut inputs)
	mut bound := map[u64]bool{}
	for imported in s.img.imports {
		identity := runtime_import_identity(&imported, s.library.abi)
		for address in [imported.slot, imported.stub] {
			if address != 0 {
				bound[address] = if previous := bound[address] {
					previous && identity
				} else {
					identity
				}
			}
		}
	}
	for address, slot in s.img.import_stubs { bound[address] = bound[slot] }
	for target, index in s.contract_targets {
		if index < 0 { continue }
		if placed := library_prototype(&s.library, &s.library.prototypes[index], &records, abi, bound[target]) {
			inputs.prototypes[target] = placed.prototype.clone()
			inputs.prototype_types[target] = placed.types.clone()
			if bound[target] { inputs.prototype_indices[target] = index }
			if s.library.prototypes[index].alloc_size.len > 0 { inputs.allocators[target] = true }
		}
	}
	for target, index in own_ids {
		if placed := library_prototype(&s.library, &s.library.prototypes[index], &records, abi, false) {
			inputs.own[target] = placed.prototype.clone()
			inputs.own_types[target] = placed.types.clone()
		}
	}
	for target, index in recognised_ids {
		if placed := library_prototype(&s.library, &s.library.prototypes[index], &records, abi, false) {
			inputs.recognised[target] = placed.clone()
		}
	}
	s.runtime_helpers(mut inputs)
	// Import thunks carry the same identity-bound prototype as their import slot.
	for i in 0 .. s.program.functions.len {
		function := &s.program.functions[i]
		if function.import_thunk {
			for call in function.calls {
				target := if call.slot != 0 { call.slot } else { call.target }
				if target in inputs.prototypes {
					inputs.prototypes[function.address] = inputs.prototypes[target].clone()
					if types := inputs.prototype_types[target] {
						inputs.prototype_types[function.address] = types.clone()
					}
					if identity := inputs.prototype_indices[target] {
						inputs.prototype_indices[function.address] = identity
					}
					if target in inputs.helper_targets {
						inputs.helper_targets[function.address] = true
					}
				}
			}
		}
		// Project assertions describe the requested presentation. They must not
		// narrow register effects, call inputs, or machine-derived summaries.
		for reference in function.references {
			if _ := s.img.mapping_at(reference.target) {
				inputs.image_addresses[reference.target] = true
			}
			if reference.target in inputs.strings { continue }
			if text := s.img.string_at(reference.target, 4096) {
				inputs.strings[reference.target] = text.clone()
			}
		}
	}
	s.canary_context(mut inputs)
	mut class_by_info := map[u64]int{}
	for index, class in s.metadata.classes {
		if class.type_info != 0 {
			class_by_info[class.type_info] = index
			inputs.rtti_classes[class.type_info] = index
		}
		inputs.class_sizes[index] = u32(if class.size <= 0xffffffff { class.size } else { u64(0) })
		for vtable in class.vtables { inputs.vtable_classes[vtable] = index }
	}
	for index, class in s.metadata.classes {
		for base in class.bases {
			if !base.offset_known { continue }
			parent := if base.class >= 0 {
				base.class
			} else {
				class_by_info[base.type_info] or { -1 }
			}
			if parent >= 0 {
				inputs.class_bases << analysis.ClassInheritance{ derived: index, base: parent, offset: base.offset }
			}
		}
	}
	for table in s.metadata.class_tables { inputs.vtable_classes[table.address] = table.class }
	for address in s.metadata.allocators { inputs.allocators[address] = true }
	for structor in s.metadata.structors {
		if structor.kind == .constructor { inputs.constructors[structor.function] = structor.class }
	}
	for role in s.metadata.roles {
		if role.kind == .slot && role.table >= 0 && role.table < s.metadata.class_tables.len && s.metadata.class_tables[role.table].offset != 0 {
			continue
		}
		if old := inputs.this_classes[role.function] {
			if old != role.class { inputs.this_classes[role.function] = -1 }
		} else {
			inputs.this_classes[role.function] = role.class
		}
	}
	s.fill_asserted_inputs(mut inputs)!
	s.fill_debug_call_inputs(mut inputs)
}

// Apply only sound machine-effect sets to register-form IR. Presentation guesses
// do not change what a call reads or destroys. SSA snapshots are created afterwards.
struct ContractSite {
	instruction int = -1
	block       int = -1
	site        int
	address     u64
}

fn apply_call_contracts(mut f ir.Function, ctx &analysis.InterfaceContext) {
	mut calls := []ContractSite{}
	for id, inst in f.insts {
		if inst.op == .call {
			calls << ContractSite{ instruction: id, site: int(inst.imm), address: inst.address }
		}
	}
	for block, body in f.blocks {
		if body.term.kind == .tail_call && body.term.site >= 0 && body.term.site < f.calls.len {
			calls << ContractSite{ block: block, site: body.term.site, address: body.term.address }
		}
	}
	for call in calls {
		site := call.site
		address := call.address
		target := ctx.site_targets[address] or {
			if f.calls[site].slot != 0 {
				f.calls[site].slot
			} else {
				f.calls[site].target
			}
		}
		mut reads := analysis.RegisterSet{}
		mut writes := analysis.RegisterSet{}
		mut clobbers := analysis.RegisterSet{}
		mut noreturn := false
		mut known := false
		mut callee_abi := f.calls[site].effective_abi(f.abi)
		mut site_prototype := analysis.Prototype{}
		mut has_site_prototype := false
		if proto := ctx.site_prototypes[address] {
			if proto.lifted && !proto.asserted {
				callee_abi = proto.effective_abi(callee_abi)
				reads = proto.reads
				writes = proto.writes
				clobbers = proto.clobbers
				noreturn = proto.noreturn
				known = true
				site_prototype = proto.clone()
				has_site_prototype = true
			}
		}
		if !known && target in ctx.contracts {
			contract := ctx.contracts[target]
			if contract.known {
				callee_abi = contract.effective_abi(callee_abi)
				reads = contract.reads
				writes = contract.writes
				clobbers = contract.clobbers
				noreturn = contract.noreturn
				known = true
			}
		} else if !known && target in ctx.prototypes {
			proto := ctx.prototypes[target].clone()
			if proto.lifted {
				callee_abi = proto.effective_abi(callee_abi)
				reads = proto.reads
				writes = proto.writes
				clobbers = proto.clobbers
				noreturn = proto.noreturn
				known = true
			}
		}
		if !known { continue }
		roots := reads.registers()
		mut args := []int{}
		for reg in roots {
			if ir.register_bits(reg) > 64 { continue }
			mut value := -1
			for i, old_reg in f.calls[site].arg_regs {
				if old_reg == reg && i < f.calls[site].args.len {
					value = f.calls[site].args[i]
					break
				}
			}
			if value < 0 {
				read := ir.Inst{ op: .get_reg, bits: ir.register_bits(reg), reg: reg, address: address }
				value = if call.instruction >= 0 {
					f.insert_before(call.instruction, read)
				} else {
					f.append(call.block, read)
				}
			}
			if has_site_prototype {
				contract := analysis.prototype_contract(&site_prototype)
				bits := contract.read_bits(callee_abi, reg)
				if bits < f.insts[value].bits {
					truncated := ir.Inst{ op: .trunc, bits: bits, a: value, address: address }
					value = if call.instruction >= 0 {
						f.insert_before(call.instruction, truncated)
					} else {
						f.append(call.block, truncated)
					}
				}
			}
			args << value
		}
		f.calls[site].arg_regs = roots.filter(ir.register_bits(it) <= 64)
		f.calls[site].args = args
		f.calls[site].writes = writes.registers()
		f.calls[site].clobbers = clobbers.registers()
		if !f.calls[site].return_asserted { f.calls[site].no_return = noreturn }
		f.calls[site].effects_known = true
		f.calls[site].abi = callee_abi
		f.calls[site].has_abi = true
		f.calls[site].likely = false
		if has_site_prototype {
			f.calls[site].result_reg = if site_prototype.result.kind == .value {
				site_prototype.result.reg
			} else {
				-1
			}
			f.calls[site].provenance = site_prototype.provenance.clone()
			f.calls[site].stack_params.clear()
			for parameter in site_prototype.params {
				if parameter.loc.kind == .stack {
					f.calls[site].stack_params << ir.StackParameter{ offset: parameter.loc.offset, bits: parameter.bits }
				}
			}
			if call.instruction >= 0 && (site_prototype.result.kind != .value || site_prototype.result.reg != ir.result_register(f.abi)) {
				for id in 0 .. f.insts.len {
					if f.insts[id].op == .set_reg && f.insts[id].a == call.instruction && f.insts[id].reg == ir.result_register(f.abi) {
						f.insts[id].op = .nop
					}
				}
			}
		}
	}
}
