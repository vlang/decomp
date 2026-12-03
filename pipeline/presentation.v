// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// Bridges analysis facts, program-wide type groups and project declarations to
// fd-emit-style presentation. No guessed type changes the IR or its sound sets.
module pipeline

import analysis
import ir
import project
import dataindex

fn (s &Session) structure_name(tag u64, owner u64, view int) string {
	class_id := analysis.tag_class(tag)
	if class_id >= 0 && class_id < s.metadata.classes.len {
		return s.metadata.classes[class_id].ident.clone()
	}
	record := analysis.tag_record(tag)
	if record >= 0 && record < s.types.records.len { return s.types.records[record].name.clone() }
	if tag != 0 { return 'type_${tag:x}' }
	return 'type_${owner:x}_${view}'
}

fn value_hint(value analysis.ValueType, bits int, structures &[]ir.PresentedStruct) ir.TypeHint {
	if value.kind == .pointer {
		if value.pointee >= 0 && value.pointee < structures.len {
			return ir.TypeHint{ kind: .pointer, bits: 64, structure: value.pointee, name: structures[value.pointee].name.clone() }
		}
		return ir.TypeHint{ kind: .pointer, bits: 64 }
	}
	if value.kind == .float_ && bits in [32, 64] { return ir.TypeHint{ kind: .float_, bits: bits } }
	if bits == 1 { return ir.TypeHint{ kind: .boolean, bits: 1 } }
	return ir.TypeHint{ kind: if value.kind == .int_ { ir.HintKind.int_ } else { ir.HintKind.bits }, bits: bits, signed: value.signed }
}

fn (s &Session) presented_structs(f &ir.Function, types &analysis.TypeFacts, table &analysis.TypeTable) []ir.PresentedStruct {
	mut structs := []ir.PresentedStruct{}
	classes := s.class_types()
	for i, view in types.views {
		group := table.group(view.tag)
		name := if group != 0 {
			declaration_tag(group, &classes, &s.types)
		} else {
			s.structure_name(group, f.address, i)
		}
		record := analysis.tag_record(group)
		class_id := analysis.tag_class(group)
		mut fields := []ir.PresentedField{}
		mut size := view.size
		if unified := table.struct_index(view.tag) {
			merged := &table.structs[unified]
			for field in table.fields[merged.fields_start..merged.fields_start + merged.fields_len] {
				if field.bits !in [8, 16, 32, 64] { continue }
				field_name := if field.name.len > 0 {
					field.name.clone()
				} else {
					analysis.field_name(field.offset, field.bits)
				}
				fields << ir.PresentedField{ offset: field.offset, bits: field.bits, name: field_name }
				end := u64(field.offset) + u64(field.bits / 8)
				if end > size && end <= 0xffffffff { size = u32(end) }
			}
		} else if view.fields_start >= 0 && view.fields_start + view.fields_len <= types.fields.len {
			for field in types.fields[view.fields_start..view.fields_start + view.fields_len] {
				if field.bits !in [8, 16, 32, 64] { continue }
				fields << ir.PresentedField{
					offset: field.offset
					bits:   field.bits
					name:   if field.name.len > 0 {
						field.name.clone()
					} else {
						analysis.field_name(field.offset, field.bits)
					}
				}
			}
		}
		if record >= 0 && record < s.types.records.len {
			fields.clear()
			for leaf in s.types.leaves(record) {
				if leaf.offset > 0xffffffff || leaf.bits !in [8, 16, 32, 64] { continue }
				fields << ir.PresentedField{ offset: u32(leaf.offset), bits: leaf.bits, name: leaf.path.clone(), path: true, typ: asserted_hint(&s.types, leaf.type_id, ir.TypeHint{ bits: leaf.bits }), enum_id: project_enum(&s.types, leaf.type_id) }
			}
		} else if class_id >= 0 {
			mut named := []ir.PresentedField{}
			for field in fields {
				if classes.overlaps_vptr(class_id, field.offset, field.bits) { continue }
				if user := classes.user_field(class_id, field.offset, field.bits) {
					named << ir.PresentedField{ ...field, name: user.name.clone() }
				} else {
					named << field
				}
			}
			fields = named.clone()
		}
		structs << ir.PresentedStruct{ name: name, size: size, fields: fields, external: group != 0 }
	}
	return structs
}

fn asserted_hint(lib &project.TypeLibrary, id int, fallback ir.TypeHint) ir.TypeHint {
	type_id := lib.strip(id)
	if type_id < 0 || type_id >= lib.types.len { return fallback.clone() }
	typ := &lib.types[type_id]
	kind := match typ.kind {
		.pointer { ir.HintKind.pointer }
		.floating { ir.HintKind.float_ }
		.boolean { ir.HintKind.boolean }
		.void_type { ir.HintKind.void_ }
		.integer, .enumeration { ir.HintKind.int_ }
		else { return fallback.clone() }
	}
	spelling := lib.spell(id)
	mut bits := typ.bits
	mut signed := typ.signed
	if typ.kind == .enumeration && typ.record >= 0 && typ.record < lib.enums.len {
		underlying := lib.strip(lib.enums[typ.record].underlying)
		if underlying >= 0 && underlying < lib.types.len {
			bits = lib.types[underlying].bits
			signed = lib.types[underlying].signed
		}
	}
	if bits <= 0 { bits = fallback.bits }
	if kind == .int_ && fallback.bits > 0 && bits > fallback.bits { bits = fallback.bits }
	return ir.TypeHint{ ...fallback, kind: kind, bits: bits, signed: signed, spelling: spelling, declarator: lib.declaration(id, '@') }
}

fn (s &Session) presentation(index int, analyzed &Analyzed, prepared &Prepared, names &map[int]string) !ir.Presentation {
	mut shown := ir.Presentation{}
	s.fill_presentation(index, analyzed, prepared, names, mut shown)!
	return shown
}

fn (s &Session) fill_presentation(index int, analyzed &Analyzed, prepared &Prepared, names &map[int]string, mut shown ir.Presentation) ! {
	f := &analyzed.function
	facts := &analyzed.facts
	shown = ir.Presentation{ function_name: s.program.functions[index].c_name.clone(), parameter_names: names.clone(), addresses: s.addresses, has_interface: true, variadic: facts.interface.variadic, structures: s.presented_structs(f, &facts.types, &prepared.type_table) }
	for i, param in facts.interface.params {
		value := if i < facts.types.params.len {
			facts.types.params[i]
		} else {
			analysis.ValueType{}
		}
		hint := value_hint(value, param.bits, &shown.structures)
		shown.params << ir.PresentedParameter{ reg: param.loc.reg, stack: param.loc.kind == .stack, offset: param.loc.offset, name: param.name.clone(), typ: hint, likely: param.evidence == .likely }
	}
	shape := &facts.interface.result.shape
	shown.result = if shape.kind == .void_ {
		ir.TypeHint{ kind: .void_ }
	} else {
		value_hint(facts.types.result, if shape.bits > 0 { shape.bits } else { f.result_bits }, &shown.structures)
	}
	shown.result_reg = if shape.kind == .value { shape.reg } else { -1 }
	shown.result_likely = shape.evidence == .likely || shape.kind == .unknown || facts.types.result.evidence == .likely
	for value in facts.types.values {
		if value.value >= 0 && value.value < f.insts.len {
			shown.value_types[value.value] = value_hint(value.type_, f.insts[value.value].bits, &shown.structures)
		}
	}
	for input in facts.frame.inputs {
		if input.load < 0 || input.load >= f.insts.len || f.insts[input.load].op != .load {
			continue
		}
		for param, item in shown.params {
			if item.stack && item.offset == input.offset && input.size * 8 == f.insts[input.load].bits {
				shown.stack_inputs[input.load] = param
			}
		}
	}
	for call in facts.interface.calls {
		mut args := []ir.PresentedArgument{}
		if call.shown_start < 0 || call.shown_len < 0 || call.shown_start + call.shown_len > facts.interface.args.len {
			continue
		}
		for parameter, arg in facts.interface.args[call.shown_start..call.shown_start + call.shown_len] {
			constant_text := s.library_argument_constant(f, &call, parameter, &arg, prepared, mut shown)
			args << ir.PresentedArgument{
				reg:           if arg.loc.kind == .register {
					arg.loc.reg
				} else {
					-1
				}
				likely_width:  arg.bits == 0 && arg.likely_bits > 0
				value:         arg.value
				bits:          if arg.bits > 0 {
					arg.bits
				} else {
					arg.likely_bits
				}
				unread:        arg.unread
				stack_offset:  arg.loc.offset
				typ:           call_argument_hint(f, &call, &arg, &shown, prepared)
				constant_text: constant_text
			}
		}
		key := if call.tail { -1 - call.block } else { call.call }
		call_result, result_reg := call_hint(f, &call, prepared)
		shown.calls[key] = ir.PresentedCall{ args: args, likely: call.evidence == .likely, open: call.open, result: call_result, result_reg: result_reg }
		if debug := prepared.inputs.debug_calls[call.address] {
			if debug.owner == f.address { debug_callable_forwards(&debug.callable, mut shown) }
		}
	}
	s.fill_data_presentation(index, f, prepared, mut shown)
	s.fill_virtual_presentation(f, facts, prepared, mut shown)
	s.apply_debug_types(f, prepared.inputs.own[f.address].asserted, mut shown)
	s.apply_debug_locals(index, f, &facts.frame, mut shown)
	s.apply_project_presentation(f, facts, mut shown)!
}

fn call_prototype(f &ir.Function, call &analysis.CallArguments, prepared &Prepared) ?analysis.Prototype {
	if proto := prepared.inputs.site_prototypes[call.address] {
		if call.address !in prepared.inputs.debug_calls || prepared.inputs.debug_calls[call.address].owner == f.address {
			return proto.clone()
		}
	}
	mut target := call.target
	if prepared.inputs.prototypes[target].asserted {
		return prepared.inputs.prototypes[target].clone()
	}
	if !call.tail && call.call >= 0 && call.call < f.insts.len {
		site := &f.calls[int(f.insts[call.call].imm)]
		if site.slot in prepared.inputs.prototypes { target = site.slot }
	} else if call.tail && call.block >= 0 && call.block < f.blocks.len {
		site_id := f.blocks[call.block].term.site
		if site_id >= 0 && site_id < f.calls.len && f.calls[site_id].slot in prepared.inputs.prototypes {
			target = f.calls[site_id].slot
		}
	}
	if proto := prepared.inputs.prototypes[target] { return proto.clone() }
	return none
}

fn call_hint(f &ir.Function, call &analysis.CallArguments, prepared &Prepared) (ir.TypeHint, int) {
	if debug := prepared.inputs.debug_calls[call.address] {
		if debug.owner == f.address {
			if debug.callable.result_void { return ir.TypeHint{ kind: .void_ }, -1 }
			return debug_type_hint(&debug.callable.result_type), debug_return_register(&debug.callable.result_type, f.abi)
		}
	}
	if proto := call_prototype(f, call, prepared) {
		kind := if proto.result.kind == .void_ {
			ir.HintKind.void_
		} else if proto.result_class == .float_ {
			ir.HintKind.float_
		} else if proto.result_class == .pointer {
			ir.HintKind.pointer
		} else {
			ir.HintKind.int_
		}
		return ir.TypeHint{ kind: kind, bits: proto.result.bits, signed: prepared.inputs.site_prototype_types[call.address].result.signed }, proto.result.reg
	}
	if index := prepared.inputs.function_indices[call.target] {
		contract := prepared.contracts[index]
		if !contract.known { return ir.TypeHint{ bits: 64 }, ir.result_register(f.abi) }
		kind := if contract.result.kind == .void_ {
			ir.HintKind.void_
		} else if contract.types.result == .float_ {
			ir.HintKind.float_
		} else if contract.types.result == .pointer {
			ir.HintKind.pointer
		} else {
			ir.HintKind.int_
		}
		return ir.TypeHint{ kind: kind, bits: contract.result.bits, signed: contract.types.result_signed }, contract.result.reg
	}
	reg := if call.results[0] >= 0 { call.results[0] } else { ir.result_register(f.abi) }
	return ir.TypeHint{
		kind: if ir.is_vector_register(reg) {
			ir.HintKind.float_
		} else {
			ir.HintKind.bits
		}
		bits: 64
	}, reg
}

fn call_argument_hint(f &ir.Function, call &analysis.CallArguments, arg &analysis.Argument, shown &ir.Presentation, prepared &Prepared) ir.TypeHint {
	if proto := call_prototype(f, call, prepared) {
		for index, param in proto.params {
			if param.loc != arg.loc { continue }
			if debug := prepared.inputs.debug_calls[call.address] {
				if debug.owner == f.address && index < debug.callable.params.len {
					return debug_type_hint(&debug.callable.params[index])
				}
			}
			types := prepared.inputs.site_prototype_types[call.address].clone()
			return ir.TypeHint{
				kind:   if param.class == .pointer {
					ir.HintKind.pointer
				} else if param.class == .float_ {
					ir.HintKind.float_
				} else {
					ir.HintKind.int_
				}
				bits:   param.bits
				signed: index < types.params.len && types.params[index].signed
			}
		}
	}
	if hint := shown.value_types[arg.value] { return hint.clone() }
	return ir.TypeHint{ bits: if arg.bits > 0 { arg.bits } else { arg.likely_bits } }
}

fn (s &Session) fill_data_presentation(index int, f &ir.Function, prepared &Prepared, mut shown ir.Presentation) {
	if index < 0 || index >= prepared.data_uses.len { return }
	mut uses := map[u64]dataindex.Use{}
	for use in prepared.data_uses[index] { uses[use.va] = use }
	mut declared := map[u64]bool{}
	for id, inst in f.insts {
		if inst.op != .constant || inst.bits != 64 { continue }
		use := uses[inst.imm] or { continue }
		found := dataindex.classify_use(&s.img, &prepared.data_uses[index], use)
		if found.kind == .string_ {
			if text := s.data_statics.literal(&s.img, inst.imm) {
				shown.constants[id] = ir.literal_expression(&text)
			}
		} else if found.kind == .global_ {
			global := found.global
			name := prepared.names.global_name(global.va)
			offset := inst.imm - global.va
			suffix := if offset == 0 { '' } else { ' + ${offset}ULL' }
			shown.constants[id] = '((uint64_t)(uintptr_t)&${name}${suffix})'
			if global.va !in declared {
				facts := s.annotations['global:0x${global.va:x}'].clone()
				mut declaration := ''
				if facts.typ.len > 0 {
					if parsed := project.parse_type(&facts.typ, &s.types) {
						declaration = parsed.types.declaration(parsed.type_id, name.clone())
					}
				}
				shown.globals << ir.PresentedGlobal{
					name:       name.clone()
					typ:        if facts.typ.len > 0 {
						facts.typ.clone()
					} else {
						'uint8_t'
					}
					declarator: declaration
					size:       if facts.typ.len > 0 {
						u64(0)
					} else {
						global.size
					}
				}
				declared[global.va] = true
			}
		}
	}
}
