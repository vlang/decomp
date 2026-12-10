// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// Project types anchor presentation groups only, after machine analysis.
module pipeline

import analysis
import ir
import project

fn project_enum(types &project.TypeLibrary, id int) int {
	base := types.strip(id)
	return if base >= 0 && types.types[base].kind == .enumeration {
		types.types[base].record
	} else {
		-1
	}
}

fn project_pointee(types &project.TypeLibrary, id int) ?int {
	base := types.strip(id)
	if base < 0 || types.types[base].kind != .pointer { return none }
	inner := types.strip(types.types[base].target)
	if inner < 0 || types.types[inner].kind != .record { return none }
	return types.types[inner].record
}

fn (s &Session) project_type_anchors(mut records []analysis.TypeRecord) {
	if !s.has_project { return }
	abi := image_abi(&s.img)
	registers := ir.argument_registers(abi)
	mut anchors := analysis.TypeRecord{}
	for function in s.program.functions {
		facts := s.annotations['func:0x${function.address:x}'].clone()
		if facts.sig.len == 0 { continue }
		signature := project.validate_signature(&facts.sig, &s.types) or { continue }
		placed := place_signature(&signature.types, &signature, abi)
		for param in placed.params {
			if param.loc.kind != .register || param.part >= 0 || param.indirect { continue }
			record := project_pointee(&signature.types, param.type_id) or { continue }
			slot := registers.index(param.loc.reg)
			if slot < 0 { continue }
			tag := analysis.type_tag(function.address, u16(slot))
			if tag != 0 {
				anchors.merges << analysis.TypeMerge{ first: tag, second: analysis.library_tag(u32(record)) }
			}
		}
		if result := placed.result {
			if record := project_pointee(&signature.types, result.type_id) {
				tag := analysis.type_tag(function.address, analysis.type_result_index)
				if tag != 0 {
					anchors.merges << analysis.TypeMerge{ first: tag, second: analysis.library_tag(u32(record)) }
				}
			}
		}
	}
	if anchors.merges.len > 0 { records << anchors }
}

fn placed_hint(types &project.TypeLibrary, parameter &PlacedParam) ir.TypeHint {
	base := types.strip(parameter.type_id)
	if base < 0 { return ir.TypeHint{ bits: 64 } }
	typ := &types.types[base]
	if typ.kind == .vector {
		return if parameter.indirect {
			ir.TypeHint{ kind: .pointer, bits: 64 }
		} else {
			ir.TypeHint{ bits: 64 }
		}
	}
	if parameter.indirect {
		return ir.TypeHint{ kind: .pointer, bits: 64, spelling: types.spell(parameter.type_id) + ' *' }
	}
	if typ.kind == .record {
		// Aggregates retain their ABI pieces rather than a fictional scalar.
		part := if parameter.part >= 0 { parameter.part } else { 0 }
		reg := parameter.loc.reg
		if parameter.loc.kind == .register && ir.is_vector_register(reg) {
			_, bits := if reg >= 170 && reg < 234 {
				arm64_hfa(types, base)
			} else {
				(0), 64
			}
			if bits in [32, 64] {
				for leaf in types.leaves(typ.record) {
					if leaf.offset != u64(part * (bits / 8)) || leaf.bits != bits || leaf.kind != .floating {
						continue
					}
					return asserted_hint(types, leaf.type_id, ir.TypeHint{ bits: leaf.bits })
				}
			}
		}
		return ir.TypeHint{ bits: 64 }
	}
	return asserted_hint(types, parameter.type_id, ir.TypeHint{ bits: 64 })
}

fn (s &Session) project_signature_at(address u64) ?project.Signature {
	annotation := s.annotations['func:0x${address:x}'].clone()
	if annotation.sig.len == 0 { return none }
	return project.validate_signature(&annotation.sig, &s.types) or { return none }
}

fn (s &Session) apply_project_presentation(f &ir.Function, facts &analysis.Facts, mut shown ir.Presentation) ! {
	for enumeration in s.types.enums {
		mut values := []ir.PresentedEnumValue{}
		for value in enumeration.values {
			if value.value >= 0 && value.value <= 0x7fffffff {
				values << ir.PresentedEnumValue{ value: u64(value.value), name: value.name.clone() }
			}
		}
		values.sort(a.value < b.value)
		shown.enums << ir.PresentedEnum{ values: values, flags: enumeration.flags }
	}
	annotation := s.annotations['func:0x${f.address:x}'].clone()
	if annotation.sig.len > 0 {
		signature := project.validate_signature(&annotation.sig, &s.types)!
		placed := place_signature(&signature.types, &signature, f.abi)
		shown.params.clear()
		shown.parameter_names.clear()
		shown.result_regs.clear()
		shown.variadic = signature.variadic
		if placed.hidden_result {
			abi := if declared := signature.calling_convention {
				signature_abi(declared)
			} else {
				f.abi
			}
			reg := if abi.is_arm64() { 142 } else { ir.argument_registers(abi)[0] }
			hint := ir.TypeHint{ kind: .pointer, bits: 64, spelling: signature.types.spell(signature.return_type_id) + ' *' }
			shown.params << ir.PresentedParameter{ reg: reg, name: 'result_storage', typ: hint.clone() }
			shown.result = if abi.is_arm64() { ir.TypeHint{ kind: .void_ } } else { hint }
			shown.result_reg = if abi.is_arm64() { -1 } else { ir.result_register(abi) }
		} else if result := placed.result {
			shown.result = placed_hint(&signature.types, &PlacedParam{ loc: analysis.Location{ reg: result.reg }, type_id: result.type_id })
			shown.result_reg = result.reg
			if placed.result_regs.len > 1 { shown.result_regs = placed.result_regs.clone() }
		} else {
			shown.result = ir.TypeHint{ kind: .void_ }
			shown.result_reg = -1
		}
		shown.result_likely = false
		for param in placed.params {
			shown.params << ir.PresentedParameter{ reg: param.loc.reg, stack: param.loc.kind == .stack, offset: param.loc.offset, name: param.name.clone(), typ: placed_hint(&signature.types, &param) }
			enum_id := project_enum(&signature.types, param.type_id)
			if param.loc.kind == .register && enum_id >= 0 {
				shown.enum_inputs[param.loc.reg] = enum_id
			}
		}
	} else {
		for index in 0 .. shown.params.len {
			local := s.annotations['param:0x${f.address:x}:${index + 1}'].clone()
			if local.name.len > 0 {
				shown.params[index].name = local.name.clone()
				if !shown.params[index].stack {
					shown.parameter_names[shown.params[index].reg] = local.name.clone()
				}
			}
			if local.typ.len > 0 {
				parsed := project.parse_type(&local.typ, &s.types)!
				shown.params[index].typ = asserted_hint(&parsed.types, parsed.type_id, shown.params[index].typ.clone())
				shown.params[index].likely = false
				enum_id := project_enum(&parsed.types, parsed.type_id)
				if !shown.params[index].stack && enum_id >= 0 {
					shown.enum_inputs[shown.params[index].reg] = enum_id
				}
			}
		}
	}
	shown.stack_inputs.clear()
	for input in facts.frame.inputs {
		if input.load < 0 || input.load >= f.insts.len || f.insts[input.load].op != .load {
			continue
		}
		for index, param in shown.params {
			if param.stack && param.offset == input.offset && param.typ.bits == input.size * 8 {
				shown.stack_inputs[input.load] = index
			}
		}
	}
	s.apply_frame_names(f, &facts.frame, mut shown)
}

fn (s &Session) apply_frame_names(f &ir.Function, frame &analysis.FrameInfo, mut shown ir.Presentation) {
	mut used := map[string]bool{}
	for param in shown.params { used[param.name] = true }
	for subject in s.project.subjects() {
		if subject.kind != .frame || subject.address != f.address { continue }
		local := s.annotations[subject.key()].clone()
		if local.name.len == 0 { continue }
		mut values := []int{}
		for id, value in frame.addresses {
			if id >= f.insts.len { break }
			if value.offset == subject.offset && frame_alias_address(&f.insts[id], value) {
				values << id
			}
		}
		if values.len == 0 { continue }
		base := 'frame_' + ir.identifier(&local.name)
		mut name := base.clone()
		mut suffix := 2
		for (name in used) {
			name = '${base}_${suffix}'
			suffix++
		}
		used[name.clone()] = true
		index := shown.frame_aliases.len
		shown.frame_aliases << ir.PresentedFrameAlias{ name: name, offset: subject.offset }
		for value in values { shown.frame_values[value] = index }
	}
}

fn frame_alias_address(inst &ir.Inst, value analysis.FrameValue) bool {
	return value.kind == .frame && value.base == 0 && inst.op != .nop && inst.bits == 64
}
