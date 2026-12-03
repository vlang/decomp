// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module pipeline

import ir
import libid
import strings
import analysis

fn debug_parameters(info &libid.DebugName, abi ir.Abi) []analysis.ProtoParam {
	if !info.params_known || !info.normal_calling_convention { return []analysis.ProtoParam{} }
	mut params := []ScalarParameter{}
	for param in info.params {
		// An aggregate or an unknown type can consume several ABI slots. Do not
		// guess the locations of the parameters following it.
		if param.class == .other || param.scalar.kind == .unknown || param.scalar.bits !in [
			8,
			16,
			32,
			64,
		] {
			break
		}
		params << ScalarParameter{
			name:  param.name.clone()
			class: if param.scalar.kind == .floating {
				analysis.ValueClass.float_
			} else if param.scalar.kind == .pointer {
				analysis.ValueClass.pointer
			} else {
				analysis.ValueClass.int_
			}
			bits:  param.scalar.bits
		}
	}
	placed := place_prototype(abi, &info.name, &params, analysis.ResultShape{ kind: .void_ }, .int_, analysis.CType{}, info.variadic, .none_, 0, false, false)
	return placed.prototype.params.clone()
}

fn (s &Session) debug_presentation(address u64, abi ir.Abi, asserted bool, mut names map[int]string, mut out strings.Builder) {
	info := s.debug.function_at(address) or { return }
	mut params := []string{}
	for param in info.params { params << '${param.typ} ${param.name}'.trim_space() }
	if info.variadic { params << '...' }
	prototype := '${info.return_type} ${info.name}(${params.join(', ')})'
	out.writeln(' * ${s.debug.source} signature: ${prototype.replace('*/', '* /')}')
	// Metadata remains useful evidence, but an analyst's explicit interface owns
	// its names and storage. Register-based debug names can describe a different
	// ABI (or stale metadata), including on inherited import signatures.
	if asserted { return }
	for index, param in debug_parameters(&info, abi) {
		if param.loc.kind == .register && info.params[index].name.len > 0 {
			names[param.loc.reg] = info.params[index].name.clone()
		}
	}
}

fn (s &Session) typed_debug_signature(address u64) ?libid.DebugName {
	if s.debug.source == .none_ || s.annotations['func:0x${address:x}'].sig.len > 0 { return none }
	info := s.debug.function_at(address)?
	if !info.normal_calling_convention { return none }
	return info
}

fn debug_return_register(typ &libid.DebugType, abi ir.Abi) int {
	return match typ.kind {
		.integer, .boolean, .pointer { ir.result_register(abi) }
		.floating { ir.vector_result_register(abi) }
		.unknown { -1 }
	}
}

fn (s &Session) debug_result_register(address u64) int {
	info := s.typed_debug_signature(address) or { return -1 }
	return debug_return_register(&info.result_type, image_abi(&s.img))
}

fn debug_type_hint(typ &libid.DebugType) ir.TypeHint {
	kind := match typ.kind {
		.integer { ir.HintKind.int_ }
		.boolean { ir.HintKind.boolean }
		.floating { ir.HintKind.float_ }
		.pointer { ir.HintKind.pointer }
		.unknown { ir.HintKind.bits }
	}
	return ir.TypeHint{ kind: kind, bits: typ.bits, signed: typ.signed, spelling: typ.spelling.clone() }
}

fn (s &Session) apply_debug_types(f &ir.Function, asserted bool, mut shown ir.Presentation) {
	// Preserve the same explicit interface selected by lifting and analysis.
	// A debug result register is an output-selection decision, not just a cast.
	if asserted { return }
	info := s.typed_debug_signature(f.address) or { return }
	for index, placed in debug_parameters(&info, f.abi) {
		typ := &info.params[index].scalar
		// A source type outside the scalar subset can occupy several ABI slots.
		if typ.kind == .unknown { break }
		for i in 0 .. shown.params.len {
			param := shown.params[i].clone()
			stack := placed.loc.kind == .stack
			if param.stack != stack || (stack && param.offset != placed.loc.offset) || (!stack && param.reg != placed.loc.reg) || param.typ.bits > typ.bits {
				continue
			}
			shown.params[i] = ir.PresentedParameter{
				...param
				name: if info.params[index].name.len > 0 {
					info.params[index].name.clone()
				} else {
					param.name.clone()
				}
				typ:  debug_parameter_hint(&info.params[index])
			}
			debug_parameter_forwards(&info.params[index], mut shown)
			shown.debug_signature = true
			break
		}
	}
	reg := debug_return_register(&info.result_type, f.abi)
	if reg < 0 { return }
	cfg := ir.control_flow(f)
	mut have_return := false
	for block in cfg.order {
		term := f.blocks[block].term
		if term.kind in [.tail_call, .indirect_jump, .invalid] { return }
		if term.kind == .ret {
			if term.value < 0 { return }
			have_return = true
		}
	}
	if !have_return { return }
	shown.result = debug_type_hint(&info.result_type)
	shown.result_reg = reg
	shown.result_regs.clear()
	shown.result_likely = false
	shown.debug_signature = true
	forward := &info.result_type.forward
	if forward.len > 0 && *forward !in shown.type_forwards {
		shown.type_forwards << forward.clone()
	}
}
