// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module pipeline

import ir
import libid
import strings

fn debug_argument_registers(info &libid.DebugName, abi ir.Abi) []int {
	if !info.params_known { return []int{} }
	args := ir.argument_registers(abi)
	mut registers := []int{cap: info.params.len}
	mut integers := 0
	mut floats := 0
	for i, param in info.params {
		if param.class == .other { break }
		mut reg := -1
		if abi == .win64 {
			if i < 4 {
				reg = if param.class == .floating { ir.vector_register(abi, i) } else { args[i] }
			}
		} else if param.class == .floating && !(abi == .windows_arm64 && info.variadic) {
			if floats < 8 { reg = ir.vector_register(abi, floats) }
			floats++
		} else {
			if integers < args.len { reg = args[integers] }
			integers++
		}
		registers << reg
	}
	return registers
}

fn (s &Session) debug_presentation(address u64, abi ir.Abi, mut names map[int]string, mut out strings.Builder) {
	info := s.debug.function_at(address) or { return }
	mut params := []string{}
	for param in info.params { params << '${param.typ} ${param.name}'.trim_space() }
	if info.variadic { params << '...' }
	prototype := '${info.return_type} ${info.name}(${params.join(', ')})'
	out.writeln(' * ${s.debug.source} signature: ${prototype.replace('*/', '* /')}')
	for index, reg in debug_argument_registers(&info, abi) {
		if reg >= 0 && info.params[index].name.len > 0 {
			names[reg] = info.params[index].name.clone()
		}
	}
}

fn (s &Session) typed_debug_signature(address u64) ?libid.DebugName {
	if s.debug.source != .dwarf || s.annotations['func:0x${address:x}'].sig.len > 0 { return none }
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

fn (s &Session) apply_debug_types(f &ir.Function, mut shown ir.Presentation) {
	info := s.typed_debug_signature(f.address) or { return }
	for index, reg in debug_argument_registers(&info, f.abi) {
		typ := &info.params[index].scalar
		// A source type outside the scalar subset can occupy several ABI slots.
		if typ.kind == .unknown { break }
		if reg < 0 { continue }
		for i in 0 .. shown.params.len {
			param := shown.params[i].clone()
			if param.stack || param.reg != reg || param.typ.bits > typ.bits { continue }
			shown.params[i] = ir.PresentedParameter{ ...param, typ: debug_type_hint(typ) }
			if typ.forward.len > 0 && typ.forward !in shown.type_forwards {
				shown.type_forwards << typ.forward.clone()
			}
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
