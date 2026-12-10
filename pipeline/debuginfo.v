// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module pipeline

import ir
import libid
import strings

fn (s &Session) debug_presentation(address u64, abi ir.Abi, mut names map[int]string, mut out strings.Builder) {
	info := s.debug.function_at(address) or { return }
	mut params := []string{}
	for param in info.params { params << '${param.typ} ${param.name}'.trim_space() }
	if info.variadic { params << '...' }
	if info.params_known {
		prototype := '${info.return_type} ${info.name}(${params.join(', ')})'
		out.writeln(' * ${s.debug.source} signature: ${prototype.replace('*/', '* /')}')
	}
	for param in s.debug_argument_locations(&info, abi) {
		if param.loc.kind == .register && param.name.len > 0 {
			names[param.loc.reg] = param.name.clone()
		}
	}
}

fn (s &Session) typed_debug_signature(address u64) ?libid.DebugName {
	if s.annotations['func:0x${address:x}'].sig.len > 0 { return none }
	info := s.debug.function_at(address)?
	if !info.normal_calling_convention { return none }
	return info
}

fn debug_return_register(typ &libid.DebugType, abi ir.Abi) int {
	if typ.bits > 64 { return -1 }
	return match typ.kind {
		.integer, .boolean, .pointer { ir.result_register(abi) }
		.floating { ir.vector_result_register(abi) }
		.unknown, .vector { -1 }
	}
}

fn (s &Session) debug_result_registers(address u64) []int {
	info := s.typed_debug_signature(address) or { return []int{} }
	abi := image_abi(&s.img)
	reg := debug_return_register(&info.result_type, abi)
	return if reg >= 0 { [reg] } else { s.debug_placed_result(&info, abi) }
}

fn debug_type_hint(typ &libid.DebugType) ir.TypeHint {
	kind := match typ.kind {
		.integer { ir.HintKind.int_ }
		.boolean { ir.HintKind.boolean }
		.floating { ir.HintKind.float_ }
		.pointer { ir.HintKind.pointer }
		.unknown, .vector { ir.HintKind.bits }
	}
	return ir.TypeHint{ kind: kind, bits: typ.bits, signed: typ.signed, spelling: typ.spelling.clone() }
}

fn (s &Session) apply_debug_types(f &ir.Function, mut shown ir.Presentation) {
	info := s.typed_debug_signature(f.address) or { return }
	args := s.debug_argument_locations(&info, f.abi)
	regs := s.debug_result_registers(f.address)
	fragmented_signature := regs.len > 1 || args.len > info.params.len
		|| info.result_type.kind == .vector || args.any(it.vector)
	mut order := []int{}
	mut used := map[int]bool{}
	for placed in args {
		typ := &placed.typ
		mut found := false
		for i in 0 .. shown.params.len {
			param := shown.params[i].clone()
			matches := if param.stack {
				placed.loc.kind == .stack && param.offset == placed.loc.offset
			} else {
				placed.loc.kind == .register && param.reg == placed.loc.reg
			}
			if !matches || param.typ.bits > typ.bits { continue }
			name := if param.stack && placed.name.len > 0 {
				placed.name.clone()
			} else {
				param.name.clone()
			}
			shown.params[i] = ir.PresentedParameter{ ...param, name: name, typ: debug_type_hint(typ) }
			add_debug_forward(typ, mut shown)
			shown.debug_signature = s.debug.source.str()
			order << i
			used[i] = true
			found = true
			break
		}
		if !found && fragmented_signature {
			index := shown.params.len
			shown.params << ir.PresentedParameter{
				reg:    placed.loc.reg
				stack:  placed.loc.kind == .stack
				offset: placed.loc.offset
				name:   placed.name.clone()
				typ:    debug_type_hint(typ)
			}
			order << index
			used[index] = true
			shown.debug_signature = s.debug.source.str()
		}
	}
	if fragmented_signature && order.len > 0 {
		mut reordered := []ir.PresentedParameter{cap: shown.params.len}
		for index in order { reordered << shown.params[index].clone() }
		for index, param in shown.params {
			if index !in used { reordered << param.clone() }
		}
		shown.params = reordered
	}
	s.apply_debug_fields(f, mut shown)
	if regs.len == 0 { return }
	cfg := ir.control_flow(f)
	mut have_return := false
	for block in cfg.order {
		term := f.blocks[block].term
		if term.kind in [.indirect_jump, .invalid] { return }
		if term.kind == .tail_call {
			callee := shown.calls[-1 - block] or { return }
			if callee.result_regs != regs { return }
			have_return = true
		}
		if term.kind == .ret {
			if term.value < 0 { return }
			for reg in regs {
				out := &f.blocks[block].register_out
				if regs.len > 1 && (reg >= out.len || (*out)[reg] < 0) {
					return
				}
			}
			have_return = true
		}
	}
	if !have_return { return }
	shown.result = if info.result_type.kind == .vector {
		ir.TypeHint{ bits: 64 }
	} else {
		debug_type_hint(&info.result_type)
	}
	shown.result_reg = regs[0]
	shown.result_regs = if regs.len > 1 { regs.clone() } else { []int{} }
	shown.result_likely = false
	shown.debug_signature = s.debug.source.str()
	add_debug_forward(&info.result_type, mut shown)
}

fn add_debug_forward(typ &libid.DebugType, mut shown ir.Presentation) {
	if typ.forward.len > 0 && typ.forward !in shown.type_forwards {
		shown.type_forwards << typ.forward.clone()
	}
}
