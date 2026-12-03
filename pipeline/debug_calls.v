// SPDX-License-Identifier: MIT
// A debug prototype applies to an indirect call only when its target is proved
// to be the unchanged value of that function-pointer parameter.
module pipeline

import analysis
import ir
import libid
import lift

struct DebugCallSignature implements IClone {
	owner    u64
	callable libid.DebugFunctionType
}

fn debug_scalar_parameter(typ &libid.DebugType, name string) ?ScalarParameter {
	if typ.bits !in [8, 16, 32, 64] { return none }
	if typ.kind == .pointer && typ.bits != 64 { return none }
	if typ.kind == .floating && typ.bits !in [32, 64] { return none }
	class := match typ.kind {
		.integer, .boolean { analysis.ValueClass.int_ }
		.pointer { analysis.ValueClass.pointer }
		.floating { analysis.ValueClass.float_ }
		.unknown { return none }
	}
	return ScalarParameter{
		name:  name.clone()
		class: class
		bits:  typ.bits
		type_: analysis.CType{
			kind:   if class == .float_ {
				.float_
			} else if class == .pointer {
				.pointer
			} else {
				.int_
			}
			signed: typ.signed
		}
	}
}

fn debug_callable_prototype(callable &libid.DebugFunctionType, abi ir.Abi, name &string) ?PlacedPrototype {
	// A variadic callback needs additional argument evidence. Do not make a
	// complete machine-effect contract from the fixed prefix alone.
	if !callable.known || !callable.normal_calling_convention || callable.variadic { return none }
	mut params := []ScalarParameter{}
	for i, typ in callable.params {
		params << debug_scalar_parameter(&typ, 'arg_${i + 1}')?
	}
	mut result := analysis.ResultShape{ kind: .void_, evidence: .proven }
	mut result_class := analysis.ValueClass.int_
	mut result_type := analysis.CType{}
	if !callable.result_void {
		scalar := debug_scalar_parameter(&callable.result_type, '')?
		result_class = scalar.class
		result_type = scalar.type_
		result = analysis.ResultShape{
			kind:     .value
			reg:      if scalar.class == .float_ {
				ir.vector_result_register(abi)
			} else {
				ir.result_register(abi)
			}
			bits:     scalar.bits
			evidence: .proven
		}
	}
	return place_prototype(abi, name, &params, result, result_class, result_type, false, .none_, 0, false, true)
}

// SSA copies, selections, and phi cycles are identity-preserving only when all
// reachable leaves are one identical 64-bit entry register. A call projection,
// load, truncation, arithmetic change, or another parameter invalidates proof.
fn debug_pointer_origin(f &ir.Function, value int) int {
	mut pending := [value]
	mut seen := map[int]bool{}
	mut origin := -1
	for pending.len > 0 {
		id := pending.pop()
		if id < 0 || id >= f.insts.len { return -1 }
		if id in seen { continue }
		seen[id] = true
		inst := f.insts[id]
		if inst.bits != 64 { return -1 }
		match inst.op {
			.entry_reg {
				if origin >= 0 && origin != inst.reg { return -1 }
				origin = inst.reg
			}
			.copy { pending << inst.a }
			.select {
				pending << inst.b
				pending << inst.c
			}
			.phi {
				for input in f.phis[int(inst.imm)].inputs { pending << input.value }
			}
			else { return -1 }
		}
	}
	return origin
}

fn (s &Session) fill_debug_call_inputs(mut inputs AnalysisInputs) {
	if s.debug.source == .none_ { return }
	for graph in s.program.functions {
		if inputs.own[graph.address].asserted { continue }
		info := s.typed_debug_signature(graph.address) or { continue }
		if !info.params.any(it.callable.known) { continue }
		mut pointers := map[int]PlacedPrototype{}
		mut callables := map[int]libid.DebugFunctionType{}
		for index, param in debug_parameters(&info, image_abi(&s.img)) {
			if param.loc.kind != .register { continue }
			debug_param := &info.params[index]
			placed := debug_callable_prototype(&debug_param.callable, image_abi(&s.img), &debug_param.name) or { continue }
			pointers[param.loc.reg] = placed.clone()
			callables[param.loc.reg] = debug_param.callable.clone()
		}
		if pointers.len == 0 { continue }
		options := s.analysis_lift_options(graph.address, &inputs, true)
		mut f := lift.function_with(&s.img, &s.program, &graph, &options) or { continue }
		// MOV aliases on ARM64 lift as OR-with-zero. Use the checked IR's
		// existing identity simplifications before proving pointer provenance;
		// the provenance walk itself still rejects arithmetic-derived pointers.
		ir.optimize(mut f) or { continue }
		for inst in f.insts {
			if inst.op != .call || inst.address in inputs.site_prototypes { continue }
			site := &f.calls[int(inst.imm)]
			if site.indirect < 0 || site.target != 0 { continue }
			origin := debug_pointer_origin(&f, site.indirect)
			if origin !in pointers { continue }
			placed := pointers[origin].clone()
			prototype := placed.prototype.clone()
			inputs.site_prototypes[inst.address] = analysis.Prototype{ ...prototype, provenance: '${s.debug.source} function-pointer parameter ${placed.prototype.name}' }
			inputs.site_prototype_types[inst.address] = placed.types.clone()
			inputs.debug_calls[inst.address] = DebugCallSignature{ owner: graph.address, callable: callables[origin].clone() }
		}
		for block in f.blocks {
			term := block.term
			if term.kind != .tail_call || term.site < 0 || term.site >= f.calls.len || term.address in inputs.site_prototypes {
				continue
			}
			site := &f.calls[term.site]
			if site.indirect < 0 || site.target != 0 { continue }
			origin := debug_pointer_origin(&f, site.indirect)
			if origin !in pointers { continue }
			placed := pointers[origin].clone()
			prototype := placed.prototype.clone()
			inputs.site_prototypes[term.address] = analysis.Prototype{ ...prototype, provenance: '${s.debug.source} function-pointer parameter ${placed.prototype.name}' }
			inputs.site_prototype_types[term.address] = placed.types.clone()
			inputs.debug_calls[term.address] = DebugCallSignature{ owner: graph.address, callable: callables[origin].clone() }
		}
	}
}

fn debug_parameter_hint(param &libid.DebugParam) ir.TypeHint {
	base := debug_type_hint(&param.scalar)
	callable := &param.callable
	if param.scalar.kind != .pointer || !callable.known || !callable.normal_calling_convention {
		return base
	}
	if callable.variadic && callable.params.len == 0 { return base }
	mut parameters := []string{}
	for typ in callable.params { parameters << debug_type_hint(&typ).declaration() }
	if callable.variadic { parameters << '...' }
	if parameters.len == 0 { parameters << 'void' }
	result := if callable.result_void {
		'void'
	} else {
		debug_type_hint(&callable.result_type).declaration()
	}
	parameter_text := parameters.join(', ')
	return ir.TypeHint{ ...base, spelling: '${result} (*)(${parameter_text})', declarator: '${result} (*@)(${parameter_text})' }
}

fn debug_parameter_forwards(param &libid.DebugParam, mut shown ir.Presentation) {
	if param.scalar.forward.len > 0 && param.scalar.forward !in shown.type_forwards {
		shown.type_forwards << param.scalar.forward.clone()
	}
	debug_callable_forwards(&param.callable, mut shown)
}

fn debug_callable_forwards(callable &libid.DebugFunctionType, mut shown ir.Presentation) {
	if !callable.known { return }
	mut types := callable.params.clone()
	if !callable.result_void { types << callable.result_type.clone() }
	for typ in types {
		if typ.forward.len > 0 && typ.forward !in shown.type_forwards {
			shown.type_forwards << typ.forward.clone()
		}
	}
}
