// SPDX-License-Identifier: MIT
module pipeline

import analysis
import ir

struct CallLayout implements IClone {
	params []ir.PresentedParameter
	regs   []int
	result ir.TypeHint
}

fn (s &Session) signature_call_layout(target u64, abi ir.Abi) ?CallLayout {
	index := s.program.function_at(target)?
	graph := &s.program.functions[index]
	if graph.import_thunk { return none }
	if sig := s.project_signature_at(target) {
		placed := place_signature(&sig.types, &sig, abi)
		vector := placed.params.any(sig.types.types[sig.types.strip(it.type_id)].kind == .vector)
			|| sig.types.types[sig.types.strip(sig.return_type_id)].kind == .vector
		fragmented := placed.result_regs.len > 1 || placed.params.len > sig.params.len
		if (!sig.has_storage && sig.calling_convention == none && !vector && !fragmented) || sig.variadic
			|| placed.hidden_result || placed.unplaced.len > 0 {
			return none
		}
		mut args := []ir.PresentedParameter{cap: placed.params.len}
		for p in placed.params {
			args << ir.PresentedParameter{ reg: p.loc.reg, stack: p.loc.kind == .stack, offset: p.loc.offset, typ: placed_hint(&sig.types, &p) }
		}
		if result := placed.result {
			part := PlacedParam{ loc: analysis.Location{ reg: result.reg }, type_id: result.type_id }
			regs := if placed.result_regs.len > 1 {
				placed.result_regs.clone()
			} else {
				[result.reg]
			}
			return CallLayout{ params: args, regs: regs, result: placed_hint(&sig.types, &part) }
		}
		if sig.return_type != 'void' { return none }
		return CallLayout{ params: args, result: ir.TypeHint{ kind: .void_ } }
	}
	info := s.typed_debug_signature(target)?
	if !info.params_known || info.variadic { return none }
	debug := s.debug_argument_locations(&info, abi)
	regs := s.debug_result_registers(target)
	if regs.len <= 1 && debug.len <= info.params.len && info.result_type.kind != .vector
		&& !debug.any(it.vector) {
		return none
	}
	if graph.blocks.any(it.end in [.tail_call, .indirect_jump, .invalid]) || !graph.blocks.any(it.end == .ret) {
		return none
	}
	mut coverage := []bool{len: info.params.len}
	mut args := []ir.PresentedParameter{cap: debug.len}
	for p in debug {
		coverage[p.index] = true
		args << ir.PresentedParameter{ reg: p.loc.reg, stack: p.loc.kind == .stack, offset: p.loc.offset, typ: debug_type_hint(&p.typ) }
	}
	if coverage.any(!it) { return none }
	result := if info.return_type == 'void' {
		ir.TypeHint{ kind: .void_ }
	} else if info.result_type.kind == .vector {
		ir.TypeHint{ bits: 64 }
	} else {
		debug_type_hint(&info.result_type)
	}
	if regs.len == 0 && result.kind != .void_ { return none }
	return CallLayout{ params: args, regs: regs, result: result }
}

fn (s &Session) apply_signature_call(f &ir.Function, call &analysis.CallArguments, mut displayed ir.PresentedCall) {
	site_id := if call.tail { f.blocks[call.block].term.site } else { int(f.insts[call.call].imm) }
	if site_id < 0 || site_id >= f.calls.len { return }
	site := &f.calls[site_id]
	if !site.effects_known || site.target == 0 || site.target != call.target { return }
	layout := s.signature_call_layout(call.target, f.abi) or { return }
	mut args := []ir.PresentedArgument{cap: layout.params.len}
	mut matched := []bool{len: displayed.args.len}
	for param in layout.params {
		mut row := ir.PresentedArgument{ reg: param.reg, stack_offset: param.offset, bits: param.typ.bits, typ: param.typ.clone() }
		mut found := false
		if param.stack {
			for i, arg in displayed.args {
				if arg.reg < 0 && arg.stack_offset == param.offset && !arg.unread && arg.value >= 0 {
					row = ir.PresentedArgument{ ...row, value: arg.value, constant_text: arg.constant_text.clone() }
					matched[i] = true
					found = true
					break
				}
			}
			if !found { return }
		} else {
			for i, arg in displayed.args {
				if arg.reg == param.reg { matched[i] = true }
			}
			pos := site.arg_regs.index(param.reg)
			// A known contract excludes unused parameters. The declaration can
			// still expose those parameters without inventing their values.
			row = if pos >= 0 {
				ir.PresentedArgument{ ...row, value: site.args[pos] }
			} else {
				ir.PresentedArgument{ ...row, unread: true }
			}
		}
		args << row
	}
	for i, arg in displayed.args {
		if !matched[i] && !arg.unread && arg.value >= 0 { return }
	}
	displayed = ir.PresentedCall{
		...displayed
		args:        args
		result:      layout.result.clone()
		result_reg:  if layout.regs.len > 0 { layout.regs[0] } else { -1 }
		result_regs: layout.regs.clone()
	}
}
