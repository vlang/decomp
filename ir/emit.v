// SPDX-License-Identifier: MIT
module ir

import strings

pub struct Presentation implements IClone {
pub mut:
	function_name   string
	parameter_names map[int]string
	debug_signature bool
	type_forwards   []string
	addresses       bool
	has_interface   bool
	params          []PresentedParameter
	variadic        bool
	result          TypeHint
	result_reg      int = -1
	result_regs     []int
	result_likely   bool
	value_types     map[int]TypeHint
	value_names     map[int]string
	structures      []PresentedStruct
	stack_inputs    map[int]int
	calls           map[int]PresentedCall
	constants       map[int]string
	named_constants map[string]u64
	globals         []PresentedGlobal
	frame_aliases   []PresentedFrameAlias
	frame_values    map[int]int
	enums           []PresentedEnum
	enum_inputs     map[int]int
	vcalls          map[int]PresentedVcall
mut:
	used_call_values map[int]bool
}

// emit prints C-like pseudocode. Labels retain every CFG edge that has not been
// structurally proved. Calls and unknown effects remain in instruction order.
pub fn emit(f &Function) string {
	return emit_with(f, &Presentation{})
}

// emit_with applies asserted names only at display boundaries. It never changes
// operand widths, register identities, control flow, or machine semantics.
pub fn emit_with(f &Function, presentation &Presentation) string {
	ast := lower_ast(f) or { return '/* invalid statement tree: ${err.msg()} */\n' }
	return emit_ast(&ast, presentation)
}

// Prints the same checked statement tree that evaluate_ast executes.
pub fn emit_ast(ast &AstProgram, supplied &Presentation) string {
	check_ast(ast) or { return '/* invalid statement tree: ${err.msg()} */\n' }
	f := &ast.function
	mut presentation := normalized_presentation(f, supplied)
	withdrawn := protect_likely(f, mut presentation)
	presentation.used_call_values = used_call_values(f)
	mut out := strings.new_builder(f.insts.len * 32 + 256)
	if withdrawn.hidden.len > 0 {
		out.writeln('/* Withdrew ${withdrawn.calls.len} likely call lists${if withdrawn.result {
			' and the likely result'
		} else {
			''
		}} to retain computation. */')
	}
	for declaration in presentation.type_forwards { out.writeln('${declaration};') }
	emit_structures(mut out, &presentation)
	emit_named_constants(mut out, &presentation)
	for global in presentation.globals {
		suffix := if global.size > 0 { '[${global.size}]' } else { '' }
		declaration := if global.declarator.len > 0 {
			global.declarator.clone()
		} else {
			'${global.typ} ${identifier(&global.name)}${suffix}'
		}
		out.writeln('extern ${declaration};')
	}
	name := if presentation.function_name.len > 0 {
		identifier(&presentation.function_name)
	} else {
		identifier(&f.name)
	}
	out.writeln('// 0x${f.address:x} ${name}')
	if f.effects.len > 0 {
		out.writeln('// Incomplete semantics: unsupported instructions are explicit unknown effects.')
	}
	if !presentation.has_interface {
		out.writeln('// likely: argument list and return type inferred from the calling convention')
	}
	out.writeln(signature(f, &presentation))
	out.writeln('{')
	call_observed := referenced_call_registers(f)
	mut registers := []bool{len: register_count}
	if presentation.frame_aliases.len > 0 { registers[stack_register(f.abi)] = true }
	for inst in f.insts {
		if inst.op == .nop { continue }
		if inst.op in [.get_reg, .set_reg, .entry_reg] { registers[inst.reg] = true }
		if inst.op == .call {
			for reg in f.calls[int(inst.imm)].written_registers(f.abi) {
				if call_observed[reg] { registers[reg] = true }
			}
		}
		if inst.op == .unknown {
			for reg in f.effects[int(inst.imm)].reads { registers[reg] = true }
			for reg in f.effects[int(inst.imm)].writes { registers[reg] = true }
		}
	}
	for block in f.blocks {
		if block.term.kind == .ret && block.term.value < 0 {
			registers[result_register(f.abi)] = true
		}
	}
	for reg in presentation.result_regs {
		if reg >= 0 && reg < registers.len { registers[reg] = true }
	}
	inline_value := presentation_inline(f, &presentation)
	for local, bits in f.local_bits { out.writeln('    ${c_type(bits)} local_${local};') }
	for id, inst in f.insts {
		if inst.op.has_value() && inst.op != .nop && !inline_value[id] {
			typ := if hint := presentation.value_types[id] {
				hint.declaration()
			} else {
				c_type(inst.bits)
			}
			out.writeln('    ${typ} ${variable_name(id, &presentation)};')
		}
	}
	for reg, used in registers {
		if !used { continue }
		state_suffix := if register_bits(reg) > 64 { register_bits(reg).str() } else { '' }
		mut value := '__entry_register${state_suffix}("${register_name(reg)}")'
		for param in presentation.params {
			if !param.stack && param.reg == reg {
				value = hint_to_bits(&param.typ, &param.name)
				break
			}
		}
		out.writeln('    ${register_type(reg)} ${register_name(reg)} = ${value};')
	}
	mut entry_snapshots := []bool{len: register_count}
	for inst in f.insts {
		if inst.op == .entry_reg && !entry_snapshots[inst.reg] {
			entry_snapshots[inst.reg] = true
			out.writeln('    const ${register_type(inst.reg)} entry_${register_name(inst.reg)} = ${register_name(inst.reg)};')
		}
	}
	if presentation.frame_aliases.len > 0 && !entry_snapshots[stack_register(f.abi)] {
		out.writeln('    const uint64_t entry_${register_name(stack_register(f.abi))} = ${register_name(stack_register(f.abi))};')
	}
	for alias in presentation.frame_aliases {
		delta := if alias.offset < 0 {
			' - 0x${u64(0) - u64(alias.offset):x}ULL'
		} else if alias.offset > 0 {
			' + 0x${alias.offset:x}ULL'
		} else {
			''
		}
		origin := if alias.debug { 'debug local' } else { 'asserted frame name' }
		out.writeln('    uint8_t *const ${alias.name} = (uint8_t *)(uintptr_t)(entry_${register_name(stack_register(f.abi))}${delta}); /* ${origin} */')
	}
	if registers.any(it) || f.live_instructions() > 0 { out.writeln('') }
	tree := &ast.regions
	mut scopes := []int{}
	emit_region_body(mut out, f, tree, tree.root, &inline_value, '    ', &presentation, &call_observed, mut scopes)
	if tree.unreachable >= 0 {
		out.writeln('    // Blocks unreachable from the function entry.')
		emit_region_body(mut out, f, tree, tree.unreachable, &inline_value, '    ', &presentation, &call_observed, mut scopes)
	}
	out.writeln('}')
	return out.str()
}

// A call's full clobber set remains in the IR. Unobserved caller-saved state
// has no source-level result, so the renderer only materializes referenced roots.
// Unresolved transfers can observe any register and retain the complete bank.
fn referenced_call_registers(f &Function) []bool {
	mut observed := []bool{len: register_count}
	for inst in f.insts {
		if inst.op == .get_reg { observed[inst.reg] = true }
		if inst.op == .unknown {
			for reg in f.effects[int(inst.imm)].reads { observed[reg] = true }
		}
	}
	for block in f.blocks {
		if block.term.kind == .ret && block.term.value < 0 {
			observed[result_register(f.abi)] = true
		}
		if block.term.kind in [.tail_call, .indirect_jump, .invalid, .unset, .trap] {
			for reg in 0 .. register_count { observed[reg] = true }
		}
	}
	return observed
}

// A void source call still carries a conservative machine-result value in IR.
// Do not invent an external result helper when no instruction or machine-state
// observation consumes that value. Retain every real use, including snapshots.
fn used_call_values(f &Function) map[int]bool {
	mut used := map[int]bool{}
	for id, inst in f.insts {
		if inst.op == .nop { continue }
		for value in f.value_operands(id) {
			if value >= 0 && value < f.insts.len && f.insts[value].op == .call {
				used[value] = true
			}
		}
	}
	for block in f.blocks {
		mut values := [block.term.cond, block.term.value]
		if block.term.kind in [.ret, .tail_call] { values << block.register_out }
		if block.term.kind == .tail_call && block.term.site >= 0 && block.term.site < f.calls.len {
			values << f.calls[block.term.site].args
		}
		for value in values {
			if value >= 0 && value < f.insts.len && f.insts[value].op == .call {
				used[value] = true
			}
		}
	}
	return used
}

fn emit_source_address(mut out strings.Builder, address u64, enabled bool, indent string) {
	if enabled && address != 0 { out.writeln('${indent}// 0x${address:x}') }
}

fn call_target_text(f &Function, key int, site &CallSite, target int, inline_value &[]bool, presentation &Presentation) string {
	if named := presented_callee(f, key, target, inline_value, presentation) {
		return named.text.clone()
	}
	if site.indirect >= 0 || (site.target == 0 && target >= 0) {
		if shown := presentation.calls[key] {
			if !shown.open && !shown.likely {
				mut types := []string{}
				for arg in shown.args { types << arg.typ.declaration() }
				if types.len == 0 { types << 'void' }
				return '((${shown.result.declaration()} (*)(${types.join(', ')}))(uintptr_t)(${expression(f, target, inline_value, 0, presentation)}))'
			}
		}
		return '((uint64_t (*)())(uintptr_t)(${expression(f, target, inline_value, 0, presentation)}))'
	}
	if site.name.len > 0 { return identifier(&site.name) }
	return 'sub_${site.target:x}'
}

fn emit_body(mut out strings.Builder, f &Function, bid int, inline_value &[]bool, indent string, presentation &Presentation, call_observed &[]bool) {
	for id in f.blocks[bid].instructions {
		inst := f.insts[id]
		if inst.op == .nop || inline_value[id] { continue }
		emit_source_address(mut out, inst.address, presentation.addresses, indent)
		if inst.note >= 0 { out.writeln('${indent}// ${comment_text(&f.notes[inst.note])}') }
		match inst.op {
			.copy_out {
				a := expression(f, inst.a, inline_value, 0, presentation)
				out.writeln('${indent}local_${inst.imm} = ${truncate_expr(&a, inst.bits)};')
			}
			.set_reg {
				a := expression(f, inst.a, inline_value, 0, presentation)
				out.writeln('${indent}${register_name(inst.reg)} = ${truncate_expr(&a, inst.bits)};')
			}
			.store {
				a := expression(f, inst.a, inline_value, 0, presentation)
				b := enum_store(f, inst.a, inst.bits, inst.b, presentation) or { expression(f, inst.b, inline_value, 0, presentation) }
				if field := presented_field(f, inst.a, inst.bits, inline_value, presentation) {
					out.writeln('${indent}${field.value} = ${hint_from_bits(&field.typ, &b)};')
				} else {
					out.writeln('${indent}__store${inst.bits}(${a}, ${b});')
				}
			}
			.trap_if {
				a := expression(f, inst.a, inline_value, 0, presentation)
				out.writeln('${indent}if (${a}) __trap("explicit machine trap");')
			}
			.unknown {
				site := &f.effects[int(inst.imm)]
				mut call_args := []string{}
				for reg in site.reads { call_args << register_name(reg) }
				extra := if call_args.len > 0 { ', ' + call_args.join(', ') } else { '' }
				out.writeln('${indent}__unknown("${escape_string(&site.name)}"${extra});')
				if site.reads_memory || site.writes_memory {
					out.writeln('${indent}// unknown memory effects: read=${site.reads_memory}, write=${site.writes_memory}')
				}
				for reg in site.writes {
					state_suffix := if register_bits(reg) > 64 {
						register_bits(reg).str()
					} else {
						''
					}
					out.writeln('${indent}${register_name(reg)} = __unknown_register${state_suffix}("${register_name(reg)}");')
				}
			}
			.call {
				site := &f.calls[int(inst.imm)]
				mut call_args := []string{}
				if shown := presentation.calls[id] {
					call_args = shown_call_arguments(f, id, &shown, inline_value, presentation)
				} else {
					for value in site.args {
						call_args << expression(f, value, inline_value, 0, presentation)
					}
				}
				callee := call_target_text(f, id, site, site.indirect, inline_value, presentation)
				mark := if site.likely { ' /* likely arguments */' } else { '' }
				shown := presentation.calls[id].clone()
				result_reg := if id in presentation.calls {
					shown.result_reg
				} else {
					site.effective_result_register(f.abi)
				}
				call_text := '${callee}(${call_args.join(', ')})'
				if shown.result.kind == .void_ {
					out.writeln('${indent}${call_text};${mark}')
				} else {
					out.writeln('${indent}uint64_t call_result_${id} = ${hint_to_bits(&shown.result, &call_text)};${mark}')
				}
				if result_reg == site.effective_result_register(f.abi) && shown.result.kind != .void_ {
					out.writeln('${indent}${variable_name(id, presentation)} = call_result_${id};')
				} else if shown.result.kind != .void_ || id in presentation.used_call_values {
					out.writeln('${indent}${variable_name(id, presentation)} = __call_result("${register_name(site.effective_result_register(f.abi))}");')
				}
				writes := site.written_registers(f.abi)
				for reg in writes {
					if !call_observed[reg] { continue }
					if reg == result_reg && shown.result.kind != .void_ {
						out.writeln('${indent}${register_name(reg)} = call_result_${id};')
					} else {
						suffix := if register_bits(reg) > 64 {
							register_bits(reg).str()
						} else {
							''
						}
						helper := if reg in site.clobbers {
							'__clobbered_register'
						} else {
							'__call_result'
						}
						out.writeln('${indent}${register_name(reg)} = ${helper}${suffix}("${register_name(reg)}");')
					}
				}
			}
			else {
				value := instruction_expr(f, id, inline_value, 0, presentation)
				out.writeln('${indent}${assign_variable(id, &value, presentation)};')
			}
		}
	}
}

fn emit_term(mut out strings.Builder, f &Function, bid int, inline_value &[]bool, indent string, presentation &Presentation) {
	term := f.blocks[bid].term
	emit_source_address(mut out, term.address, presentation.addresses, indent)
	if term.note >= 0 { out.writeln('${indent}// ${comment_text(&f.notes[term.note])}') }
	match term.kind {
		.jump { out.writeln('${indent}goto loc_${f.blocks[term.target].address:x};') }
		.branch {
			condition := expression(f, term.cond, inline_value, 0, presentation)
			out.writeln('${indent}if (${condition}) goto loc_${f.blocks[term.target].address:x};')
			out.writeln('${indent}goto loc_${f.blocks[term.other].address:x};')
		}
		.ret {
			if presentation.result_regs.len > 1 {
				mut values := []string{}
				for reg in presentation.result_regs {
					value := if reg >= 0 && reg < f.blocks[bid].register_out.len {
						f.blocks[bid].register_out[reg]
					} else {
						-1
					}
					values << if value >= 0 {
						expression(f, value, inline_value, 0, presentation)
					} else {
						register_name(reg)
					}
				}
				out.writeln('${indent}return fd_make_result(${values[0]}, ${values[1]});')
				return
			}
			if presentation.has_interface && presentation.result.kind == .void_ {
				out.writeln('${indent}return;')
				return
			}
			result_id := if presentation.result_reg >= 0 && presentation.result_reg < f.blocks[bid].register_out.len {
				f.blocks[bid].register_out[presentation.result_reg]
			} else {
				-1
			}
			value := if result_id >= 0 {
				expression(f, result_id, inline_value, 0, presentation)
			} else if term.value >= 0 {
				expression(f, term.value, inline_value, 0, presentation)
			} else {
				register_name(result_register(f.abi))
			}
			out.writeln('${indent}return ${hint_from_bits(&presentation.result, &value)};')
		}
		.tail_call {
			if term.site >= 0 && term.site < f.calls.len {
				emit_known_tail(mut out, f, bid, inline_value, indent, presentation)
				return
			}
			callee := if term.value >= 0 {
				'(*${expression(f, term.value, inline_value, 0, presentation)})'
			} else {
				'sub_${term.target_address:x}'
			}
			out.writeln('${indent}return ${callee}(/* unresolved arguments */);')
		}
		.indirect_jump {
			value := if term.value >= 0 {
				expression(f, term.value, inline_value, 0, presentation)
			} else {
				'__unknown_target()'
			}
			out.writeln('${indent}__indirect_jump(${value});')
		}
		.trap { out.writeln('${indent}__trap("machine trap");') }
		.unreachable { out.writeln('${indent}__unreachable();') }
		.invalid { out.writeln('${indent}__invalid_instruction(0x${term.address:x}ULL);') }
		.unset { out.writeln('${indent}__unknown("missing terminator");') }
	}
}

// Keep the owning call strings in one scope. In particular, a site's resolved
// callee and the unresolved fallback must not share cleanup at an early return.
fn emit_known_tail(mut out strings.Builder, f &Function, bid int, inline_value &[]bool, indent string, presentation &Presentation) {
	term := f.blocks[bid].term
	site := &f.calls[term.site]
	mut args := []string{}
	if displayed := presentation.calls[-1 - bid] {
		args = shown_call_arguments(f, -1 - bid, &displayed, inline_value, presentation)
	} else {
		for value in site.args { args << expression(f, value, inline_value, 0, presentation) }
	}
	callee := call_target_text(f, -1 - bid, site, term.value, inline_value, presentation)
	call := '${callee}(${args.join(', ')})'
	shown := presentation.calls[-1 - bid].clone()
	if presentation.result_regs.len > 1 {
		if shown.result.kind == .void_ {
			out.writeln('${indent}${call};')
		} else {
			out.writeln('${indent}uint64_t tail_result_${bid} = ${hint_to_bits(&shown.result, &call)};')
		}
		mut values := []string{}
		for reg in presentation.result_regs {
			values << if shown.result.kind != .void_ && reg == shown.result_reg {
				'tail_result_${bid}'
			} else {
				'__call_result("${register_name(reg)}")'
			}
		}
		out.writeln('${indent}return fd_make_result(${values[0]}, ${values[1]}); // tail call')
	} else if presentation.has_interface && presentation.result.kind == .void_ {
		out.writeln('${indent}${call}; return; // tail call')
	} else {
		raw := hint_to_bits(&shown.result, &call)
		out.writeln('${indent}return ${hint_from_bits(&presentation.result, &raw)}; // tail call')
	}
}

fn expression(f &Function, id int, inline_value &[]bool, depth int, presentation &Presentation) string {
	if id < 0 || id >= f.insts.len { return '__invalid_value()' }
	if inline_value[id] && depth < 128 {
		return instruction_expr(f, id, inline_value, depth + 1, presentation)
	}
	return variable_raw(id, presentation)
}

fn instruction_expr(f &Function, id int, inline_value &[]bool, depth int, presentation &Presentation) string {
	inst := f.insts[id]
	if alias := presentation.frame_values[id] {
		if alias >= 0 && alias < presentation.frame_aliases.len {
			return '(uint64_t)(uintptr_t)${presentation.frame_aliases[alias].name}'
		}
	}
	if parameter := presentation.stack_inputs[id] {
		if parameter >= 0 && parameter < presentation.params.len {
			param := &presentation.params[parameter]
			return hint_to_bits(&param.typ, &param.name)
		}
	}
	mut a := if inst.a >= 0 {
		expression(f, inst.a, inline_value, depth + 1, presentation)
	} else {
		''
	}
	mut b := if inst.b >= 0 {
		expression(f, inst.b, inline_value, depth + 1, presentation)
	} else {
		''
	}
	if inst.op in [.eq, .ne] {
		if f.insts[inst.b].op == .constant {
			if named := enum_constant(f, inst.a, f.insts[inst.b].imm & width_mask(f.insts[inst.b].bits), presentation) {
				b = named.clone()
			}
		}
		if f.insts[inst.a].op == .constant {
			if named := enum_constant(f, inst.b, f.insts[inst.a].imm & width_mask(f.insts[inst.a].bits), presentation) {
				a = named.clone()
			}
		}
	}
	c := if inst.c >= 0 { expression(f, inst.c, inline_value, depth + 1, presentation) } else { '' }
	a_bits := if inst.a >= 0 { f.insts[inst.a].bits } else { inst.bits }
	b_bits := if inst.b >= 0 { f.insts[inst.b].bits } else { inst.bits }
	mut text := ''
	match inst.op {
		.constant {
			if named := presentation.constants[id] { return named.clone() }
			value := inst.imm & width_mask(inst.bits)
			return if value <= 9 { '${value}ULL' } else { '0x${value:x}ULL' }
		}
		.undef { return '__undef(0x${inst.address:x}ULL)' }
		.get_reg { text = register_name(inst.reg) }
		.entry_reg { text = 'entry_${register_name(inst.reg)}' }
		.copy_in { text = 'local_${inst.imm}' }
		.copy, .zext, .trunc { text = a.clone() }
		.sext { text = '(uint64_t)__sign_extend(${a}, ${a_bits})' }
		.add { text = '(${a} + ${b})' }
		.sub { text = '(${a} - ${b})' }
		.mul { text = '(${a} * ${b})' }
		.band { text = '(${a} & ${b})' }
		.bor { text = '(${a} | ${b})' }
		.bxor { text = '(${a} ^ ${b})' }
		.neg { text = '(0ULL - ${a})' }
		.bit_not { text = '(~${a})' }
		.eq { text = '(${a} == ${b})' }
		.ne { text = '(${a} != ${b})' }
		.ult { text = '(${a} < ${b})' }
		.ule { text = '(${a} <= ${b})' }
		.ugt { text = '(${a} > ${b})' }
		.uge { text = '(${a} >= ${b})' }
		.slt { text = '(__sign_extend(${a}, ${a_bits}) < __sign_extend(${b}, ${a_bits}))' }
		.sle { text = '(__sign_extend(${a}, ${a_bits}) <= __sign_extend(${b}, ${a_bits}))' }
		.sgt { text = '(__sign_extend(${a}, ${a_bits}) > __sign_extend(${b}, ${a_bits}))' }
		.sge { text = '(__sign_extend(${a}, ${a_bits}) >= __sign_extend(${b}, ${a_bits}))' }
		.select { text = '(${a} ? ${b} : ${c})' }
		.load {
			if inst.bits == 64 {
				if pointer := presented_vtable_read(f, inst.a, inline_value, presentation) {
					return pointer.clone()
				}
			}
			if field := presented_field(f, inst.a, inst.bits, inline_value, presentation) {
				return hint_to_bits(&field.typ, &field.value)
			}
			return '__load${inst.bits}(${a})'
		}
		.extract { text = '(${a} >> ${inst.imm})' }
		.insert { text = '__insert(${a}, ${b}, ${inst.imm}, ${b_bits})' }
		// Widen before shifting: a narrow operand can overflow C's promoted
		// type even when the complete concatenation fits its IR result width.
		.concat { text = '(((uint64_t)(${a}) << ${b_bits}) | ${b})' }
		.udiv_wide, .urem_wide, .sdiv_wide, .srem_wide {
			text = '__${inst.op}(${a}, ${b}, ${c}, ${inst.bits})'
		}
		.add_carry, .add_overflow, .sub_borrow, .sub_overflow {
			text = '__${inst.op}(${a}, ${b}, ${c}, ${a_bits})'
		}
		.fsqrt { text = '__fsqrt(${a}, ${inst.bits})' }
		.ffma { text = '__ffma(${a}, ${b}, ${c}, ${inst.bits})' }
		.fround { text = '__fround(${a}, ${inst.bits}, ${inst.imm})' }
		.sitofp, .fconvert, .fptosi_trunc, .fptosi_round {
			text = '__${inst.op}(${a}, ${a_bits}, ${inst.bits})'
		}
		.feq, .flt, .fle, .funordered { text = '__${inst.op}(${a}, ${b}, ${a_bits})' }
		.parity { text = '__parity8(${a})' }
		.intrinsic {
			site := &f.intrinsics[int(inst.imm)]
			// Exact pure tuples are recomputed at each projection, so emitted
			// tokens never alias mutable static storage or require allocation.
			if x87_intrinsic(&site.name) { return '0' }
			mut args := []string{}
			for value in site.args {
				args << expression(f, value, inline_value, depth + 1, presentation)
			}
			if site.name == 'arm64_atomic_rmw' && !site.pure && args.len == 6 && site.result_bits.len == 1 {
				return 'fd_arm64_atomic_rmw(${args.join(', ')})'
			}
			extra := if args.len > 0 { ', ' + args.join(', ') } else { '' }
			return '__intrinsic("${escape_string(&site.name)}", ${int(site.pure)}, ${site.result_bits.len}, ${site.args.len}${extra})'
		}
		.intrinsic_result {
			site := &f.intrinsics[int(f.insts[inst.a].imm)]
			if x87_intrinsic(&site.name) {
				mut args := []string{}
				for value in site.args {
					arg := expression(f, value, inline_value, depth + 1, presentation)
					args << '(uint64_t)(${arg})'
				}
				extra := if args.len > 0 { ', ' + args.join(', ') } else { '' }
				text = 'fd_x87_value("${escape_string(&site.name)}", ${inst.imm}, ${site.args.len}${extra})'
			} else if site.name == 'arm64_atomic_rmw' && !site.pure && site.args.len == 6 && site.result_bits == [inst.bits] && inst.imm == 0 {
				text = a.clone()
			} else {
				text = '__intrinsic_result(${a}, ${inst.imm}, ${inst.bits})'
			}
		}
		.bswap, .ctz, .clz, .popcount { text = '__${inst.op}(${a}, ${a_bits})' }
		else { text = '__${inst.op}(${a}, ${b}, ${inst.bits})' }
	}
	return truncate_expr(&text, inst.bits)
}

fn truncate_expr(text &string, bits int) string {
	if bits >= 64 { return (*text).clone() }
	if bits in [8, 16, 32] { return '(uint${bits}_t)(${*text})' }
	return '(${*text} & 0x${width_mask(bits):x}ULL)'
}

fn register_type(reg int) string {
	bits := register_bits(reg)
	return if bits > 64 { 'uint${bits}_t' } else { 'uint64_t' }
}

fn c_type(bits int) string {
	return if bits in [8, 16, 32, 64] { 'uint${bits}_t' } else { 'uint64_t' }
}

pub fn identifier(text &string) string {
	mut out := strings.new_builder(text.len + 1)
	for i, ch in (*text).bytes() {
		valid := (ch >= `a` && ch <= `z`) || (ch >= `A` && ch <= `Z`) || ch == `_` || (i > 0 && ch >= `0` && ch <= `9`)
		out.write_u8(if valid { ch } else { `_` })
	}
	if out.len == 0 { out.write_string('unnamed') }
	return out.str()
}

fn parameter_name_reserved(name &string) bool {
	if name.starts_with('entry_') || name.starts_with('local_') { return true }
	if *name in ['auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double',
		'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long', 'register',
		'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef',
		'union', 'unsigned', 'void', 'volatile', 'while', '_Bool', '_Complex', '_Atomic'] {
		return true
	}
	for reg in 0 .. register_count { if *name == register_name(reg) { return true } }
	if name.len > 1 && (*name)[0] == `v` {
		mut all_digits := true
		for ch in (*name)[1..].bytes() { if ch < `0` || ch > `9` { all_digits = false } }
		if all_digits { return true }
	}
	return false
}

fn escape_string(text &string) string {
	return (*text).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
}

fn comment_text(text &string) string {
	return (*text).replace('\n', ' ').replace('\r', ' ').replace('*/', '* /')
}

pub fn dump(f &Function) string {
	return format_ir(f)
}

pub fn format_ir(f &Function) string {
	mut out := strings.new_builder(f.insts.len * 32)
	out.writeln('function ${f.name} @0x${f.address:x} ${f.abi} {')
	for bid, block in f.blocks {
		out.writeln('b${bid} @0x${block.address:x}:')
		for id in block.instructions {
			inst := f.insts[id]
			if inst.op == .nop { continue }
			mut operands := []string{}
			for j in 0 .. inst.op.arity() { operands << 'v${inst.operand(j)}' }
			if inst.op == .constant { operands << '0x${inst.imm:x}' }
			if inst.op in [.get_reg, .set_reg] { operands << register_name(inst.reg) }
			if inst.op in [.call, .unknown] { operands << 'site=${inst.imm}' }
			if inst.op == .intrinsic && inst.imm < u64(f.intrinsics.len) {
				site := &f.intrinsics[int(inst.imm)]
				model := if intrinsic_has_model(&site.name) { 'portable' } else { 'external' }
				operands << 'name=${site.name}'
				operands << 'model=${model}'
				for arg in site.args { operands << 'v${arg}' }
			}
			out.writeln('    v${id}:i${inst.bits} = ${inst.op} ${operands.join(', ')}  // 0x${inst.address:x}')
		}
		term := block.term
		match term.kind {
			.jump { out.writeln('    jump b${term.target}') }
			.branch { out.writeln('    branch v${term.cond}, b${term.target}, b${term.other}') }
			.ret { out.writeln('    return v${term.value}') }
			.tail_call { out.writeln('    tailcall 0x${term.target_address:x} v${term.value}') }
			else { out.writeln('    ${term.kind} v${term.value}') }
		}
	}
	out.writeln('}')
	return out.str()
}

// prelude documents the external operations in the pseudocode. They model the
// target's memory and machine state; output is intentionally not a runnable C ABI.
pub fn prelude() string {
	return $embed_file('prelude.h').to_string() + '\n' + virtual_call_prelude()
}
