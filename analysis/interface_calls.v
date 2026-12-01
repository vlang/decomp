// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Call lists and the prepared-prefix rules from interface/present.rs.
module analysis

import ir

fn reg_argument(f &ir.Function, ctx &InterfaceContext, callee CalleeView, call int, block int, reg int, name &string) Argument {
	value := call_snapshot(f, call, block, reg)
	read_bits := callee_read_bits(f, ctx, callee, reg)
	bits := if read_bits < 64 { read_bits } else { 0 }
	mut likely_bits := 0
	if bits == 0 && ir.is_integer_register(reg) {
		if callee.kind == .summary {
			slot := argument_slot(callee.contract.effective_abi(f.abi), reg)
			if slot >= 0 && callee.contract.params.present & (u16(1) << slot) != 0 {
				if callee.contract.params.unused & (u16(1) << slot) != 0 {
					likely_bits = prepared_low_bits(f, value)
				} else {
					width := [64, 32, 16, 8][int(callee.contract.params.int_widths >> (2 * slot)) & 3]
					if width <= 16 { likely_bits = width }
				}
			}
		} else if callee.kind == .unknown {
			likely_bits = prepared_low_bits(f, value)
		}
	}
	return Argument{ loc: Location{ reg: reg }, value: value, name: name.clone(), bits: bits, likely_bits: likely_bits }
}

fn own_passed(f &ir.Function, ctx &InterfaceContext, value int, reg int) bool {
	id := resolved(f, value)
	slot := argument_slot(f.abi, reg)
	return id >= 0 && slot >= 0 && f.insts[id].op == .entry_reg && f.insts[id].reg == reg && ctx.extra_params & (u16(1) << slot) != 0
}

fn prepared_argument(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, call int, block int, reg int, untouched RegisterSet) bool {
	value := call_snapshot(f, call, block, reg)
	return value >= 0 && (own_passed(f, ctx, value, reg) || !unprepared(f, cfg, value, reg, untouched))
}

fn repeated_later(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, call int, block int, reg int, untouched RegisterSet) bool {
	value := resolved(f, call_snapshot(f, call, block, reg))
	if value < 0 { return false }
	if _ := constant(f, value) { return false }
	for other in ir.candidate_argument_registers(f.abi) {
		if other != reg && resolved(f, call_snapshot(f, call, block, other)) == value && holds_call_operand(f, call, block, other) && prepared_argument(f, cfg, ctx, call, block, other, untouched) {
			return true
		}
	}
	return false
}

fn prefix_end(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, call int, block int, reg int, untouched RegisterSet, variadic bool) bool {
	prepared := prepared_argument(f, cfg, ctx, call, block, reg, untouched)
	if variadic { return prepared }
	if prepared && !holds_call_operand(f, call, block, reg) { return true }
	if repeated_later(f, cfg, ctx, call, block, reg, untouched) { return true }
	value := resolved(f, call_snapshot(f, call, block, reg))
	if value >= 0 && f.insts[value].op == .entry_reg && f.insts[value].reg == reg && !holds_call_operand(f, call, block, reg) {
		for later in ir.candidate_argument_registers(f.abi) {
			if position_after(f.abi, later, reg) && prepared_argument(f, cfg, ctx, call, block, later, untouched) && holds_call_operand(f, call, block, later) {
				return true
			}
		}
	}
	return false
}

fn push_guessed_argument(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, call int, block int, reg int, untouched RegisterSet, mut out FunctionInterface, mut fact CallArguments, mut forwarded RegisterSet) {
	empty := ''
	mut arg := reg_argument(f, ctx, CalleeView{}, call, block, reg, &empty)
	if is_clobber(f, arg.value, reg) { arg.value = -1 }
	if arg.value >= 0 && !own_passed(f, ctx, arg.value, reg) {
		if !unprepared(f, cfg, arg.value, reg, untouched) || repeated_later(f, cfg, ctx, call, block, reg, untouched) {
			fact.likely_args.insert(reg)
		} else if entry_copy(f, arg.value) == reg {
			forwarded.insert(reg)
		}
	}
	out.args << arg
}

fn prepared_prefix(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, call int, block int, fixed_int int, fixed_vec int, variadic bool, untouched RegisterSet, mut out FunctionInterface, mut fact CallArguments, mut forwarded RegisterSet, mut positioned RegisterSet) {
	ints := ir.argument_registers(f.abi)
	target := if call < 0 {
		f.blocks[block].term.value
	} else {
		f.calls[int(f.insts[call].imm)].indirect
	}
	mut receiver := false
	if table := type_slot_load(f, target) {
		if object := type_constant_offset(f, f.insts[table.vptr].a) {
			receiver = object.base == resolved(f, call_snapshot(f, call, block, ints[0]))
		}
	}
	mut vec_limit := ir.vector_argument_count(f.abi)
	if f.abi == .sysv && variadic {
		if al := constant(f, call_snapshot(f, call, block, 0)) {
			if int(al & 0xff) < vec_limit { vec_limit = int(al & 0xff) }
		}
	}
	mut full := false
	if f.abi == .win64 {
		mut last := -1
		for pos in fixed_int .. ints.len {
			if prefix_end(f, cfg, ctx, call, block, ints[pos], untouched, variadic) || prefix_end(f, cfg, ctx, call, block, ir.vector_register(f.abi, pos), untouched, variadic) {
				last = pos
			}
		}
		if !variadic {
			if cf := call_frame(frame, call, block) {
				if cf.args_len > 0 && cf.sp_known {
					arg := frame.stack_args[cf.args_start]
					if arg.offset == cf.sp + shadow_bytes(f.abi) && argument_only(frame, arg.offset) {
						last = ints.len - 1
						for pos in fixed_int .. ints.len {
							if entry_copy(f, call_snapshot(f, call, block, ints[pos])) == ints[pos] && untouched.contains(ints[pos]) && !prepared_argument(f, cfg, ctx, call, block, ir.vector_register(f.abi, pos), untouched) {
								positioned.insert(ints[pos])
							}
						}
					}
				}
			}
		}
		for pos := fixed_int; pos <= last; pos++ {
			integer := ints[pos]
			vector := ir.vector_register(f.abi, pos)
			int_value := call_snapshot(f, call, block, integer)
			int_set := prepared_argument(f, cfg, ctx, call, block, integer, untouched) && !own_passed(f, ctx, int_value, integer)
			reg := if !int_set && prepared_argument(f, cfg, ctx, call, block, vector, untouched) && !(pos == 0 && receiver) {
				vector
			} else {
				integer
			}
			push_guessed_argument(f, cfg, ctx, call, block, reg, untouched, mut out, mut fact, mut forwarded)
		}
		full = last == ints.len - 1
	} else {
		mut last_int := -1
		mut last_vec := -1
		for pos in fixed_int .. ints.len {
			if prefix_end(f, cfg, ctx, call, block, ints[pos], untouched, variadic) {
				last_int = pos
			}
		}
		for pos in fixed_vec .. vec_limit {
			if prefix_end(f, cfg, ctx, call, block, ir.vector_register(f.abi, pos), untouched, variadic) {
				last_vec = pos
			}
		}
		for pos := fixed_int; pos <= last_int; pos++ {
			push_guessed_argument(f, cfg, ctx, call, block, ints[pos], untouched, mut out, mut fact, mut forwarded)
		}
		for pos := fixed_vec; pos <= last_vec; pos++ {
			push_guessed_argument(f, cfg, ctx, call, block, ir.vector_register(f.abi, pos), untouched, mut out, mut fact, mut forwarded)
		}
		full = last_int == ints.len - 1 || (f.abi.is_arm64() && last_vec == vec_limit - 1)
	}
	if full {
		if cf := call_frame(frame, call, block) {
			if cf.sp_known || cf.relative {
				sp := if cf.relative { i64(0) } else { cf.sp }
				for index in 0 .. cf.args_len {
					arg := frame.stack_args[cf.args_start + index]
					if !f.abi.is_arm64() && arg.offset != sp + shadow_bytes(f.abi) + 8 * index {
						break
					}
					out.args << Argument{
						loc:             Location{ kind: .stack, offset: arg.offset - sp + ir.return_address_size(f.abi) }
						value:           arg.value
						store:           arg.store
						bits:            if f.abi.is_arm64() {
							arg.size * 8
						} else {
							0
						}
						store_removable: !cf.relative && removable_argument_store(frame, arg.offset)
					}
				}
			}
		}
	}
}

fn shape_counts(abi ir.Abi, shape ParamShape) (int, int) {
	ints := ir.argument_registers(abi).len
	mut ni := 0
	mut nv := 0
	for slot in 0 .. 16 {
		if shape.present & (u16(1) << slot) == 0 { continue }
		if slot < ints {
			ni = slot + 1
		} else if abi == .win64 {
			if slot - ints >= ni { ni = slot - ints + 1 }
		} else {
			nv = slot - ints + 1
		}
	}
	return ni, nv
}

fn add_call_arguments(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo, call int, block int, untouched RegisterSet, uses &[]int, mut out FunctionInterface, mut forwarded RegisterSet, mut positioned RegisterSet) {
	tail := call < 0
	address := if tail { f.blocks[block].term.address } else { f.insts[call].address }
	target := if tail {
		f.blocks[block].term.target_address
	} else {
		f.calls[int(f.insts[call].imm)].target
	}
	callee := callee_view(ctx, address, target)
	site := if tail { f.blocks[block].term.site } else { int(f.insts[call].imm) }
	asserted := callee.asserted || callee.contract.asserted || (site >= 0 && site < f.calls.len && f.calls[site].asserted)
	mut fact := CallArguments{ call: call, block: block, address: address, tail: tail, target: callee.target, callee: callee.kind, args_start: out.args.len, evidence: callee.evidence, asserted: asserted }
	empty := ''
	if callee.kind == .summary && !callee.opaque {
		abi := callee.contract.effective_abi(f.abi)
		shape := callee.contract.params
		for slot in shape.ordered(abi) {
			reg := slot_register(abi, slot)
			mut arg := reg_argument(f, ctx, callee, call, block, reg, &empty)
			if !callee.contract.reads.contains(reg) {
				arg.unread = true
				if arg.value < 0 || (!caller_sets(f, cfg, call, block, arg.value, reg, untouched, uses) && !frame_address_value(frame, arg.value) && !set_again(f, cfg, arg.value, call, block, reg)) {
					arg.value = -1
				}
			} else if shape.likely & (u16(1) << slot) == 0 {
				fact.proven_args.insert(reg)
			} else if arg.value >= 0 && !unprepared(f, cfg, arg.value, reg, untouched) {
				fact.likely_args.insert(reg)
			} else if entry_copy(f, arg.value) == reg {
				forwarded.insert(reg)
			}
			out.args << arg
		}
		for slot in 0 .. 16 {
			if shape.extra & (u16(1) << slot) == 0 { continue }
			reg := slot_register(abi, slot)
			value := call_snapshot(f, call, block, reg)
			if value < 0 { continue }
			own := argument_slot(f.abi, entry_copy(f, value))
			if slot < 8 && own >= 0 && own < 7 {
				fact.extra_forwards |= u32(own + 1 + if f.insts[resolved(f, value)].op == .entry_reg && entry_copy(f, value) == reg {
					8
				} else {
					0
				}) << (4 * slot)
			}
			if set_for_call(f, cfg, call, block, value, reg, untouched, uses) {
				fact.extra_passed |= u16(1) << slot
			} else if _ := constant(f, value) {
				fact.extra_constant |= u16(1) << slot
			} else if !unprepared(f, cfg, value, reg, untouched) {
				if set_again(f, cfg, value, call, block, reg) {
					fact.extra_set_again |= u16(1) << slot
				} else {
					fact.extra_prepared |= u16(1) << slot
				}
			}
		}
		fact.open = shape.extra != 0
		for slot in 0 .. int(shape.stack_slots) {
			mut arg := stack_argument_width(frame, call, block, shape.stack_offset(abi, slot), &empty, abi, shape.stack_width(slot))
			arg.unread = slot < 32 && shape.stack_unread & (u32(1) << slot) != 0
			out.args << arg
		}
		if shape.likely != 0 { fact.evidence = .likely }
		if shape.variadic {
			fact.variadic_from = out.args.len - fact.args_start
			fact.evidence = .likely
			ni, nv := shape_counts(abi, shape)
			if abi == f.abi {
				prepared_prefix(f, cfg, ctx, frame, call, block, ni, nv, true, untouched, mut out, mut fact, mut forwarded, mut positioned)
			} else {
				mut convention := f.clone()
				convention.abi = abi
				prepared_prefix(&convention, cfg, ctx, frame, call, block, ni, nv, true, untouched, mut out, mut fact, mut forwarded, mut positioned)
			}
		}
	} else if callee.kind == .prototype {
		proto := callee_prototype(ctx, callee)
		abi := proto.effective_abi(f.abi)
		mut shape := ParamShape{}
		for p in proto.params {
			if p.loc.kind == .register {
				out.args << reg_argument(f, ctx, callee, call, block, p.loc.reg, &p.name)
				fact.proven_args.insert(p.loc.reg)
				slot := argument_slot(abi, p.loc.reg)
				if slot >= 0 { shape.present |= u16(1) << slot }
			} else {
				out.args << if proto.asserted {
					asserted_stack_argument(frame, call, block, &p, abi)
				} else {
					stack_argument_width(frame, call, block, p.loc.offset, &p.name, abi, p.bits)
				}
			}
		}
		if proto.variadic {
			fact.variadic_from = out.args.len - fact.args_start
			if classes := variadic_classes(f, ctx, call, block, &proto) {
				for loc in place_variadic(abi, &proto, &classes) {
					if loc.kind == .register {
						out.args << reg_argument(f, ctx, callee, call, block, loc.reg, &empty)
						fact.proven_args.insert(loc.reg)
					} else {
						out.args << stack_argument(frame, call, block, loc.offset, &empty, abi)
					}
				}
			} else {
				fact.evidence = .likely
				ni, nv := shape_counts(abi, shape)
				if abi == f.abi {
					prepared_prefix(f, cfg, ctx, frame, call, block, ni, nv, true, untouched, mut out, mut fact, mut forwarded, mut positioned)
				} else {
					mut convention := f.clone()
					convention.abi = abi
					prepared_prefix(&convention, cfg, ctx, frame, call, block, ni, nv, true, untouched, mut out, mut fact, mut forwarded, mut positioned)
				}
			}
		}
	} else if address in ctx.virtual_args {
		fact.callee = .unknown
		fact.evidence = .likely
		shape := ParamShape{ present: ctx.virtual_args[address] }
		for slot in shape.ordered(f.abi) {
			push_guessed_argument(f, cfg, ctx, call, block, slot_register(f.abi, slot), untouched, mut out, mut fact, mut forwarded)
		}
	} else {
		abi := callee.contract.effective_abi(f.abi)
		fact.callee = .unknown
		fact.evidence = .likely
		fact.guessed = true
		if target != 0 && !tail {
			for slot, reg in ir.argument_registers(abi) {
				value := call_snapshot(f, call, block, reg)
				if value >= 0 && caller_sets(f, cfg, call, block, value, reg, untouched, uses) {
					fact.set_slots |= u16(1) << slot
				}
			}
		}
		if abi == f.abi {
			prepared_prefix(f, cfg, ctx, frame, call, block, 0, 0, false, untouched, mut out, mut fact, mut forwarded, mut positioned)
		} else {
			mut convention := f.clone()
			convention.abi = abi
			prepared_prefix(&convention, cfg, ctx, frame, call, block, 0, 0, false, untouched, mut out, mut fact, mut forwarded, mut positioned)
		}
	}
	fact.args_len = out.args.len - fact.args_start
	fact.shown_start = fact.args_start
	fact.shown_len = fact.args_len
	if fact.guessed && !tail && target in ctx.presented && ctx.presented[target].known && !ctx.presented[target].params.variadic {
		summary := ctx.presented[target]
		fact.shown_start = out.args.len
		fact.open = true
		fact.presented = true
		for slot in summary.params.ordered(f.abi) {
			reg := slot_register(f.abi, slot)
			mut arg := reg_argument(f, ctx, CalleeView{}, call, block, reg, &empty)
			if is_clobber(f, arg.value, reg) || (!summary.reads.contains(reg) && !caller_sets(f, cfg, call, block, arg.value, reg, untouched, uses)) {
				arg.value = -1
			}
			out.args << arg
		}
		for slot in 0 .. int(summary.params.stack_slots) {
			out.args << stack_argument_width(frame, call, block, summary.params.stack_offset(f.abi, slot), &empty, f.abi, summary.params.stack_width(slot))
		}
		fact.shown_len = out.args.len - fact.shown_start
	}
	out.calls << fact
}
