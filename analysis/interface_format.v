// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of interface/format.rs and interface/narrow.rs.
module analysis

import ir

pub fn printf_arguments(format &string) ![]ValueClass {
	mut out := []ValueClass{}
	mut pos := 0
	for pos < format.len {
		if (*format)[pos] != `%` {
			pos++
			continue
		}
		pos++
		if pos < format.len && (*format)[pos] == `%` {
			pos++
			continue
		}
		for pos < format.len && (*format)[pos] in [`-`, `+`, ` `, `#`, `0`, `'`] { pos++ }
		for part in 0 .. 2 {
			if part == 1 {
				if pos >= format.len || (*format)[pos] != `.` { break }
				pos++
			}
			if pos < format.len && (*format)[pos] == `*` {
				out << ValueClass.int_
				pos++
			} else {
				for pos < format.len && (*format)[pos] >= `0` && (*format)[pos] <= `9` { pos++ }
			}
			if pos < format.len && (*format)[pos] == `$` {
				return error('positional printf arguments are not modeled')
			}
		}
		mut long_double := false
		for pos < format.len && (*format)[pos] in [`h`, `l`, `j`, `z`, `t`, `q`, `L`] {
			long_double = long_double || (*format)[pos] == `L`
			pos++
		}
		if pos >= format.len { return error('incomplete printf conversion') }
		conv := (*format)[pos]
		pos++
		if conv in [`d`, `i`, `o`, `u`, `x`, `X`, `c`, `C`] {
			out << ValueClass.int_
		} else if conv in [`e`, `E`, `f`, `F`, `g`, `G`, `a`, `A`] && !long_double {
			out << ValueClass.float_
		} else if conv in [`s`, `S`, `p`, `n`] {
			out << ValueClass.pointer
		} else {
			return error('unsupported printf conversion')
		}
	}
	return out
}

pub fn scanf_arguments(format &string) ![]ValueClass {
	mut out := []ValueClass{}
	mut pos := 0
	for pos < format.len {
		if (*format)[pos] != `%` {
			pos++
			continue
		}
		pos++
		if pos < format.len && (*format)[pos] == `%` {
			pos++
			continue
		}
		assigns := pos >= format.len || (*format)[pos] != `*`
		if !assigns { pos++ }
		for pos < format.len && (*format)[pos] >= `0` && (*format)[pos] <= `9` { pos++ }
		if pos < format.len && (*format)[pos] == `$` {
			return error('positional scanf arguments are not modeled')
		}
		for pos < format.len && (*format)[pos] in [`h`, `l`, `j`, `z`, `t`, `L`, `q`, `m`] { pos++ }
		if pos >= format.len { return error('incomplete scanf conversion') }
		conv := (*format)[pos]
		pos++
		if conv == `[` {
			if pos < format.len && (*format)[pos] == `^` { pos++ }
			if pos < format.len && (*format)[pos] == `]` { pos++ }
			for pos < format.len && (*format)[pos] != `]` { pos++ }
			if pos >= format.len { return error('unclosed scanf scan set') }
			pos++
		} else if conv !in [`d`, `i`, `o`, `u`, `x`, `X`, `c`, `s`, `p`, `n`, `e`, `E`, `f`, `F`,
			`g`, `G`, `a`, `A`] {
			return error('unsupported scanf conversion')
		}
		if assigns { out << ValueClass.pointer }
	}
	return out
}

fn call_snapshot(f &ir.Function, call int, block int, reg int) int {
	if call < 0 { return snapshot_value(&f.blocks[block].register_out, reg) }
	i := f.insts[call]
	if i.op != .call { return -1 }
	site := &f.calls[int(i.imm)]
	for pos, r in site.arg_regs { if r == reg { return site.args[pos] } }
	return snapshot_value(&site.state, reg)
}

fn variadic_classes(f &ir.Function, ctx &InterfaceContext, call int, block int, proto &Prototype) ![]ValueClass {
	if proto.rule == .none_ || proto.rule_parameter < 0 || proto.rule_parameter >= proto.params.len {
		return error('no variadic counting rule')
	}
	p := &proto.params[proto.rule_parameter]
	if p.loc.kind != .register { return error('format is passed on stack') }
	value := constant(f, call_snapshot(f, call, block, p.loc.reg)) or { return error('format or flags are not constant') }
	if proto.rule == .open_flags {
		return if value & proto.flags_mask != 0 { [ValueClass.int_] } else { []ValueClass{} }
	}
	if value !in ctx.strings { return error('format is not a known read-only string') }
	format := ctx.strings[value].clone()
	if proto.rule == .printf { return printf_arguments(&format) }
	return scanf_arguments(&format)
}

pub fn place_variadic(abi ir.Abi, proto &Prototype, classes &[]ValueClass) []Location {
	integers := ir.argument_registers(abi)
	mut ints := 0
	mut vecs := 0
	mut stack := i64(0)
	first := ir.stack_argument_offset(abi)
	for p in proto.params {
		if p.loc.kind == .stack {
			next := (p.loc.offset - first) / 8 + 1
			if next > stack { stack = next }
		} else {
			slot := argument_slot(abi, p.loc.reg)
			if slot < 0 { continue }
			if slot < integers.len {
				if slot >= ints { ints = slot + 1 }
			} else if abi == .win64 {
				if slot - integers.len >= ints { ints = slot - integers.len + 1 }
			} else if slot - integers.len >= vecs {
				vecs = slot - integers.len + 1
			}
		}
	}
	mut out := []Location{}
	for class in *classes {
		mut reg := -1
		if abi == .darwin_arm64 {
			// Apple places unnamed arguments in eight-byte stack slots.
		} else if abi in [.win64, .windows_arm64] || class != .float_ {
			if ints < integers.len { reg = integers[ints] }
			ints++
		} else {
			if vecs < 8 { reg = ir.vector_register(abi, vecs) }
			vecs++
		}
		if reg >= 0 {
			out << Location{ reg: reg }
		} else {
			out << Location{ kind: .stack, offset: first + 8 * stack }
			stack++
		}
	}
	return out
}

fn variadic_read_set(f &ir.Function, ctx &InterfaceContext, call int, block int, address u64, target u64) ?RegisterSet {
	callee := callee_view(ctx, address, target)
	proto := callee_prototype(ctx, callee)
	abi := if callee.kind == .prototype {
		proto.effective_abi(f.abi)
	} else {
		callee.contract.effective_abi(f.abi)
	}
	args := ir.candidate_argument_registers(abi)
	al := constant(f, call_snapshot(f, call, block, 0)) or { u64(255) }
	mut keep := RegisterSet{}
	if callee.kind == .prototype && callee.lifted && proto.variadic {
		for p in proto.params { if p.loc.kind == .register { keep.insert(p.loc.reg) } }
		if classes := variadic_classes(f, ctx, call, block, &proto) {
			for loc in place_variadic(abi, &proto, &classes) {
				if loc.kind == .register { keep.insert(loc.reg) }
			}
		} else {
			for reg in args {
				if abi == .darwin_arm64 || (abi == .windows_arm64 && ir.is_vector_register(reg)) {
					continue
				}
				if abi != .sysv || !ir.is_vector_register(reg) || u64((reg - 70) / 4) < (al & 0xff) {
					keep.insert(reg)
				}
			}
		}
		return keep
	}
	if callee.kind == .summary && callee.contract.params.al_guarded && al & 0xff == 0 {
		for reg in args { if !ir.is_vector_register(reg) { keep.insert(reg) } }
		return keep
	}
	return none
}

fn narrow_variadic_site(mut f ir.Function, site int, abi ir.Abi, keep RegisterSet) int {
	args := ir.candidate_argument_registers(abi)
	mut removed := 0
	mut regs := []int{}
	mut values := []int{}
	for pos, reg in f.calls[site].arg_regs {
		if reg !in args || keep.contains(reg) {
			regs << reg
			values << f.calls[site].args[pos]
		} else {
			removed++
		}
	}
	f.calls[site].arg_regs = regs
	f.calls[site].args = values
	return removed
}

fn narrow_variadic_calls(mut f ir.Function, cfg &ir.Cfg, ctx &InterfaceContext) int {
	mut removed := 0
	for block in cfg.order {
		for id in f.blocks[block].instructions {
			i := f.insts[id]
			if i.op != .call { continue }
			keep := variadic_read_set(&f, ctx, id, block, i.address, f.calls[int(i.imm)].target) or { continue }
			callee := callee_view(ctx, i.address, f.calls[int(i.imm)].target)
			proto := callee_prototype(ctx, callee)
			removed += narrow_variadic_site(mut f, int(i.imm), if callee.kind == .prototype {
				proto.effective_abi(f.abi)
			} else {
				callee.contract.effective_abi(f.abi)
			}, keep)
		}
		t := f.blocks[block].term
		if t.kind == .tail_call && t.site >= 0 && t.site < f.calls.len {
			if keep := variadic_read_set(&f, ctx, -1, block, t.address, t.target_address) {
				callee := callee_view(ctx, t.address, t.target_address)
				proto := callee_prototype(ctx, callee)
				removed += narrow_variadic_site(mut f, t.site, if callee.kind == .prototype {
					proto.effective_abi(f.abi)
				} else {
					callee.contract.effective_abi(f.abi)
				}, keep)
			}
		}
	}
	return removed
}
