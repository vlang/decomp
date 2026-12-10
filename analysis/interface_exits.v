// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/interface/exits.rs.
module analysis

import ir

struct CalleeView {
	kind              CalleeKind
	target            u64
	contract          FunctionContract
	evidence          Evidence
	opaque            bool
	lifted            bool
	prototype_address u64
	site_override     bool
	asserted          bool
}

fn callee_view(ctx &InterfaceContext, address u64, raw_target u64) CalleeView {
	view := callee_target_view(ctx, address, raw_target)
	if noreturn := ctx.site_returns[address] {
		return CalleeView{ ...view, contract: FunctionContract{ ...view.contract, noreturn: noreturn, asserted: true }, evidence: view.evidence.and(.asserted) }
	}
	return view
}

fn callee_target_view(ctx &InterfaceContext, address u64, raw_target u64) CalleeView {
	target := if address in ctx.site_targets { ctx.site_targets[address] } else { raw_target }
	if p := ctx.site_prototypes[address] {
		return prototype_view(target, address, true, &p)
	}
	if target in ctx.prototypes && ctx.prototypes[target].asserted {
		p := ctx.prototypes[target].clone()
		return prototype_view(target, 0, false, &p)
	}
	if target in ctx.contracts && ctx.contracts[target].known {
		return CalleeView{
			kind:     .summary
			target:   target
			contract: ctx.contracts[target]
			opaque:   ctx.opaque[target]
			lifted:   true
			evidence: if ctx.contracts[target].asserted {
				.asserted
			} else {
				.proven
			}
		}
	}
	if target in ctx.prototypes {
		p := ctx.prototypes[target].clone()
		return prototype_view(target, 0, false, &p)
	}
	return CalleeView{ target: target, contract: FunctionContract{ abi: ctx.site_abis[address], has_abi: address in ctx.site_abis } }
}

fn prototype_view(target u64, address u64, site_override bool, p &Prototype) CalleeView {
	return CalleeView{
		kind:              .prototype
		target:            target
		contract:          prototype_contract(p)
		evidence:          if p.asserted {
			.asserted
		} else {
			p.evidence
		}
		lifted:            p.lifted
		prototype_address: address
		site_override:     site_override
		asserted:          p.asserted
	}
}

fn callee_prototype(ctx &InterfaceContext, callee CalleeView) Prototype {
	if callee.site_override { return ctx.site_prototypes[callee.prototype_address].clone() }
	return ctx.prototypes[callee.target].clone()
}

fn unknown_sets(abi ir.Abi, ctx &InterfaceContext) (RegisterSet, RegisterSet) {
	if ctx.has_unknown_sets { return ctx.unknown_writes, ctx.unknown_clobbers }
	if ctx.has_own && ctx.own.asserted { return ctx.own.writes, ctx.own.clobbers }
	mut writes := RegisterSet{}
	for reg in ir.result_registers(abi) {
		writes.insert(reg)
	}
	mut clobbers := RegisterSet{}
	for reg in ir.caller_saved_registers(abi) { if !writes.contains(reg) { clobbers.insert(reg) } }
	return writes, clobbers
}

fn tracked_registers(abi ir.Abi) RegisterSet {
	mut regs := callee_saved(abi)
	for reg in ir.caller_saved_registers(abi) {
		if reg != ir.stack_register(abi) && !ir.is_flag_register(reg) { regs.insert(reg) }
	}
	return regs
}

enum ExitValueKind {
	entry
	clobber
	value
	unknown
}

struct ExitValue {
	kind      ExitValueKind
	forwarded bool
}

struct ContractExit {
	block   int
	tail    bool
	unknown bool
	callee  CalleeView
}

struct ContractExits {
mut:
	exits            []ContractExit
	writes           RegisterSet
	clobbers         RegisterSet
	has_indirect     bool
	value_everywhere RegisterSet
	void_somewhere   RegisterSet
	forwarded        RegisterSet
	restored         RegisterSet
}

fn projection_call(f &ir.Function, value int) int {
	id := resolved(f, value)
	if id < 0 { return -1 }
	i := f.insts[id]
	if i.op == .call { return id }
	if i.op == .get_reg && i.imm > 0 && i.imm - 1 < u64(f.insts.len) && f.insts[int(i.imm) - 1].op == .call {
		return int(i.imm) - 1
	}
	return -1
}

fn projection_register(f &ir.Function, value int) int {
	id := resolved(f, value)
	if id < 0 { return -1 }
	return if f.insts[id].op == .call {
		f.calls[int(f.insts[id].imm)].effective_result_register(f.abi)
	} else {
		f.insts[id].reg
	}
}

fn exit_kind(f &ir.Function, cfg &ir.Cfg, value int, reg int) ExitValue {
	mut pending := [value]
	mut visited := []int{}
	mut entry := false
	mut clobber := false
	for pending.len > 0 {
		id := resolved(f, pending.pop())
		if id < 0 { return ExitValue{ kind: .unknown } }
		if id in visited { continue }
		if visited.len >= 64 { return ExitValue{ kind: .value } }
		visited << id
		i := f.insts[id]
		if i.op == .entry_reg && i.reg == reg {
			entry = true
		} else if i.op == .undef && i.undef_kind == .clobber && i.reg == reg {
			clobber = true
		} else if i.op == .phi {
			for input in f.phis[int(i.imm)].inputs {
				if cfg.rank[input.pred] >= 0 { pending << input.value }
			}
		} else {
			return ExitValue{ kind: .value, forwarded: projection_call(f, id) >= 0 && projection_register(f, id) == reg }
		}
	}
	return ExitValue{
		kind: if clobber {
			.clobber
		} else if entry {
			.entry
		} else {
			.value
		}
	}
}

fn classify_contract_exits(f &ir.Function, cfg &ir.Cfg, ctx &InterfaceContext, frame &FrameInfo) ContractExits {
	dflt_writes, dflt_clobbers := unknown_sets(f.abi, ctx)
	tracked := tracked_registers(f.abi)
	mut out := ContractExits{ value_everywhere: tracked }
	for block in cfg.order {
		t := f.blocks[block].term
		if t.kind == .ret {
			out.exits << ContractExit{ block: block }
		} else if t.kind == .tail_call {
			callee := callee_view(ctx, t.address, t.target_address)
			if !callee.contract.noreturn {
				out.exits << ContractExit{ block: block, tail: true, callee: callee }
			}
		} else if t.kind in [.indirect_jump, .invalid] {
			out.has_indirect = true
			out.exits << ContractExit{ block: block, tail: true, unknown: true }
		}
	}
	if out.exits.len == 0 {
		out.writes = dflt_writes
		out.clobbers = dflt_clobbers
		return out
	}
	written := if ctx.has_written { ctx.written } else { written_registers(f) }
	mut all_entry := tracked
	mut any_value := RegisterSet{}
	mut any_unknown := RegisterSet{}
	mut any_clobber := RegisterSet{}
	for exit in out.exits {
		mut stack_preserved := RegisterSet{}
		mut stack_restored := RegisterSet{}
		for e in frame.exits {
			if e.block == exit.block {
				stack_preserved = e.preserved
				stack_restored = e.restored
				break
			}
		}
		out.restored = out.restored.union(stack_restored)
		mut tail_writes := exit.callee.contract.writes
		mut tail_clobbers := exit.callee.contract.clobbers
		if exit.callee.kind == .unknown {
			if exit.callee.contract.has_abi {
				tail_writes, tail_clobbers = unknown_sets(exit.callee.contract.effective_abi(f.abi), &InterfaceContext{})
			} else {
				tail_writes = dflt_writes
				tail_clobbers = dflt_clobbers
			}
		}
		for reg in tracked.registers() {
			value := snapshot_value(&f.blocks[exit.block].register_out, reg)
			mut state := if value >= 0 {
				exit_kind(f, cfg, value, reg)
			} else {
				ExitValue{ kind: .unknown }
			}
			if stack_restored.contains(reg) || (value < 0 && (stack_preserved.contains(reg) || !written.contains(reg))) {
				state = ExitValue{ kind: .entry }
			}
			if exit.unknown {
				state = ExitValue{ kind: .unknown }
			} else if exit.tail && tail_writes.contains(reg) {
				state = ExitValue{ kind: .value, forwarded: true }
			} else if exit.tail && tail_clobbers.contains(reg) && (!exit.callee.opaque || int(state.kind) < int(ExitValueKind.clobber)) {
				state = ExitValue{ kind: .clobber }
			}
			if state.kind != .entry { all_entry.remove(reg) }
			if state.kind != .value { out.value_everywhere.remove(reg) }
			match state.kind {
				.entry { out.void_somewhere.insert(reg) }
				.clobber {
					out.void_somewhere.insert(reg)
					any_clobber.insert(reg)
				}
				.value { any_value.insert(reg) }
				.unknown { any_unknown.insert(reg) }
			}
			if state.forwarded { out.forwarded.insert(reg) }
		}
	}
	saved := callee_saved(f.abi)
	for reg in tracked.registers() {
		if all_entry.contains(reg) { continue }
		if saved.contains(reg) {
			if any_value.contains(reg) || any_clobber.contains(reg) { out.writes.insert(reg) }
		} else if dflt_writes.contains(reg) || reg in f.observed_returns {
			if any_value.contains(reg) || any_unknown.contains(reg) {
				out.writes.insert(reg)
			} else {
				out.clobbers.insert(reg)
			}
		} else {
			out.clobbers.insert(reg)
		}
	}
	for reg in ir.caller_saved_registers(f.abi) {
		if tracked.contains(reg) { continue }
		if dflt_writes.contains(reg) { out.writes.insert(reg) } else { out.clobbers.insert(reg) }
	}
	out.clobbers = out.clobbers.difference(out.writes)
	return out
}

fn tail_sets(f &ir.Function, ctx &InterfaceContext, block int) (RegisterSet, RegisterSet, bool) {
	t := f.blocks[block].term
	callee := callee_view(ctx, t.address, t.target_address)
	abi := callee.contract.effective_abi(f.abi)
	mut all := callee_saved(f.abi)
	for reg in ir.caller_saved_registers(f.abi) { all.insert(reg) }
	if callee.kind != .unknown {
		mut reads := callee.contract.reads
		if keep := variadic_read_set(f, ctx, -1, block, t.address, t.target_address) {
			for reg in ir.candidate_argument_registers(abi) {
				if !keep.contains(reg) { reads.remove(reg) }
			}
		}
		return reads, all.difference(callee.contract.writes).difference(callee.contract.clobbers), !callee.contract.noreturn
	}
	writes, clobbers := if callee.contract.has_abi {
		unknown_sets(abi, &InterfaceContext{})
	} else {
		unknown_sets(f.abi, ctx)
	}
	mut reads := RegisterSet{}
	for reg in ir.call_input_registers(abi) { reads.insert(reg) }
	return reads, all.difference(writes).difference(clobbers), !callee.contract.noreturn
}
