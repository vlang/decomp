// SPDX-License-Identifier: MIT
// Analyst contracts change the analysis model under an explicit assumption.
module analysis

import ir

pub fn (p &Prototype) effective_abi(fallback ir.Abi) ir.Abi {
	return if p.has_abi { p.abi } else { fallback }
}

// Check a complete, scalar storage description before changing any IR. Stack
// offsets are relative to the callee's entry SP, including x86's return address.
pub fn validate_asserted_prototype(p &Prototype, fallback ir.Abi) ! {
	abi := p.effective_abi(fallback)
	if abi.is_arm64() != fallback.is_arm64() {
		return error('asserted calling convention does not match the image architecture')
	}
	if !p.asserted { return error('analysis override must retain analyst assertion provenance') }
	if !p.lifted { return error('analysis override must enable its machine-effect model') }
	if p.params.len > 32 {
		return error('at most 32 scalar parameter storage locations are supported')
	}
	for index, param in p.params {
		if param.bits !in [8, 16, 32, 64] {
			return error('parameter ${index}: storage width must be 8, 16, 32 or 64 bits')
		}
		if param.class == .float_ && param.bits !in [32, 64] {
			return error('parameter ${index}: floating storage requires 32 or 64 bits')
		}
		if param.class == .pointer && param.bits != 64 {
			return error('parameter ${index}: pointers require 64-bit storage')
		}
		if param.loc.kind == .register {
			if !ir.valid_storage_register(param.loc.reg, abi.is_arm64()) {
				return error('parameter ${index}: unsupported storage register')
			}
			if !p.reads.contains(param.loc.reg) {
				return error('parameter ${index}: register is missing from asserted read set')
			}
		} else {
			if param.loc.offset < ir.return_address_size(abi) || param.loc.offset > 1048576 {
				return error('parameter ${index}: stack offset is outside the supported argument area')
			}
			if !p.reads.contains(ir.stack_register(abi)) {
				return error('stack parameter is missing its stack-pointer read')
			}
		}
		for previous in p.params[..index] {
			if previous.loc.kind != param.loc.kind { continue }
			if param.loc.kind == .register && previous.loc.reg == param.loc.reg {
				return error('parameter storage overlaps at ${ir.register_name(param.loc.reg)}')
			}
			if param.loc.kind == .stack && param.loc.offset < previous.loc.offset + previous.bits / 8
				&& previous.loc.offset < param.loc.offset + param.bits / 8 {
				return error('parameter stack storage overlaps')
			}
		}
	}
	if p.result.kind == .unknown {
		return error('asserted result must specify a scalar register or void')
	}
	if p.result.kind == .value {
		if !ir.valid_storage_register(p.result.reg, abi.is_arm64()) || p.result.bits !in [
			8,
			16,
			32,
			64,
		] {
			return error('unsupported asserted result storage')
		}
		if p.result_class == .float_ && p.result.bits !in [32, 64] {
			return error('floating result requires 32 or 64 bits')
		}
		if p.result_class == .pointer && p.result.bits != 64 {
			return error('pointer result requires 64 bits')
		}
		if !p.writes.contains(p.result.reg) {
			return error('result register is missing from asserted write set')
		}
	}
	if !p.writes.intersection(p.clobbers).empty() {
		return error('asserted result writes and clobbers overlap')
	}
	for reg in p.reads.union(p.writes).union(p.clobbers).registers() {
		if reg == ir.stack_register(abi) && !p.writes.contains(reg) && !p.clobbers.contains(reg) {
			continue
		}
		if !ir.valid_effect_register(reg, abi.is_arm64()) {
			return error('unsupported asserted effect register ${ir.register_name(reg)}')
		}
		if ir.register_bits(reg) > 64 && (p.reads.contains(reg) || p.writes.contains(reg)) {
			return error('wide state ${ir.register_name(reg)} is supported only as an opaque clobber')
		}
	}
}

pub fn prototype_contract(p &Prototype) FunctionContract {
	mut out := FunctionContract{ known: true, reads: p.reads, writes: p.writes, clobbers: p.clobbers, noreturn: p.noreturn, result: p.result, asserted: p.asserted, abi: p.abi, has_abi: p.has_abi }
	for param in p.params {
		if param.loc.kind == .register && param.loc.reg >= 0 && param.loc.reg < ir.register_count {
			out.storage_widths[param.loc.reg] = u8(param.bits)
		}
	}
	return out
}

struct AssertedCall {
	instruction int = -1
	block       int
	site        int
	address     u64
}

fn asserted_call_value(mut f ir.Function, call AssertedCall, reg int, bits int) int {
	read := ir.Inst{ op: .get_reg, bits: ir.register_bits(reg), reg: reg, address: call.address }
	mut value := if call.instruction >= 0 {
		f.insert_before(call.instruction, read)
	} else {
		f.append(call.block, read)
	}
	if bits > 0 && bits < ir.register_bits(reg) {
		truncated := ir.Inst{ op: .trunc, bits: bits, a: value, address: call.address }
		value = if call.instruction >= 0 {
			f.insert_before(call.instruction, truncated)
		} else {
			f.append(call.block, truncated)
		}
	}
	return value
}

// Apply after inferred call contracts, before taking the verification baseline
// and before building SSA. Site signatures have precedence over function ones.
// Memory effects remain conservative; exact stack parameters are recovered by
// frame analysis from the same prototype, not invented as register operands.
pub fn apply_asserted_calls(mut f ir.Function, ctx &InterfaceContext) ! {
	if f.form != .registers { return error('analyst call contracts must be applied before SSA') }
	mut calls := []AssertedCall{}
	for block, body in f.blocks {
		for id in body.instructions {
			inst := f.insts[id]
			if inst.op == .call {
				calls << AssertedCall{ instruction: id, block: block, site: int(inst.imm), address: inst.address }
			}
		}
		if body.term.kind == .tail_call && body.term.site >= 0 {
			calls << AssertedCall{ block: block, site: body.term.site, address: body.term.address }
		}
	}
	// Validate every applicable assertion before mutating even the first call.
	for call in calls {
		callee := callee_view(ctx, call.address, f.calls[call.site].target)
		if callee.kind == .prototype && callee.asserted {
			proto := callee_prototype(ctx, callee)
			validate_asserted_prototype(&proto, f.abi)!
		}
	}
	for call in calls {
		if call.instruction >= 0 && call.instruction !in f.blocks[call.block].instructions {
			continue
		}
		if call.instruction < 0 && (f.blocks[call.block].term.kind != .tail_call || f.blocks[call.block].term.site != call.site) {
			continue
		}
		callee := callee_view(ctx, call.address, f.calls[call.site].target)
		if callee.kind != .prototype || !callee.asserted { continue }
		proto := callee_prototype(ctx, callee)
		mut args := []int{}
		roots := proto.reads.registers()
		for reg in roots {
			bits := callee.contract.read_bits(proto.effective_abi(f.abi), reg)
			args << asserted_call_value(mut f, call, reg, bits)
		}
		f.calls[call.site].args = args
		f.calls[call.site].arg_regs = roots
		f.calls[call.site].parameter_regs.clear()
		f.calls[call.site].signature_asserted = true
		f.calls[call.site].stack_params.clear()
		for param in proto.params {
			if param.loc.kind == .stack {
				f.calls[call.site].parameter_regs << -1
				f.calls[call.site].stack_params << ir.StackParameter{ offset: param.loc.offset, bits: param.bits }
			} else {
				f.calls[call.site].parameter_regs << param.loc.reg
			}
		}
		f.calls[call.site].abi = proto.effective_abi(f.abi)
		f.calls[call.site].has_abi = true
		f.calls[call.site].writes = proto.writes.registers()
		f.calls[call.site].clobbers = proto.clobbers.registers()
		f.calls[call.site].effects_known = true
		if !f.calls[call.site].return_asserted || callee.site_override {
			f.calls[call.site].no_return = proto.noreturn
		}
		f.calls[call.site].asserted = true
		previous := f.calls[call.site].provenance.clone()
		f.calls[call.site].provenance = if previous.len > 0 && previous != proto.provenance {
			previous + '\n' + proto.provenance
		} else {
			proto.provenance.clone()
		}
		f.calls[call.site].likely = false
		f.calls[call.site].result_reg = if proto.result.kind == .value {
			proto.result.reg
		} else {
			-1
		}
		if call.address in ctx.site_targets {
			f.calls[call.site].target = ctx.site_targets[call.address]
			f.calls[call.site].indirect = -1
			if call.instruction < 0 {
				f.blocks[call.block].term.target_address = ctx.site_targets[call.address]
				f.blocks[call.block].term.value = -1
			}
		}
		if call.instruction >= 0 {
			f.insts[call.instruction].note = f.add_note('analyst assertion: ${f.calls[call.site].provenance}; call storage and effects')
			// The lifter's explicit default-result assignment must not overwrite
			// a preserved register when a custom result lives elsewhere (or void).
			if proto.result.kind != .value || proto.result.reg != ir.result_register(f.abi) {
				for id in f.blocks[call.block].instructions {
					if f.insts[id].op == .set_reg && f.insts[id].a == call.instruction && f.insts[id].reg == ir.result_register(f.abi) {
						f.insts[id].op = .nop
					}
				}
			}
			if f.calls[call.site].no_return {
				position := f.blocks[call.block].instructions.index(call.instruction)
				for id in f.blocks[call.block].instructions[position + 1..] {
					f.insts[id].op = .nop
				}
				f.blocks[call.block].instructions = f.blocks[call.block].instructions[..position + 1].clone()
				f.set_term(call.block, ir.Term{ kind: .unreachable, address: call.address })
			}
		}
	}
	ir.verify(&f)!
}
