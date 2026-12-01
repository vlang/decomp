// SPDX-License-Identifier: MIT
// A slot signature can describe a thunk only when its body preserves that model.
module pipeline

import analysis
import ir
import x86

// Decoder XMM/YMM aliases overlap the scalar limbs used by analysis contracts.
fn import_alias_roots(roots x86.RegSet) analysis.RegisterSet {
	mut result := analysis.RegisterSet{}
	for root in roots.roots() {
		if root >= x86.root_xmm0 && root < x86.root_ymm0h {
			first := 70 + (root - x86.root_xmm0) * 4
			result.insert(first)
			result.insert(first + 1)
		} else if root >= x86.root_ymm0h && root < x86.root_mxcsr {
			first := 72 + (root - x86.root_ymm0h) * 4
			result.insert(first)
			result.insert(first + 1)
		} else {
			result.insert(root)
		}
	}
	return result
}

// Keep the accepted prefix deliberately small. A known mnemonic alone does not
// guarantee complete lifter semantics, and partial writes cannot define a full
// scratch root for a later branch or address calculation.
fn modeled_import_alias_prefix(ins &x86.Instruction) bool {
	if ins.mnemonic in ['nop', 'endbr64', 'endbr32', 'bti'] {
		return ins.read_regs.is_empty() && ins.write_regs.is_empty() && !ins.reads_memory
	}
	if ins.visible_count < 2 || ins.operands.len < 2 { return false }
	destination := &ins.operands[0]
	if destination.kind != .reg || !destination.write { return false }
	if !ins.is_arm64 {
		name := if ins.mnemonic.starts_with('v') { ins.mnemonic[1..] } else { ins.mnemonic.clone() }
		if name in ['movups', 'movaps', 'movupd', 'movapd', 'movdqu', 'movdqa'] {
			root := destination.reg.root()
			return root >= x86.root_xmm0 && root < x86.root_ymm0h
				&& destination.width in [128, 256]
		}
	}
	if !destination.reg.is_gpr() || destination.width !in [32, 64] { return false }
	return if ins.is_arm64 {
		ins.mnemonic in ['adr', 'adrp', 'mov', 'movz', 'movn', 'ldr', 'ldrsw', 'ldrb', 'ldrh',
			'add', 'sub', 'adds', 'subs']
	} else {
		ins.mnemonic in ['mov', 'lea', 'add', 'sub', 'and', 'or', 'xor']
	}
}

fn import_alias_read_width(ins &x86.Instruction, root int) int {
	mut width := 0
	for operand in ins.operands {
		if operand.kind == .reg && operand.read && operand.reg.root() == root {
			bits := operand.width + operand.reg.low_bit()
			if bits > width { width = bits }
		}
		if operand.kind == .memory
			&& (operand.mem.base.root() == root || operand.mem.index.root() == root) {
			return 64
		}
	}
	return if width > 0 { width } else { ir.register_bits(root) }
}

fn import_alias_tail_target(ins &x86.Instruction, reads analysis.RegisterSet, defined analysis.RegisterSet) bool {
	if ins.flow == .jump && ins.has_target { return reads.empty() }
	if ins.flow != .indirect_jump || ins.visible_count < 1 || ins.operands.len == 0 {
		return false
	}
	target := &ins.operands[0]
	if target.kind !in [.reg, .memory] { return false }
	if target.kind == .memory && target.mem.has_absolute && target.mem.segment !in [
		.fs,
		.gs,
	] {
		return reads.difference(defined).empty()
	}
	// An undeclared indirect target is an additional input even when its register
	// also happens to be listed as a callee parameter.
	return !reads.empty() && reads.difference(defined).empty()
}

fn (s &Session) transparent_import_alias(address u64, proto &analysis.Prototype) bool {
	index := s.program.function_at(address) or { return false }
	f := &s.program.functions[index]
	abi := proto.effective_abi(image_abi(&s.img))
	if !proto.asserted || abi.is_arm64() != (s.img.arch == .aarch64)
		|| f.invalid || f.unknown_flow || f.dangling || f.blocks.len != 1 || f.calls.len != 1 {
		return false
	}
	block := &f.blocks[0]
	if block.address != address || block.end != .tail_call || block.unknown_flow || block.dangling
		|| block.instructions.len == 0 || block.instructions.len != f.instructions.len || !f.calls[0].tail {
		return false
	}
	allowed_writes := proto.writes.union(proto.clobbers)
	mut defined := analysis.RegisterSet{}
	mut cursor := address
	for position, id in block.instructions {
		if id < 0 || id >= f.instructions.len { return false }
		ins := &f.instructions[id]
		if ins.address != cursor || ins.next_address() <= cursor || ins.is_arm64 != abi.is_arm64()
			|| ins.arm_unknown || ins.x87 || ins.locked || ins.rep || ins.repne || ins.writes_memory
			|| ins.operands.any(it.conditional_read || it.conditional_write) {
			return false
		}
		cursor = ins.next_address()
		reads := import_alias_roots(ins.read_regs)
		writes := import_alias_roots(ins.write_regs)
		if writes.contains(ir.stack_register(abi)) || !writes.intersection(proto.reads).empty()
			|| !writes.difference(allowed_writes).empty() {
			return false
		}
		if position == block.instructions.len - 1 {
			return f.calls[0].address == ins.address && cursor == block.end_address
				&& writes.empty() && import_alias_tail_target(ins, reads, defined)
		}
		if ins.flow != .next || !modeled_import_alias_prefix(ins)
			|| !reads.difference(proto.reads.union(defined)).empty() {
			return false
		}
		for param in proto.params {
			if param.loc.kind == .register && reads.contains(param.loc.reg)
				&& import_alias_read_width(ins, param.loc.reg) > param.bits {
				return false
			}
		}
		defined = defined.union(writes)
	}
	return false
}
