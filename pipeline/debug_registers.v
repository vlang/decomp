// SPDX-License-Identifier: MIT
module pipeline

import debuginfo
import ir
import libid
import x86

struct DebugRegisterBoundary {
	address u64
	local   int
	delta   int
}

struct DebugRegisterAssignment {
	id       int
	input    int
	input_op ir.Op
}

struct DebugRegisterWrite {
	address u64
	next    u64
	value   int
	reg     int
	lifted  DebugRegisterAssignment
}

// DWARF numbers a whole SIMD register. A scalar local fits in its low lane.
fn dwarf_scalar_register(number int, abi ir.Abi) ?int {
	if abi.is_arm64() {
		if number >= 0 && number <= 31 { return x86.arm_x0 + number }
		if number >= 64 && number < 96 { return ir.vector_register(abi, number - 64) }
	} else {
		if number >= 0 && number < 8 {
			return [x86.root_rax, x86.root_rdx, x86.root_rcx, x86.root_rbx, x86.root_rsi, x86.root_rdi,
				x86.root_rbp, x86.root_rsp][number]
		}
		if number >= 8 && number < 16 { return number }
		if number >= 17 && number < 33 { return ir.vector_register(abi, number - 17) }
		if number >= 67 && number < 83 { return ir.vector_register_lane(abi, number - 51, 0) }
	}
	return none
}

// CodeView names subregisters explicitly. Limit a scalar to the represented
// low bits, and omit high-byte and other subregister names with nonzero offsets.
fn codeview_scalar_register(number int, abi ir.Abi, bits int) ?int {
	if abi.is_arm64() {
		if number >= 10 && number < 41 && bits <= 32 { return x86.arm_x0 + number - 10 }
		if number >= 50 && number <= 81 { return x86.arm_x0 + number - 50 }
		if number >= 100 && number < 132 && bits <= 32 {
			return ir.vector_register(abi, number - 100)
		}
		if number >= 140 && number < 172 { return ir.vector_register(abi, number - 140) }
		if number >= 180 && number < 212 { return ir.vector_register(abi, number - 180) }
		if number >= 230 && number < 262 && bits <= 8 {
			return ir.vector_register(abi, number - 230)
		}
		if number >= 270 && number < 302 && bits <= 16 {
			return ir.vector_register(abi, number - 270)
		}
		return none
	}
	if number >= 1 && number <= 4 && bits <= 8 { return number - 1 }
	if number >= 9 && number <= 16 && bits <= 16 { return number - 9 }
	if number >= 17 && number <= 24 && bits <= 32 { return number - 17 }
	if number >= 154 && number < 162 { return ir.vector_register(abi, number - 154) }
	if number >= 252 && number < 260 { return ir.vector_register(abi, number - 244) }
	if number >= 324 && number <= 327 && bits <= 8 {
		return [x86.root_rsi, x86.root_rdi, x86.root_rbp, x86.root_rsp][number - 324]
	}
	if number >= 328 && number <= 335 {
		return [x86.root_rax, x86.root_rbx, x86.root_rcx, x86.root_rdx, x86.root_rsi, x86.root_rdi,
			x86.root_rbp, x86.root_rsp][number - 328]
	}
	if number >= 336 && number < 344 { return number - 328 }
	if number >= 344 && number < 352 && bits <= 8 { return number - 336 }
	if number >= 352 && number < 360 && bits <= 16 { return number - 344 }
	if number >= 360 && number < 368 && bits <= 32 { return number - 352 }
	if number >= 694 && number < 710 { return ir.vector_register_lane(abi, number - 678, 0) }
	return none
}

fn debug_location_register(number int, abi ir.Abi, bits int, source debuginfo.Source) ?int {
	return match source {
		.pdb { codeview_scalar_register(number, abi, bits) }
		.dwarf { dwarf_scalar_register(number, abi) }
		.none_ { none }
	}
}

fn debug_register_boundaries(info &libid.DebugName, abi ir.Abi, source debuginfo.Source) map[int][]DebugRegisterBoundary {
	mut boundaries := map[int][]DebugRegisterBoundary{}
	for index, local in info.locals {
		for location in local.locations {
			if location.end <= location.start || location.pieces.len != 1 { continue }
			piece := &location.pieces[0]
			if piece.kind != .register || piece.bit_offset != 0 || (piece.bits > 0
				&& (local.scalar.bits <= 0 || piece.bits != u64(local.scalar.bits))) {
				continue
			}
			reg := debug_location_register(piece.register, abi, local.scalar.bits, source) or { continue }
			if reg == ir.stack_register(abi) { continue }
			boundaries[reg] << DebugRegisterBoundary{ address: location.start, local: index, delta: 1 }
			boundaries[reg] << DebugRegisterBoundary{ address: location.end, local: index, delta: -1 }
		}
	}
	return boundaries
}

fn (write &DebugRegisterWrite) defined_value(f &ir.Function, bits int, calls &map[int]ir.PresentedCall) ?int {
	if bits !in [8, 16, 32, 64] { return none }
	mut id := f.resolve_value(write.value)
	// A narrow scalar write can zero/sign extend or update only the low bits
	// of a root. Use the exact-width operand in that case.
	mut inst := &f.insts[id]
	if inst.address != write.address { return none }
	if inst.bits != bits {
		// A dead extension retains the live low operand in the stable arena.
		op := if inst.op == .nop && id == write.lifted.input {
			write.lifted.input_op
		} else {
			inst.op
		}
		part := match op {
			.zext, .sext { inst.a }
			.insert {
				if inst.imm == 0 { inst.b } else { return none }
			}
			else { return none }
		}
		if part < 0 { return none }
		id = f.resolve_value(part)
		inst = &f.insts[id]
	}
	if inst.address != write.address || inst.bits != bits || !inst.op.has_value()
		|| inst.op in [.nop, .entry_reg, .get_reg, .phi, .copy_in, .constant, .undef] {
		return none
	}
	if inst.op == .call {
		call := (*calls)[id] or { return none }
		if !f.calls[int(inst.imm)].effects_known || write.reg != ir.result_register(f.abi)
			|| call.result.kind == .void_ {
			return none
		}
		if call.result_reg != write.reg && write.reg !in call.result_regs { return none }
	}
	return id
}

// The optimizer can remove overwritten register assignments while retaining
// their SSA computations. Its stable arena keeps operands of these assignments
// updated when it forwards values, so presentation can consult the original IDs.
fn debug_register_assignments(f &ir.Function, info &libid.DebugName, source debuginfo.Source) []DebugRegisterAssignment {
	boundaries := debug_register_boundaries(info, f.abi, source)
	if boundaries.len == 0 { return []DebugRegisterAssignment{} }
	mut assignments := []DebugRegisterAssignment{}
	for id, inst in f.insts {
		if inst.op == .set_reg && inst.reg in boundaries {
			assignments << DebugRegisterAssignment{ id: id, input: inst.a, input_op: f.insts[inst.a].op }
		}
	}
	return assignments
}

fn debug_register_bindings(f &ir.Function, info &libid.DebugName, instructions &[]x86.Instruction, assignments &[]DebugRegisterAssignment, source debuginfo.Source, calls &map[int]ir.PresentedCall) map[int]int {
	if assignments.len == 0 { return map[int]int{} }
	boundaries := debug_register_boundaries(info, f.abi, source)
	if boundaries.len == 0 { return map[int]int{} }
	mut next := map[u64]u64{}
	for native in instructions {
		if native.flow in [.next, .call, .indirect_call] && native.length > 0
			&& native.next_address() > native.address {
			next[native.address] = native.next_address()
		}
	}
	mut writes := map[int][]DebugRegisterWrite{}
	for assignment in *assignments {
		inst := &f.insts[assignment.id]
		if inst.op !in [.set_reg, .nop] || inst.reg !in boundaries || inst.a < 0 { continue }
		pc := next[inst.address] or { continue }
		writes[inst.reg] << DebugRegisterWrite{ address: inst.address, next: pc, value: inst.a, reg: inst.reg, lifted: assignment }
	}
	mut bindings := map[int]int{}
	for reg, observations in writes {
		mut changes := boundaries[reg].clone()
		changes.sort(a.address < b.address)
		mut ordered := observations.clone()
		ordered.sort(a.next < b.next)
		mut active := map[int]int{}
		mut cursor := 0
		mut at := 0
		for at < ordered.len {
			write := ordered[at]
			at++
			if at < ordered.len && ordered[at].next == write.next {
				// No single write identifies the contents at this PC.
				for at < ordered.len && ordered[at].next == write.next { at++ }
				continue
			}
			for cursor < changes.len && changes[cursor].address <= write.next {
				change := changes[cursor]
				count := active[change.local] + change.delta
				if count == 0 {
					active.delete(change.local)
				} else {
					active[change.local] = count
				}
				cursor++
			}
			if active.len != 1 { continue }
			for local, _ in active {
				id := write.defined_value(f, info.locals[local].scalar.bits, calls) or { continue }
				previous := bindings[id] or { local }
				bindings[id] = if previous == local { local } else { -1 }
			}
		}
	}
	return bindings
}

fn apply_debug_register_locals(f &ir.Function, info &libid.DebugName, instructions &[]x86.Instruction, assignments &[]DebugRegisterAssignment, source debuginfo.Source, mut shown ir.Presentation) {
	bindings := debug_register_bindings(f, info, instructions, assignments, source, &shown.calls)
	for id, local in bindings {
		if local >= 0 && info.locals[local].name.len > 0 {
			shown.value_names[id] = info.locals[local].name.clone()
		}
	}
}
