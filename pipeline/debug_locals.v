// SPDX-License-Identifier: MIT
// Debug locations name only values whose machine storage is independently known.
module pipeline

import analysis
import ir
import libid
import project

fn debug_location_covers(location &libid.DebugLocation, pc u64) bool {
	return pc != 0 && ((location.start == 0 && location.end == 0) || (pc >= location.start && pc < location.end))
}

fn debug_scalar_piece(locations &[]libid.DebugLocation, pc u64, bits int) ?libid.DebugPiece {
	mut found := false
	mut result := libid.DebugPiece{}
	for location in *locations {
		if !debug_location_covers(&location, pc) { continue }
		if !location.supported || location.pieces.len != 1 { return none }
		piece := location.pieces[0].clone()
		if piece.kind == .unknown || piece.bit_offset != 0 || (piece.bits != 0 && piece.bits != bits) {
			return none
		}
		if found && piece != result { return none }
		result = piece
		found = true
	}
	if !found { return none }
	return result
}

fn debug_memory_piece(info &libid.DebugName, locations &[]libid.DebugLocation, pc u64, bits int) ?libid.DebugPiece {
	piece := debug_scalar_piece(locations, pc, bits)?
	if piece.kind != .frame_offset { return piece }
	base := debug_scalar_piece(&info.frame_base, pc, 64)?
	if base.kind !in [.register, .register_offset, .cfa_offset] { return none }
	// Avoid overflow from malformed location expressions.
	if (piece.offset > 0 && base.offset > i64(0x7fffffffffffffff) - piece.offset) || (piece.offset < 0 && base.offset < (-i64(0x7fffffffffffffff) - 1) - piece.offset) {
		return none
	}
	return libid.DebugPiece{
		...base
		kind:   if base.kind == .register {
			.register_offset
		} else {
			base.kind
		}
		offset: base.offset + piece.offset
	}
}

fn debug_snapshot_names(info &libid.DebugName, f &ir.Function, pc u64, registers &[]int, mut names map[int]string, mut types map[int]ir.TypeHint, mut ambiguous map[int]bool) {
	for local in info.locals {
		if local.name.len == 0 || local.scalar.kind == .unknown || local.scalar.bits !in [
			8,
			16,
			32,
			64,
		] {
			continue
		}
		piece := debug_scalar_piece(&local.locations, pc, local.scalar.bits) or { continue }
		if piece.kind != .register { continue }
		reg := ir.storage_register(piece.register, f.abi) or { continue }
		if reg < 0 || reg >= registers.len { continue }
		mut value := (*registers)[reg]
		if value < 0 || value >= f.insts.len { continue }
		inst := f.insts[value]
		if inst.bits > local.scalar.bits && inst.op in [.zext, .sext] && inst.a >= 0 && f.insts[inst.a].bits == local.scalar.bits {
			value = inst.a
		}
		if f.insts[value].bits != local.scalar.bits || f.insts[value].op in [.nop, .undef, .entry_reg,
			.get_reg, .copy_in] || !f.insts[value].op.has_value() {
			continue
		}
		name := 'debug_' + ir.identifier(&local.name)
		if previous := names[value] {
			if previous != name || types[value] != debug_type_hint(&local.scalar) {
				ambiguous[value] = true
			}
		} else {
			names[value] = name
			types[value] = debug_type_hint(&local.scalar)
		}
	}
}

fn (s &Session) debug_memory_matches(index int, f &ir.Function, frame &analysis.FrameInfo, access &analysis.StackAccess, piece &libid.DebugPiece) bool {
	if access.base != 0 { return false }
	if piece.kind == .cfa_offset {
		// On the supported ordinary ABIs, CFA is the caller's pre-call SP.
		// Dynamic/aligned frames do not provide this fixed coordinate proof.
		if frame.dynamic || frame.aligned_bases.len > 0 || !frame.balanced { return false }
		adjustment := i64(ir.return_address_size(f.abi))
		if piece.offset > i64(0x7fffffffffffffff) - adjustment { return false }
		return access.offset == piece.offset + adjustment
	}
	if piece.kind != .register_offset { return false }
	reg := ir.storage_register(piece.register, f.abi) or { return false }
	pc := f.insts[access.inst].address
	for instruction in s.program.functions[index].instructions {
		if instruction.address != pc { continue }
		for operand in instruction.operands {
			if operand.kind == .memory && operand.width == access.size * 8 && operand.mem.base.root() == reg && operand.mem.index.root() < 0 && !operand.mem.writeback && !operand.mem.post_index && operand.mem.displacement == piece.offset {
				return true
			}
		}
	}
	return false
}

fn (s &Session) apply_debug_locals(index int, f &ir.Function, frame &analysis.FrameInfo, mut shown ir.Presentation) {
	info := s.debug.function_at(f.address) or { return }
	if info.locals.len == 0 { return }
	mut names := map[int]string{}
	mut types := map[int]ir.TypeHint{}
	mut ambiguous := map[int]bool{}
	for block in f.blocks {
		debug_snapshot_names(&info, f, block.term.address, &block.register_out, mut names, mut types, mut ambiguous)
		for id in block.instructions {
			inst := f.insts[id]
			if inst.op == .call && int(inst.imm) < f.calls.len {
				debug_snapshot_names(&info, f, inst.address, &f.calls[int(inst.imm)].state, mut names, mut types, mut ambiguous)
			}
		}
	}
	for value, name in names {
		if ambiguous[value] { continue }
		shown.value_names[value] = name.clone()
		shown.value_types[value] = types[value].clone()
	}
	for local in info.locals {
		if local.scalar.forward.len > 0 && local.scalar.forward !in shown.type_forwards {
			shown.type_forwards << local.scalar.forward.clone()
		}
	}
	// Address expressions may be shared across lifetimes. Name one only if all
	// its surviving accesses agree on one debug local at their own PCs.
	mut memory_names := map[int]string{}
	mut offsets := map[int]i64{}
	mut blocked := map[int]bool{}
	for access in frame.accesses {
		if access.inst < 0 || access.inst >= f.insts.len || f.insts[access.inst].op !in [
			.load,
			.store,
		] {
			continue
		}
		value := f.insts[access.inst].a
		if value < 0 || value >= frame.addresses.len || !frame_alias_address(&f.insts[value], frame.addresses[value]) {
			continue
		}
		pc := f.insts[access.inst].address
		mut chosen := ''
		for local in info.locals {
			if local.name.len == 0 || local.scalar.kind == .unknown || local.scalar.bits != access.size * 8 {
				continue
			}
			piece := debug_memory_piece(&info, &local.locations, pc, local.scalar.bits) or { continue }
			if !s.debug_memory_matches(index, f, frame, &access, &piece) { continue }
			name := 'debug_' + ir.identifier(&local.name)
			if chosen.len > 0 && chosen != name { blocked[value] = true }
			chosen = name
		}
		if chosen.len == 0 { blocked[value] = true }
		if previous := memory_names[value] {
			if previous != chosen { blocked[value] = true }
		} else {
			memory_names[value] = chosen.clone()
			offsets[value] = access.offset
		}
	}
	mut used := map[string]bool{}
	for param in shown.params { used[param.name] = true }
	for _, name in shown.value_names { used[name] = true }
	mut values := memory_names.keys()
	values.sort()
	for value in values {
		if blocked[value] { continue }
		subject := project.Subject{ kind: .frame, address: f.address, offset: offsets[value] }
		if s.annotations[subject.key()].name.len > 0 { continue }
		base := memory_names[value].clone()
		mut name := base.clone()
		mut suffix := 2
		for (name in used) {
			name = '${base}_${suffix}'
			suffix++
		}
		used[name] = true
		shown.frame_values[value] = shown.frame_aliases.len
		shown.frame_aliases << ir.PresentedFrameAlias{ name: name, offset: offsets[value], debug: true }
	}
}
