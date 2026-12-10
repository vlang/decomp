// SPDX-License-Identifier: MIT
module pipeline

import analysis
import debuginfo
import ir
import libid
import x86

pub struct DescribedDebugLocation implements IClone {
pub:
	start  ?string @[omitempty]
	end    ?string @[omitempty]
	pieces []libid.DebugPiece
}

pub struct DescribedDebugVariable implements IClone {
pub:
	name      string
	typ       string @[json: 'type']
	parameter bool
	locations []DescribedDebugLocation
}

fn describe_debug_locations(locations &[]libid.DebugLocation) []DescribedDebugLocation {
	mut out := []DescribedDebugLocation{cap: locations.len}
	for location in locations {
		out << DescribedDebugLocation{
			start:  if location.end > 0 { ?string('0x${location.start:x}') } else { none }
			end:    if location.end > 0 { ?string('0x${location.end:x}') } else { none }
			pieces: location.pieces.clone()
		}
	}
	return out
}

fn (s &Session) describe_debug_variables(address u64) []DescribedDebugVariable {
	info := s.debug.function_at(address) or { return []DescribedDebugVariable{} }
	mut out := []DescribedDebugVariable{}
	for param in info.params {
		if param.locations.len == 0 { continue }
		out << DescribedDebugVariable{ name: param.name.clone(), typ: param.typ.clone(), parameter: true, locations: describe_debug_locations(&param.locations) }
	}
	for local in info.locals {
		out << DescribedDebugVariable{ name: local.name.clone(), typ: local.typ.clone(), locations: describe_debug_locations(&local.locations) }
	}
	return out
}

struct DebugFrameRange {
	start u64
	end   u64
	local int
}

struct DebugFrameKey {
	reg    int = -1
	offset i64
}

fn (key DebugFrameKey) packed() u64 {
	// Stack displacements use 34 signed bits here, with nine bits for the register.
	return ((u64(key.offset) & 0x3ffffffff) << 9) | u64(key.reg + 1)
}

struct DecodedFrameAccess {
	key   DebugFrameKey
	width int
}

fn debug_frame_ranges(info &libid.DebugName, abi ir.Abi, source debuginfo.Source) map[u64][]DebugFrameRange {
	mut out := map[u64][]DebugFrameRange{}
	for i, local in info.locals {
		if local.scalar.bits <= 0 { continue }
		for location in local.locations {
			if location.end <= location.start || location.pieces.len != 1 { continue }
			piece := location.pieces[0]
			if piece.bits != 0 || piece.offset < -i64(4294967296) || piece.offset > i64(4294967296) {
				continue
			}
			key := match piece.kind {
				.cfa_relative {
					DebugFrameKey{ offset: piece.offset + ir.return_address_size(abi) }
				}
				.register_relative {
					reg := debug_location_register(piece.register, abi, 64, source) or { continue }
					if reg !in [ir.stack_register(abi), ir.frame_register(abi)] { continue }
					DebugFrameKey{ reg: reg, offset: piece.offset }
				}
				else { continue }
			}
			out[key.packed()] << DebugFrameRange{ start: location.start, end: location.end, local: i }
		}
	}
	return out
}

fn explicit_frame_access(ins &x86.Instruction, abi ir.Abi) ?DecodedFrameAccess {
	if ins.is_arm64 && ins.visible_count != 2 { return none } // Exclude paired accesses.
	if ins.rep || ins.repne { return none }
	mut access := ?DecodedFrameAccess(none)
	for operand in ins.operands {
		if operand.kind != .memory { continue }
		if access != none || !operand.visible || operand.width !in [8, 16, 32, 64] || operand.mem.index != .none
			|| operand.mem.segment in [.fs, .gs] || operand.mem.address_only || operand.mem.writeback
			|| operand.mem.address_width != 64 {
			return none
		}
		reg := operand.mem.base.root()
		if reg !in [ir.stack_register(abi), ir.frame_register(abi)] { return none }
		access = DecodedFrameAccess{ key: DebugFrameKey{ reg: reg, offset: operand.mem.displacement }, width: operand.width }
	}
	return access
}

fn (s &Session) apply_debug_locals(f &ir.Function, frame &analysis.FrameInfo, instructions &[]x86.Instruction, assignments &[]DebugRegisterAssignment, mut shown ir.Presentation) {
	if s.debug.source == .none_ { return }
	info := s.debug.function_at(f.address) or { return }
	if info.locals.len == 0 { return }
	apply_debug_register_locals(f, &info, instructions, assignments, s.debug.source, mut shown)
	ranges := debug_frame_ranges(&info, f.abi, s.debug.source)
	if ranges.len == 0 { return }
	mut decoded := map[u64]DecodedFrameAccess{}
	for native in instructions {
		if access := explicit_frame_access(native, f.abi) { decoded[native.address] = access }
	}
	mut aliased := map[int]map[i64]int{}
	mut used := map[string]bool{}
	for param in shown.params { used[ir.identifier(&param.name)] = true }
	for alias in shown.frame_aliases { used[alias.name] = true }
	for access in frame.accesses {
		if access.base != 0 || access.inst < 0 || access.inst >= f.insts.len { continue }
		inst := f.insts[access.inst]
		if inst.op !in [.load, .store] || inst.a < 0 || inst.a >= frame.addresses.len { continue }
		if inst.a in shown.frame_values || !frame_alias_address(&f.insts[inst.a], frame.addresses[inst.a])
			|| frame.addresses[inst.a].offset != access.offset {
			continue
		}
		slot_id := frame.slot_at(access.offset)
		if slot_id < 0 { continue }
		slot := frame.slots[slot_id]
		if slot.offset != access.offset || slot.outgoing || slot.area != .local || slot.kind != .memory {
			continue
		}
		mut candidates := ranges[DebugFrameKey{ offset: access.offset }.packed()].clone()
		if native := decoded[inst.address] {
			if native.width == inst.bits { candidates << ranges[native.key.packed()].clone() }
		}
		mut candidate := -1
		for range in candidates {
			if inst.address < range.start || inst.address >= range.end
				|| info.locals[range.local].scalar.bits != inst.bits || slot.size * 8 != inst.bits {
				continue
			}
			if candidate >= 0 && candidate != range.local {
				candidate = -1
				break
			}
			candidate = range.local
		}
		if candidate < 0 { continue }
		local := &info.locals[candidate]
		mut alias := aliased[candidate][access.offset] or { -1 }
		if alias < 0 {
			base := 'frame_' + ir.identifier(&local.name)
			mut name := base.clone()
			mut suffix := 2
			for (name in used) {
				name = '${base}_${suffix}'
				suffix++
			}
			used[name] = true
			alias = shown.frame_aliases.len
			shown.frame_aliases << ir.PresentedFrameAlias{ name: name, offset: access.offset, source: s.debug.source.str() }
			aliased[candidate][access.offset] = alias
		}
		shown.frame_accesses[access.inst] = alias
		if inst.op == .load && inst.bits == local.scalar.bits && local.scalar.kind != .boolean {
			shown.value_types[access.inst] = debug_type_hint(&local.scalar)
			add_debug_forward(&local.scalar, mut shown)
		}
	}
}
