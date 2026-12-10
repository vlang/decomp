// SPDX-License-Identifier: MIT
// AAPCS64 scalar, homogeneous floating aggregate and small record placement.
module pipeline

import analysis
import ir
import project

fn arm64_hfa(types &project.TypeLibrary, id int) (int, int) {
	base := types.strip(id)
	if base < 0 || base >= types.types.len || types.types[base].kind != .record { return 0, 0 }
	record := types.types[base].record
	if record < 0 || record >= types.records.len || !types.records[record].size_known {
		return 0, 0
	}
	leaves := types.leaves(record)
	if leaves.len == 0 { return 0, 0 }
	bits := leaves[0].bits
	if bits !in [32, 64, 128] { return 0, 0 }
	// A homogeneous union contributes its uniquely addressable members, not
	// every alternative declaration at the same address.
	mut offsets := []u64{}
	for leaf in leaves {
		if leaf.kind != .floating || leaf.bits != bits {
			return 0, 0
		}
		if leaf.offset !in offsets { offsets << leaf.offset }
		if offsets.len > 4 { return 0, 0 }
	}
	offsets.sort()
	for index, offset in offsets {
		if offset != u64(index * bits / 8) { return 0, 0 }
	}
	if types.records[record].size != u64(offsets.len * bits / 8) { return 0, 0 }
	return offsets.len, bits
}

fn (mut placed PlacedSig) arm64_unplaced(param &project.CParameter, index int) {
	placed.unplaced << if param.name.len > 0 { param.name.clone() } else { '#${index + 1}' }
}

fn arm64_stack_align(offset i64, alignment u64) i64 {
	align := if alignment > 16 {
		u64(16)
	} else if alignment == 0 {
		u64(1)
	} else {
		alignment
	}
	return i64((u64(offset) + align - 1) & ~(align - 1))
}

fn place_arm64_signature(types &project.TypeLibrary, sig &project.Signature, abi ir.Abi, mut placed PlacedSig) {
	ints := ir.argument_registers(abi)
	mut integer := 0
	mut vector := 0
	mut stack := i64(0)
	mut placement_unknown := false
	result := project_classify(types, sig.return_type_id)
	result_hfa, result_hfa_bits := arm64_hfa(types, sig.return_type_id)
	match result.kind {
		.integer {
			placed.result = PlacedResult{ reg: ir.result_register(abi), type_id: sig.return_type_id }
		}
		.float_ {
			placed.result = PlacedResult{ reg: ir.vector_result_register(abi), type_id: sig.return_type_id }
		}
		.vector { placed.set_vector_result(abi, sig.return_type_id, result.size) }
		.record {
			if result_hfa > 0 {
				if result_hfa_bits <= 64 {
					placed.result = PlacedResult{ reg: ir.vector_result_register(abi), type_id: sig.return_type_id }
					for i in 0 .. result_hfa { placed.result_regs << ir.vector_register(abi, i) }
				}
			} else if result.size <= 16 {
				placed.result = PlacedResult{ reg: ir.result_register(abi), type_id: sig.return_type_id }
				if result.size > 8 {
					placed.result_regs << [ir.result_register(abi), ir.result_register(abi) + 1]
				}
			} else {
				// The hidden result pointer is x8 and does not consume x0.
				placed.hidden_result = true
				placed.result = PlacedResult{ reg: 142, type_id: sig.return_type_id }
			}
		}
		else {}
	}
	for index in 0 .. sig.params.len {
		param := &sig.params[index]
		if placement_unknown {
			placed.arm64_unplaced(param, index)
			continue
		}
		base := types.strip(param.type_id)
		if base >= 0 && base < types.types.len && types.types[base].kind == .void_type { continue }
		class := project_classify(types, param.type_id)
		size, alignment := types.size_align(param.type_id) or {
			placed.arm64_unplaced(param, index)
			placement_unknown = true
			continue
		}
		if class.kind == .void_ { continue }
		if class.kind == .vector {
			if size > 16 || (abi == .windows_arm64 && sig.variadic) {
				placed.arm64_unplaced(param, index)
				placement_unknown = true
			} else if vector < 8 {
				placed.vector_param(param, index, abi, vector, 0, size)
				vector++
			} else {
				stack = arm64_stack_align(stack, alignment)
				placed.vector_param(param, index, abi, -1, stack, size)
				stack += i64(size)
			}
			continue
		}
		wide_float := base >= 0 && base < types.types.len && types.types[base].kind == .floating && types.types[base].bits == 128
		if class.kind == .memory && !wide_float {
			placed.arm64_unplaced(param, index)
			placement_unknown = true
			continue
		}
		hfa_count, hfa_bits := arm64_hfa(types, param.type_id)
		windows_variadic := abi == .windows_arm64 && sig.variadic
		hfa := if windows_variadic { 0 } else { hfa_count }
		// The runtime FP model is 32/64-bit. Reserve quad-precision locations
		// without pretending a 128-bit value fits in one modeled register lane.
		supported := !wide_float && !(hfa > 0 && hfa_bits == 128)
		if !supported { placed.arm64_unplaced(param, index) }
		// Windows variadic routines pass floating arguments in general registers.
		floating := !windows_variadic && (class.kind == .float_ || wide_float || hfa > 0)
		if floating {
			count := if hfa > 0 { hfa } else { 1 }
			if vector + count <= 8 {
				for part in 0 .. count {
					if !supported { continue }
					placed.add_param(param, index, analysis.Location{ reg: ir.vector_register(abi, vector + part) }, if hfa > 0 {
						part
					} else {
						-1
					}, false)
				}
				vector += count
				continue
			}
			vector = 8
		} else {
			indirect := class.kind == .record && size > 16
			count := if indirect { 1 } else { int((size + 7) / 8) }
			if alignment >= 16 && !indirect && abi != .darwin_arm64 { integer = (integer + 1) & ~1 }
			// Windows varargs are allocated to one imaginary stack, with its
			// first 64 bytes in x0-x7. A composite can cross that boundary.
			if windows_variadic && integer < 8 && integer + count > 8 {
				register_parts := 8 - integer
				for part in 0 .. count {
					if !supported { continue }
					loc := if part < register_parts {
						analysis.Location{ reg: ints[integer + part] }
					} else {
						analysis.Location{ kind: .stack, offset: stack + i64(part - register_parts) * 8 }
					}
					placed.add_param(param, index, loc, part, false)
				}
				stack += i64(count - register_parts) * 8
				integer = 8
				continue
			}
			if integer + count <= 8 {
				for part in 0 .. count {
					if !supported { continue }
					placed.add_param(param, index, analysis.Location{ reg: ints[integer + part] }, if class.kind == .record && !indirect {
						part
					} else {
						-1
					}, indirect)
				}
				integer += count
				continue
			}
			integer = 8
			if indirect {
				stack = arm64_stack_align(stack, 8)
				placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack }, -1, true)
				stack += 8
				continue
			}
		}
		// Darwin packs fixed stack arguments at their natural sizes. AAPCS64
		// and Windows round each occupied stack slot to eight bytes.
		stack = arm64_stack_align(stack, if abi == .darwin_arm64 || alignment >= 8 {
			alignment
		} else {
			u64(8)
		})
		parts := if hfa > 0 { hfa } else { int((size + 7) / 8) }
		part_size := if hfa > 0 { i64(size / u64(hfa)) } else { i64(8) }
		for part in 0 .. parts {
			if !supported { continue }
			placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack + i64(part) * part_size }, if class.kind == .record {
				part
			} else {
				-1
			}, false)
		}
		stack += i64(if abi == .darwin_arm64 { size } else { (size + 7) & ~u64(7) })
	}
}
