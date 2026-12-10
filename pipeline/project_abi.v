// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/project.rs::place/classify. Declared result locations keep
// register snapshots available for analysis and presentation.
module pipeline

import analysis
import image
import ir
import project

// project_target_abi keeps C layout tied to the same target used by lifting.
pub fn project_target_abi(abi ir.Abi) project.TargetAbi {
	return match abi {
		.sysv { .sysv_amd64 }
		.win64 { .win64 }
		.aapcs64 { .aapcs64 }
		.darwin_arm64 { .darwin_arm64 }
		.windows_arm64 { .windows_arm64 }
	}
}

pub fn image_project_abi(img &image.Image) project.TargetAbi {
	return project_target_abi(image_abi(img))
}

pub struct PlacedParam implements IClone {
pub:
	loc     analysis.Location
	name    string
	type_id int
	index   int
	part    int = -1
	// Windows aggregate sizes other than 1,2,4,8 occupy a pointer-to-copy slot.
	indirect bool
}

pub struct PlacedResult {
pub:
	reg     int = -1
	type_id int = -1
}

pub struct PlacedSig implements IClone {
pub mut:
	params        []PlacedParam
	result        ?PlacedResult
	result_regs   []int
	hidden_result bool
	unplaced      []string
}

enum ProjectAbiClass {
	void_
	integer
	float_
	vector
	record
	memory
}

struct ProjectClass {
	kind  ProjectAbiClass
	size  u64
	parts []bool
}

fn project_record_extent(types &project.TypeLibrary, id int) u64 {
	if id < 0 || id >= types.records.len { return 0 }
	mut extent := if types.records[id].size_known { types.records[id].size } else { u64(0) }
	for field in types.records[id].fields {
		end := field.offset + field.size
		if end > extent { extent = end }
	}
	return extent
}

fn project_classify(types &project.TypeLibrary, id int) ProjectClass {
	base := types.strip(id)
	if base < 0 || base >= types.types.len { return ProjectClass{ kind: .memory } }
	typ := &types.types[base]
	match typ.kind {
		.void_type { return ProjectClass{ kind: .void_ } }
		.floating {
			return ProjectClass{
				kind: if typ.bits in [32, 64] {
					ProjectAbiClass.float_
				} else {
					ProjectAbiClass.memory
				}
			}
		}
		.vector { return ProjectClass{ kind: .vector, size: u64(typ.bits / 8) } }
		.record {
			size := project_record_extent(types, typ.record)
			if size == 0 { return ProjectClass{ kind: .void_ } }
			leaves := types.leaves(typ.record)
			if leaves.any(it.kind == .vector) { return ProjectClass{ kind: .memory } }
			if size > 16 { return ProjectClass{ kind: .record, size: size } }
			mut parts := []bool{len: int((size + 7) / 8), init: true}
			for leaf in leaves {
				index := int(leaf.offset / 8)
				if leaf.kind != .floating && index < parts.len { parts[index] = false }
			}
			return ProjectClass{ kind: .record, size: size, parts: parts }
		}
		.boolean, .integer, .pointer, .enumeration { return ProjectClass{ kind: .integer } }
		else { return ProjectClass{ kind: .memory } }
	}
}

fn (mut placed PlacedSig) add_param(param &project.CParameter, index int, loc analysis.Location, part int, indirect bool) {
	name := if part > 0 && param.name.len > 0 {
		'${param.name}_${part}'
	} else {
		param.name.clone()
	}
	placed.params << PlacedParam{ loc: loc, name: name, type_id: param.type_id, index: index, part: part, indirect: indirect }
}

fn (mut placed PlacedSig) set_vector_result(abi ir.Abi, type_id int, size u64) {
	if size !in [u64(8), 16, 32, 64] || (abi.is_arm64() || abi == .win64) && size > 16 { return }
	if abi == .win64 && size == 8 {
		placed.result = PlacedResult{ reg: ir.result_register(abi), type_id: type_id }
		return
	}
	placed.result = PlacedResult{ reg: ir.vector_result_register(abi), type_id: type_id }
	for i in 0 .. int(size / 8) { placed.result_regs << ir.vector_register_lane(abi, 0, i) }
}

fn (mut placed PlacedSig) vector_param(param &project.CParameter, index int, abi ir.Abi, register int, stack i64, size u64) {
	for i in 0 .. int(size / 8) {
		loc := if register < 0 {
			analysis.Location{ kind: .stack, offset: stack + i64(i) * 8 }
		} else {
			analysis.Location{ reg: ir.vector_register_lane(abi, register, i) }
		}
		placed.add_param(param, index, loc, i, false)
	}
}

fn signature_abi(abi project.TargetAbi) ir.Abi {
	return match abi {
		.sysv_amd64 { .sysv }
		.win64 { .win64 }
		.aapcs64 { .aapcs64 }
		.darwin_arm64 { .darwin_arm64 }
		.windows_arm64 { .windows_arm64 }
	}
}

// Type IDs in sig refer to sig.types; pass that borrowed library when the
// signature parser added pointer/function nodes to the session's base library.
pub fn place_signature(types &project.TypeLibrary, sig &project.Signature, abi ir.Abi) PlacedSig {
	mut placed := PlacedSig{}
	if sig.has_storage {
		for i, location in sig.parameter_storage {
			loc := if location.stack {
				analysis.Location{ kind: .stack, offset: location.offset }
			} else {
				analysis.Location{ reg: location.reg }
			}
			placed.add_param(&sig.params[i], i, loc, -1, false)
		}
		if sig.result_register >= 0 {
			placed.result = PlacedResult{ reg: sig.result_register, type_id: sig.return_type_id }
			placed.result_regs << sig.result_register
		}
	} else {
		target := if convention := sig.calling_convention { signature_abi(convention) } else { abi }
		place_project_signature(types, sig, target, mut placed)
	}
	return placed
}

fn place_project_signature(types &project.TypeLibrary, sig &project.Signature, abi ir.Abi, mut placed PlacedSig) {
	if abi.is_arm64() {
		place_arm64_signature(types, sig, abi, mut placed)
		return
	}
	win := abi == .win64
	ints := ir.argument_registers(abi)
	vectors := []int{len: if win { 4 } else { 8 }, init: 70 + index * 4}
	mut int_slot := 0
	mut vector_slot := 0
	mut position := 0
	mut stack := if win { i64(40) } else { i64(8) }
	result := project_classify(types, sig.return_type_id)
	match result.kind {
		.void_, .memory {}
		.integer { placed.result = PlacedResult{ reg: 0, type_id: sig.return_type_id } }
		.float_ { placed.result = PlacedResult{ reg: 70, type_id: sig.return_type_id } }
		.vector { placed.set_vector_result(abi, sig.return_type_id, result.size) }
		.record {
			in_regs := if win {
				result.size in [u64(1), 2, 4, 8]
			} else {
				result.size <= 16 && result.parts.len > 0
			}
			if in_regs {
				mut integer_result := 0
				mut vector_result := 0
				if !win {
					for floating in result.parts {
						if floating {
							placed.result_regs << ir.vector_register(abi, vector_result)
							vector_result++
						} else {
							placed.result_regs << integer_result * 2 // rax, rdx
							integer_result++
						}
					}
				}
				placed.result = PlacedResult{ reg: if win { 0 } else { placed.result_regs[0] }, type_id: sig.return_type_id }
			} else {
				placed.hidden_result = true
				int_slot++
				position++
				placed.result = PlacedResult{ reg: 0, type_id: sig.return_type_id }
			}
		}
	}
	for index in 0 .. sig.params.len {
		param := &sig.params[index]
		class := project_classify(types, param.type_id)
		if win {
			match class.kind {
				.void_ {}
				.integer, .float_, .record, .vector {
					indirect := (class.kind == .record && class.size !in [u64(1), 2, 4, 8])
						|| (class.kind == .vector && class.size > 8)
					if position < 4 {
						reg := if class.kind == .float_ {
							vectors[position]
						} else {
							ints[position]
						}
						placed.add_param(param, index, analysis.Location{ kind: .register, reg: reg }, -1, indirect)
					} else {
						placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack }, -1, indirect)
						stack += 8
					}
					position++
				}
				.memory {
					placed.unplaced << if param.name.len > 0 {
						param.name.clone()
					} else {
						'#${index + 1}'
					}
					position++
				}
			}
			continue
		}
		match class.kind {
			.void_ {}
			.integer {
				if int_slot < ints.len {
					placed.add_param(param, index, analysis.Location{ kind: .register, reg: ints[int_slot] }, -1, false)
				} else {
					placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack }, -1, false)
					stack += 8
				}
				int_slot++
			}
			.float_ {
				if vector_slot < vectors.len {
					placed.add_param(param, index, analysis.Location{ kind: .register, reg: vectors[vector_slot] }, -1, false)
				} else {
					placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack }, -1, false)
					stack += 8
				}
				vector_slot++
			}
			.vector {
				if vector_slot < vectors.len {
					placed.vector_param(param, index, abi, vector_slot, 0, class.size)
					vector_slot++
				} else {
					align := i64(class.size)
					stack = ((stack - 8 + align - 1) & ~(align - 1)) + 8
					placed.vector_param(param, index, abi, -1, stack, class.size)
					stack += align
				}
			}
			.record {
				mut need_int := 0
				for float_ in class.parts { if !float_ { need_int++ } }
				need_vector := class.parts.len - need_int
				if class.size <= 16 && class.parts.len > 0 && int_slot + need_int <= ints.len && vector_slot + need_vector <= vectors.len {
					for part, float_ in class.parts {
						reg := if float_ { vectors[vector_slot] } else { ints[int_slot] }
						if float_ { vector_slot++ } else { int_slot++ }
						placed.add_param(param, index, analysis.Location{ kind: .register, reg: reg }, part, false)
					}
				} else {
					// Whole-record rollback: neither register class is consumed
					// when all eightbytes do not fit together.
					_, alignment := types.size_align(param.type_id) or { u64(0), u64(1) }
					if alignment >= 16 {
						// The caller's stack was aligned before the return address was pushed.
						stack = ((stack - 8 + 15) & ~i64(15)) + 8
					}
					slots := (class.size + 7) / 8
					shown := if slots < 8 { int(slots) } else { 8 }
					for part in 0 .. shown {
						placed.add_param(param, index, analysis.Location{ kind: .stack, offset: stack }, part, false)
						stack += 8
					}
					if slots > 8 {
						placed.unplaced << '${param.name} (beyond its first 64 bytes)'
						stack += 8 * (i64(slots) - 8)
					}
				}
			}
			.memory {
				placed.unplaced << if param.name.len > 0 {
					param.name.clone()
				} else {
					'#${index + 1}'
				}
				stack += 16
			}
		}
	}
}
