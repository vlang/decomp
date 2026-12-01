// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/project.rs::place/classify. These locations are presentation
// assertions; they never change a lifted function or its sound call contract.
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
	hidden_result bool
	unplaced      []string
}

enum ProjectAbiClass {
	void_
	integer
	float_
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
		.record {
			size := project_record_extent(types, typ.record)
			if size == 0 { return ProjectClass{ kind: .void_ } }
			if size > 16 { return ProjectClass{ kind: .record, size: size } }
			mut parts := []bool{len: int((size + 7) / 8), init: true}
			for leaf in types.leaves(typ.record) {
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

// Type IDs in sig refer to sig.types; pass that borrowed library when the
// signature parser added pointer/function nodes to the session's base library.
pub fn place_signature(types &project.TypeLibrary, sig &project.Signature, abi ir.Abi) PlacedSig {
	mut placed := PlacedSig{}
	place_project_signature(types, sig, abi, mut placed)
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
		.record {
			in_regs := if win {
				result.size in [u64(1), 2, 4, 8]
			} else {
				result.size <= 16 && result.parts.len > 0
			}
			if in_regs {
				first_float := !win && result.parts.len > 0 && result.parts[0]
				placed.result = PlacedResult{ reg: if first_float { 70 } else { 0 }, type_id: sig.return_type_id }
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
				.integer, .float_, .record {
					indirect := class.kind == .record && class.size !in [u64(1), 2, 4, 8]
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
