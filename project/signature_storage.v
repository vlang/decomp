// SPDX-License-Identifier: MIT
module project

import ir

pub struct ParameterStorage {
pub:
	reg    int = -1
	stack  bool
	offset i64
}

struct SignatureDirectives implements IClone {
	declaration string
	abi         ?TargetAbi
	storage     ?string
}

fn signature_directives(text &string) !SignatureDirectives {
	if !text.contains('\n@') { return SignatureDirectives{ declaration: text.clone() } }
	mut lines := []string{}
	mut abi := ?TargetAbi(none)
	mut storage := ?string(none)
	for line in text.split_into_lines() {
		if line.starts_with('@abi ') {
			if abi != none { return error('duplicate @abi directive') }
			abi = parse_signature_abi(line[5..].trim_space())!
		} else if line.starts_with('@storage ') {
			if storage != none { return error('duplicate @storage directive') }
			storage = line[9..].trim_space()
		} else if abi != none || storage != none {
			if line.trim_space().len > 0 {
				return error('unexpected text after a signature directive')
			}
		} else {
			lines << line.clone()
		}
	}
	return SignatureDirectives{ declaration: lines.join('\n'), abi: abi, storage: storage }
}

fn parse_signature_abi(name string) !TargetAbi {
	return match name {
		'sysv' { .sysv_amd64 }
		'win64' { .win64 }
		'aapcs64' { .aapcs64 }
		'darwin_arm64' { .darwin_arm64 }
		'windows_arm64' { .windows_arm64 }
		else { error('unknown calling convention ${name}') }
	}
}

fn storage_register(name &string, abi TargetAbi) !int {
	arm := abi.is_arm64()
	for reg in 0 .. ir.register_count {
		general := if arm { reg >= 134 && reg < 165 } else { reg >= 0 && reg < 16 && reg != 4 }
		vector := if arm {
			reg >= 170 && reg < 234
		} else {
			(reg >= 70 && reg < 134) || reg >= 236 && ir.is_vector_register(reg)
		}
		if !general && !vector { continue }
		root := ir.register_name(reg)
		if root == *name || (root.ends_with('_lo64') && root.all_before('_lo64') == *name) {
			return reg
		}
	}
	return error('invalid ${abi} storage register ${*name}')
}

fn scalar_storage_size(types &TypeLibrary, id int) !i64 {
	base := types.strip(id)
	if base < 0 || types.types[base].kind !in [.integer, .floating, .pointer, .boolean, .enumeration] {
		return error('explicit storage requires scalar parameter and result types')
	}
	size, _ := types.size_align(id)!
	if size !in [u64(1), 2, 4, 8] { return error('explicit storage supports values up to 64 bits') }
	return i64(size)
}

fn explicit_signature_storage(text &string, abi TargetAbi, types &TypeLibrary, params &[]CParameter, result int, variadic bool) !([]ParameterStorage, int) {
	if variadic { return error('explicit storage requires a fixed parameter list') }
	parts := text.split('->')
	if parts.len != 2 {
		return error('@storage needs a parameter list followed by -> and the result register')
	}
	left := parts[0].trim_space()
	items := if left == '-' { []string{} } else { left.split(',') }
	if items.len != params.len { return error('@storage needs one location per parameter') }
	mut occupied := map[int]bool{}
	mut offsets := []i64{}
	mut sizes := []i64{}
	mut storage := []ParameterStorage{cap: params.len}
	for index, item in items {
		name := item.trim_space()
		size := scalar_storage_size(types, params[index].type_id)!
		if name.starts_with('stack+') {
			raw_offset := name[6..].clone()
			offset := parse_frame_offset(&raw_offset)!
			if offset < (if abi.is_arm64() { i64(0) } else { i64(8) }) {
				return error('invalid incoming stack location ${name} for a ${size}-byte parameter')
			}
			for j, other in offsets {
				if offset < other + sizes[j] && other < offset + size {
					return error('overlapping parameter stack storage at ${name}')
				}
			}
			offsets << offset
			sizes << size
			storage << ParameterStorage{ stack: true, offset: offset }
		} else {
			reg := storage_register(&name, abi)!
			if reg in occupied { return error('duplicate parameter storage register ${name}') }
			occupied[reg] = true
			storage << ParameterStorage{ reg: reg }
		}
	}
	name := parts[1].trim_space()
	if types.types[types.strip(result)].kind == .void_type {
		if name != '-' { return error('a void result needs - for its storage') }
		return storage, -1
	}
	_ = scalar_storage_size(types, result)!
	return storage, storage_register(&name, abi)!
}
