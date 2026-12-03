module libid

fn pdb_indirect_callable(name &PdbTypeName, attrs u64) DebugFunctionType {
	if attrs & 31 == 12 && (attrs >> 5) & 7 == 0 && name.callable_target {
		return name.callable.clone()
	}
	return DebugFunctionType{}
}

fn pdb_callable(types &PdbTypes, index u32, depth int) DebugFunctionType {
	if depth > 8 { return DebugFunctionType{} }
	record := types.record(index) or { return DebugFunctionType{} }
	if record.kind != 0x1008 { return DebugFunctionType{} }
	mut r := PdbReader{ data: &types.data, pos: record.start, end: record.end }
	result_index := u32(r.integer(4) or { return DebugFunctionType{} })
	convention := r.integer(1) or { return DebugFunctionType{} }
	r.skip(1) or { return DebugFunctionType{} }
	count := r.integer(2) or { return DebugFunctionType{} }
	args := u32(r.integer(4) or { return DebugFunctionType{} })
	result := type_name(types, result_index, depth + 1)
	result_void := result_index == 3
	if (!result_void && result.scalar.kind == .unknown) || result.callable.known {
		return DebugFunctionType{}
	}
	list := types.record(args) or { return DebugFunctionType{} }
	if list.kind != 0x1201 { return DebugFunctionType{} }
	mut ar := PdbReader{ data: &types.data, pos: list.start, end: list.end }
	entries := ar.integer(4) or { return DebugFunctionType{} }
	if entries > 256 || entries > u64(ar.end - ar.pos) / 4 { return DebugFunctionType{} }
	mut params := []DebugType{}
	mut variadic := false
	for i in u64(0) .. entries {
		target := u32(ar.integer(4) or { return DebugFunctionType{} })
		if target == 0 && i + 1 == entries {
			variadic = true
			break
		}
		typ := type_name(types, target, depth + 1)
		if typ.scalar.kind == .unknown || typ.callable.known { return DebugFunctionType{} }
		params << typ.scalar.clone()
	}
	if u64(params.len) != count { return DebugFunctionType{} }
	return DebugFunctionType{ params: params, result_type: result.scalar.clone(), result_void: result_void, known: true, normal_calling_convention: convention == 0, variadic: variadic }
}
