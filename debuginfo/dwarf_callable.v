module debuginfo

import libid

fn dwarf_callable_indirect(tag u64, pointee &TypeText, width u64) libid.DebugFunctionType {
	if tag == 0x0f && width == 8 && pointee.callable_target { return pointee.callable.clone() }
	if tag in [u64(0x26), 0x35] { return pointee.callable.clone() }
	return libid.DebugFunctionType{}
}

fn dwarf_callable(file &[]u8, sections &map[string]Span, unit &Unit, index int, depth int) libid.DebugFunctionType {
	if depth > 8 { return libid.DebugFunctionType{} }
	// An unprototyped C declaration has unspecified parameters, not zero args.
	prototyped := unit.attr(index, 0x27) or { Attr{} }
	if prototyped.value != 1 { return libid.DebugFunctionType{} }
	convention := unit.attr(index, 0x36) or { Attr{ value: 1 } }
	result_void := unit.attr(index, 0x49) == none
	mut result := libid.DebugType{}
	if !result_void {
		target := unit.referenced(index, 0x49) or { return libid.DebugFunctionType{} }
		typ := type_name(file, sections, unit, target, depth + 1)
		if typ.scalar.kind == .unknown || typ.callable.known { return libid.DebugFunctionType{} }
		result = typ.scalar.clone()
	}
	mut params := []libid.DebugType{}
	mut variadic := false
	for i := index + 1; i < unit.dies.len; i++ {
		die := unit.dies[i]
		if die.depth <= unit.dies[index].depth { break }
		if die.parent != index { continue }
		if die.tag == 0x18 {
			variadic = true
			continue
		}
		if die.tag != 5 { continue }
		if params.len >= 256 { return libid.DebugFunctionType{} }
		target := unit.referenced(i, 0x49) or { return libid.DebugFunctionType{} }
		typ := type_name(file, sections, unit, target, depth + 1)
		if typ.scalar.kind == .unknown || typ.callable.known { return libid.DebugFunctionType{} }
		params << typ.scalar.clone()
	}
	return libid.DebugFunctionType{ params: params, result_type: result, result_void: result_void, known: true, normal_calling_convention: convention.value == 1, variadic: variadic }
}
