// SPDX-License-Identifier: MIT
module project

struct TypeComparison {
	allow_completion bool
mut:
	seen map[u64]bool
}

fn (mut c TypeComparison) types(left_lib &TypeLibrary, right_lib &TypeLibrary, left_id int, right_id int, depth int) bool {
	a := left_lib.strip(left_id)
	b := right_lib.strip(right_id)
	if a < 0 || b < 0 { return false }
	key := (u64(a) << 32) | u64(b)
	if key in c.seen { return true }
	if depth > 128 { return false }
	left := &left_lib.types[a]
	right := &right_lib.types[b]
	if left.kind != right.kind || left.is_const != right.is_const { return false }
	c.seen[key] = true
	match left.kind {
		.record { return c.records(left_lib, right_lib, left.record, right.record, depth + 1) }
		.enumeration {
			x := &left_lib.enums[left.record]
			y := &right_lib.enums[right.record]
			if x.name != y.name || !c.types(left_lib, right_lib, x.underlying, y.underlying, depth + 1) {
				return false
			}
			if c.allow_completion && !x.defined && y.defined { return true }
			return x.flags == y.flags && x.defined == y.defined && x.values == y.values
		}
		.function {
			if left.variadic != right.variadic || left.params.len != right.params.len {
				return false
			}
			for i in 0 .. left.params.len {
				if !c.types(left_lib, right_lib, left.params[i], right.params[i], depth + 1) {
					return false
				}
			}
			return c.types(left_lib, right_lib, left.target, right.target, depth + 1)
		}
		.pointer, .array {
			return left.count == right.count && c.types(left_lib, right_lib, left.target, right.target, depth + 1)
		}
		else { return left.bits == right.bits && left.signed == right.signed }
	}
}

fn (mut c TypeComparison) records(left_lib &TypeLibrary, right_lib &TypeLibrary, a int, b int, depth int) bool {
	left := &left_lib.records[a]
	right := &right_lib.records[b]
	if left.name != right.name || left.is_union != right.is_union { return false }
	if c.allow_completion && !left.defined && !left.from_fields && right.defined { return true }
	if left.size != right.size || left.size_known != right.size_known || left.alignment != right.alignment || left.defined != right.defined || left.from_fields != right.from_fields || left.fields.len != right.fields.len {
		return false
	}
	for i in 0 .. left.fields.len {
		x := &left.fields[i]
		y := &right.fields[i]
		if x.name != y.name || x.offset != y.offset || x.size != y.size || !c.types(left_lib, right_lib, x.type_id, y.type_id, depth + 1) {
			return false
		}
	}
	return true
}

pub fn same_named_type(left &TypeLibrary, right &TypeLibrary, name &string) bool {
	a := left.named(name) or { -1 }
	b := right.named(name) or { -1 }
	if a < 0 || b < 0 { return a == b }
	mut comparison := TypeComparison{}
	return comparison.types(left, right, a, b, 0)
}

fn preserves_types(left &TypeLibrary, right &TypeLibrary) bool {
	mut comparison := TypeComparison{ allow_completion: true }
	for name, id in left.names {
		target := right.named(&name) or { return false }
		if !comparison.types(left, right, id, target, 0) { return false }
	}
	for name, value in left.constants {
		if name !in right.constants || value != right.constants[name] { return false }
	}
	return true
}

pub fn same_annotation_type(text &string, left &TypeLibrary, right &TypeLibrary) bool {
	return same_annotation_types(text, text, left, right)
}

pub fn same_annotation_types(left_text &string, right_text &string, left &TypeLibrary, right &TypeLibrary) bool {
	a := parse_type(left_text, left) or { return false }
	b := parse_type(right_text, right) or { return false }
	mut comparison := TypeComparison{}
	return comparison.types(&a.types, &b.types, a.type_id, b.type_id, 0)
}

pub fn same_annotation_signature(text &string, left &TypeLibrary, right &TypeLibrary) bool {
	a := validate_signature(text, left) or { return false }
	b := validate_signature(text, right) or { return false }
	if a.variadic != b.variadic || a.params.len != b.params.len { return false }
	mut comparison := TypeComparison{}
	if !comparison.types(&a.types, &b.types, a.return_type_id, b.return_type_id, 0) { return false }
	for i in 0 .. a.params.len {
		if !comparison.types(&a.types, &b.types, a.params[i].type_id, b.params[i].type_id, 0) {
			return false
		}
	}
	return true
}
