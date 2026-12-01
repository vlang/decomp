// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Public type, structure and flow facts from fd-analysis/src/types/mod.rs.
module analysis

pub enum TypeKind {
	unknown
	int_
	pointer
	float_
}

pub const type_result_index = u16(16)
pub const type_local_base = u16(32)
pub const type_result_slot = 255
pub const type_first_write_only = u8(1)
pub const type_first_returned = u8(2)

pub fn type_tag(owner u64, index u16) u64 {
	return if owner > 0 && owner < (u64(1) << 47) { (owner << 16) | u64(index) } else { u64(0) }
}

pub fn library_tag(record u32) u64 { return u64(record) + 1 }

pub fn class_tag(class_id u32) u64 { return (u64(1) << 63) | u64(class_id) }

pub fn tag_class(tag u64) int { return if tag >> 63 != 0 { int(u32(tag)) } else { -1 } }

pub fn tag_owner(tag u64) u64 { return if tag >> 63 != 0 { u64(0) } else { tag >> 16 } }

pub fn tag_record(tag u64) int { return if tag != 0 && tag >> 16 == 0 { int(tag - 1) } else { -1 } }

pub struct TypeShape {
pub mut:
	kinds         u32
	signed        u16
	likely        u16
	result        TypeKind
	result_signed bool
	result_likely bool
	points        u16
	writes        u16
	tags          [8]u64
	result_tag    u64
}

pub fn (shape TypeShape) kind(slot int) TypeKind {
	if slot < 0 || slot >= 16 { return .unknown }
	code := (shape.kinds >> (2 * slot)) & 3
	return match code {
		1 { TypeKind.int_ }
		2 { TypeKind.pointer }
		3 { TypeKind.float_ }
		else { TypeKind.unknown }
	}
}

pub fn (mut shape TypeShape) set_kind(slot int, kind TypeKind) {
	if slot >= 0 && slot < 16 {
		shape.kinds = (shape.kinds & ~(u32(3) << (2 * slot))) | (u32(kind) << (2 * slot))
	}
}

pub struct ValueType {
pub mut:
	kind     TypeKind
	signed   bool
	evidence Evidence
	pointee  int = -1
}

pub struct TypedValue {
pub:
	value int
	type_ ValueType
}

pub struct TypeField implements IClone {
pub mut:
	offset  u32
	bits    int
	kind    TypeKind
	read    bool
	written bool
	pointee int = -1
	name    string
}

pub struct ArrayAccess {
pub:
	offset i64
	stride u32
	bits   int
}

pub struct StructView {
pub mut:
	tag          u64
	fields_start int
	fields_len   int
	arrays_start int
	arrays_len   int
	size         u32
}

pub struct TypeLink {
pub:
	tag    u64
	callee u64
	slot   int // 255 is the result
}

pub struct TypeMerge {
pub:
	first  u64
	second u64
}

pub enum ObjectKind {
	frame
	member
	global
	struct_
}

pub struct ObjectKey {
pub:
	kind    ObjectKind
	offset  i64
	tag     u64
	address u64
}

pub struct ObjectPass {
pub:
	key    ObjectKey
	callee u64
}

pub struct TypeStats {
pub mut:
	pointer_values      int
	float_values        int
	signed_values       int
	conflicts           int
	views               int
	fields              int
	adopted             int
	library_views       int
	field_rounds        int
	this_typed          int
	class_views         int
	virtual_calls       int
	virtual_calls_class int
	virtual_calls_exact int
	flow_views          int
	untyped_receivers   [11]int
}

pub enum ValueOrigin {
	parameter
	merge
	direct_result
	virtual_result
	indirect_result
	global
	stack
	element
	field_of_typed
	field
	other
}

pub struct FlowLocal {
pub mut:
	value         int
	class_id      int = -1
	this_         bool
	printed       bool
	signature     bool
	extent        u32
	slots         u32
	virtual_calls int
}

pub enum FlowKind {
	parameter
	code_result
	fresh
	copy
	result
	virtual_result
	load
	frame_load
	global_load
	unknown
	built
	argument
	virtual_argument
	virtual_argument_other
	argument_field
	argument_frame
	argument_global
	argument_other
	store
	store_other
	frame_store
	frame_store_other
	global_store
	global_store_other
	global_store_constant
	return_
	return_other
	forward
}

// Scalar fields encode the source enum variants without one allocation per fact.
pub struct FlowFact {
pub:
	value    int
	kind     FlowKind
	object   int = -1
	offset   i64
	slot     int
	argument int
	callee   u64
	address  u64
	constant u64
	class_id int = -1
	writes   bool
	reason   int
}

pub fn (fact FlowFact) without_local() bool {
	return fact.kind in [.forward, .argument_frame, .argument_global, .argument_other,
		.virtual_argument_other, .store_other, .frame_store_other, .global_store_other,
		.global_store_constant, .return_other]
}

pub fn (fact FlowFact) is_source() bool {
	return fact.kind in [.parameter, .result, .virtual_result, .load, .frame_load, .global_load,
		.built, .copy, .code_result, .fresh, .unknown]
}

pub fn (fact FlowFact) is_sink() bool { return !fact.is_source() && !fact.without_local() }

pub struct VirtualCall {
pub mut:
	call     int
	block    int
	address  u64
	receiver int
	object   int
	offset   i64
	slot     u32
	class_id int = -1
	exact    u64
}

pub struct CallKinds {
pub:
	target       u64
	ptr_args     u16
	other_args   u16
	result_known bool
	result_ptr   bool
}

pub struct KindDemand {
pub:
	result_ptr bool
	param_ptr  u16
}

pub struct TypeFacts implements IClone {
pub mut:
	values            []TypedValue
	params            []ValueType
	result            ValueType
	result_sign_known bool
	result_signed     bool
	views             []StructView
	fields            []TypeField
	arrays            []ArrayAccess
	merges            []TypeMerge
	links             []TypeLink
	passes            []ObjectPass
	first_role        u8
	calls             []CallKinds
	virtual_calls     []VirtualCall
	this_reg          int = -1
	result_class      int = -1
	flow_locals       []FlowLocal
	flow              []FlowFact
	stats             TypeStats
}

pub fn (types &TypeFacts) value(id int) ValueType {
	mut lo := 0
	mut hi := types.values.len
	for lo < hi {
		mid := (lo + hi) / 2
		if types.values[mid].value < id { lo = mid + 1 } else { hi = mid }
	}
	return if lo < types.values.len && types.values[lo].value == id {
		types.values[lo].type_
	} else {
		ValueType{}
	}
}

pub struct CType {
pub:
	kind   TypeKind
	signed bool
	record int = -1
}

pub struct PrototypeTypes implements IClone {
pub:
	params     []CType
	result     CType
	has_result bool
}

pub struct TypeRecordField implements IClone {
pub:
	name   string
	offset u32
	bits   int
}

pub struct LibraryRecord implements IClone {
pub:
	name   string
	size   u32
	fields []TypeRecordField
}

pub struct ClassInheritance {
pub:
	derived int
	base    int
	offset  i64
}

pub struct TypeContext implements IClone {
pub:
	prototype_types      map[u64]PrototypeTypes
	site_prototype_types map[u64]PrototypeTypes
	param_types          map[u64]TypeShape
	records              []LibraryRecord
	own                  PrototypeTypes
	has_own              bool
	disabled             bool
	image_addresses      map[u64]bool
	demand               KindDemand
	this_class           int = -1
	return_slot_first    bool
	vtable_classes       map[u64]int
	class_sizes          map[int]u32
	class_bases          []ClassInheritance
	constructors         map[u64]int
	allocators           map[u64]bool
	rtti_classes         map[u64]int
	flow                 map[int]int
}

pub fn field_name(offset u32, bits int) string { return 'f0x${offset:x}_${bits}' }

pub struct Context implements IClone {
pub:
	stack     StackContext
	interface InterfaceContext
	types     TypeContext
}

pub struct Facts implements IClone {
pub mut:
	frame           FrameInfo
	contract        FunctionContract
	interface       FunctionInterface
	types           TypeFacts
	interface_stats InterfaceStats
}
