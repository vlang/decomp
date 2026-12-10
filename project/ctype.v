// Native V translation of fast-decomp's project C type model.
module project

// Target data models differ even where both use LP64 (notably long double).
pub enum TargetAbi {
	sysv_amd64
	win64
	aapcs64
	darwin_arm64
	windows_arm64
}

pub fn (abi TargetAbi) is_windows() bool { return abi in [.win64, .windows_arm64] }

fn (abi TargetAbi) is_arm64() bool { return abi in [.aapcs64, .darwin_arm64, .windows_arm64] }

fn legacy_type_abi(windows bool) TargetAbi {
	return if windows { TargetAbi.win64 } else { TargetAbi.sysv_amd64 }
}

pub enum CTypeKind {
	void_type
	boolean
	integer
	floating
	vector
	pointer
	array
	record
	enumeration
	alias
	function
}

pub struct CType implements IClone {
pub mut:
	kind        CTypeKind
	name        string
	bits        int
	signed      bool
	target      int = -1
	count       i64 = -1
	record      int = -1
	params      []int
	param_names []string
	variadic    bool
	is_const    bool
}

pub struct CField implements IClone {
pub mut:
	name            string
	type_id         int
	offset          u64
	size            u64
	explicit_offset ?u64
	comment         string
	origin_line     int
}

pub struct CRecord implements IClone {
pub mut:
	name               string
	is_union           bool
	defined            bool
	from_fields        bool
	layout_frozen      bool
	fields             []CField
	size               u64
	size_known         bool
	alignment          u64 = 1
	packed             bool
	declared_size      ?u64
	declared_alignment u64
}

pub struct CEnumValue implements IClone {
pub:
	name  string
	value i64
}

pub struct CEnum implements IClone {
pub mut:
	name       string
	underlying int
	values     []CEnumValue
	flags      bool
	defined    bool
}

pub struct TypeLibrary implements IClone {
pub mut:
	target_abi TargetAbi
	windows    bool
	types      []CType
	records    []CRecord
	enums      []CEnum
	names      map[string]int
	constants  map[string]i64
	typedefs   []string
	warnings   []string
}

pub struct CParameter implements IClone {
pub:
	name      string
	type_name string
	type_id   int
}

pub struct Signature {
pub:
	name               string
	return_type        string
	return_type_id     int
	params             []CParameter
	variadic           bool
	calling_convention ?TargetAbi
	has_storage        bool
	parameter_storage  []ParameterStorage
	result_register    int = -1
	// Signature parsing can add pointer/function types; these IDs refer to
	// this owned library snapshot, leaving the supplied library unchanged.
	types TypeLibrary
}

pub struct ParsedType {
pub:
	type_id   int
	type_name string
	// Added pointer and array nodes belong to this independent snapshot.
	types TypeLibrary
}

pub struct TypeLeaf {
pub:
	offset  u64
	bits    int
	path    string
	type_id int
	kind    CTypeKind
}

fn new_type_library_for_target(abi TargetAbi) TypeLibrary {
	windows := abi.is_windows()
	mut lib := TypeLibrary{ target_abi: abi, windows: windows }
	lib.add_builtin('void', .void_type, 0, false)
	for name in ['bool', '_Bool'] { lib.add_builtin(name, .boolean, 8, false) }
	for name in ['char', 'signed char', 'int8_t'] { lib.add_builtin(name, .integer, 8, true) }
	for name in ['unsigned char', 'uint8_t', 'BYTE', 'BOOLEAN'] {
		lib.add_builtin(name, .integer, 8, false)
	}
	for name in ['short', 'short int', 'signed short', 'signed short int', 'int16_t'] {
		lib.add_builtin(name, .integer, 16, true)
	}
	for name in ['unsigned short', 'unsigned short int', 'uint16_t', 'WORD', 'WCHAR', 'char16_t'] {
		lib.add_builtin(name, .integer, 16, false)
	}
	for name in ['int', 'signed', 'signed int', 'int32_t', 'INT', 'LONG', 'BOOL'] {
		lib.add_builtin(name, .integer, 32, true)
	}
	for name in ['unsigned', 'unsigned int', 'uint32_t', 'UINT', 'ULONG', 'DWORD', 'char32_t'] {
		lib.add_builtin(name, .integer, 32, false)
	}
	for name in ['long', 'long int', 'signed long', 'signed long int'] {
		lib.add_builtin(name, .integer, if windows { 32 } else { 64 }, true)
	}
	for name in ['unsigned long', 'unsigned long int'] {
		lib.add_builtin(name, .integer, if windows { 32 } else { 64 }, false)
	}
	for name in ['long long', 'long long int', 'signed long long', 'signed long long int', 'int64_t',
		'ssize_t', 'ptrdiff_t', 'intptr_t', 'LONGLONG'] {
		lib.add_builtin(name, .integer, 64, true)
	}
	for name in ['unsigned long long', 'unsigned long long int', 'uint64_t', 'size_t', 'uintptr_t',
		'QWORD', 'DWORD64', 'ULONGLONG', 'SIZE_T'] {
		lib.add_builtin(name, .integer, 64, false)
	}
	for name in ['__int128', 'int128_t'] { lib.add_builtin(name, .integer, 128, true) }
	for name in ['unsigned __int128', 'uint128_t'] { lib.add_builtin(name, .integer, 128, false) }
	lib.add_builtin('wchar_t', .integer, if windows { 16 } else { 32 }, !windows)
	lib.add_builtin('float', .floating, 32, true)
	lib.add_builtin('double', .floating, 64, true)
	if !abi.is_arm64() {
		lib.add_builtin('__m64', .vector, 64, false)
		for bits in [128, 256, 512] {
			for suffix in ['', 'd', 'i'] {
				lib.add_builtin('__m${bits}${suffix}', .vector, bits, false)
			}
		}
	} else {
		for bits in [8, 16, 32, 64] {
			for width in [64, 128] {
				count := width / bits
				for prefix in ['int', 'uint', 'poly'] {
					lib.add_builtin('${prefix}${bits}x${count}_t', .vector, width, false)
				}
				if bits >= 16 { lib.add_builtin('float${bits}x${count}_t', .vector, width, false) }
			}
		}
	}
	extended_bits := match abi {
		.sysv_amd64 { 80 }
		.aapcs64 { 128 }
		.win64, .darwin_arm64, .windows_arm64 { 64 }
	}
	lib.add_builtin('long double', .floating, extended_bits, true)
	return lib
}

fn (mut lib TypeLibrary) add_builtin(name string, kind CTypeKind, bits int, signed bool) {
	id := lib.types.len
	lib.names[name.clone()] = id
	lib.types << CType{ kind: kind, name: name, bits: bits, signed: signed }
}

fn (mut lib TypeLibrary) add_type(typ CType) int {
	id := lib.types.len
	lib.types << typ
	return id
}

pub fn (lib &TypeLibrary) named(name &string) ?int {
	if *name !in lib.names { return none }
	return lib.names[*name]
}

pub fn (lib &TypeLibrary) strip(id int) int {
	mut current := id
	for _ in 0 .. 64 {
		if current < 0 || current >= lib.types.len { return -1 }
		if lib.types[current].kind != .alias { return current }
		current = lib.types[current].target
	}
	return -1
}

pub fn (lib &TypeLibrary) size_align(id int) !(u64, u64) {
	return lib.size_align_depth(id, 0)
}

fn (lib &TypeLibrary) size_align_depth(id int, depth int) !(u64, u64) {
	if depth > 64 || id < 0 || id >= lib.types.len { return error('invalid or cyclic type') }
	typ := &lib.types[id]
	match typ.kind {
		.boolean { return 1, 1 }
		.integer {
			size := u64(typ.bits / 8)
			return size, if size > 16 { u64(16) } else { size }
		}
		.floating {
			size := if typ.bits == 80 { u64(16) } else { u64(typ.bits / 8) }
			return size, size
		}
		.vector {
			size := u64(typ.bits / 8)
			return size, size
		}
		.pointer { return 8, 8 }
		.array {
			if typ.count < 0 { return error('array length is unknown') }
			size, alignment := lib.size_align_depth(typ.target, depth + 1)!
			if size > 0 && u64(typ.count) > 0xffffffff / size {
				return error('array is larger than 4 GiB')
			}
			return size * u64(typ.count), alignment
		}
		.alias { return lib.size_align_depth(typ.target, depth + 1) }
		.enumeration {
			if typ.record < 0 || typ.record >= lib.enums.len { return error('invalid enum type') }
			return lib.size_align_depth(lib.enums[typ.record].underlying, depth + 1)
		}
		.record {
			if typ.record < 0 || typ.record >= lib.records.len || !lib.records[typ.record].size_known {
				return error('record size is unknown')
			}
			return lib.records[typ.record].size, lib.records[typ.record].alignment
		}
		.void_type, .function { return error('void and function types have no object size') }
	}
}

pub fn (lib &TypeLibrary) spell(id int) string { return lib.declaration(id, '') }

pub fn (lib &TypeLibrary) declaration(id int, name string) string {
	return lib.spell_declarator(id, name, 0)
}

fn (lib &TypeLibrary) spell_declarator(id int, name string, depth int) string {
	if depth > 64 || id < 0 || id >= lib.types.len { return '/* invalid type */' }
	typ := &lib.types[id]
	match typ.kind {
		.pointer {
			inner := lib.strip(typ.target)
			mut declarator := '*' + name
			if inner >= 0 && lib.types[inner].kind in [.array, .function] {
				declarator = '(' + declarator + ')'
			}
			text := lib.spell_declarator(typ.target, declarator, depth + 1)
			return if typ.is_const { 'const ' + text } else { text.clone() }
		}
		.array {
			count := if typ.count < 0 { '' } else { typ.count.str() }
			return lib.spell_declarator(typ.target, name + '[' + count + ']', depth + 1)
		}
		.function {
			mut parameters := []string{}
			for i, param in typ.params {
				param_name := if i < typ.param_names.len { typ.param_names[i].clone() } else { '' }
				parameters << lib.spell_declarator(param, param_name, depth + 1)
			}
			if typ.variadic { parameters << '...' }
			if parameters.len == 0 { parameters << 'void' }
			return lib.spell_declarator(typ.target, name + '(' + parameters.join(', ') + ')', depth + 1)
		}
		.record {
			if typ.record < 0 || typ.record >= lib.records.len { return '/* invalid record */' }
			record := &lib.records[typ.record]
			return (if record.is_union { 'union ' } else { 'struct ' }) + ctype_ident(&record.name) + if name.len > 0 {
				' ' + name
			} else {
				''
			}
		}
		.enumeration {
			return 'enum ' + ctype_ident(&lib.enums[typ.record].name) + if name.len > 0 {
				' ' + name
			} else {
				''
			}
		}
		else { return ctype_ident(&typ.name) + if name.len > 0 { ' ' + name } else { '' } }
	}
}

fn ctype_ident(name &string) string {
	// Builtin multi-word type spellings retain spaces; qualified user tags do not.
	return name.replace('::', '__')
}
