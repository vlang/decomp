module libdata

import strconv

struct TypeCursor {
mut:
	pos int
}

struct TypeDecoder {
	abi             Abi
	definitions     map[string]string
	abi_definitions map[string]string
mut:
	decoded map[string]DataType
	active  map[string]bool
}

fn scalar_type(abi Abi, letter u8) !DataType {
	name := match letter {
		`v` { 'void' }
		`c` { 'char' }
		`a` { 'signed char' }
		`h` { 'unsigned char' }
		`s` { 'short' }
		`t` { 'unsigned short' }
		`i` { 'int' }
		`u` { 'unsigned int' }
		`l` { 'long' }
		`m` { 'unsigned long' }
		`q` { 'long long' }
		`r` { 'unsigned long long' }
		`j` { 'int64_t' }
		`k` { 'uint64_t' }
		`z` { 'size_t' }
		`y` { 'ssize_t' }
		`w` { 'wchar_t' }
		`o` { 'bool' }
		`f` { 'float' }
		`d` { 'double' }
		`e` { 'long double' }
		`x` { 'va_list' }
		`p` { 'fnptr_t' }
		else { return error('unknown type code ${letter.ascii_str()}') }
	}
	kind := if letter == `v` {
		TypeKind.void_type
	} else if letter in [`f`, `d`, `e`] {
		TypeKind.floating
	} else if letter in [`x`, `p`] {
		TypeKind.pointer
	} else {
		TypeKind.integer
	}
	bits := match letter {
		`v` { 0 }
		`c`, `a`, `h`, `o` { 8 }
		`s`, `t` { 16 }
		`i`, `u`, `f` { 32 }
		`l`, `m` {
			if abi.is_windows() { 32 } else { 64 }
		}
		`w` {
			if abi.is_windows() { 16 } else { 32 }
		}
		`e` {
			if abi == .sysv_amd64 {
				80
			} else if abi == .aapcs64 {
				128
			} else {
				64
			}
		}
		else { 64 }
	}
	signed := letter in [`c`, `a`, `s`, `i`, `l`, `q`, `j`, `y`] || (letter == `w` && !abi.is_windows())
	size := u64(if bits == 80 { 16 } else { bits / 8 })
	return DataType{ kind: kind, bits: bits, signed: signed, spelling: name.clone(), size: size, alignment: size, pattern: name + ' $', function_pointer: letter == `p` }
}

fn (mut decoder TypeDecoder) decode(code &string) !DataType {
	if code.len > 65536 { return error('type code is too long') }
	if found := decoder.decoded[*code] { return found.clone() }
	mut cursor := TypeCursor{}
	result := decoder.parse(code, mut cursor, 0)!
	if cursor.pos != code.len { return error('trailing text in type code ${*code}') }
	decoder.decoded[code.clone()] = result.clone()
	return result
}

fn type_name(code &string, mut cursor TypeCursor) !string {
	start := cursor.pos
	for cursor.pos < code.len && (*code)[cursor.pos] != `;` { cursor.pos++ }
	if cursor.pos >= code.len { return error('unterminated type name in ${*code}') }
	name := code[start..cursor.pos].clone()
	cursor.pos++
	return name
}

fn qualified_pattern(typ &DataType) string {
	at := typ.pattern.index('$') or { return 'const ' + typ.pattern }
	if at > 0 && typ.pattern[at - 1] == `*` { return typ.pattern.replace('$', 'const $') }
	return 'const ' + typ.pattern
}

fn (mut decoder TypeDecoder) parse(code &string, mut cursor TypeCursor, depth int) !DataType {
	if depth > 48 { return error('type code nests too deeply') }
	if cursor.pos >= code.len { return error('type code ends early') }
	letter := (*code)[cursor.pos]
	cursor.pos++
	match letter {
		`*`, `^` {
			inner := decoder.parse(code, mut cursor, depth + 1)!
			base := if letter == `^` { qualified_pattern(&inner) } else { inner.pattern.clone() }
			pattern := base.replace('$', if inner.kind == .array { '(*$)' } else { '*$' })
			return DataType{ kind: .pointer, bits: 64, spelling: pattern.replace('$', '').trim_space(), size: 8, alignment: 8, const_pointee: letter == `^`, pointee_kind: inner.kind, pointee_bits: inner.bits, pointee_signed: inner.signed, pattern: pattern, children: [inner] }
		}
		`[` {
			start := cursor.pos
			for cursor.pos < code.len && (*code)[cursor.pos] != `]` { cursor.pos++ }
			if cursor.pos >= code.len { return error('unterminated array type') }
			digits := code[start..cursor.pos].clone()
			count := if digits.len == 0 {
				i64(-1)
			} else {
				i64(strconv.parse_uint(digits, 10, 32)!)
			}
			cursor.pos++
			inner := decoder.parse(code, mut cursor, depth + 1)!
			extent := if count < 0 { '' } else { count.str() }
			pattern := inner.pattern.replace('$', '$[' + extent + ']')
			if count > 0 && inner.size > u64(0xffffffffffffffff) / u64(count) {
				return error('array size overflows')
			}
			return DataType{
				kind:      .array
				spelling:  pattern.replace('$', '').trim_space()
				size:      if count < 0 {
					u64(0)
				} else {
					inner.size * u64(count)
				}
				alignment: inner.alignment
				count:     count
				pattern:   pattern
				children:  [inner]
			}
		}
		`@` {
			name := type_name(code, mut cursor)!
			if name.len == 0 { return error('record name is empty') }
			return DataType{ kind: .record, spelling: name.clone(), record_name: name.clone(), pattern: name + ' $' }
		}
		`%` {
			name := type_name(code, mut cursor)!
			if cursor.pos >= code.len { return error('enum has no underlying integer') }
			mut inner := scalar_type(decoder.abi, (*code)[cursor.pos])!
			cursor.pos++
			if inner.kind != .integer { return error('enum underlying type is not an integer') }
			inner.spelling = if name.len == 0 { 'enum' } else { 'enum ' + name }
			inner.enum_name = name.clone()
			inner.pattern = inner.spelling + ' $'
			return inner
		}
		`#`, `$` {
			name := type_name(code, mut cursor)!
			key := letter.ascii_str() + name
			if decoder.active[key] { return error('typedef ${name} refers to itself') }
			definition := if letter == `#` {
				decoder.definitions[name] or { return error('typedef ${name} is not defined in this file') }
			} else {
				decoder.abi_definitions[name] or { return error('unknown ABI typedef ${name}') }
			}
			decoder.active[key.clone()] = true
			mut nested := TypeCursor{}
			mut inner := decoder.parse(&definition, mut nested, depth + 1)!
			decoder.active.delete(key)
			if nested.pos != definition.len { return error('trailing text in typedef ${name}') }
			inner.spelling = name.clone()
			inner.pattern = name + ' $'
			return inner
		}
		`(` {
			result := decoder.parse(code, mut cursor, depth + 1)!
			mut parameters := []string{}
			mut children := [result.clone()]
			mut prototyped := true
			mut variadic := false
			for {
				if cursor.pos >= code.len { return error('unterminated function pointer') }
				byte := (*code)[cursor.pos]
				if byte == `)` {
					cursor.pos++
					break
				}
				if byte in [`.`, `?`] {
					if byte == `.` {
						parameters << '...'
						variadic = true
					} else {
						prototyped = false
					}
					cursor.pos++
					if cursor.pos >= code.len || (*code)[cursor.pos] != `)` {
						return error('function pointer does not close')
					}
					cursor.pos++
					break
				}
				parameter := decoder.parse(code, mut cursor, depth + 1)!
				parameters << parameter.spelling.clone()
				children << parameter
				if parameters.len > 256 { return error('function pointer has too many parameters') }
			}
			if parameters.len == 0 && prototyped { parameters << 'void' }
			declarator := '(*$)(' + parameters.join(', ') + ')'
			pattern := result.pattern.replace('$', declarator)
			return DataType{ kind: .pointer, bits: 64, spelling: pattern.replace('$', '').trim_space(), size: 8, alignment: 8, function_pointer: true, function_prototyped: prototyped, function_variadic: variadic, pattern: pattern, children: children }
		}
		else { return scalar_type(decoder.abi, letter) }
	}
}
