module project

struct CTypeParser {
	tokens []CToken
mut:
	pos int
	lib TypeLibrary
}

struct CSpec {
	type_id    int
	is_const   bool
	is_typedef bool
}

struct CDeclarator {
	name    string
	derives []CType
}

struct CAttributes {
mut:
	packed    bool
	alignment u64
	flags     bool
}

// Compatibility entry point: false selects SysV AMD64; true selects Win64.
pub fn parse_types(text &string, windows bool) !TypeLibrary {
	return parse_types_for_target(text, legacy_type_abi(windows))
}

pub fn parse_types_for_target(text &string, abi TargetAbi) !TypeLibrary {
	mut parser := CTypeParser{ tokens: ctype_lex(text)!, lib: new_type_library_for_target(abi) }
	for parser.pos < parser.tokens.len {
		if parser.tokens[parser.pos].kind == .directive {
			parser.directive()!
			continue
		}
		if parser.take(';') { continue }
		spec := parser.specifiers(0)!
		if parser.take(';') {
			if spec.is_typedef { return parser.failure('typedef needs a name') }
			continue
		}
		for {
			decl := parser.declarator(false, 0)!
			type_id := parser.apply(spec, &decl)!
			if spec.is_typedef {
				if decl.name in parser.lib.names {
					old := parser.lib.strip(parser.lib.names[decl.name])
					base := parser.lib.strip(type_id)
					if old != base || (old >= 0 && parser.lib.types[old].kind !in [
						.record,
						.enumeration,
					] && decl.name !in parser.lib.typedefs) {
						return parser.failure('type name ${decl.name} is already defined')
					}
				}
				if ctype_reserved(&decl.name) {
					return parser.failure('type name ${decl.name} is reserved by the decompiler')
				}
				id := parser.lib.add_type(CType{ kind: .alias, name: decl.name.clone(), target: type_id })
				parser.lib.names[decl.name.clone()] = id
				parser.lib.typedefs << decl.name.clone()
			} else {
				parser.lib.warnings << 'declaration ${decl.name} is presentation-only; use an annotation to bind it to an address'
			}
			if parser.take('=') {
				return parser.failure('initializers are not supported in type declarations')
			}
			if parser.take(',') { continue }
			parser.expect(';')!
			break
		}
	}
	ctype_layout_all(mut parser.lib)!
	return parser.lib
}

pub fn validate_signature(text &string, types &TypeLibrary) !Signature {
	directives := signature_directives(text)!
	if abi := directives.abi {
		if abi.is_arm64() != types.target_abi.is_arm64() {
			return error('calling convention is for a different architecture')
		}
	}
	mut parser := CTypeParser{ tokens: ctype_lex(&directives.declaration)!, lib: types.clone() }
	spec := parser.specifiers(0)!
	if spec.is_typedef { return parser.failure('a signature cannot be a typedef') }
	decl := parser.declarator(false, 0)!
	id := parser.apply(spec, &decl)!
	mut attrs := CAttributes{}
	parser.attributes(mut attrs)!
	_ = parser.take(';')
	if parser.pos != parser.tokens.len {
		return parser.failure('unexpected text after function signature')
	}
	base := parser.lib.strip(id)
	if base < 0 || parser.lib.types[base].kind != .function {
		return parser.failure('expected a function prototype')
	}
	ret := parser.lib.types[base].target
	return_type := parser.lib.spell(ret)
	variadic := parser.lib.types[base].variadic
	mut params := []CParameter{}
	for i in 0 .. parser.lib.types[base].params.len {
		param_id := parser.lib.types[base].params[i]
		name := if i < parser.lib.types[base].param_names.len {
			parser.lib.types[base].param_names[i].clone()
		} else {
			''
		}
		params << CParameter{ name: name, type_name: parser.lib.spell(param_id), type_id: param_id }
	}
	mut locations := []ParameterStorage{}
	mut result_register := -1
	if storage := directives.storage {
		abi := directives.abi or { types.target_abi }
		locations, result_register = explicit_signature_storage(&storage, abi, &parser.lib, &params, ret, variadic)!
	}
	return Signature{
		name:               decl.name.clone()
		return_type:        return_type
		return_type_id:     ret
		params:             params
		variadic:           variadic
		calling_convention: directives.abi
		has_storage:        directives.storage != none
		parameter_storage:  locations
		result_register:    result_register
		types:              parser.lib
	}
}

// parse_type reads an abstract C type, such as `struct Item *` or `int[8]`.
// A declarator name and trailing declarations are rejected.
pub fn parse_type(text &string, types &TypeLibrary) !ParsedType {
	mut parser := CTypeParser{ tokens: ctype_lex(text)!, lib: types.clone() }
	spec := parser.specifiers(0)!
	if spec.is_typedef { return parser.failure('a type annotation cannot be a typedef') }
	decl := parser.declarator(true, 0)!
	if decl.name.len > 0 {
		return parser.failure('type annotation must not contain a declarator name')
	}
	id := parser.apply(spec, &decl)!
	if parser.pos != parser.tokens.len { return parser.failure('unexpected text after type') }
	ctype_layout_all(mut parser.lib)!
	return ParsedType{ type_id: id, type_name: parser.lib.spell(id), types: parser.lib }
}

fn (p &CTypeParser) word() string {
	return if p.pos < p.tokens.len { p.tokens[p.pos].text.clone() } else { '' }
}

fn (p &CTypeParser) next_word() string {
	return if p.pos + 1 < p.tokens.len { p.tokens[p.pos + 1].text.clone() } else { '' }
}

fn (p &CTypeParser) failure(message string) IError {
	if p.pos < p.tokens.len {
		return error('types:${p.tokens[p.pos].line}:${p.tokens[p.pos].column}: ${message} (at ${p.tokens[p.pos].text})')
	}
	return error('types:end: ${message}')
}

fn (mut p CTypeParser) take(text string) bool {
	if p.word() != text { return false }
	p.pos++
	return true
}

fn (mut p CTypeParser) expect(text string) ! {
	if !p.take(text.clone()) { return p.failure('expected ${text}') }
}

fn (mut p CTypeParser) qualified_name(required bool) !string {
	if p.pos >= p.tokens.len || p.tokens[p.pos].kind != .ident {
		if required { return p.failure('expected an identifier') }
		return ''
	}
	mut name := p.word()
	p.pos++
	for p.take('::') {
		if p.pos >= p.tokens.len || p.tokens[p.pos].kind != .ident {
			return p.failure('expected identifier after ::')
		}
		name += '::' + p.word()
		p.pos++
	}
	return name
}

fn (mut p CTypeParser) directive() ! {
	line := p.word()
	if line.starts_with('#pragma once') || line.starts_with('#ifndef') || line.starts_with('#endif') || (line.starts_with('#define') && line.fields().len == 2) {
		p.pos++
		return
	}
	if line.starts_with('#include') {
		p.lib.warnings << 'types.h is not preprocessed: include ignored; builtin C and Windows type names are available'
		p.pos++
		return
	}
	return p.failure('preprocessor directive is unsupported; write explicit type declarations')
}

fn ctype_ignored(word &string) bool {
	return *word in ['static', 'extern', 'inline', '__inline', '__inline__', 'register', 'auto',
		'_Thread_local', 'thread_local', 'volatile', '__volatile__', 'restrict', '__restrict',
		'__restrict__', '__cdecl', '__stdcall', '__fastcall', '__thiscall', '__vectorcall', '__ptr64',
		'__ptr32', '__unaligned', '__w64', 'virtual', 'constexpr', 'mutable', 'WINAPI', 'CALLBACK',
		'APIENTRY']
}

fn ctype_base_word(word &string) bool {
	return *word in ['void', 'char', 'short', 'int', 'long', 'float', 'double', 'signed', 'unsigned',
		'_Bool', 'bool', '__int128']
}

fn (mut p CTypeParser) specifiers(depth int) !CSpec {
	if depth > 32 { return p.failure('type nesting exceeds 32 levels') }
	mut constant := false
	mut typedef := false
	mut attrs := CAttributes{}
	for {
		word := p.word()
		if word in ['const', '__const', '__const__'] {
			constant = true
			p.pos++
			continue
		}
		if word == 'typedef' {
			typedef = true
			p.pos++
			continue
		}
		if ctype_ignored(&word) {
			p.pos++
			continue
		}
		if word in ['__attribute__', '__attribute', '__declspec', 'alignas', '_Alignas'] {
			p.attributes(mut attrs)!
			continue
		}
		break
	}
	first := p.word()
	mut type_id := -1
	if first in ['struct', 'union', 'class'] {
		p.pos++
		type_id = p.record(first == 'union', mut attrs, depth + 1)!
	} else if first == 'enum' {
		p.pos++
		type_id = p.enumeration(mut attrs, depth + 1)!
	} else if ctype_base_word(&first) {
		mut words := []string{}
		for {
			word := p.word()
			if ctype_base_word(&word) {
				words << word
				p.pos++
				continue
			}
			if word in ['const', '__const', '__const__'] {
				constant = true
				p.pos++
				continue
			}
			if ctype_ignored(&word) {
				p.pos++
				continue
			}
			break
		}
		name := ctype_normalize_base(&words) or { return p.failure(err.msg()) }
		if name !in p.lib.names { return p.failure('unknown builtin type ${name}') }
		type_id = p.lib.names[name]
	} else {
		name := p.qualified_name(true)!
		if name !in p.lib.names { return p.failure('unknown type ${name}') }
		type_id = p.lib.names[name]
	}
	for p.word() in ['const', '__const', '__const__', 'volatile', 'restrict', '__restrict',
		'__restrict__'] {
		if p.word().contains('const') { constant = true }
		p.pos++
	}
	return CSpec{ type_id: type_id, is_const: constant, is_typedef: typedef }
}

fn ctype_normalize_base(words &[]string) !string {
	mut longs := 0
	mut unsigned := false
	mut signed := false
	mut principal := ''
	mut short := false
	mut ints := 0
	for word in words {
		match *word {
			'long' { longs++ }
			'unsigned' {
				if unsigned { return error('duplicate unsigned specifier') }
				unsigned = true
			}
			'signed' {
				if signed { return error('duplicate signed specifier') }
				signed = true
			}
			'short' {
				if short { return error('duplicate short specifier') }
				short = true
			}
			'int' { ints++ }
			else {
				if principal.len > 0 { return error('conflicting base types') }
				principal = word.clone()
			}
		}
	}
	if longs > 2 || ints > 1 || (unsigned && signed) || (short && longs > 0) {
		return error('invalid C type specifiers')
	}
	if principal.len > 0 {
		if principal == 'double' && longs == 1 && !unsigned && !signed && !short && ints == 0 {
			return 'long double'
		}
		if longs > 0 || short || ints > 0 { return error('invalid qualifiers on base type') }
		if principal in ['char', '__int128'] {
			return (if unsigned {
				'unsigned '
			} else if signed && principal == 'char' {
				'signed '
			} else {
				''
			}) + principal
		}
		if unsigned || signed { return error('signedness on noninteger type') }
		return principal
	}
	base := if short {
		'short'
	} else if longs == 1 {
		'long'
	} else if longs == 2 {
		'long long'
	} else {
		'int'
	}
	return (if unsigned { 'unsigned ' } else { '' }) + base
}

fn (mut p CTypeParser) attributes(mut attrs CAttributes) ! {
	for p.word() in ['__attribute__', '__attribute', '__declspec', 'alignas', '_Alignas'] {
		word := p.word()
		p.pos++
		p.expect('(')!
		if word in ['alignas', '_Alignas'] {
			attrs.alignment = p.extent(0)!
			p.expect(')')!
		} else {
			mut level := 1
			for level > 0 {
				if p.word().len == 0 { return p.failure('unterminated attribute') }
				if p.take('(') {
					level++
					continue
				}
				if p.take(')') {
					level--
					continue
				}
				if p.take(',') { continue }
				attribute := p.word().trim('_')
				p.pos++
				match attribute {
					'packed' { attrs.packed = true }
					'flag_enum' { attrs.flags = true }
					'aligned', 'align' {
						p.expect('(')!
						attrs.alignment = p.extent(0)!
						p.expect(')')!
					}
					'noreturn', 'cdecl', 'stdcall', 'fastcall', 'thiscall', 'vectorcall',
					'dllimport', 'dllexport', 'deprecated', 'unused' {
						p.lib.warnings << 'attribute ${attribute} retained only as a presentation hint'
					}
					else { return p.failure('unsupported attribute ${attribute}') }
				}
			}
		}
		if attrs.alignment != 0 && (attrs.alignment & (attrs.alignment - 1) != 0) {
			return p.failure('alignment must be a power of two')
		}
	}
}

fn (mut p CTypeParser) record(is_union bool, mut attrs CAttributes, depth int) !int {
	if depth > 32 { return p.failure('record nesting exceeds 32 levels') }
	p.attributes(mut attrs)!
	name := p.qualified_name(false)!
	if name.len == 0 && p.word() != '{' { return p.failure('record needs a tag or body') }
	if ctype_reserved(&name) { return p.failure('record name ${name} is reserved') }
	mut declared := ?u64(none)
	if p.take('@') {
		p.expect('size')!
		p.expect('(')!
		declared = p.extent(depth + 1)!
		p.expect(')')!
	}
	p.attributes(mut attrs)!
	mut record_id := -1
	mut type_id := -1
	if name.len > 0 && name in p.lib.names {
		type_id = p.lib.strip(p.lib.names[name])
		if type_id < 0 || p.lib.types[type_id].kind != .record {
			return p.failure('${name} is not a record')
		}
		record_id = p.lib.types[type_id].record
		if p.lib.records[record_id].is_union != is_union {
			return p.failure('struct/union kind mismatch for ${name}')
		}
	} else {
		record_id = p.lib.records.len
		p.lib.records << CRecord{ name: name.clone(), is_union: is_union }
		type_id = p.lib.add_type(CType{ kind: .record, record: record_id })
		if name.len > 0 { p.lib.names[name.clone()] = type_id }
	}
	if !p.take('{') {
		if declared != none { return p.failure('@size requires a record body') }
		return type_id
	}
	if p.lib.records[record_id].defined { return p.failure('duplicate record definition ${name}') }
	p.lib.records[record_id].defined = true
	mut fields := []CField{}
	mut seen := map[string]bool{}
	for !p.take('}') {
		if p.pos >= p.tokens.len { return p.failure('unterminated record body') }
		if p.take(';') { continue }
		spec := p.specifiers(depth + 1)!
		if spec.is_typedef { return p.failure('typedef inside a record is unsupported') }
		if p.word() in [';', '@'] {
			base := p.lib.strip(spec.type_id)
			if base < 0 || p.lib.types[base].kind != .record || p.lib.records[p.lib.types[base].record].name.len > 0 {
				return p.failure('only anonymous records can be unnamed members')
			}
			mut explicit := ?u64(none)
			if p.take('@') { explicit = p.extent(depth + 1)! }
			p.expect(';')!
			fields << CField{ type_id: spec.type_id, explicit_offset: explicit }
			continue
		}
		for {
			decl := p.declarator(false, depth + 1)!
			if decl.name in seen { return p.failure('duplicate member ${decl.name}') }
			seen[decl.name.clone()] = true
			member_type := p.apply(spec, &decl)!
			mut explicit := ?u64(none)
			if p.take('@') { explicit = p.extent(depth + 1)! }
			if p.word() == ':' {
				return p.failure('bitfields are not supported; use an integer member and masks')
			}
			fields << CField{ name: decl.name.clone(), type_id: member_type, explicit_offset: explicit }
			if p.take(',') { continue }
			p.expect(';')!
			break
		}
	}
	p.attributes(mut attrs)!
	p.lib.records[record_id].fields = fields
	p.lib.records[record_id].declared_size = declared
	p.lib.records[record_id].packed = attrs.packed
	p.lib.records[record_id].declared_alignment = attrs.alignment
	return type_id
}

fn (mut p CTypeParser) enumeration(mut attrs CAttributes, depth int) !int {
	if depth > 32 { return p.failure('enum nesting exceeds 32 levels') }
	p.attributes(mut attrs)!
	name := p.qualified_name(false)!
	if name.len == 0 && p.word() != '{' { return p.failure('enum needs a tag or body') }
	if p.take('@') {
		p.expect('flags')!
		attrs.flags = true
	}
	mut underlying := p.lib.names['int']
	mut explicit_type := false
	if p.take(':') {
		spec := p.specifiers(depth + 1)!
		underlying = spec.type_id
		explicit_type = true
		base := p.lib.strip(underlying)
		if base < 0 || p.lib.types[base].kind != .integer {
			return p.failure('enum underlying type must be an integer')
		}
	}
	mut enum_id := -1
	mut type_id := -1
	if name.len > 0 && name in p.lib.names {
		type_id = p.lib.strip(p.lib.names[name])
		if type_id < 0 || p.lib.types[type_id].kind != .enumeration {
			return p.failure('${name} is not an enum')
		}
		enum_id = p.lib.types[type_id].record
	} else {
		enum_id = p.lib.enums.len
		p.lib.enums << CEnum{ name: name.clone(), underlying: underlying, flags: attrs.flags }
		type_id = p.lib.add_type(CType{ kind: .enumeration, record: enum_id })
		if name.len > 0 { p.lib.names[name.clone()] = type_id }
	}
	if !p.take('{') { return type_id }
	if p.lib.enums[enum_id].defined { return p.failure('duplicate enum definition') }
	mut next := i64(0)
	mut next_valid := true
	mut values := []CEnumValue{}
	for !p.take('}') {
		entry := p.qualified_name(true)!
		if entry in p.lib.constants { return p.failure('duplicate enumerator ${entry}') }
		if p.take('=') {
			next = p.expression(0, depth + 1)!
			next_valid = true
		} else if !next_valid {
			return p.failure('implicit enumerator overflows signed 64-bit range')
		}
		p.lib.constants[entry.clone()] = next
		values << CEnumValue{ name: entry, value: next }
		if next == 0x7fffffffffffffff { next_valid = false } else { next++ }
		if p.take(',') { continue }
		p.expect('}')!
		break
	}
	if !explicit_type {
		if values.any(it.value < -2147483648 || it.value > 4294967295) {
			underlying = p.lib.names['long long']
		} else if values.any(it.value > 2147483647) {
			underlying = p.lib.names['unsigned int']
		}
	}
	base := p.lib.strip(underlying)
	bits := p.lib.types[base].bits
	signed := p.lib.types[base].signed
	for value in values {
		if (!signed && value.value < 0) || (bits < 64 && (value.value < (if signed {
			-(i64(1) << (bits - 1))
		} else {
			i64(0)
		}) || value.value > (if signed { (i64(1) << (bits - 1)) - 1 } else { (i64(1) << bits) - 1 }))) {
			return p.failure('enumerator ${value.name} does not fit its underlying type')
		}
	}
	p.lib.enums[enum_id].values = values
	p.lib.enums[enum_id].underlying = underlying
	p.lib.enums[enum_id].defined = true
	p.lib.enums[enum_id].flags = attrs.flags
	return type_id
}

fn (mut p CTypeParser) declarator(abstract_ok bool, depth int) !CDeclarator {
	if depth > 32 { return p.failure('declarator nesting exceeds 32 levels') }
	mut pointers := []CType{}
	mut pointee_const := false
	for p.word() in ['*', '&'] {
		p.pos++
		mut constant := false
		for {
			word := p.word()
			if word in ['const', '__const', '__const__'] {
				constant = true
				p.pos++
				continue
			}
			if ctype_ignored(&word) {
				p.pos++
				continue
			}
			break
		}
		pointers << CType{ kind: .pointer, is_const: pointee_const }
		pointee_const = constant
	}
	mut name := ''
	mut inner := []CType{}
	next := p.next_word()
	nested := p.word() == '(' && (next in ['*', '&', '(', '['] || (p.pos + 1 < p.tokens.len && p.tokens[p.pos + 1].kind == .ident && next !in p.lib.names && next !in [
		'const',
		'struct',
		'class',
		'union',
		'enum',
	]))
	if nested {
		p.pos++
		decl := p.declarator(abstract_ok, depth + 1)!
		name = decl.name.clone()
		inner = decl.derives.clone()
		p.expect(')')!
	} else {
		name = p.qualified_name(false)!
	}
	if name.len == 0 && !abstract_ok { return p.failure('declarator needs a name') }
	mut suffixes := []CType{}
	for {
		if p.take('[') {
			mut count := i64(-1)
			if !p.take(']') {
				count = i64(p.extent(depth + 1)!)
				p.expect(']')!
			}
			suffixes << CType{ kind: .array, count: count }
		} else if p.take('(') {
			suffixes << p.parameters(depth + 1)!
			for p.word() in ['const', 'noexcept', 'override'] { p.pos++ }
		} else {
			break
		}
	}
	mut derives := []CType{}
	for pointer in pointers { derives << pointer.clone() }
	for i := suffixes.len - 1; i >= 0; i-- { derives << suffixes[i].clone() }
	for typ in inner { derives << typ.clone() }
	return CDeclarator{ name: name, derives: derives }
}

fn (mut p CTypeParser) parameters(depth int) !CType {
	mut ids := []int{}
	mut names := []string{}
	if p.take(')') { return CType{ kind: .function } }
	if p.word() == 'void' && p.next_word() == ')' {
		p.pos += 2
		return CType{ kind: .function }
	}
	mut variadic := false
	for {
		if p.take('...') {
			variadic = true
			p.expect(')')!
			break
		}
		spec := p.specifiers(depth + 1)!
		decl := p.declarator(true, depth + 1)!
		mut id := p.apply(spec, &decl)!
		base := p.lib.strip(id)
		if base < 0 { return p.failure('invalid parameter type') }
		if p.lib.types[base].kind == .void_type {
			return p.failure('void parameter must be the sole unnamed parameter')
		}
		if p.lib.types[base].kind == .array {
			id = p.lib.add_type(CType{ kind: .pointer, target: p.lib.types[base].target })
		} else if p.lib.types[base].kind == .function {
			id = p.lib.add_type(CType{ kind: .pointer, target: id })
		}
		if decl.name.len > 0 && decl.name in names { return p.failure('duplicate parameter name') }
		ids << id
		names << decl.name.clone()
		if ids.len > 256 { return p.failure('too many function parameters') }
		if p.word() == '=' { return p.failure('default arguments are unsupported') }
		if p.take(',') { continue }
		p.expect(')')!
		break
	}
	return CType{ kind: .function, params: ids, param_names: names, variadic: variadic }
}

fn (mut p CTypeParser) apply(spec CSpec, decl &CDeclarator) !int {
	mut id := spec.type_id
	for i, derive in decl.derives {
		mut typ := derive.clone()
		typ.target = id
		if i == 0 && typ.kind == .pointer { typ.is_const = spec.is_const }
		if typ.kind == .function {
			base := p.lib.strip(id)
			if base >= 0 && p.lib.types[base].kind in [.array, .function] {
				return p.failure('function cannot return an array or function')
			}
		}
		id = p.lib.add_type(typ)
	}
	return id
}

fn ctype_reserved(name &string) bool {
	return name.starts_with('fd_') || name.starts_with('FD_') || name.starts_with('fdp_') || name.ends_with('_vtbl') || *name in [
		'fn_t',
		'v128_t',
		'v256_t',
		'v512_t',
		'__regs_t',
	]
}
