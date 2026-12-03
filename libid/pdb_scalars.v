// Canonical machine-representable CodeView types. Windows uses LLP64.
module libid

fn pdb_simple_pointer(index u32) DebugType {
	// Only the 64-bit near-pointer form has supported target storage.
	if (index >> 8) & 15 != 6 { return DebugType{} }
	if index & 0xff == 3 { return DebugType{ kind: .pointer, bits: 64, spelling: 'void *' } }
	inner := pdb_simple_scalar(index & 0xff)
	if inner.spelling.len == 0 { return DebugType{} }
	return DebugType{ kind: .pointer, bits: 64, spelling: inner.spelling + ' *' }
}

fn pdb_pointer_scalar(name &PdbTypeName, attrs u64) DebugType {
	if attrs & 31 != 12 || (attrs >> 5) & 7 !in [u64(0), 1, 4] { return DebugType{} }
	if name.callable_target { return DebugType{ kind: .pointer, bits: 64, spelling: 'void *' } }
	if name.record.len > 0 {
		return DebugType{ kind: .pointer, bits: 64, spelling: name.record + ' *', forward: name.record.clone() }
	}
	if name.text == 'void' { return DebugType{ kind: .pointer, bits: 64, spelling: 'void *' } }
	if name.scalar.spelling.len == 0 { return DebugType{} }
	return DebugType{ kind: .pointer, bits: 64, spelling: name.scalar.spelling + ' *', forward: name.scalar.forward.clone() }
}

fn pdb_record_spelling(kind u16, prefix &string, name &string) string {
	if kind == 0x1507 || !pdb_c_identifier(name) { return '' }
	return *prefix + *name
}

fn pdb_simple_scalar(index u32) DebugType {
	if index == 0x40 { return DebugType{ kind: .floating, bits: 32, spelling: 'float' } }
	if index == 0x41 { return DebugType{ kind: .floating, bits: 64, spelling: 'double' } }
	if index == 0x30 { return DebugType{ kind: .boolean, bits: 8, spelling: 'bool' } }
	bits := match index {
		0x10, 0x20, 0x68, 0x69, 0x70, 0x7c { 8 }
		0x11, 0x21, 0x71, 0x72, 0x73, 0x7a { 16 }
		0x08, 0x12, 0x22, 0x74, 0x75, 0x7b { 32 }
		0x13, 0x23, 0x76, 0x77 { 64 }
		else { 0 }
	}
	if bits == 0 { return DebugType{} }
	signed := index in [u32(0x08), 0x10, 0x11, 0x12, 0x13, 0x68, 0x70, 0x72, 0x74, 0x76]
	prefix := if signed { 'int' } else { 'uint' }
	return DebugType{ kind: .integer, bits: bits, signed: signed, spelling: '${prefix}${bits}_t' }
}

fn pdb_c_identifier(name &string) bool {
	if name.len == 0 || name.len > 128 || (*name)[0].is_digit() || name.starts_with('_') {
		return false
	}
	for c in name.bytes() { if !c.is_alnum() && c != `_` { return false } }
	return *name !in ['void', 'int', 'char', 'float', 'double', 'bool', 'short', 'long', 'unsigned',
		'signed', 'struct', 'union', 'enum', 'const', 'volatile', 'restrict', 'auto', 'break',
		'case', 'continue', 'default', 'do', 'else', 'extern', 'for', 'goto', 'if', 'inline', 'register',
		'return', 'sizeof', 'static', 'switch', 'typedef', 'while', 'true', 'false']
}
