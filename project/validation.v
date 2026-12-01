module project

import os

// validate checks declaration layout and only the effective typed assertions.
// Superseded or retracted signatures do not prevent a project from being repaired.
pub fn (p &Project) validate(windows bool) ! {
	p.validate_for_target(legacy_type_abi(windows))!
}

pub fn (p &Project) validate_for_target(abi TargetAbi) ! {
	_ := p.bound_types_for_target(abi)!
}

// Accept either header-only or already bound libraries; applying identical
// field assertions is idempotent and always leaves the caller's library owned.
pub fn (p &Project) validate_with_types(types &TypeLibrary) ! {
	bound := p.bind_fields(types)!
	p.validate_bound_types(&bound)!
}

fn (p &Project) validate_bound_types(types &TypeLibrary) ! {
	if p.diagnostics.len > 0 { return error(p.diagnostics.join('\n')) }
	state := p.effective()
	for subject in p.subjects() {
		key := subject.key()
		facts := state[key].clone()
		if facts.sig.len > 0 {
			_ := validate_signature(&facts.sig, types) or { return error('annotations.jsonl:${facts.sig_source.line}: ${key} signature: ${err.msg()}') }
		}
		if facts.typ.len == 0 || subject.kind == .field { continue }
		parsed := parse_type(&facts.typ, types) or { return error('annotations.jsonl:${facts.type_source.line}: ${key} type: ${err.msg()}') }
		if subject.kind == .param {
			base := parsed.types.strip(parsed.type_id)
			if base < 0 || parsed.types.types[base].kind !in [.boolean, .integer, .floating, .pointer,
				.enumeration] {
				return error('annotations.jsonl:${facts.type_source.line}: parameter type must be a scalar; use a function signature for structures passed by value')
			}
		} else {
			_, _ := parsed.types.size_align(parsed.type_id) or { return error('annotations.jsonl:${facts.type_source.line}: ${key} needs a type with a known object size: ${err.msg()}') }
		}
	}
}

pub fn check_types_for_abi(path &string, declaration &string, windows bool) ! {
	check_types_for_target(path, declaration, legacy_type_abi(windows))!
}

pub fn check_types_for_target(path &string, declaration &string, abi TargetAbi) ! {
	if declaration.len > 65536 { return error('declaration exceeds 64 KiB') }
	if !declaration.trim_space().ends_with(';') {
		return error('C declaration must end in a semicolon')
	}
	previous := read_bounded(os.join_path(*path, 'types.h'), type_header_limit, true)!
	separator := if previous.len == 0 || previous.ends_with('\n') { '' } else { '\n' }
	combined := previous + separator + *declaration + '\n'
	if combined.len > type_header_limit { return error('types.h exceeds 4 MiB') }
	mut p := Project{ path: path.clone(), types: combined }
	p.read_annotations()!
	p.validate_for_target(abi)!
}

pub fn append_types_for_abi(path &string, declaration &string, windows bool) ! {
	append_types_for_target(path, declaration, legacy_type_abi(windows))!
}

pub fn append_types_for_target(path &string, declaration &string, abi TargetAbi) ! {
	check_types_for_target(path, declaration, abi)!
	append_line(os.join_path(*path, 'types.h'), declaration)!
}

pub fn append_checked(path &string, record &Annotation, windows bool) ! {
	append_checked_for_target(path, record, legacy_type_abi(windows))!
}

pub fn append_checked_for_target(path &string, record &Annotation, abi TargetAbi) ! {
	line := encode_record(record)
	parsed := parse_record(&line)!
	mut p := Project{ path: path.clone(), types: read_bounded(os.join_path(*path, 'types.h'), type_header_limit, true)! }
	p.read_annotations()!
	p.records << parsed
	p.record_lines << p.next_line
	p.validate_for_target(abi)!
	append_line(os.join_path(*path, 'annotations.jsonl'), &line)!
}
