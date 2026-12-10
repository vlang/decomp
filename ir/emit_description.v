// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
module ir

// effective_presentation owns the exact names and guarded choices the emitter
// uses. Consumers can report the declaration without parsing generated C.
pub fn effective_presentation(f &Function, supplied &Presentation) Presentation {
	mut shown := normalized_presentation(f, supplied)
	protect_likely(f, mut shown)
	return shown.clone()
}

pub fn packed_result_type(lanes int) string {
	return if lanes == 2 { 'fd_result' } else { 'fd_result${lanes}' }
}

fn packed_result_part(value &string, lanes int, index int) string {
	if lanes == 2 {
		return *value + if index == 0 { '.integer' } else { '.vector' }
	}
	return '${*value}.lanes[${index}]'
}

fn pack_result(values &[]string) string {
	if values.len == 2 {
		return 'fd_make_result(${values[0]}, ${values[1]})'
	}
	return '(${packed_result_type(values.len)}){ { ${values.join(', ')} } }'
}

// signature accepts an effective presentation, including sanitized names and
// withdrawn likely choices, and returns the declaration line printed by emit.
pub fn signature(f &Function, shown &Presentation) string {
	name := if shown.function_name.len > 0 {
		identifier(&shown.function_name)
	} else {
		identifier(&f.name)
	}
	mut params := []string{}
	for param in shown.params {
		mark := if param.likely { ' /* likely */' } else { '' }
		params << param.typ.declare(&param.name) + mark
	}
	if shown.variadic { params << '...' }
	param_text := if params.len == 0 { 'void' } else { params.join(', ') }
	return_type := if shown.result_regs.len > 1 {
		packed_result_type(shown.result_regs.len)
	} else if shown.result.kind == .bits && shown.result.bits == 0 {
		c_type(f.result_bits)
	} else {
		shown.result.declaration()
	}
	result_mark := if shown.result_likely { ' /* likely result */' } else { '' }
	return '${return_type} ${name}(${param_text})${result_mark}'
}
