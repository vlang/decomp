// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-emit/facts.rs and print/{expr,text}: owned presentation facts and adapters.
module ir

import strings

pub enum HintKind {
	bits
	int_
	boolean
	float_
	pointer
	void_
}

pub struct TypeHint implements IClone {
pub:
	kind       HintKind
	bits       int
	signed     bool
	structure  int = -1
	name       string
	spelling   string
	declarator string
}

pub struct PresentedParameter implements IClone {
pub mut:
	reg    int = -1
	stack  bool
	offset i64
	name   string
	typ    TypeHint
	likely bool
}

pub struct PresentedField implements IClone {
pub:
	offset  u32
	bits    int
	name    string
	path    bool
	typ     TypeHint
	enum_id int = -1
}

struct FieldExpression {
	value string
	typ   TypeHint
}

pub struct PresentedStruct implements IClone {
pub:
	name     string
	size     u32
	fields   []PresentedField
	external bool
	vptrs    []PresentedVptr
	source   string = 'likely layout'
}

pub struct PresentedArgument implements IClone {
pub:
	value         int = -1
	bits          int
	unread        bool
	stack_offset  i64
	typ           TypeHint
	reg           int = -1
	likely_width  bool
	constant_text string
}

pub struct PresentedCall implements IClone {
pub:
	args        []PresentedArgument
	likely      bool
	open        bool
	result      TypeHint
	result_reg  int
	result_regs []int
}

pub fn (hint &TypeHint) declaration() string {
	if hint.spelling.len > 0 { return hint.spelling.clone() }
	match hint.kind {
		.void_ { return 'void' }
		.pointer {
			return if hint.name.len > 0 { 'struct ${identifier(&hint.name)} *' } else { 'void *' }
		}
		.float_ { return if hint.bits == 32 { 'float' } else { 'double' } }
		.boolean { return 'bool' }
		.int_ {
			return if hint.signed {
				'int${if hint.bits in [8, 16, 32, 64] { hint.bits } else { 64 }}_t'
			} else {
				c_type(hint.bits)
			}
		}
		.bits { return c_type(hint.bits) }
	}
}

pub fn (hint &TypeHint) declare(name &string) string {
	if hint.declarator.len > 0 { return hint.declarator.replace('@', *name) }
	return '${hint.declaration()} ${*name}'
}

fn hint_to_bits(hint &TypeHint, value &string) string {
	return match hint.kind {
		.float_ { 'fd_bits${if hint.bits == 32 { 32 } else { 64 }}(${*value})' }
		.pointer { '(uint64_t)(uintptr_t)(${*value})' }
		.int_ {
			if hint.signed { '(uint64_t)(${c_type(hint.bits)})(${*value})' } else { value.clone() }
		}
		else { value.clone() }
	}
}

fn hint_from_bits(hint &TypeHint, value &string) string {
	return match hint.kind {
		.float_ { 'fd_float${if hint.bits == 32 { 32 } else { 64 }}(${*value})' }
		.pointer { '(${hint.declaration()})(uintptr_t)(${*value})' }
		.boolean { '(bool)(${*value})' }
		.int_ { '(${hint.declaration()})(${*value})' }
		.bits {
			if hint.bits > 0 && hint.bits < 64 {
				'(${hint.declaration()})(${*value})'
			} else {
				value.clone()
			}
		}
		.void_ { value.clone() }
	}
}

fn normalized_presentation(f &Function, supplied &Presentation) Presentation {
	mut shown := supplied.clone()
	if !shown.has_interface {
		shown.params.clear()
		for i, reg in f.params {
			shown.params << PresentedParameter{ reg: reg, name: 'a${i + 1}', typ: TypeHint{ bits: 64 } }
		}
	}
	for id, hint in shown.value_types {
		if id < 0 || id >= f.insts.len || f.insts[id].op in [.call, .intrinsic, .intrinsic_result] || !f.insts[id].op.has_value() || hint.kind == .void_ || (hint.kind == .pointer && f.insts[id].bits != 64) || (hint.kind == .float_ && f.insts[id].bits !in [
			32,
			64,
		]) || (hint.bits > 0 && hint.bits != f.insts[id].bits) {
			shown.value_types.delete(id)
		}
	}
	mut names := map[string]bool{}
	for i in 0 .. shown.params.len {
		mut name := if shown.params[i].name.len > 0 {
			identifier(&shown.params[i].name)
		} else {
			'a${i + 1}'
		}
		if chosen := shown.parameter_names[shown.params[i].reg] {
			if !shown.params[i].stack && chosen.len > 0 { name = identifier(&chosen) }
		}
		if parameter_name_reserved(&name) { name = 'arg_${name}' }
		base := name.clone()
		mut suffix := 2
		for (name in names) {
			name = '${base}_${suffix}'
			suffix++
		}
		names[name] = true
		shown.params[i].name = name.clone()
	}
	if shown.value_names.len > 0 {
		for alias in shown.frame_aliases { names[alias.name] = true }
		for global in shown.globals { names[identifier(&global.name)] = true }
		for call in f.calls { names[identifier(&call.name)] = true }
		for name, _ in shown.named_constants { names[identifier(&name)] = true }
		mut ids := shown.value_names.keys()
		ids.sort()
		mut next_suffix := map[string]int{}
		for id in ids {
			if id < 0 || id >= f.insts.len || !f.insts[id].op.has_value() {
				shown.value_names.delete(id)
				continue
			}
			source := shown.value_names[id].clone()
			base := 'local_' + identifier(&source)
			mut name := base.clone()
			mut suffix := next_suffix[base] or { 2 }
			for (name in names) {
				name = '${base}_${suffix}'
				suffix++
			}
			next_suffix[base] = suffix
			names[name] = true
			shown.value_names[id] = name.clone()
		}
	}
	return shown
}

fn shown_arguments(f &Function, call &PresentedCall, inline_value &[]bool, presentation &Presentation) []string {
	mut result := []string{}
	for arg in call.args {
		if arg.unread {
			result << '__noarg()'
			continue
		}
		if arg.value < 0 {
			result << '__unset_stack(${arg.stack_offset})'
			continue
		}
		mut value := if arg.constant_text.len > 0 {
			'(' + arg.constant_text + ')'
		} else {
			expression(f, arg.value, inline_value, 0, presentation)
		}
		if arg.bits in [8, 16, 32] { value = truncate_expr(&value, arg.bits) }
		result << hint_from_bits(&arg.typ, &value)
	}
	return result
}

fn presented_field(f &Function, address int, bits int, inline_value &[]bool, presentation &Presentation) ?FieldExpression {
	mut base := address
	mut offset := i64(0)
	for _ in 0 .. 16 {
		if base < 0 || base >= f.insts.len { return none }
		inst := f.insts[base]
		if inst.op in [.copy, .zext] && f.insts[inst.a].bits == 64 {
			base = inst.a
			continue
		}
		if inst.op == .add {
			if f.insts[inst.b].op == .constant {
				offset += i64(f.insts[inst.b].imm)
				base = inst.a
				continue
			}
			if f.insts[inst.a].op == .constant {
				offset += i64(f.insts[inst.a].imm)
				base = inst.b
				continue
			}
		}
		if inst.op == .sub && f.insts[inst.b].op == .constant {
			offset -= i64(f.insts[inst.b].imm)
			base = inst.a
			continue
		}
		break
	}
	if offset < 0 || offset > 0xffffffff { return none }
	hint := presentation.value_types[base] or { return none }
	if hint.kind != .pointer || hint.structure < 0 || hint.structure >= presentation.structures.len {
		return none
	}
	record := &presentation.structures[hint.structure]
	for field in record.fields {
		if field.offset != u32(offset) || field.bits != bits { continue }
		value := expression(f, base, inline_value, 0, presentation)
		member := if field.path { field.name.clone() } else { identifier(&field.name) }
		return FieldExpression{ value: '((struct ${identifier(&record.name)} *)(uintptr_t)(${value}))->${member}', typ: field.typ.clone() }
	}
	return none
}

fn emit_structures(mut out strings.Builder, presentation &Presentation) {
	mut any := false
	for record in presentation.structures {
		if record.external || record.fields.len == 0 { continue }
		any = true
		out.writeln('struct ${identifier(&record.name)};')
	}
	if !any { return }
	out.writeln('#pragma pack(push, 1)')
	for record in presentation.structures {
		if record.external || record.fields.len == 0 { continue }
		out.writeln('struct ${identifier(&record.name)} { /* ${record.source} */')
		mut fields := record.fields.clone()
		fields.sort(a.offset < b.offset)
		mut end := u64(0)
		mut at := 0
		for at < fields.len {
			field := fields[at].clone()
			if field.bits !in [8, 16, 32, 64] {
				at++
				continue
			}
			if field.offset > end {
				out.writeln('    uint8_t pad_${end:x}[${u64(field.offset) - end}];')
			}
			mut last := at + 1
			mut group_end := u64(field.offset) + u64(field.bits / 8)
			for last < fields.len && fields[last].offset < group_end {
				tail := u64(fields[last].offset) + u64(fields[last].bits / 8)
				if tail > group_end { group_end = tail }
				last++
			}
			if last == at + 1 {
				out.writeln('    ${c_type(field.bits)} ${identifier(&field.name)};')
			} else {
				out.writeln('    union {')
				for i in at .. last {
					member := fields[i].clone()
					padding := member.offset - field.offset
					if padding == 0 {
						out.writeln('        ${c_type(member.bits)} ${identifier(&member.name)};')
					} else {
						out.writeln('        struct { uint8_t pad_${at}_${i}[${padding}]; ${c_type(member.bits)} ${identifier(&member.name)}; };')
					}
				}
				out.writeln('    };')
			}
			end = group_end
			at = last
		}
		if record.size > end { out.writeln('    uint8_t pad_${end:x}[${u64(record.size) - end}];') }
		out.writeln('};')
	}
	out.writeln('#pragma pack(pop)\n')
}

pub struct PresentedGlobal implements IClone {
pub:
	name       string
	typ        string = 'uint8_t'
	size       u64
	declarator string
}

pub struct PresentedFrameAlias implements IClone {
pub:
	name   string
	offset i64
	source string = 'asserted'
}

pub fn literal_expression(value &string) string {
	return '(uint64_t)(uintptr_t)"${escape_string(value)}"'
}

fn variable_name(id int, presentation &Presentation) string {
	name := presentation.value_names[id] or { return 'v${id}' }
	return name.clone()
}

fn variable_raw(id int, presentation &Presentation) string {
	value := variable_name(id, presentation)
	if hint := presentation.value_types[id] { return hint_to_bits(&hint, &value) }
	return value
}

fn assign_variable(id int, value &string, presentation &Presentation) string {
	name := variable_name(id, presentation)
	if hint := presentation.value_types[id] { return '${name} = ${hint_from_bits(&hint, value)}' }
	return '${name} = ${*value}'
}
