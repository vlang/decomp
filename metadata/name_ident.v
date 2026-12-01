// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// fd-names/ident.rs: bounded, stable qualified names and argument spellings.
module metadata

pub const max_spelled_name = 32
pub const short_name_arguments = 40
pub const max_short_name = 1024

struct NameOperator {
	text string
	word string
}

const name_operators = [
	NameOperator{'<<=', 'shl_assign'},
	NameOperator{'>>=', 'shr_assign'},
	NameOperator{'<=>', 'cmp'},
	NameOperator{'->*', 'arrow_star'},
	NameOperator{'()', 'call'},
	NameOperator{'[]', 'index'},
	NameOperator{'->', 'arrow'},
	NameOperator{'&&', 'land'},
	NameOperator{'||', 'lor'},
	NameOperator{'++', 'inc'},
	NameOperator{'--', 'dec'},
	NameOperator{'<<', 'shl'},
	NameOperator{'>>', 'shr'},
	NameOperator{'==', 'eq'},
	NameOperator{'!=', 'ne'},
	NameOperator{'<=', 'le'},
	NameOperator{'>=', 'ge'},
	NameOperator{'+=', 'add_assign'},
	NameOperator{'-=', 'sub_assign'},
	NameOperator{'*=', 'mul_assign'},
	NameOperator{'/=', 'div_assign'},
	NameOperator{'%=', 'mod_assign'},
	NameOperator{'&=', 'and_assign'},
	NameOperator{'|=', 'or_assign'},
	NameOperator{'^=', 'xor_assign'},
	NameOperator{'+', 'add'},
	NameOperator{'-', 'sub'},
	NameOperator{'*', 'mul'},
	NameOperator{'/', 'div'},
	NameOperator{'%', 'mod'},
	NameOperator{'&', 'and'},
	NameOperator{'|', 'or'},
	NameOperator{'^', 'xor'},
	NameOperator{'~', 'compl'},
	NameOperator{'!', 'not'},
	NameOperator{'=', 'assign'},
	NameOperator{'<', 'lt'},
	NameOperator{'>', 'gt'},
	NameOperator{',', 'comma'},
]

fn name_operator(text &string) ?int {
	for index, op in name_operators { if text.starts_with(op.text) { return index } }
	return none
}

pub fn sanitize_name(text &string) string {
	mut out := []u8{}
	mut gap := false
	for character in text.runes() {
		word := match character {
			`*` { 'ptr' }
			`&` { 'ref' }
			`-` { 'neg' }
			else { '' }
		}
		if word.len > 0 {
			if out.len > 0 { out << `_` }
			out << word.bytes()
			gap = true
		} else if character <= 127 && u8(character).is_alnum() {
			if gap && out.len > 0 { out << `_` }
			gap = false
			out << u8(character)
		} else {
			gap = true
		}
	}
	return out.bytestr()
}

struct NameSpelling {
mut:
	out []u8
}

fn (mut s NameSpelling) component() {
	if s.out.len == 0 { return }
	if s.out.len >= 2 && s.out[s.out.len - 2..] == [u8(`_`), `_`] { return }
	if s.out.last() != `_` { s.out << `_` }
	s.out << `_`
}

fn (mut s NameSpelling) raw(text &string) { s.out << text.bytes() }

fn (mut s NameSpelling) word(text &string) {
	mut at := 0
	if s.out.len >= 2 && s.out[s.out.len - 2..] == [u8(`_`), `_`] {
		for at < text.len && (*text)[at] == `_` { at++ }
	}
	if at == text.len {
		s.out << `x`
		return
	}
	for byte in (*text)[at..].bytes() {
		s.out << if byte.is_alnum() || byte == `_` { byte } else { u8(`_`) }
	}
}

fn (mut s NameSpelling) type_text(text &string, complete bool) {
	spelled := sanitize_name(text)
	if !complete || spelled.len > max_spelled_name {
		s.out << 'T${fnv1a(text):08x}'.bytes()
	} else if spelled.len == 0 {
		s.out << `x`
	} else {
		s.out << spelled.bytes()
	}
}

fn (mut s NameSpelling) arguments(text &string, complete bool) {
	if text.len == 0 { return }
	s.out << `_`
	s.type_text(text, complete)
}

// Split a qualified name at namespace separators outside template arguments
// and other nested parts of a demangled name.
pub fn split_qualified(text &string) []string {
	mut parts := []string{}
	mut depth := 0
	mut quote := false
	mut start := 0
	mut i := 0
	for i < text.len {
		if depth == 0 && !quote && (*text)[i..].starts_with('operator') {
			rest := (*text)[i + 8..]
			if op := name_operator(&rest) {
				i += 8 + name_operators[op].text.len
				continue
			}
		}
		match (*text)[i] {
			`\`` { quote = true }
			`'` { quote = false }
			`<`, `(`, `[`, `{` {
				if !quote { depth++ }
			}
			`>`, `)`, `]`, `}` {
				if !quote { depth-- }
			}
			`:` {
				if depth == 0 && !quote && i + 1 < text.len && (*text)[i + 1] == `:` {
					parts << (*text)[start..i].clone()
					start = i + 2
					i += 2
					continue
				}
			}
			else {}
		}
		i++
	}
	parts << (*text)[start..].clone()
	return parts
}

fn spell_name_component(component &string, mut spelling NameSpelling) {
	if component.starts_with('operator') {
		rest := component[8..].trim_left(' \t')
		if op := name_operator(&rest) {
			spelling.out << 'operator_'.bytes()
			spelling.raw(&name_operators[op].word)
			args := rest[name_operators[op].text.len..].trim_space()
			if args.starts_with('<') && args.ends_with('>') {
				text := args[1..args.len - 1].trim_space()
				spelling.arguments(&text, true)
			}
			return
		}
		if rest.len > 0 {
			spelling.out << 'operator_'.bytes()
			spelling.type_text(&rest, true)
			return
		}
	}
	if component.starts_with('~') {
		spelling.out << 'dtor'.bytes()
		return
	}
	if *component in ['(anonymous namespace)', "`anonymous namespace'"] {
		spelling.out << 'anon'.bytes()
		return
	}
	if *component == '{{closure}}' {
		spelling.out << 'closure'.bytes()
		return
	}
	if *component == '{{constant}}' {
		spelling.out << 'constant'.bytes()
		return
	}
	if component.starts_with('`') && component.ends_with("'") {
		inner := component[1..component.len - 1]
		text := sanitize_name(&inner)
		spelling.raw(&text)
		return
	}
	if component.starts_with('<') && component.ends_with('>') {
		inner := component[1..component.len - 1]
		spelling.type_text(&inner, true)
		return
	}
	mut open := -1
	mut close := -1
	for index, byte in component.bytes() {
		if open < 0 && byte in [`<`, `(`, `[`, `{`, `\``] { open = index }
		if byte in [`>`, `)`, `]`, `}`, `'`] { close = index }
	}
	if open > 0 {
		word := component[..open].trim_space()
		spelling.word(&word)
		end := if close >= open + 1 { close } else { component.len }
		args := component[open + 1..end].trim_space()
		spelling.arguments(&args, true)
	} else if open == 0 {
		spelling.type_text(component, true)
	} else {
		spelling.word(component)
	}
}

pub fn qualified_identifier(text &string) string {
	mut spelling := NameSpelling{}
	for part in split_qualified(text) {
		component := part.trim_space()
		if component.len == 0 { continue }
		if component.starts_with('<') && component.ends_with('>') && spelling.out.len > 0 && !component.contains(' as ') {
			args := component[1..component.len - 1]
			spelling.arguments(&args, true)
			continue
		}
		spelling.component()
		spell_name_component(&component, mut spelling)
	}
	if spelling.out.len == 0 { return 'x' }
	return spelling.out.bytestr()
}

pub fn abbreviated_name(text &string) string {
	mut out := []u8{}
	mut i := 0
	for i < text.len {
		if out.len >= max_short_name {
			out << '…'.bytes()
			break
		}
		if (*text)[i..].starts_with('operator') {
			rest := (*text)[i + 8..]
			if op := name_operator(&rest) {
				end := i + 8 + name_operators[op].text.len
				out << (*text)[i..end].bytes()
				i = end
				continue
			}
		}
		if (*text)[i] == `<` {
			mut depth := 0
			mut end := -1
			for j in i .. text.len {
				if (*text)[j] == `<` {
					depth++
				} else if (*text)[j] == `>` {
					depth--
					if depth == 0 {
						end = j
						break
					}
				}
			}
			if end >= 0 && end - i > short_name_arguments {
				out << '<…>'.bytes()
				i = end + 1
				continue
			}
		}
		first := (*text)[i]
		length := if first < 0x80 {
			1
		} else if first < 0xe0 {
			2
		} else if first < 0xf0 {
			3
		} else {
			4
		}
		end := if i + length <= text.len { i + length } else { text.len }
		out << (*text)[i..end].bytes()
		i = end
	}
	return out.bytestr()
}
