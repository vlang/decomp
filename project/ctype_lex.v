module project

import strconv

enum CTokenKind {
	ident
	integer
	punctuation
	directive
}

struct CToken {
	text   string
	kind   CTokenKind
	line   int
	column int
	offset int
}

fn ctype_lex(text &string) ![]CToken {
	if text.len > 4 * 1024 * 1024 { return error('type declarations exceed 4 MiB') }
	s := *text
	mut tokens := []CToken{}
	mut at := 0
	mut line := 1
	mut line_start := 0
	for at < s.len {
		byte := s[at]
		if byte == `\n` {
			at++
			line++
			line_start = at
			continue
		}
		if byte in [` `, `\t`, `\r`, `\f`, `\v`] {
			at++
			continue
		}
		if byte == `/` && at + 1 < s.len && s[at + 1] == `/` {
			for at < s.len && s[at] != `\n` { at++ }
			continue
		}
		if byte == `/` && at + 1 < s.len && s[at + 1] == `*` {
			start_line := line
			at += 2
			for at + 1 < s.len && !(s[at] == `*` && s[at + 1] == `/`) {
				if s[at] == `\n` {
					line++
					line_start = at + 1
				}
				at++
			}
			if at + 1 >= s.len { return error('types:${start_line}: unterminated block comment') }
			at += 2
			continue
		}
		start := at
		column := at - line_start + 1
		mut kind := CTokenKind.punctuation
		if byte == `#` {
			kind = .directive
			for at < s.len && s[at] != `\n` { at++ }
		} else if byte.is_letter() || byte in [`_`, `$`] {
			kind = .ident
			at++
			for at < s.len && (s[at].is_alnum() || s[at] in [`_`, `$`]) { at++ }
		} else if byte.is_digit() {
			kind = .integer
			at++
			for at < s.len && (s[at].is_alnum() || s[at] == `'`) { at++ }
		} else {
			mut matched := false
			for punctuation in ['...', '::', '<<', '>>', '{', '}', '(', ')', '[', ']', ';', ',',
				'*', '&', '=', ':', '@', '+', '-', '/', '%', '|', '^', '~', '<', '>', '!', '?',
				'.'] {
				if s[at..].starts_with(punctuation) {
					at += punctuation.len
					matched = true
					break
				}
			}
			if !matched { return error('types:${line}:${column}: unexpected character') }
		}
		tokens << CToken{ text: s[start..at].clone(), kind: kind, line: line, column: column, offset: start }
		if tokens.len > 1000000 { return error('too many type declaration tokens') }
	}
	return tokens
}

fn ctype_integer(text &string) !i64 {
	mut word := text.replace("'", '')
	for word.len > 0 && word[word.len - 1] in [`u`, `U`, `l`, `L`] {
		word = word[..word.len - 1].clone()
	}
	if word.len == 0 { return error('invalid integer constant') }
	mut base := 10
	mut start := 0
	if word.starts_with('0x') || word.starts_with('0X') {
		base = 16
		start = 2
	} else if word.starts_with('0b') || word.starts_with('0B') {
		base = 2
		start = 2
	} else if word.len > 1 && word[0] == `0` {
		base = 8
		start = 1
	}
	if start >= word.len { return error('invalid integer constant') }
	value := strconv.parse_uint(word[start..], base, 64)!
	if value > u64(0x7fffffffffffffff) {
		return error('constant exceeds supported signed 64-bit expression range')
	}
	return i64(value)
}
