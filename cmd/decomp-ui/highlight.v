module main

import ui2
import math

const code_font_size = 12.0

struct CodeDocument {
	text string
	runs []ui2.TextRun
}

fn code_theme() ui2.CodeEditorTheme {
	return ui2.CodeEditorTheme{
		...ui2.code_editor_theme(true)
		background:        panel_bg
		foreground:        text_fg
		gutter_background: panel_bg
		line_number:       muted
		comment:           0x8a9fb5
		number:            0xf4c483
		constant:          0xf4c483
		attribute:         0xa2b5d0
		variable_special:  0x78d9d1
	}
}

struct CodeHighlighter {
	text    string
	theme   ui2.CodeEditorTheme
	base    ui2.TextStyle
	matches []MemorySelection
mut:
	runs  []ui2.TextRun
	kind  ui2.CodeTokenKind
	start int
	end   int
}

// Share a run across adjacent spans of the same token kind.
fn (mut out CodeHighlighter) emit(end int, kind ui2.CodeTokenKind) {
	if end <= out.end {
		return
	}
	if kind != out.kind {
		out.flush()
		out.kind = kind
	}
	out.end = end
}

fn (mut out CodeHighlighter) flush() {
	if out.start < out.end {
		out.runs << ui2.TextRun{
			text:  out.text[out.start..out.end]
			style: out.theme.token_style(out.kind, out.base)
		}
		out.start = out.end
	}
}

fn highlight_code(text string, kind UpdateKind) CodeDocument {
	return highlight_code_with_matches(text, kind, [])
}

fn highlight_code_with_matches(text string, kind UpdateKind, matches []MemorySelection) CodeDocument {
	theme := code_theme()
	mut out := CodeHighlighter{
		text:    text
		theme:   theme
		matches: matches
		base:    ui2.TextStyle{
			...ui2.code_editor_text_style(ui2.CodeEditorConfig{ font_size: code_font_size, theme: theme })
			valign: .middle
			lines:  1
		}
	}
	if kind == .disassembly {
		highlight_assembly(text, mut out)
	} else {
		highlight_c(text, mut out)
	}
	out.flush()
	return CodeDocument{ text: text, runs: out.runs }
}

fn code_word_byte(c u8) bool {
	return c.is_alnum() || c == `_` || c >= 0x80
}

fn skip_code_space(text string, start int, end int) int {
	mut i := start
	for i < end && text[i].is_space() {
		i++
	}
	return i
}

fn code_word_end(text string, start int, end int) int {
	mut i := start
	for i < end && code_word_byte(text[i]) {
		i++
	}
	return i
}

fn highlight_assembly(text string, mut out CodeHighlighter) {
	for start := 0; start < text.len; {
		end := text.index_after('\n', start) or { text.len }
		highlight_assembly_line(text, start, end, mut out)
		start = if end < text.len { end + 1 } else { end }
		out.emit(start, .plain)
	}
}

fn highlight_assembly_line(text string, start int, end int, mut out CodeHighlighter) {
	mut i := skip_code_space(text, start, end)
	out.emit(i, .plain)
	address_end := code_word_end(text, i, end)
	instruction := address_end > i + 2 && text[i..i + 2] == '0x'
	if instruction {
		address_start := i
		out.emit(address_end, .attribute)
		bytes_start := skip_code_space(text, address_end, end)
		out.emit(bytes_start, .plain)
		i = code_word_end(text, bytes_start, end)
		if out.matches.len > 0 {
			out.mark_instruction_matches(text[address_start..address_end], bytes_start, i)
		}
		out.emit(i, .comment)
		// The listing puts the address and encoded bytes before the Intel instruction.
		for i < end {
			i = skip_code_space(text, i, end)
			out.emit(i, .plain)
			op_start := i
			for i < end && (code_word_byte(text[i]) || text[i] == `.`) {
				i++
			}
			out.emit(i, .keyword)
			op := text[op_start..i]
			if op !in ['lock', 'rep', 'repe', 'repne', 'xacquire', 'xrelease', 'bnd', 'notrack',
				'cs', 'ds', 'es', 'fs', 'gs', 'ss', 'rex'] && !op.starts_with('rex.') {
				break
			}
		}
	}
	for i < end {
		if text[i] == `;` {
			out.emit(end, .comment)
			return
		}
		word_end := code_word_end(text, i, end)
		if word_end == i {
			i++
			out.emit(i, .plain)
			continue
		}
		word := text[i..word_end]
		kind := if text[i].is_digit() {
			if instruction { ui2.CodeTokenKind.number } else { ui2.CodeTokenKind.attribute }
		} else if instruction {
			assembly_operand_kind(word)
		} else if word in ['block', 'end'] {
			ui2.CodeTokenKind.keyword
		} else {
			ui2.CodeTokenKind.plain
		}
		out.emit(word_end, kind)
		i = word_end
	}
}

fn (mut out CodeHighlighter) mark_instruction_matches(address_text string, bytes_start int, bytes_end int) {
	address := parse_memory_address(address_text) or { return }
	length := bytes_end - bytes_start
	if length == 0 || length % 2 != 0 || u64(length / 2) > ~u64(0) - address { return }
	end := address + u64(length / 2)
	first := first_memory_overlap(out.matches, address, false)
	for i in first .. out.matches.len {
		range := out.matches[i]
		if range.file || range.start >= end { break }
		start_offset := bytes_start + 2 * int(math.max(address, range.start) - address)
		end_offset := bytes_start + 2 * int(math.min(end, range.end) - address)
		out.emit(start_offset, .comment)
		out.flush()
		out.runs << ui2.TextRun{
			text:  out.text[start_offset..end_offset]
			style: ui2.TextStyle{
				...out.base
				color:            memory_match_fg
				background_color: memory_match_bg
			}
		}
		out.start = end_offset
		out.end = end_offset
	}
}

fn assembly_operand_kind(word string) ui2.CodeTokenKind {
	if word in ['byte', 'word', 'dword', 'fword', 'qword', 'tbyte', 'xmmword', 'ymmword', 'zmmword',
		'ptr', 'bcst', 'far', 'near'] {
		return .type
	}
	if word in ['al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh', 'spl', 'bpl', 'sil', 'dil', 'ax',
		'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di', 'eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi',
		'edi', 'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'cs', 'ds', 'es', 'fs',
		'gs', 'ss', 'ip', 'eip', 'rip', 'flags', 'eflags', 'rflags', 'gdtr', 'ldtr', 'idtr', 'tr',
		'x87control', 'x87status', 'x87tag', 'bndcfg', 'bndstatus', 'mxcsr', 'pkru', 'uif'] {
		return .variable_special
	}
	// Zydis supplies the register indices in the listing.
	stem := word.trim_right('0123456789')
	if stem.len < word.len && stem in ['r', 'st', 'mm', 'xmm', 'ymm', 'zmm', 'tmm', 'tr', 'cr',
		'dr', 'k', 'bnd', 'xcr'] {
		return .variable_special
	}
	if word.len >= 3 && word[0] == `r` && word[word.len - 1] in [`b`, `w`, `d`]
		&& word[1..word.len - 1].bytes().all(it.is_digit()) {
		return .variable_special
	}
	return .plain
}

fn highlight_c(text string, mut out CodeHighlighter) {
	mut i := 0
	for i < text.len {
		start := i
		c := text[i]
		next := if i + 1 < text.len { text[i + 1] } else { u8(0) }
		mut kind := ui2.CodeTokenKind.plain
		i++
		if c == `/` && next == `/` {
			i = text.index_after('\n', i + 1) or { text.len }
			kind = .comment
		} else if c == `/` && next == `*` {
			i = if comment_end := text.index_after('*/', i + 1) {
				comment_end + 2
			} else {
				text.len
			}
			kind = .comment
		} else if c == `"` || c == `'` {
			for i < text.len && text[i] != `\n` {
				byte := text[i]
				i++
				if byte == c {
					break
				}
				if byte == `\\` && i < text.len {
					i++
				}
			}
			kind = .string
		} else if c == `#` {
			line_end := text.index_after('\n', i) or { text.len }
			directive := skip_code_space(text, i, line_end)
			i = code_word_end(text, directive, line_end)
			out.emit(i, .attribute)
			if text[directive..i] in ['include', 'include_next'] {
				header := skip_code_space(text, i, line_end)
				if header < line_end && text[header] == `<` {
					out.emit(header, .plain)
					i = header + 1
					for i < line_end {
						i++
						if text[i - 1] == `>` {
							break
						}
					}
					out.emit(i, .string)
				}
			}
			continue
		} else if c.is_digit() || (c == `.` && next.is_digit()) {
			for i < text.len {
				byte := text[i]
				if !code_word_byte(byte) && byte != `.`
					&& !(byte in [`+`, `-`] && text[i - 1] in [`e`, `E`, `p`, `P`]) {
					break
				}
				i++
			}
			kind = .number
		} else if code_word_byte(c) {
			i = code_word_end(text, i, text.len)
			kind = c_word_kind(text, start, i)
		}
		out.emit(i, kind)
	}
}

fn c_word_kind(text string, start int, end int) ui2.CodeTokenKind {
	word := text[start..end]
	if word in ['auto', 'break', 'case', 'const', 'continue', 'default', 'do', 'else', 'enum',
		'extern', 'for', 'goto', 'if', 'inline', 'register', 'restrict', 'return', 'sizeof', 'static',
		'struct', 'switch', 'typedef', 'union', 'volatile', 'while', '_Alignas', '_Alignof', '_Atomic',
		'_Generic', '_Noreturn', '_Static_assert', '_Thread_local', 'alignas', 'alignof',
		'static_assert', 'thread_local', 'typeof', 'typeof_unqual'] {
		return .keyword
	}
	if word.ends_with('_t') || word in ['bool', 'char', 'double', 'float', 'int', 'long', 'short',
		'signed', 'unsigned', 'void', '_BitInt', '_Bool', '_Complex', '_Imaginary', '__int128'] {
		return .type
	}
	if word in ['true', 'false', 'NULL', 'nullptr'] {
		return .constant
	}
	next := skip_code_space(text, end, text.len)
	return if next < text.len && text[next] == `(` { .function } else { .plain }
}

// ui2 supplies the gutter and scrolling. Its text area takes custom runs.
fn apply_code_runs(element ui2.Element, text_id string, runs []ui2.TextRun) ui2.Element {
	if element.id == text_id {
		return ui2.Element{
			...element
			text_runs: runs
		}
	}
	if element.children.len == 0 {
		return element
	}
	return ui2.Element{
		...element
		children: element.children.map(apply_code_runs(it, text_id, runs))
	}
}
