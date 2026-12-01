module main

import ui2

fn run_color(document CodeDocument, token string) u32 {
	for run in document.runs {
		if run.text == token {
			return run.style.color
		}
	}
	panic('Missing run for ${token}')
}

fn test_assembly_runs_distinguish_listing_columns_and_operands() {
	text := '; résumé @ 0x1000\n\nblock 0x1000 .. 0x1009:\n' +
		'  0x1000  c5fe6f00                       vmovdqu ymm0, ymmword ptr [rax+0x10]\n' +
		'  0x1004  f3a4                           rep movsb\n' +
		'  end: tail_call\n  -> 0x2000 (jump)'
	doc := highlight_code(text, .disassembly)
	theme := code_theme()
	assert doc.runs.map(it.text).join('') == text
	assert run_color(doc, '; résumé @ 0x1000') == theme.comment
	assert run_color(doc, '0x1000') == theme.attribute
	assert run_color(doc, 'c5fe6f00') == theme.comment
	assert run_color(doc, 'vmovdqu') == theme.keyword
	assert run_color(doc, 'ymm0') == theme.variable_special
	assert run_color(doc, 'ptr') == theme.type
	assert run_color(doc, '0x10') == theme.number
	assert run_color(doc, 'rep') == theme.keyword
	assert run_color(doc, 'movsb') == theme.keyword
}

fn test_c_runs_preserve_literals_and_multiline_comments() {
	text := r'#include <stdint.h>
/* café
   return "comment"; */
uint64_t f(void) {
    puts("https://example.com/\"hi\"");
    return 0x42ULL;
}
// final line'
	doc := highlight_code(text, .pseudocode)
	theme := code_theme()
	assert doc.runs.map(it.text).join('') == text
	assert run_color(doc, '#include') == theme.attribute
	assert run_color(doc, '<stdint.h>') == theme.string
	assert run_color(doc, '/* café\n   return "comment"; */') == theme.comment
	assert run_color(doc, 'uint64_t') == theme.type
	assert run_color(doc, 'f') == theme.function
	assert run_color(doc, r'"https://example.com/\"hi\""') == theme.string
	assert run_color(doc, 'return') == theme.keyword
	assert run_color(doc, '0x42ULL') == theme.number
	assert run_color(doc, '// final line') == theme.comment
}

fn find_code_area(element ui2.Element, id string) ?ui2.Element {
	if element.id == id {
		return element
	}
	for child in element.children {
		if found := find_code_area(child, id) {
			return found
		}
	}
	return none
}

fn test_code_panel_passes_highlighted_runs_to_the_read_only_editor() {
	doc := highlight_code('return 1;', .pseudocode)
	pane := code_panel('code', 'Decompiler', ui2.rect(0, 0, 400, 300), doc, '', true)
	area := find_code_area(pane, ui2.code_editor_text_id('code')) or { panic('Missing text area') }
	assert area.readonly
	assert area.text == doc.text
	assert area.text_runs == doc.runs
}
