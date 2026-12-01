module main

import encoding.utf8
import json2
import ui2

const function_pair_list_id = 'function-comparison-pairs'
const function_pair_row_height = 63.0
const function_comparison_diff_id = 'function-comparison-diff'
const function_comparison_query_id = 'function-comparison-query'
const function_comparison_left_id = 'function-comparison-left'
const function_comparison_right_id = 'function-comparison-right'

struct ComparisonFunction {
	address string
	name    string
}

struct ComparisonPair {
	before ?ComparisonFunction
	after  ?ComparisonFunction
}

struct FunctionMatch {
	before     ?ComparisonFunction
	after      ?ComparisonFunction
	status     string
	evidence   string
	code       string
	moved      bool
	candidates int
}

struct FunctionMatchReport {
	functions []FunctionMatch
}

struct FunctionMatchResult {
	report FunctionMatchReport
	err    string
}

struct ComparedText {
	text string
	err  string
}

struct FunctionPairText {
	pair        ComparisonPair
	pseudocode  ui2.DiffFile
	disassembly ui2.DiffFile
	code_error  string
	asm_error   string
}

struct FunctionComparisonView {
mut:
	report       FunctionMatchReport
	loaded       bool
	matching     bool
	note         string
	query        string
	filter       string
	matches      []int
	selected     int = -1
	manual       bool
	before_query string
	after_query  string
	pair_error   string
	pair         ComparisonPair
	text         FunctionPairText
	text_loaded  bool
	reading      bool
	assembly     bool
	collapse     bool
	diff         ui2.DiffState
	list_scroll  f64
	diff_scroll  f64
	list_height  f64
	list_visible ui2.VirtualListRange
	diff_frame   ui2.Rect
	cancel       chan bool                = chan bool{}
	reports      chan FunctionMatchResult = chan FunctionMatchResult{cap: 1}
	texts        chan FunctionPairText    = chan FunctionPairText{cap: 1}
}

fn (mut app Workbench) reset_function_comparison() {
	app.function_comparison.cancel.close()
	app.function_comparison = FunctionComparisonView{}
}

fn (mut app Workbench) show_function_comparison() {
	app.page = .function_comparison
	app.start_function_matching()
}

fn (mut app Workbench) start_function_matching() {
	view := &app.function_comparison
	if app.path == '' || app.format == '' || app.program_diff.target == '' || view.matching
		|| view.loaded || app.program_diff.busy || app.transfer.job != .idle {
		return
	}
	app.function_comparison.matching = true
	app.function_comparison.note = ''
	spawn function_match_worker(app.cli, app.path, app.program_diff.target, view.reports, view.cancel)
}

fn function_match_worker(cli string, before string, after string, results chan FunctionMatchResult, cancel chan bool) {
	output := run_parity_command_with_cancel(cli, ['compare', before, after, '--json'], cancel) or {
		if cancelled(cancel) { return }
		results <- FunctionMatchResult{ err: err.msg() }
		ui2.request_refresh()
		return
	}
	report := json2.decode[FunctionMatchReport](output) or {
		results <- FunctionMatchResult{ err: 'Could not read function matches.' }
		ui2.request_refresh()
		return
	}
	results <- FunctionMatchResult{ report: report }
	ui2.request_refresh()
}

fn (row FunctionMatch) pair() ComparisonPair {
	return ComparisonPair{ before: row.before, after: row.after }
}

fn (row FunctionMatch) matches_filter(query string, filter string) bool {
	if filter == 'changed' && (row.status != 'matched' || row.code !in ['different',
		'same_masked_signature']) {
		return false
	}
	if filter == 'unpaired' && row.status == 'matched' { return false }
	if query == '' { return true }
	for maybe in [row.before, row.after] {
		if f := maybe {
			if f.address.contains(query) || utf8.to_lower(f.name).contains(query) { return true }
		}
	}
	return false
}

fn (mut app Workbench) filter_function_matches() {
	view := &app.function_comparison
	query := utf8.to_lower(view.query.trim_space())
	mut matches := []int{}
	for i, row in view.report.functions {
		if row.matches_filter(query, view.filter) { matches << i }
	}
	app.function_comparison.matches = matches
	app.function_comparison.list_scroll = 0
	ui2.scroll_to_offset(function_pair_list_id, 0)
}

fn (mut app Workbench) select_function_match(index int) {
	app.function_comparison.selected = index
	app.function_comparison.pair_error = ''
	row := app.function_comparison.report.functions[index]
	app.select_comparison_pair(row.pair())
}

fn (mut app Workbench) select_comparison_pair(pair ComparisonPair) {
	if app.function_comparison.pair == pair { return }
	app.function_comparison.pair = pair
	if app.function_comparison.text_loaded && app.function_comparison.text.pair == pair {
		app.apply_comparison_text()
	} else {
		app.request_function_pair()
	}
}

fn (mut app Workbench) request_function_pair() {
	view := &app.function_comparison
	if view.reading || (view.pair.before == none && view.pair.after == none)
		|| (view.text_loaded && view.text.pair == view.pair) {
		return
	}
	app.function_comparison.reading = true
	spawn function_pair_worker(app.cli, app.path, app.program_diff.target, view.pair, view.texts,
		view.cancel)
}

fn compare_text(mut service Service, op string, address string) ComparedText {
	text := service.function_text(op, address) or { return ComparedText{ err: err.msg() } }
	return ComparedText{ text: text.text }
}

fn compare_function_texts(cli string, path string, function ?ComparisonFunction, cancel chan bool) (ComparedText, ComparedText) {
	f := function or { return ComparedText{}, ComparedText{} }
	if cancelled(cancel) { return ComparedText{}, ComparedText{} }
	mut service := open_read_only_service(cli, path, ['--no-project', '--no-libsig', '--no-strnames'],
		cancel)
	defer { service.close() }
	listing := compare_text(mut service, 'disasm', f.address)
	code := compare_text(mut service, 'decompile', f.address)
	return code, listing
}

fn comparison_text_error(before string, after string) string {
	mut messages := []string{}
	if before != '' { messages << 'Before · ${before}' }
	if after != '' { messages << 'After · ${after}' }
	return messages.join('\n')
}

// Preserve instructions and bytes. Express instruction and block locations
// as offsets so a rebase alone does not color every listing line.
fn comparison_entry_offset(value u64, entry u64) string {
	return if value >= entry { '+0x${value - entry:x}' } else { '-0x${entry - value:x}' }
}

fn comparison_listing(text string, function ?ComparisonFunction) string {
	f := function or { return text }
	entry := parse_memory_address(f.address) or { return text }
	mut lines := text.split('\n')
	for i, line in lines {
		if i == 0 && line.starts_with('; ') && line.ends_with(' @ ${f.address}') {
			lines[i] = line.all_before_last(' @ ')
			continue
		}
		if line.starts_with('block ') && line.ends_with(':') {
			parts := line[6..line.len - 1].split(' .. ')
			if parts.len != 2 { continue }
			start := parse_memory_address(parts[0]) or { continue }
			end := parse_memory_address(parts[1]) or { continue }
			lines[i] = 'block ${comparison_entry_offset(start, entry)} .. ${comparison_entry_offset(end, entry)}:'
		} else if line.starts_with('  0x') {
			end := line.index_after(' ', 2) or { continue }
			address := parse_memory_address(line[2..end]) or { continue }
			body := line[end..].trim_space()
			bytes_end := body.index(' ') or { continue }
			bytes := body[..bytes_end]
			instruction := body[bytes_end..].trim_space()
			lines[i] = '  ${comparison_entry_offset(address, entry)}  ${bytes}  ${instruction}'
		}
	}
	return lines.join('\n')
}

fn comparison_pseudocode(text string, function ?ComparisonFunction) string {
	f := function or { return text }
	mut lines := text.split('\n')
	for i, line in lines {
		if i == 0 && line == '/* ${f.name} @ ${f.address}' {
			lines[i] = '/* ${f.name}'
		} else if line == '// ${f.address} ${f.name}' {
			lines[i] = '// ${f.name}'
		}
	}
	return lines.join('\n')
}

fn function_pair_worker(cli string, before string, after string, pair ComparisonPair, results chan FunctionPairText, cancel chan bool) {
	left_code, left_asm := compare_function_texts(cli, before, pair.before, cancel)
	right_code, right_asm := compare_function_texts(cli, after, pair.after, cancel)
	if cancelled(cancel) { return }
	old_path := if pair.before == none { '' } else { 'function' }
	new_path := if pair.after == none { '' } else { 'function' }
	results <- FunctionPairText{
		pair:        pair
		pseudocode:  ui2.diff_texts(old_path, new_path, comparison_pseudocode(left_code.text, pair.before),
			comparison_pseudocode(right_code.text, pair.after))
		disassembly: ui2.diff_texts(old_path, new_path, comparison_listing(left_asm.text, pair.before),
			comparison_listing(right_asm.text, pair.after))
		code_error:  comparison_text_error(left_code.err, right_code.err)
		asm_error:   comparison_text_error(left_asm.err, right_asm.err)
	}
	ui2.request_refresh()
}

fn (mut app Workbench) apply_comparison_text() {
	view := &app.function_comparison
	if !view.text_loaded || view.text.pair != view.pair { return }
	file := if view.assembly { view.text.disassembly } else { view.text.pseudocode }
	context := if view.collapse { 3 } else { -1 }
	app.function_comparison.diff = ui2.diff_state([file], mode: .split, context_lines: context)
	app.function_comparison.diff_scroll = 0
	ui2.scroll_to_offset(ui2.diff_body_id(function_comparison_diff_id), 0)
}

fn (mut app Workbench) collect_function_comparison() {
	mut matches := FunctionMatchResult{}
	if app.function_comparison.reports.try_pop(mut matches) == .success {
		app.function_comparison.matching = false
		app.function_comparison.note = matches.err
		if matches.err == '' {
			app.function_comparison.report = matches.report
			app.function_comparison.loaded = true
			app.filter_function_matches()
			preferred := app.selected_function_address()
			for index, row in matches.report.functions {
				if f := row.before {
					if f.address == preferred {
						app.select_function_match(index)
						break
					}
				}
			}
			if app.function_comparison.selected < 0 && matches.report.functions.len > 0 {
				app.select_function_match(0)
			}
		}
	}
	mut pair := FunctionPairText{}
	if app.function_comparison.texts.try_pop(mut pair) == .success {
		app.function_comparison.reading = false
		if pair.pair == app.function_comparison.pair {
			app.function_comparison.text = pair
			app.function_comparison.text_loaded = true
			app.apply_comparison_text()
		} else {
			app.request_function_pair()
		}
	}
}

fn find_comparison_function(report &FunctionMatchReport, input string, before bool) !ComparisonFunction {
	query := input.trim_space()
	if query == '' { return error('Enter a function name or address.') }
	address := if query.to_lower().starts_with('0x') {
		if va := parse_memory_address(query) { '0x${va:x}' } else { '' }
	} else {
		''
	}
	mut found := ?ComparisonFunction(none)
	for row in report.functions {
		f := (if before { row.before } else { row.after }) or { continue }
		if (address != '' && f.address == address) || (address == '' && f.name == query) {
			if found != none {
				return error('Multiple functions named ${query}. Enter an exact address.')
			}
			found = f
		}
	}
	return found or { return error('No function matches ${query}.') }
}

fn manual_comparison_pair(view &FunctionComparisonView) !ComparisonPair {
	before := find_comparison_function(&view.report, view.before_query, true) or {
		return error('Before · ${err.msg()}')
	}
	after := find_comparison_function(&view.report, view.after_query, false) or {
		return error('After · ${err.msg()}')
	}
	return ComparisonPair{ before: before, after: after }
}

fn (mut app Workbench) apply_function_diff_event(event ui2.DiffEvent) {
	if event.kind == .copy {
		ui2.diff_copy_selection(app.function_comparison.diff, event.format)
		return
	}
	app.function_comparison.diff.apply(event)
	if event.kind in [.scroll, .navigate] {
		app.function_comparison.diff_scroll = event.offset
		ui2.scroll_to_offset(ui2.diff_body_id(function_comparison_diff_id), event.offset)
	}
}

fn (mut app Workbench) handle_function_comparison_key(event ui2.KeyEvent) bool {
	if app.page != .function_comparison { return false }
	copy_shortcut := event.code == .c && (event.cmd || event.ctrl) && !event.shift && !event.alt
	if event.code != .f7 && !copy_shortcut { return false }
	if copy_shortcut && ui2.focused_id() in [function_comparison_query_id, function_comparison_left_id,
		function_comparison_right_id] {
		return false
	}
	view := &app.function_comparison
	if !view.text_loaded || view.text.pair != view.pair { return false }
	if (view.assembly && view.text.asm_error != '') || (!view.assembly && view.text.code_error != '') {
		return false
	}
	step := ui2.diff_event_from_key(app.function_diff_config(view.diff_frame), event) or {
		return false
	}
	app.apply_function_diff_event(step)
	return true
}

fn (mut app Workbench) handle_function_comparison_event(event string) bool {
	if event == 'workspace-function-comparison' {
		app.show_function_comparison()
		return true
	}
	if app.page != .function_comparison { return false }
	view := &app.function_comparison
	match event {
		'function-comparison-target' { app.choose_diff_target() }
		'function-comparison-retry' {
			if view.loaded {
				app.function_comparison.text_loaded = false
				app.request_function_pair()
			} else {
				app.start_function_matching()
			}
		}
		function_comparison_query_id {
			app.function_comparison.query = ui2.text(function_comparison_query_id)
			app.filter_function_matches()
		}
		'function-comparison-assembly', 'function-comparison-pseudocode' {
			assembly := event == 'function-comparison-assembly'
			if view.assembly != assembly {
				app.function_comparison.assembly = assembly
				app.apply_comparison_text()
			}
		}
		'function-comparison-collapse' {
			app.function_comparison.collapse = !view.collapse
			app.apply_comparison_text()
		}
		'function-comparison-previous', 'function-comparison-next' {
			if view.text_loaded && view.text.pair == view.pair {
				if step := ui2.diff_navigate(app.function_diff_config(view.diff_frame),
					event == 'function-comparison-next', false) {
					app.apply_function_diff_event(step)
				}
			}
		}
		'function-comparison-open' {
			if f := view.pair.before {
				app.open_reference_location(app.function_index(f.address), f.address)
			}
		}
		'function-comparison-manual' {
			app.function_comparison.manual = !view.manual
			app.function_comparison.pair_error = ''
			app.function_comparison.before_query = if f := view.pair.before {
				f.address
			} else {
				''
			}
			app.function_comparison.after_query = if f := view.pair.after { f.address } else { '' }
		}
		function_comparison_left_id {
			app.function_comparison.before_query = ui2.text(function_comparison_left_id)
			app.function_comparison.pair_error = ''
		}
		function_comparison_right_id {
			app.function_comparison.after_query = ui2.text(function_comparison_right_id)
			app.function_comparison.pair_error = ''
		}
		'function-comparison-pair' {
			pair := manual_comparison_pair(view) or {
				app.function_comparison.pair_error = err.msg()
				return true
			}
			app.function_comparison.pair_error = ''
			app.function_comparison.selected = -1
			app.select_comparison_pair(pair)
		}
		else {
			if event.starts_with('function-comparison-filter:') {
				app.function_comparison.filter = event.all_after(':')
				app.filter_function_matches()
			} else if event.starts_with('function-comparison-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < view.report.functions.len {
					app.select_function_match(index)
				}
			} else if view.text_loaded && view.text.pair == view.pair {
				step := ui2.diff_event_from_action(app.function_diff_config(view.diff_frame), event) or {
					return false
				}
				app.apply_function_diff_event(step)
			} else {
				return false
			}
		}
	}
	return true
}
