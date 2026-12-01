module main

import encoding.utf8

enum MemoryResultFilterMode {
	contains
	starts_with
	exact
	regex
	ends_with
	empty
}

fn (mode MemoryResultFilterMode) title() string {
	return match mode {
		.contains { 'Contains' }
		.starts_with { 'Starts with' }
		.exact { 'Exact' }
		.regex { 'Regex' }
		.ends_with { 'Ends with' }
		.empty { 'Is empty' }
	}
}

enum MemoryResultFilterTerms {
	single
	all
	any
}

struct MemoryResultFilterOptions {
mut:
	mode           MemoryResultFilterMode
	case_sensitive bool
	inverted       bool
	terms          MemoryResultFilterTerms
}

struct MemoryResultFilterTerm {
	text string
	hex  string
}

struct MemoryResultFilter {
	options MemoryResultFilterOptions
	terms   []MemoryResultFilterTerm
	regex   ?MemoryResultRegex
}

fn memory_result_filter_terms(text string, terms MemoryResultFilterTerms) ![]string {
	if terms == .single { return [text] }
	mut parts := []string{}
	mut quoted := false
	mut start := 0
	for index, byte in text {
		if byte == `"` { quoted = !quoted }
		if byte == `,` && !quoted {
			parts << text[start..index]
			start = index + 1
		}
	}
	if quoted { return error('Close the quoted filter term.') }
	parts << text[start..]
	return parts.map(it.trim_space().trim_string_left('"').trim_string_right('"')).filter(it != '')
}

fn (options MemoryResultFilterOptions) compile(text string) !MemoryResultFilter {
	needle := text.trim_space()
	if needle == '' { return MemoryResultFilter{} }
	if options.mode == .regex {
		return MemoryResultFilter{
			options: options
			regex:   compile_memory_result_regex(needle, options.case_sensitive, false)!
		}
	}
	mut terms := []MemoryResultFilterTerm{}
	for raw in memory_result_filter_terms(needle, options.terms)! {
		value := if options.case_sensitive { raw } else { utf8.to_lower(raw) }
		terms << MemoryResultFilterTerm{ text: value, hex: value.replace(' ', '') }
	}
	return MemoryResultFilter{ options: options, terms: terms }
}

fn (filter &MemoryResultFilter) release() {
	if regex := filter.regex { regex.release() }
}

fn (mode MemoryResultFilterMode) matches_text(text string, needle string) bool {
	return match mode {
		.contains { text.contains(needle) }
		.starts_with { text.starts_with(needle) }
		.exact { text == needle }
		.regex { false }
		.ends_with { text.ends_with(needle) }
		.empty { text == '' }
	}
}

fn (filter &MemoryResultFilter) row_is_match(hit &ServiceMemoryBytes) !bool {
	if regex := filter.regex {
		for value in [hit.address, hit.result_cell(.bytes), hit.value, hit.context.label,
			hit.context.unit] {
			if regex.matches(value)! { return !filter.options.inverted }
		}
		return filter.options.inverted
	}
	if filter.terms.len == 0 { return true }
	mode := filter.options.mode
	values := [hit.address, hit.value, hit.context.label, hit.context.unit]
	text := if filter.options.case_sensitive { values } else { values.map(utf8.to_lower(it)) }
	any_term := filter.options.terms == .any
	for term in filter.terms {
		match_found := (term.hex != '' && mode.matches_text(hit.hex, term.hex)) || text.any(mode.matches_text(it, term.text))
		if match_found == any_term { return any_term != filter.options.inverted }
	}
	return !any_term != filter.options.inverted
}

fn (mut app Workbench) handle_memory_result_filter_options(event string) bool {
	if !event.starts_with('memory-search-filter-') { return false }
	mut view := &app.memory_search
	if event == 'memory-search-filter-options' {
		if view.show_match_table() { view.show_filter_menu = !view.show_filter_menu }
		return true
	}
	if !view.show_filter_menu || !view.show_match_table() { return false }
	match event {
		'memory-search-filter-mode:contains' { view.filter_options.mode = .contains }
		'memory-search-filter-mode:starts_with' { view.filter_options.mode = .starts_with }
		'memory-search-filter-mode:exact' { view.filter_options.mode = .exact }
		'memory-search-filter-mode:regex' { view.filter_options.mode = .regex }
		'memory-search-filter-case' {
			view.filter_options.case_sensitive = !view.filter_options.case_sensitive
		}
		'memory-search-filter-invert' {
			view.filter_options.inverted = !view.filter_options.inverted
		}
		'memory-search-filter-terms:single' { view.filter_options.terms = .single }
		'memory-search-filter-terms:all' { view.filter_options.terms = .all }
		'memory-search-filter-terms:any' { view.filter_options.terms = .any }
		else { return false }
	}
	app.update_memory_match_table()
	return true
}
