module main

import encoding.utf8
import strconv
import ui2

const memory_column_rule_modes = [MemoryResultFilterMode.contains, .starts_with, .ends_with, .exact,
	.regex, .empty]

struct MemoryColumnRule {
	id int
mut:
	column       MemorySearchColumn = .address
	options      MemoryResultFilterOptions
	text         string
	starts_group bool
}

struct MemoryColumnFilterView {
mut:
	open    bool
	next_id int
	draft   []MemoryColumnRule
	error   string
	presets MemoryColumnPresetsView
}

struct CompiledMemoryColumnRule {
	rule   MemoryColumnRule
	filter MemoryResultFilter
}

struct MemorySearchFilters {
	text    MemoryResultFilter
	columns []CompiledMemoryColumnRule
}

fn compile_memory_column_rules(rules []MemoryColumnRule) ![]CompiledMemoryColumnRule {
	mut compiled := []CompiledMemoryColumnRule{cap: rules.len}
	for index, rule in rules {
		filter := rule.compile() or {
			for item in compiled { item.filter.release() }
			return error('Rule ${index + 1}. ${err.msg()}')
		}
		compiled << CompiledMemoryColumnRule{ rule: rule, filter: filter }
	}
	return compiled
}

fn (rule &MemoryColumnRule) compile() !MemoryResultFilter {
	if rule.options.mode == .empty { return MemoryResultFilter{} }
	text := rule.text.trim_space()
	if text == '' { return error('Enter a value to match.') }
	if rule.options.mode == .regex {
		return MemoryResultFilter{
			options: rule.options
			regex:   compile_memory_result_regex(text, rule.options.case_sensitive, true)!
		}
	}
	return MemoryResultFilterOptions{ ...rule.options, terms: .single }.compile(text)
}

fn validate_memory_column_rules(rules []MemoryColumnRule) ! {
	compiled := compile_memory_column_rules(rules)!
	for item in compiled { item.filter.release() }
}

fn (view &MemorySearchView) compile_match_filters() !MemorySearchFilters {
	text := view.filter_options.compile(view.table.text)!
	columns := compile_memory_column_rules(view.table.rules) or {
		text.release()
		return err
	}
	return MemorySearchFilters{ text: text, columns: columns }
}

fn (filter &MemorySearchFilters) release() {
	filter.text.release()
	for item in filter.columns { item.filter.release() }
}

fn (condition &CompiledMemoryColumnRule) matches(hit &ServiceMemoryBytes) !bool {
	rule := &condition.rule
	filter := &condition.filter
	if rule.options.mode == .empty {
		return (hit.result_cell(rule.column) == '') != rule.options.inverted
	}
	if regex := filter.regex {
		return regex.matches(hit.result_cell(rule.column))! != rule.options.inverted
	}
	term := filter.terms[0]
	if rule.column == .bytes {
		return rule.options.mode.matches_text(hit.hex, term.hex) != rule.options.inverted
	}
	value := hit.result_cell(rule.column)
	text := if rule.options.case_sensitive { value } else { utf8.to_lower(value) }
	return rule.options.mode.matches_text(text, term.text) != rule.options.inverted
}

fn (filter &MemorySearchFilters) row_is_match(row &ServiceMemoryBytes) !bool {
	if !filter.text.row_is_match(row)! { return false }
	mut group_matches := true
	for i, condition in filter.columns {
		if i > 0 && condition.rule.starts_group {
			if group_matches { return true }
			group_matches = true
		}
		if group_matches { group_matches = condition.matches(row)! }
	}
	return group_matches
}

fn (mut app Workbench) handle_memory_column_filter(event string) bool {
	if !event.starts_with('memory-search-rule-') { return false }
	mut view := &app.memory_search
	if !view.show_match_table() { return true }
	if event == 'memory-search-rule-panel' {
		view.column_filter.open = !view.column_filter.open
		return true
	}
	if !view.column_filter.open { return true }
	if app.handle_memory_column_presets(event) { return true }
	mut editor := &view.column_filter
	match event {
		'memory-search-rule-add' {
			editor.next_id++
			editor.draft << MemoryColumnRule{ id: editor.next_id }
		}
		'memory-search-rule-apply' {
			validate_memory_column_rules(editor.draft) or {
				editor.error = err.msg()
				return true
			}
			view.table.rules = editor.draft.clone()
			app.update_memory_match_table()
		}
		'memory-search-rule-clear' {
			editor.draft = []
			view.table.rules = []
			app.update_memory_match_table()
		}
		else {
			action := event.all_before(':')
			id := strconv.atoi(event.all_after(':')) or { return true }
			mut index := -1
			for i, candidate in editor.draft {
				if candidate.id == id {
					index = i
					break
				}
			}
			if index < 0 { return true }
			mut rule := &editor.draft[index]
			match action {
				'memory-search-rule-remove' { editor.draft.delete(index) }
				'memory-search-rule-logic' { rule.starts_group = ui2.text(event) == 'OR' }
				'memory-search-rule-column' {
					title := ui2.text(event)
					for column in memory_search_column_order {
						if column.title() == title { rule.column = column }
					}
				}
				'memory-search-rule-mode' {
					title := ui2.text(event)
					for mode in memory_column_rule_modes {
						if mode.title() == title { rule.options.mode = mode }
					}
				}
				'memory-search-rule-text' { rule.text = ui2.text(event) }
				'memory-search-rule-case' {
					rule.options.case_sensitive = !rule.options.case_sensitive
				}
				'memory-search-rule-invert' { rule.options.inverted = !rule.options.inverted }
				else { return false }
			}
		}
	}
	editor.error = ''
	return true
}
