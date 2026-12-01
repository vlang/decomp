module main

import json2
import os
import os.filelock
import ui2

const memory_column_preset_file = 'memory-search-column-presets.json'
const memory_column_preset_name_id = 'memory-search-rule-preset-name'
const memory_column_preset_picker_id = 'memory-search-rule-preset-picker'

struct MemoryColumnPreset {
	name  string
	rules []MemoryColumnRule
}

struct MemoryColumnPresetsView {
mut:
	open     bool
	name     string
	selected string
	items    []MemoryColumnPreset
	note     string
}

fn read_memory_column_presets(directory string) ![]MemoryColumnPreset {
	if directory == '' { return [] }
	path := os.join_path(directory, memory_column_preset_file)
	if !os.exists(path) { return [] }

	data := os.read_file(path)!
	mut presets := json2.decode[[]MemoryColumnPreset](data)!
	mut names := map[string]bool{}
	for preset in presets {
		if preset.name.trim_space() == '' || preset.name in names || preset.rules.len == 0 {
			return error('Invalid saved column preset.')
		}
		for rule in preset.rules {
			if rule.column !in memory_search_column_order || rule.options.mode !in memory_column_rule_modes {
				return error('Invalid rule in preset "${preset.name}".')
			}
		}
		names[preset.name] = true
	}
	presets.sort(a.name < b.name)
	return presets
}

fn change_memory_column_presets(directory string, name string, rules []MemoryColumnRule, remove bool) ![]MemoryColumnPreset {
	if directory == '' { return error('The preferences directory is unavailable.') }
	os.mkdir_all(directory, mode: 0o700)!
	path := os.join_path(directory, memory_column_preset_file)
	lock_path := path + '.lock'
	mut lock_file := os.open_append(lock_path)!
	lock_file.close()
	mut guard := filelock.new_file(lock_path)
	if !guard.try_acquire() { return error('Another window is saving column presets. Try again.') }
	defer { guard.release() }

	mut presets := read_memory_column_presets(directory)!
	index := presets.map(it.name).index(name)
	if remove {
		if index < 0 { return error('That preset no longer exists.') }
		presets.delete(index)
	} else {
		if name == '' { return error('Enter a preset name.') }
		if index >= 0 { return error('A preset named "${name}" already exists.') }
		if rules.len == 0 { return error('Add a column rule before saving a preset.') }
		validate_memory_column_rules(rules)!
		presets << MemoryColumnPreset{ name: name, rules: rules }
		presets.sort(a.name < b.name)
	}
	write_memory_search_file(path, json2.encode(presets, escape_unicode: true, time_as_unix: true))!
	return presets
}

fn (mut picker MemoryColumnPresetsView) set_items(items []MemoryColumnPreset) {
	picker.items = items
	if !items.any(it.name == picker.selected) {
		picker.selected = if items.len > 0 { items[0].name } else { '' }
	}
}

fn (mut editor MemoryColumnFilterView) load_preset() ! {
	index := editor.presets.items.map(it.name).index(editor.presets.selected)
	if index < 0 { return error('Choose a saved preset.') }
	preset := editor.presets.items[index]
	validate_memory_column_rules(preset.rules)!
	editor.draft = []
	for rule in preset.rules {
		editor.next_id++
		editor.draft << MemoryColumnRule{ ...rule, id: editor.next_id }
	}
	editor.error = ''
	editor.presets.note = 'Loaded "${preset.name}" into the rule editor.'
}

fn (mut app Workbench) handle_memory_column_presets(event string) bool {
	mut editor := &app.memory_search.column_filter
	if event == 'memory-search-rule-preset-panel' {
		editor.presets.open = !editor.presets.open
		if editor.presets.open {
			items := read_memory_column_presets(app.preference_dir) or {
				editor.presets.note = 'Could not read presets. ${err.msg()}'
				return true
			}
			editor.presets.set_items(items)
			editor.presets.note = ''
		}
		return true
	}
	if !editor.presets.open { return false }
	match event {
		memory_column_preset_name_id {
			editor.presets.name = ui2.text(event)
			editor.presets.note = ''
		}
		memory_column_preset_picker_id {
			editor.presets.selected = ui2.text(event)
			editor.presets.note = ''
		}
		'memory-search-rule-preset-load' {
			editor.load_preset() or { editor.presets.note = err.msg() }
		}
		'memory-search-rule-preset-save', 'memory-search-rule-preset-remove' {
			remove := event == 'memory-search-rule-preset-remove'
			name := if remove { editor.presets.selected } else { editor.presets.name.trim_space() }
			items := change_memory_column_presets(app.preference_dir, name, editor.draft, remove) or {
				editor.presets.note = err.msg()
				return true
			}
			if !remove {
				editor.presets.selected = name
				editor.presets.name = ''
			}
			editor.presets.set_items(items)
			editor.presets.note = if remove { 'Removed "${name}".' } else { 'Saved "${name}".' }
		}
		else { return false }
	}
	return true
}
