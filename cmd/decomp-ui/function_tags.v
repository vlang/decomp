module main

import json2
import ui2

const function_tag_name_id = 'function-tag-name'
const function_tag_comment_id = 'function-tag-comment'

struct FunctionTag {
	name      string
	comment   string
	functions []string
}

struct TaggedFunction {
	address string
	name    string
}

struct TagListScroll {
mut:
	offset   f64
	viewport f64
	visible  ui2.VirtualListRange
}

struct FunctionTagResult {
	tags      []FunctionTag
	action    string
	preferred string
	err       string
}

struct FunctionTagView {
mut:
	tags      []FunctionTag
	members   []TaggedFunction
	selected  int = -1
	name      string
	comment   string
	note      string
	loaded    bool
	busy      bool
	deleting  bool
	catalog   TagListScroll
	functions TagListScroll
	results   chan FunctionTagResult = chan FunctionTagResult{cap: 1}
}

fn (view &FunctionTagView) current() ?FunctionTag {
	if view.selected >= 0 && view.selected < view.tags.len { return view.tags[view.selected] }
	return none
}

fn (mut app Workbench) select_tag(index int) {
	app.function_tags.selected = index
	view := &app.function_tags
	tag := view.current() or { FunctionTag{} }
	app.function_tags.name = tag.name
	app.function_tags.comment = tag.comment
	mut names := map[string]string{}
	if tag.functions.len > 0 {
		for function in app.functions {
			names[function.address] = if function.demangled == '' {
				function.name
			} else {
				function.demangled
			}
		}
	}
	app.function_tags.members = tag.functions.map(TaggedFunction{
		address: it
		name:    names[it]
	})
	app.function_tags.functions.offset = 0
	ui2.scroll_to_offset(tag_members_id, 0)
}

fn (mut app Workbench) load_function_tags() {
	if !app.function_tags.loaded && has_workbench_project(app.path) {
		app.start_tag_job('list')
	}
}

fn (mut app Workbench) start_tag_job(action string) {
	if app.format == '' || app.function_tags.busy { return }
	has_project := has_workbench_project(app.path)
	if (action == 'init' && has_project) || (action != 'init' && !has_project) { return }
	view := &app.function_tags
	tag := view.current() or { FunctionTag{} }
	draft := view.name.trim_space()
	mut preferred := tag.name
	mut args := ['function-tag', app.path, action, '--json']
	match action {
		'init' { args = ['project', 'init', app.path] }
		'list' {}
		'create' {
			if draft == '' { return }
			args << ['--name', draft, '--comment', view.comment]
			preferred = draft
		}
		'edit' {
			if tag.name == '' || draft == '' { return }
			if draft == tag.name && view.comment == tag.comment { return }
			args << ['--name', tag.name]
			if draft != tag.name { args << ['--new-name', draft] }
			if view.comment != tag.comment { args << ['--comment', view.comment] }
			preferred = draft
		}
		'assign', 'unassign' {
			address := app.selected_function_address()
			if tag.name == '' || address == '' { return }
			args << ['--name', tag.name, '--address', address]
		}
		'delete' {
			if tag.name == '' { return }
			args << ['--name', tag.name]
			preferred = ''
		}
		else { return }
	}
	app.function_tags.busy = true
	app.function_tags.note = if action == 'list' {
		'Loading tags…'
	} else {
		'Updating project…'
	}
	spawn function_tag_worker(app.cli, args, action, preferred, app.function_tags.results)
}

fn function_tag_worker(cli string, args []string, action string, preferred string, results chan FunctionTagResult) {
	result := read_function_tag_job(cli, args, action, preferred) or {
		FunctionTagResult{ err: err.msg() }
	}
	results <- result
	ui2.request_refresh()
}

fn read_function_tag_job(cli string, args []string, action string, preferred string) !FunctionTagResult {
	output := run_parity_command(cli, args)!
	if action == 'init' { return FunctionTagResult{ action: action } }
	tags := json2.decode[[]FunctionTag](output) or { return error('Invalid function tag list: ${err.msg()}') }
	return FunctionTagResult{ tags: tags, action: action, preferred: preferred }
}

fn (mut app Workbench) collect_function_tags() {
	mut result := FunctionTagResult{}
	if app.function_tags.results.try_pop(mut result) != .success { return }
	app.function_tags.busy = false
	if result.err != '' {
		app.function_tags.note = result.err
		return
	}
	if result.action == 'init' {
		app.reload_project()
		app.function_tags.loaded = true
		app.function_tags.note = 'Project created.'
		return
	}
	view := &app.function_tags
	previous := view.current() or { FunctionTag{} }
	preserve_draft := result.action in ['assign', 'unassign', 'list'] && result.preferred == previous.name
	name := view.name
	comment := view.comment
	app.function_tags.tags = result.tags
	app.function_tags.loaded = true
	index := result.tags.map(it.name).index(result.preferred)
	app.select_tag(if index >= 0 || result.tags.len == 0 { index } else { 0 })
	if preserve_draft && index >= 0 {
		if name != previous.name { app.function_tags.name = name }
		if comment != previous.comment { app.function_tags.comment = comment }
	}
	app.function_tags.note = match result.action {
		'create' { 'Tag created.' }
		'edit' { 'Tag saved.' }
		'assign' { 'Tag assigned.' }
		'unassign' { 'Tag removed from the function.' }
		'delete' { 'Tag deleted.' }
		else { '' }
	}
}

fn (mut app Workbench) finish_tag_deletion(confirm bool) {
	app.function_tags.deleting = false
	if confirm { app.start_tag_job('delete') }
}

fn (mut app Workbench) handle_function_tag_event(event string) bool {
	if app.function_tags.deleting {
		if choice := ui2.alert_dialog_choice_from_action(app.tag_delete_alert(ui2.bounds()), event) {
			app.finish_tag_deletion(choice == .confirm)
		}
		return true
	}
	if event == 'workspace-function-tags' {
		app.page = .function_tags
		app.load_function_tags()
		return true
	}
	if app.page != .function_tags || !event.starts_with('function-tag-') { return false }
	if app.function_tags.busy { return true }
	match event {
		'function-tag-new' {
			app.select_tag(-1)
			app.function_tags.note = ''
			ui2.after(0.015, fn () { ui2.focus(function_tag_name_id) })
		}
		function_tag_name_id { app.function_tags.name = ui2.text(function_tag_name_id) }
		function_tag_comment_id { app.function_tags.comment = ui2.text(function_tag_comment_id) }
		'function-tag-init' { app.start_tag_job('init') }
		'function-tag-reload' { app.start_tag_job('list') }
		'function-tag-save' {
			app.start_tag_job(if app.function_tags.selected < 0 { 'create' } else { 'edit' })
		}
		'function-tag-assign' { app.start_tag_job('assign') }
		'function-tag-unassign' { app.start_tag_job('unassign') }
		'function-tag-delete' {
			if app.function_tags.selected >= 0 {
				app.function_tags.deleting = true
				app.account_picker = ui2.SelectState{}
				app.model_picker = ui2.SelectState{}
			}
		}
		else {
			if event.starts_with('function-tag-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < app.function_tags.tags.len {
					app.select_tag(index)
					app.function_tags.note = ''
				}
			} else if event.starts_with('function-tag-member:') {
				address := event.all_after(':')
				app.open_reference_location(app.function_index(address), address)
			} else {
				return false
			}
		}
	}
	return true
}
