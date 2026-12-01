module main

import math
import ui2

const tag_catalog_id = 'function-tag-catalog'
const tag_members_id = 'function-tag-members'
const tag_row_height = 45.0

fn (app &Workbench) tag_delete_alert(frame ui2.Rect) ui2.AlertDialogConfig {
	tag := app.function_tags.current() or { FunctionTag{} }
	count := tag.functions.len
	return ui2.AlertDialogConfig{
		id:             'function-tag-delete-alert'
		frame:          frame
		open:           app.function_tags.deleting
		title:          'Delete “${tag.name}”?'
		description:    if count == 1 {
			'The tag will be removed from one function.'
		} else {
			'The tag will be removed from ${count} functions.'
		}
		confirm_text:   'Delete'
		destructive:    true
		default_choice: .cancel
		theme:          translation_picker_theme
	}
}

fn (app &Workbench) tag_catalog_item(index int, frame ui2.Rect) ui2.Element {
	tag := app.function_tags.tags[index]
	selected := index == app.function_tags.selected
	assigned := app.selected_function_address() in tag.functions
	count := '${tag.functions.len} tagged'
	info := if assigned { 'Assigned here  ·  ${count}' } else { count }
	return ui2.Element{
		...ui2.button_view('function-tag-row:${index}', frame, ui2.BoxStyle{
			bg:            if selected { selected_bg } else { panel_bg }
			border_color:  border
			border_bottom: 1
		}, [
			label(tag.name, 10, 2, frame.width - 20, 22, 13, text_fg, selected),
			label(info, 10, 24, frame.width - 20, 17, 11, if assigned { accent } else { muted }, false),
		])
		enabled:             !app.function_tags.busy
		accessibility_label: '${tag.name}, ${info}'
		tooltip:             tag.comment
	}
}

fn (app &Workbench) tagged_function_item(index int, frame ui2.Rect) ui2.Element {
	function := app.function_tags.members[index]
	name := if function.name == '' { 'Undiscovered function' } else { function.name }
	return ui2.Element{
		...ui2.button_view('function-tag-member:${function.address}', frame, ui2.BoxStyle{
			bg: if index % 2 == 0 { workspace_bg } else { panel_bg }
		}, [
			label(name, 10, 2, frame.width - 20, 22, 13, text_fg, true),
			label(function.address, 10, 24, frame.width - 20, 17, 11, accent, false),
		])
		enabled:             function.name != ''
		accessibility_label: 'Open ${name}, ${function.address} in Code'
		tooltip:             if function.name == '' {
			'The function entry is unavailable.'
		} else {
			'Open ${name} in Code'
		}
	}
}

fn (mut app Workbench) scroll_tag_list(id string) {
	members := id == tag_members_id
	count := if members { app.function_tags.members.len } else { app.function_tags.tags.len }
	mut state := if members { &app.function_tags.functions } else { &app.function_tags.catalog }
	state.offset = ui2.scroll_offset(id)
	layout := ui2.virtual_list_fixed(count, tag_row_height, 0) or { return }
	visible := layout.range(state.viewport, state.offset, 3)
	if visible.start != state.visible.start || visible.end != state.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) tag_list(frame ui2.Rect, members bool) ui2.Element {
	count := if members { app.function_tags.members.len } else { app.function_tags.tags.len }
	mut state := if members { &app.function_tags.functions } else { &app.function_tags.catalog }
	layout := ui2.virtual_list_fixed(count, tag_row_height, 0) or { panic(err) }
	state.viewport = math.max(frame.height, 1)
	state.visible = layout.range(state.viewport, state.offset, 3)
	return ui2.virtual_list(
		id:                  if members { tag_members_id } else { tag_catalog_id }
		frame:               frame
		layout:              layout
		offset:              state.offset
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: if members { 'Tagged functions' } else { 'Tags' }
		item:                fn [app, members] (index int, row ui2.Rect) ui2.Element {
			return if members {
				app.tagged_function_item(index, row)
			} else {
				app.tag_catalog_item(index, row)
			}
		}
	) or { panic(err) }
}

fn (mut app Workbench) tag_catalog_panel(frame ui2.Rect) ui2.Element {
	view := &app.function_tags
	mut children := [
		label('Tags  ·  ${view.tags.len}', 12, 4, frame.width - 159, 30, 14, text_fg, true),
		workspace_button('function-tag-new', 'New Tag', ui2.rect(frame.width - 149, 6, 70, 27),
			false, !view.busy && view.loaded),
		workspace_button('function-tag-reload', 'Reload', ui2.rect(frame.width - 73, 6, 62, 27),
			false, !view.busy),
	]
	if view.tags.len > 0 {
		children << app.tag_list(ui2.rect(1, 40, frame.width - 2, frame.height - 41), false)
	} else if view.loaded && !view.busy {
		children << label('No tags yet', 12, 42, frame.width - 24, 25, 12, muted, false)
	}
	return panel(frame, children)
}

fn (mut app Workbench) tag_editor_panel(frame ui2.Rect) ui2.Element {
	view := &app.function_tags
	tag := view.current() or { FunctionTag{} }
	editing := tag.name != ''
	ready := view.loaded && !view.busy
	address := app.selected_function_address()
	assigned := address in tag.functions
	current := if app.selected < 0 {
		'Select a function to assign tags.'
	} else {
		'Current function  ·  ${app.functions[app.selected].name}  ·  ${address}'
	}
	name := view.name.trim_space()
	changed := name != '' && (!editing || name != tag.name || view.comment != tag.comment)
	narrow := frame.width < 380
	status_y := if narrow && editing { 306.0 } else { 272.0 }
	mut children := [
		label(if editing { 'Edit Tag' } else { 'New Tag' }, 12, 5, frame.width - 24, 27, 15, text_fg, true),
		label(current, 12, 33, frame.width - 24, 23, 12, muted, false),
		label('Name', 12, 60, frame.width - 24, 22, 12, text_fg, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(function_tag_name_id, 'function-tag-save',
				'', view.name, ui2.rect(12, 83, frame.width - 24, 32),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			accessibility_label: 'Tag name'
			autocorrect:         false
		},
		label('Comment', 12, 121, frame.width - 24, 22, 12, text_fg, true),
		ui2.Element{
			...ui2.text_area(function_tag_comment_id, view.comment, ui2.rect(12, 144, frame.width - 24, 81),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 })
			enabled:             ready
			accessibility_label: 'Tag comment'
			autocorrect:         false
		},
		workspace_button('function-tag-save', if editing { 'Save Changes' } else { 'Create Tag' },
			ui2.rect(12, 235, 112, 31), true, ready && changed),
	]
	if editing {
		children << workspace_button(if assigned {
			'function-tag-unassign'
		} else {
			'function-tag-assign'
		},
			if assigned { 'Remove Tag' } else { 'Assign Tag' },
			ui2.rect(130, 235, 111, 31), false, ready && address != '')
		children << workspace_button('function-tag-delete', 'Delete Tag',
			ui2.rect(if narrow { 12 } else { 247 }, if narrow { 270 } else { 235 }, 95, 31), false, ready)
	}
	if view.note != '' {
		children << ui2.Element{
			...label(view.note, 12, status_y, frame.width - 24, 26, 12, muted, false)
			tooltip: view.note
		}
	}
	if editing {
		head_y := status_y + if view.note == '' { 4.0 } else { 31.0 }
		children << label('Tagged Functions  ·  ${view.members.len}', 12, head_y, frame.width - 24, 26,
			13, text_fg, true)
		if view.members.len > 0 {
			children << app.tag_list(ui2.rect(12, head_y + 30, frame.width - 24,
				math.max(frame.height - head_y - 41, 1)), true)
		}
	}
	return panel(frame, children)
}

fn (mut app Workbench) function_tag_contents(frame ui2.Rect, wide bool) ui2.Element {
	if app.format == '' || !has_workbench_project(app.path) {
		return panel(frame, [
			label('Function Tags', 12, 7, frame.width - 24, 28, 15, text_fg, true),
			label(if app.format == '' {
				app.status
			} else {
				'Create a project to save function tags.'
			},
				12, 44, frame.width - 24, 25, 13, muted, false),
			workspace_button('function-tag-init', 'Create Project', ui2.rect(12, 77, 120, 30),
				true, app.format != '' && !app.function_tags.busy),
			label(app.function_tags.note, 12, 115, frame.width - 24, 28, 12, muted, false),
		])
	}
	width := if wide { math.min(285, frame.width * 0.34) } else { frame.width }
	height := if wide { frame.height } else { 174.0 }
	editor := if wide {
		ui2.rect(width + 9, 0, frame.width - width - 9, frame.height)
	} else {
		ui2.rect(0, height + 9, frame.width, frame.height - height - 9)
	}
	return ui2.view('', frame, ui2.BoxStyle{ bg: workspace_bg }, [
		app.tag_catalog_panel(ui2.rect(0, 0, width, height)),
		app.tag_editor_panel(editor),
	])
}

fn (mut app Workbench) function_tags_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 700
	minimum := if wide { 445.0 } else { 650.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('function-tag-panel-scroll', frame, workspace_bg, .vertical_only, [
			app.function_tag_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.function_tag_contents(frame, wide)
}
