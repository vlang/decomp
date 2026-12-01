module main

import math
import ui2

const bookmark_list_id = 'bookmark-list'
const bookmark_row_height = 46.0

fn workspace_button(id string, title string, frame ui2.Rect, active bool, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.button(id, title, frame, ui2.BoxStyle{
			bg:     if active { selected_bg } else { header_bg }
			radius: 5
		}, ui2.TextStyle{
			color: if active { accent } else { text_fg }
			size:  13
			bold:  active
			align: .center
		})
		enabled: enabled
	}
}

struct WorkspaceTab {
	page  WorkbenchPage
	id    string
	title string
	width f64
}

const workspace_tab_items = [
	WorkspaceTab{ page: .code, id: 'workspace-code', title: 'Code', width: 62 },
	WorkspaceTab{ page: .annotations, id: 'workspace-annotations', title: 'Annotations', width: 100 },
	WorkspaceTab{ page: .types, id: 'workspace-types', title: 'Types', width: 62 },
	WorkspaceTab{ page: .control_flow, id: 'workspace-flow', title: 'Control Flow', width: 100 },
	WorkspaceTab{ page: .call_tree, id: 'workspace-call-tree', title: 'Call Tree', width: 82 },
	WorkspaceTab{ page: .references, id: 'workspace-references', title: 'References', width: 97 },
	WorkspaceTab{ page: .memory, id: 'workspace-memory', title: 'Memory', width: 78 },
	WorkspaceTab{ page: .memory_search, id: 'workspace-memory-search', title: 'Search Memory', width: 115 },
	WorkspaceTab{ page: .program_text, id: 'workspace-program-text', title: 'Search Text', width: 99 },
	WorkspaceTab{ page: .strings, id: 'workspace-strings', title: 'Strings', width: 75 },
	WorkspaceTab{ page: .symbols, id: 'workspace-symbols', title: 'Symbols', width: 84 },
	WorkspaceTab{ page: .program_diff, id: 'workspace-diff', title: 'Program Diff', width: 100 },
	WorkspaceTab{ page: .transfer, id: 'workspace-transfer', title: 'Transfer', width: 78 },
	WorkspaceTab{ page: .bookmarks, id: 'workspace-bookmarks', title: 'Bookmarks', width: 98 },
]

fn workspace_tab_frames(width f64) []ui2.Rect {
	mut frames := []ui2.Rect{cap: workspace_tab_items.len}
	mut x := 14.0
	mut y := 1.0
	for tab in workspace_tab_items {
		if x > 14 && x + tab.width + 14 > width {
			x = 14
			y += 34
		}
		frames << ui2.rect(x, y, tab.width, 30)
		x += tab.width + 4
	}
	return frames
}

fn workspace_tab_height(width f64) f64 {
	return workspace_tab_frames(width).last().y + 38
}

fn workspace_tabs(page WorkbenchPage, y f64, width f64) ui2.Element {
	frames := workspace_tab_frames(width)
	mut buttons := []ui2.Element{cap: frames.len}
	for index, tab in workspace_tab_items {
		active := tab.page == page || (tab.page == .annotations && page in [
			.function_tags,
			.comments,
			.analysis_overrides,
		])
			|| (tab.page == .memory && page in [.defined_data, .relocations, .checksums, .sections,
				.debug_memory])
			|| (tab.page == .code && page == .instruction_info)
			|| (tab.page == .program_text && page == .scalars)
			|| (tab.page == .program_diff && page == .function_comparison)
		button := workspace_button(tab.id, tab.title, frames[index], active, true)
		buttons << if tab.page == .memory_search {
			ui2.Element{
				...button
				tooltip: 'From Code or Memory, press S to open Search Memory. Press F3 or Shift+F3 to repeat the last search.'
			}
		} else {
			button
		}
	}
	return ui2.view('workspace-tabs', ui2.rect(0, y, width, frames.last().y + 38),
		ui2.BoxStyle{ bg: panel_bg }, buttons)
}

fn present_path(path string) string {
	return if path == '' { 'Choose an executable' } else { path }
}

fn diff_option(id string, title string, checked bool, frame ui2.Rect, enabled bool) ui2.Element {
	return ui2.Element{
		...ui2.checkbox(id, title, checked, frame, ui2.TextStyle{ color: text_fg, size: 13 })
		enabled: enabled
	}
}

fn (app &Workbench) program_diff_panel(frame ui2.Rect) ui2.Element {
	diff := &app.program_diff
	ready := app.path != '' && !diff.busy && app.transfer.job == .idle
	wide := frame.width >= 445
	projects_y := if wide { 78.0 } else { 107.0 }
	projects_x := if wide { 303.0 } else { 12.0 }
	compare_y := if wide { 111.0 } else { 140.0 }
	report_y := compare_y + 41
	mut children := [
		label('Before', 12, 9, 54, 30, 13, muted, true),
		label(present_path(app.path), 69, 9, frame.width - 81, 30, 13, text_fg, false),
		label('After', 12, 42, 54, 30, 13, muted, true),
		label(present_path(diff.target), 69, 42, frame.width - 209, 30, 13, text_fg, false),
		workspace_button('diff-target', 'Choose File…', ui2.rect(frame.width - 127, 42, 115,
			30), false, ready),
		diff_option('diff-relative', 'Relative addresses', diff.relative,
			ui2.rect(12, 78, 145, 28), ready),
		diff_option('diff-details', 'Analysis details', diff.details,
			ui2.rect(158, 78, 142, 28), ready),
		diff_option('diff-projects', 'Project overlays', diff.projects,
			ui2.rect(projects_x, projects_y, 136, 28), ready && app.diff_projects_available()),
		workspace_button('diff-run', 'Compare', ui2.rect(12, compare_y, 104, 32), true,
			ready && diff.target != ''),
		workspace_button('workspace-function-comparison', 'Compare Functions…',
			ui2.rect(123, compare_y, 150, 32), false, ready && app.format != ''),
	]
	note := if diff.document.text != '' {
		''
	} else if diff.note != '' {
		diff.note
	} else if app.path == '' {
		'Open the first executable to compare.'
	} else if diff.target == '' {
		'Choose or drop the second executable.'
	} else {
		'Compare the selected executables.'
	}
	children << code_panel('program-diff-${app.generation}-${diff.revision}', 'Differences',
		ui2.rect(11, report_y, frame.width - 22, math.max(frame.height - report_y - 11, 45)),
		diff.document, note, false)
	return panel(frame, children)
}

fn bookmark_field(id string, title string, value string, frame ui2.Rect, enabled bool) []ui2.Element {
	label_width := 80.0
	return [
		label(title, frame.x, frame.y, label_width, 30, 13, muted, true),
		ui2.Element{
			...ui2.text_field_with_change(id, '', value, ui2.rect(frame.x + label_width, frame.y,
				frame.width - label_width, 30), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             enabled
			autocorrect:         false
			accessibility_label: title
		},
	]
}

fn (app &Workbench) bookmark_item(index int, frame ui2.Rect) ui2.Element {
	mark := app.bookmarks.rows[index]
	selected := app.bookmarks.selected == index
	category := if mark.category == '' { mark.kind } else { '${mark.kind} / ${mark.category}' }
	title := '${mark.address}  ·  ${category}'
	return ui2.Element{
		...ui2.button_view('bookmark-row:${index}', frame, ui2.BoxStyle{
			bg: if selected { selected_bg } else { panel_bg }
		}, [
			label(title, 9, 2, frame.width - 18, 21, 13, if selected { accent } else { text_fg },
				true),
			label(mark.comment, 9, 23, frame.width - 18, 19, 12, muted, false),
		])
		enabled:             !app.bookmarks.busy
		accessibility_label: '${title} ${mark.comment}'
	}
}

fn (mut app Workbench) scroll_bookmarks() {
	app.bookmarks.scroll = ui2.scroll_offset(bookmark_list_id)
	layout := ui2.virtual_list_fixed(app.bookmarks.rows.len, bookmark_row_height, 0) or { return }
	next := layout.range(app.bookmarks.viewport, app.bookmarks.scroll, 3)
	if next.start != app.bookmarks.visible.start || next.end != app.bookmarks.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) bookmarks_panel(frame ui2.Rect) ui2.Element {
	marks := &app.bookmarks
	ready := marks.loaded && !marks.busy
	initializing := !has_workbench_project(app.path)
	mut children := [
		label('Bookmarks', 12, 9, frame.width - 138, 30, 15, text_fg, true),
	]
	if app.path == '' {
		children << label('Open an executable to use bookmarks.', 12, 43, frame.width - 24, 29,
			13, muted, false)
		return panel(frame, children)
	}
	children << if initializing {
		workspace_button('bookmark-init', 'Create Project', ui2.rect(frame.width - 126, 9,
			114, 30), true, app.format != '' && !marks.busy)
	} else {
		workspace_button('bookmark-reload', 'Reload', ui2.rect(frame.width - 97, 9, 85, 30),
			false, !marks.busy)
	}
	if !marks.loaded {
		children << ui2.label('', marks.note, ui2.rect(12, 46, frame.width - 24,
			math.max(frame.height - 56, 28)), ui2.TextStyle{ color: muted, size: 13, lines: 0, valign: .top })
		return panel(frame, children)
	}

	wide := frame.width >= 625
	identity := ready && marks.selected < 0
	field_width := if wide { (frame.width - 44) / 3 } else { frame.width - 24 }
	children << bookmark_field('bookmark-address', 'Address', marks.address,
		ui2.rect(12, 47, field_width, 30), identity)
	children << bookmark_field('bookmark-type', 'Type', marks.kind,
		ui2.rect(if wide { 22 + field_width } else { 12 }, if wide { 47 } else { 82 },
			field_width, 30), identity)
	children << bookmark_field('bookmark-category', 'Category', marks.category,
		ui2.rect(if wide { 32 + 2 * field_width } else { 12 }, if wide { 47 } else { 117 },
			field_width, 30), identity)
	comment_y := if wide { 82.0 } else { 152.0 }
	button_y := comment_y + 36
	children << bookmark_field('bookmark-comment', 'Comment', marks.comment, ui2.rect(12, comment_y,
		frame.width - 24, 30), ready)
	children << [
		workspace_button('bookmark-new', 'New', ui2.rect(12, button_y, 58, 30), false, ready),
		workspace_button('bookmark-save', if marks.selected < 0 {
			'Add Bookmark'
		} else {
			'Save Changes'
		},
			ui2.rect(77, button_y, 106, 30), true, ready),
		workspace_button('bookmark-remove', 'Remove', ui2.rect(190, button_y, 81, 30), false,
			ready && marks.selected >= 0),
	]
	note_y := button_y + 34
	note := if marks.note != '' {
		marks.note
	} else if marks.rows.len == 0 {
		'No bookmarks yet.'
	} else {
		'${marks.rows.len} bookmarks'
	}
	children << label(note, 12, note_y, frame.width - 24, 25, 13, muted, false)
	if marks.rows.len > 0 {
		list_y := note_y + 29
		layout := ui2.virtual_list_fixed(marks.rows.len, bookmark_row_height, 0) or { panic(err) }
		app.bookmarks.viewport = math.max(frame.height - list_y - 10, 1)
		app.bookmarks.visible = layout.range(marks.viewport, marks.scroll, 3)
		children << ui2.virtual_list(
			id:                  bookmark_list_id
			frame:               ui2.rect(11, list_y, frame.width - 22, marks.viewport)
			layout:              layout
			offset:              marks.scroll
			theme:               ui2.ComponentTheme{ background: panel_bg }
			accessibility_label: 'Project bookmarks'
			item:                fn [app] (index int, item_frame ui2.Rect) ui2.Element {
				return app.bookmark_item(index, item_frame)
			}
		) or { panic(err) }
	}
	return panel(frame, children)
}
