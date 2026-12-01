module main

import math
import ui2

fn comment_kind_label(kind string) string {
	return match kind {
		'function-comment' { 'Function' }
		'instruction-comment' { 'Instruction' }
		else { 'Data' }
	}
}

fn (app &Workbench) comment_item(index int, frame ui2.Rect) ui2.Element {
	row := app.comments.result.matches[index]
	active := index == app.comments.selected
	address := '${row.address}  ·  ${comment_kind_label(row.kind)}'
	return ui2.Element{
		...ui2.button_view('comments-row:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			memory_mono(address, ui2.rect(10, 3, frame.width - 20, 19),
				if active { accent } else { muted }, .left, active),
			label(row.text, 10, 23, frame.width - 20, 19, 13, text_fg, active),
		])
		enabled:             !app.comments.busy
		accessibility_label: '${address}, ${row.text}'
	}
}

fn (mut app Workbench) scroll_comments() {
	app.comments.scroll = ui2.scroll_offset(comments_list_id)
	view := &app.comments
	layout := ui2.virtual_list_fixed(view.result.matches.len, comment_row_height, 0) or { return }
	visible := layout.range(view.viewport, view.scroll, 3)
	if visible.start != view.visible.start || visible.end != view.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) comment_list(frame ui2.Rect) ui2.Element {
	layout := ui2.virtual_list_fixed(app.comments.result.matches.len, comment_row_height, 0) or { panic(err) }
	app.comments.viewport = frame.height
	app.comments.visible = layout.range(frame.height, app.comments.scroll, 3)
	return ui2.virtual_list(
		id:                  comments_list_id
		frame:               frame
		layout:              layout
		offset:              app.comments.scroll
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Matching comments'
		item:                fn [app] (index int, row ui2.Rect) ui2.Element {
			return app.comment_item(index, row)
		}
	) or { panic(err) }
}

fn (app &Workbench) comment_details_panel(frame ui2.Rect) ui2.Element {
	view := &app.comments
	row := app.selected_comment() or { return panel(frame, []) }
	code := app.function_index(row.function_address) >= 0
	mut children := [
		label('${comment_kind_label(row.kind)} comment  ·  ${row.address}', 10, 5,
			frame.width - 20, 25, 14, text_fg, true),
		workspace_button('comments-open', if code { 'Open Code' } else { 'Open Memory' },
			ui2.rect(10, 36, 105, 29), false, !view.busy),
		workspace_button('comments-edit', 'Edit Comment…', ui2.rect(121, 36, 119, 29), false,
			!view.busy && !app.annotations.busy && (code || row.kind == 'data-comment')),
	]
	if view.detail_note != '' {
		children << label(view.detail_note, 10, 72, frame.width - 20, 24, 12, muted, false)
		children << workspace_button('comments-retry', 'Retry', ui2.rect(10, 100, 64, 28), false,
			!view.busy)
	} else if view.detail_target == row.comment_target() {
		children << ui2.Element{
			...ui2.text_area('comment-full-${app.generation}-${row.kind}-${row.address}',
				view.detail_text, ui2.rect(9, 73, frame.width - 18, math.max(1, frame.height - 82)),
				ui2.BoxStyle{ bg: workspace_bg, radius: 4 },
				ui2.TextStyle{ color: text_fg, size: 14 })
			readonly:            true
			accessibility_label: 'Saved comment'
		}
	} else {
		children << label('Reading comment…', 10, 72, frame.width - 20, 24, 12, muted, false)
	}
	return panel(frame, children)
}

fn (mut app Workbench) comments_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 770
	minimum := if wide { 370.0 } else { 540.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('comments-scroll', frame, workspace_bg, .vertical_only, [
			app.comments_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.comments_contents(frame, wide)
}

fn (mut app Workbench) comments_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.comments
	ready := app.format != '' && !view.busy
	count := view.result.matches.len
	paged := view.result.total > comments_page_size
	may_page := ready && view.query == view.applied_query && view.category == view.applied_category
	mut children := [
		label('Comments', 12, 4, frame.width - 24, 28, 15, text_fg, true),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(comments_query_id, 'comments-search',
				'Filter by comment text or address', view.query, ui2.rect(12, 36, frame.width - 100, 30),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 13 },
				ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Filter comments'
		},
		workspace_button('comments-search', 'Search', ui2.rect(frame.width - 80, 36, 68, 30), true,
			ready),
		workspace_button('comments-filter:', 'All', ui2.rect(12, 74, 44, 29),
			view.category == '', ready),
		workspace_button('comments-filter:function-comment', 'Function', ui2.rect(62, 74, 67, 29),
			view.category == 'function-comment', ready),
		workspace_button('comments-filter:instruction-comment', 'Instruction', ui2.rect(135, 74, 83, 29),
			view.category == 'instruction-comment', ready),
		workspace_button('comments-filter:data-comment', 'Data', ui2.rect(224, 74, 47, 29),
			view.category == 'data-comment', ready),
	]
	if paged {
		children << [
			workspace_button('comments-prev', 'Previous', ui2.rect(frame.width - 144, 109, 72, 28),
				false, may_page && view.cursor > 0),
			workspace_button('comments-next', 'Next', ui2.rect(frame.width - 66, 109, 54, 28),
				false, may_page && view.cursor + count < view.result.total),
		]
	}
	summary := if view.busy {
		'Reading project comments…'
	} else if view.note != '' {
		view.note
	} else if paged {
		'${view.cursor + 1}–${view.cursor + count} of ${view.result.total} comments'
	} else if count > 0 {
		'${count} ${if count == 1 { 'comment' } else { 'comments' }}'
	} else if view.loaded {
		if view.applied_query == '' && view.applied_category == '' {
			'No saved comments in this program.'
		} else {
			'No comments match these filters.'
		}
	} else {
		app.status
	}
	children << label(summary, 12, 109, frame.width - if paged { 160 } else { 24 },
		28, 12, muted, false)
	if count > 0 {
		top := 144.0
		available := frame.height - top - 12
		list_width := if wide { (frame.width - 34) * 0.50 } else { frame.width - 24 }
		list_height := if wide { available } else { math.min(190.0, available * 0.46) }
		details := if wide {
			ui2.rect(list_width + 22, top, frame.width - list_width - 34, available)
		} else {
			ui2.rect(12, top + list_height + 8, list_width, available - list_height - 8)
		}
		children << app.comment_list(ui2.rect(12, top, list_width, list_height))
		children << app.comment_details_panel(details)
	}
	return panel(frame, children)
}
