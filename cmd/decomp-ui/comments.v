module main

import ui2

const comments_query_id = 'comments-query'
const comments_list_id = 'comments-results'
const comments_page_size = 100
const comment_row_height = 47.0

struct CommentsView {
mut:
	query            string
	category         string
	applied_query    string
	applied_category string
	cursor           int
	result           ServiceProgramText
	selected         int = -1
	loaded           bool
	busy             bool
	reading          bool
	note             string
	detail_target    AnnotationTarget
	detail_text      string
	detail_note      string
	scroll           f64
	viewport         f64
	visible          ui2.VirtualListRange
}

fn (row ProgramTextHit) comment_target() AnnotationTarget {
	return AnnotationTarget{
		address:     row.address
		instruction: row.kind == 'instruction-comment'
		data:        row.kind == 'data-comment'
	}
}

fn (app &Workbench) selected_comment() ?ProgramTextHit {
	view := &app.comments
	if view.selected < 0 || view.selected >= view.result.matches.len { return none }
	return view.result.matches[view.selected]
}

fn (mut app Workbench) request_comments(cursor int) {
	if app.format == '' || app.comments.busy { return }
	app.comments.busy = true
	app.comments.note = ''
	app.requests <- ServiceRequest{
		op:       'comments_page'
		grep:     app.comments.query
		category: app.comments.category
		cursor:   cursor
		limit:    comments_page_size
	}
}

fn (mut app Workbench) request_comment_details() {
	view := &app.comments
	if view.busy || view.reading { return }
	row := app.selected_comment() or { return }
	target := row.comment_target()
	if target == view.detail_target { return }
	app.comments.reading = true
	app.requests <- annotation_request(target, 'comments')
}

fn (mut app Workbench) select_comment(index int) {
	if index != app.comments.selected {
		app.comments.selected = index
		app.comments.detail_target = AnnotationTarget{}
		app.comments.detail_text = ''
		app.comments.detail_note = ''
	}
	app.request_comment_details()
}

fn (mut app Workbench) receive_comments(update Update) {
	app.comments.busy = false
	if update.err != '' {
		app.comments.note = update.err
		app.discard_result_selection(.comments)
		return
	}
	if update.cursor > 0 && update.cursor >= update.program_text.total {
		app.request_comments(0)
		return
	}
	app.comments.applied_query = app.comments.query
	app.comments.applied_category = app.comments.category
	app.comments.result = update.program_text
	app.comments.cursor = update.cursor
	app.comments.loaded = true
	app.comments.selected = -1
	app.comments.detail_target = AnnotationTarget{}
	app.comments.detail_text = ''
	app.comments.detail_note = ''
	app.comments.scroll = 0
	ui2.scroll_to_offset(comments_list_id, 0)
	app.restore_result_selection(.comments)
	if app.comments.selected < 0 && app.comments.result.matches.len > 0 {
		app.select_comment(0)
	}
}

fn (mut app Workbench) receive_comment_details(update Update) {
	app.comments.reading = false
	row := app.selected_comment() or { return }
	if row.comment_target() == update.annotation_target {
		app.comments.detail_target = update.annotation_target
		app.comments.detail_text = update.annotations.comment
		app.comments.detail_note = update.err
	} else if app.page == .comments {
		app.request_comment_details()
	}
}

fn (mut app Workbench) show_comments() {
	app.page = .comments
	if app.comments.loaded {
		app.request_comment_details()
	} else {
		app.request_comments(0)
	}
}

fn (mut app Workbench) open_comment(row ProgramTextHit, edit bool) {
	index := app.function_index(row.function_address)
	if edit {
		if app.annotations.busy { return }
		if row.kind == 'data-comment' {
			app.show_data_annotations(row.address)
		} else if index >= 0 {
			app.select_function(index)
			app.show_annotations(if row.kind == 'instruction-comment' { row.address } else { '' })
		}
	} else if index >= 0 {
		app.open_reference_location(index, row.address)
	} else {
		app.open_memory_at(row.address)
	}
}

fn (mut app Workbench) handle_comments_event(event string) bool {
	if event == 'workspace-comments' {
		app.show_comments()
		return true
	}
	if app.page != .comments || !event.starts_with('comments-') { return false }
	view := &app.comments
	if view.busy { return true }
	match event {
		comments_query_id { app.comments.query = ui2.text(comments_query_id) }
		'comments-search' { app.request_comments(0) }
		'comments-prev' {
			if view.cursor > 0 { app.request_comments(view.cursor - comments_page_size) }
		}
		'comments-next' {
			next := view.cursor + view.result.matches.len
			if next < view.result.total { app.request_comments(next) }
		}
		'comments-open', 'comments-edit' {
			row := app.selected_comment() or { return true }
			app.open_comment(row, event == 'comments-edit')
		}
		'comments-retry' {
			app.comments.detail_target = AnnotationTarget{}
			app.comments.detail_note = ''
			app.request_comment_details()
		}
		else {
			if event.starts_with('comments-filter:') {
				app.comments.category = event.all_after(':')
				app.request_comments(0)
			} else if event.starts_with('comments-row:') {
				index := event.all_after(':').int()
				if index >= 0 && index < view.result.matches.len { app.select_comment(index) }
			} else {
				return false
			}
		}
	}
	return true
}
