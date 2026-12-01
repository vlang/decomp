module main

import ui2

const recovered_strings_query_id = 'recovered-strings-query'
const recovered_strings_page_size = 200

struct RecoveredString {
	address    string
	length     int
	kind       string
	value      string
	referenced bool
	writable   bool
	truncated  bool
}

struct ServiceStrings {
	strings []RecoveredString
	total   int
}

enum StringEncodingFilter {
	all
	utf8
	utf16
}

enum StringBrowserRequest {
	idle
	page
	details
}

struct StringBrowser {
mut:
	query           string
	applied_query   string
	applied_cursor  int
	encoding        StringEncodingFilter
	referenced_only bool
	loaded          bool
	pending         StringBrowserRequest
	rows            []RecoveredString
	total           int
	cursor          int
	selected        int = -1
	details         RecoveredString
	note            string
	details_error   string
	scroll          f64
	viewport        f64
	visible         ui2.VirtualListRange
}

fn (row RecoveredString) encoding_label() string {
	return if row.kind == 'utf16' { 'UTF-16LE' } else { 'UTF-8' }
}

fn (row RecoveredString) preview_text() string {
	value := row.value.replace('\r', '\\r').replace('\n', '\\n').replace('\t', '\\t')
	return if row.truncated { value + '…' } else { value }
}

fn (mut app Workbench) request_strings_page(cursor int) {
	if app.format == '' || app.string_browser.pending != .idle {
		return
	}
	browser := &app.string_browser
	encoding := if browser.encoding == .all { '' } else { browser.encoding.str() }
	app.string_browser.pending = .page
	app.string_browser.applied_query = browser.query
	app.string_browser.applied_cursor = cursor
	app.string_browser.note = 'Finding recovered strings…'
	if cursor == 0 {
		app.string_browser.rows = []
		app.string_browser.total = 0
		app.string_browser.cursor = 0
		app.string_browser.selected = -1
	}
	app.requests <- ServiceRequest{
		op:              'strings_page'
		grep:            browser.query
		encoding:        encoding
		referenced_only: browser.referenced_only
		cursor:          cursor
		limit:           recovered_strings_page_size
	}
}

fn (mut app Workbench) receive_strings_page(update Update) {
	app.string_browser.pending = .idle
	app.string_browser.loaded = true
	app.string_browser.note = update.err
	if update.err != '' {
		app.discard_result_selection(.strings)
		return
	}
	app.string_browser.rows = update.string_results.strings
	app.string_browser.total = update.string_results.total
	app.string_browser.cursor = update.cursor
	app.string_browser.selected = -1
	app.string_browser.scroll = 0
	ui2.scroll_to_offset(recovered_strings_list_id, 0)
	app.restore_result_selection(.strings)
	if app.string_browser.rows.len > 0 && app.string_browser.selected < 0 {
		app.select_recovered_string(0)
	}
}

fn (mut app Workbench) select_recovered_string(index int) {
	if app.string_browser.pending != .idle || index < 0 || index >= app.string_browser.rows.len
		|| index == app.string_browser.selected {
		return
	}
	row := app.string_browser.rows[index]
	app.string_browser.selected = index
	app.string_browser.details = row
	app.string_browser.details_error = ''
	if row.truncated {
		app.string_browser.pending = .details
		app.requests <- ServiceRequest{ op: 'string_details', address: row.address, encoding: row.kind }
	}
}

fn (mut app Workbench) receive_string_details(update Update) {
	app.string_browser.pending = .idle
	app.string_browser.details_error = update.err
	if update.err != '' {
		return
	}
	current := app.string_browser.details
	row := update.string_row
	if row.address == current.address && row.kind == current.kind && !row.truncated {
		app.string_browser.details = row
	} else {
		app.string_browser.details_error = 'String details did not match the selected result.'
	}
}

fn (mut app Workbench) handle_string_event(event string) bool {
	match event {
		'workspace-strings' {
			app.page = .strings
			if !app.string_browser.loaded {
				app.request_strings_page(0)
			}
		}
		recovered_strings_query_id {
			app.string_browser.query = ui2.text(recovered_strings_query_id)
		}
		'strings-search' { app.request_strings_page(0) }
		'strings-all', 'strings-utf8', 'strings-utf16', 'strings-referenced' {
			if app.string_browser.pending == .idle {
				match event {
					'strings-all' { app.string_browser.encoding = .all }
					'strings-utf8' { app.string_browser.encoding = .utf8 }
					'strings-utf16' { app.string_browser.encoding = .utf16 }
					else {
						app.string_browser.referenced_only = !app.string_browser.referenced_only
					}
				}
				app.request_strings_page(0)
			}
		}
		'strings-prev', 'strings-next' {
			if app.string_browser.query == app.string_browser.applied_query {
				delta := if event == 'strings-next' {
					recovered_strings_page_size
				} else {
					-recovered_strings_page_size
				}
				cursor := app.string_browser.cursor + delta
				if cursor >= 0 && cursor < app.string_browser.total {
					app.request_strings_page(cursor)
				}
			}
		}
		'strings-open-memory', 'strings-find-references' {
			if app.string_browser.selected >= 0 {
				address := app.string_browser.details.address
				if event == 'strings-open-memory' {
					app.open_memory_at(address)
				} else {
					app.show_incoming_references(address)
				}
			}
		}
		else {
			if !event.starts_with('string-row:') {
				return false
			}
			app.select_recovered_string(event.all_after(':').int())
		}
	}
	return true
}
