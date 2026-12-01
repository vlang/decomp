module main

import ui2

const function_list_overscan = 3

fn (app &Workbench) function_list_layout() ui2.VirtualListLayout {
	return ui2.virtual_list_fixed(app.matches.len, row_height, 0) or { panic(err) }
}

fn (mut app Workbench) function_list() ui2.Element {
	layout := app.function_list_layout()
	frame := app.function_list_frame
	app.function_rows = layout.range(frame.height, app.scroll, function_list_overscan)
	return ui2.virtual_list(
		id:                  functions_id
		frame:               frame
		layout:              layout
		offset:              app.scroll
		overscan:            function_list_overscan
		theme:               ui2.ComponentTheme{ background: panel_bg }
		accessibility_label: 'Functions'
		item:                fn [app] (index int, item_frame ui2.Rect) ui2.Element {
			return app.function_item(index, item_frame)
		}
	) or { panic(err) }
}

fn (app &Workbench) function_list_needs_refresh() bool {
	if app.matches.len == 0 || app.function_list_frame.height <= 0 {
		return false
	}
	// ui2 binary-searches the row boundaries. Keep the mounted rows while they
	// still cover the viewport, including the rows built ahead of the scroll.
	visible := app.function_list_layout().range(app.function_list_frame.height, app.scroll, 0)
	return visible.start < app.function_rows.start || visible.end > app.function_rows.end
}

fn (mut app Workbench) scroll_functions() {
	app.scroll = ui2.scroll_offset(functions_id)
	if app.list_refresh_queued || !app.function_list_needs_refresh() {
		return
	}
	$if macos && !ios && !ui2_custom_rendering ? {
		app.list_refresh_queued = true
		queue_function_list_refresh()
	} $else {
		ui2.request_refresh()
	}
}
