module main

import ui2

fn test_function_list_renders_viewport_and_buffer_for_8000_functions() {
	mut app := Workbench{
		functions:           []Function{len: 8000, init: Function{ name: 'function_${index}' }}
		function_list_frame: ui2.rect(1, 80, 268, 10 * row_height)
	}
	app.filter_functions('')
	first := app.function_list()
	assert first.children.len == 14
	assert first.children[0].frame.height == 8000 * row_height
	assert first.children[1].id == 'function:0'
	assert first.children.last().id == 'function:12'

	app.scroll = 3 * row_height
	assert !app.function_list_needs_refresh()
	app.scroll += 1
	assert app.function_list_needs_refresh()

	app.scroll = 6400 * row_height + 1
	assert app.function_list_needs_refresh()
	middle := app.function_list()
	assert middle.children.len == 18
	assert middle.children[1].id == 'function:6397'
	assert middle.children[1].frame.y == 6397 * row_height
	assert middle.children.last().id == 'function:6413'
	assert !app.function_list_needs_refresh()

	app.scroll = 0
	assert app.function_list_needs_refresh()
	app.scroll = 8000 * row_height
	last := app.function_list()
	assert last.children.len == 14
	assert last.children[1].id == 'function:7987'
	assert last.children.last().id == 'function:7999'
	assert !app.function_list_needs_refresh()

	app.filter_functions('function_7999')
	filtered := app.function_list()
	assert app.scroll == 0
	assert filtered.children.len == 2
	assert filtered.children[0].frame.height == row_height
	assert filtered.children[1].id == 'function:7999'
	assert filtered.children[1].frame.y == 0
	assert !app.function_list_needs_refresh()

	app.filter_functions('')
	app.scroll = 6400 * row_height
	assert app.function_list_needs_refresh()
	app.function_list_frame = ui2.Rect{}
	assert !app.function_list_needs_refresh()
}
