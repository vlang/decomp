module main

import math
import os
import ui

const workspace_bg = u32(0x0d141e)
const panel_bg = u32(0x121c28)
const header_bg = u32(0x192635)
const border = u32(0x2b3b4e)
const text_fg = u32(0xe8f0fa)
const muted = u32(0x9aafc5)
const accent = u32(0x84c6ff)
const selected_bg = u32(0x203c58)

fn label(text string, x f64, y f64, width f64, height f64, size f64, color u32, bold bool) ui.Element {
	return ui.label('', text, ui.rect(x, y, math.max(width, 0), height), ui.TextStyle{
		color: color
		size:  size
		bold:  bold
	})
}

fn panel(frame ui.Rect, children []ui.Element) ui.Element {
	return ui.view('', frame, ui.BoxStyle{
		bg:            panel_bg
		border_color:  border
		border_left:   1
		border_top:    1
		border_right:  1
		border_bottom: 1
		radius:        6
	}, children)
}

fn toolbar(app &Workbench, width f64, height f64, accounts ui.SelectConfig, models ui.SelectConfig) ui.Element {
	title := if app.path == '' { 'No executable open' } else { os.file_name(app.path) }
	subtitle := if app.format == '' {
		app.path
	} else {
		'${app.format.to_upper()}  ·  ${app.architecture}  ·  ${app.path}'
	}
	narrow := width < narrow_toolbar_width
	title_x := if narrow { 14.0 } else { 321.0 }
	title_y := if narrow { 54.0 } else { 10.0 }
	title_width := if width < compact_toolbar_width {
		width - title_x - 16
	} else {
		accounts.frame.x - title_x - 14
	}
	return ui.view('', ui.rect(0, 0, width, height), ui.BoxStyle{ bg: panel_bg }, [
		ui.button('open', 'Open Binary…', ui.rect(14, 17, 120, 34), ui.BoxStyle{
			bg:     selected_bg
			radius: 6
		}, ui.TextStyle{ color: text_fg, size: 13, bold: true, align: .center }),
		navigation_button(app, ui.rect(144, 17, 36, 34), false),
		navigation_button(app, ui.rect(186, 17, 36, 34), true),
		ui.Element{
			...workspace_button('go-to-open', 'Go To…', ui.rect(232, 17, 77, 34), false,
				app.format != '' && !app.annotations.busy && !app.project_types.refreshing_project()
					&& !app.analysis_overrides.refreshing_project())
			tooltip: 'Go to an address or symbol (Command or Control + G)'
		},
		label(title, title_x, title_y, title_width, 24, 16, text_fg, true),
		label(subtitle, title_x, title_y + 25, title_width, 19, 12, muted, false),
		ui.select_box(accounts) or { panic(err) },
		ui.select_box(models) or { panic(err) },
	])
}

fn (app &Workbench) function_item(position int, frame ui.Rect) ui.Element {
	index := app.matches[position]
	function := app.functions[index]
	selected := index == app.selected
	title := if function.demangled == '' { function.name } else { function.demangled }
	return ui.Element{
		...ui.button_view('function:${index}', frame, ui.BoxStyle{
			bg: if selected { selected_bg } else { panel_bg }
		}, [
			ui.view('', ui.rect(0, 0, 3, frame.height), ui.BoxStyle{
				bg: if selected { accent } else { panel_bg }
			}, []ui.Element{}),
			label(title, 12, 4, frame.width - 24, 20, 13, text_fg, selected),
			ui.label('', function.address, ui.rect(12, 23, frame.width - 24, 16),
				ui.TextStyle{ color: if selected { accent } else { muted }, size: 11, font_family: ui.code_editor_font_family() }),
		])
		accessibility_label: '${title}, ${function.address}'
	}
}

fn (mut app Workbench) function_panel(frame ui.Rect) ui.Element {
	app.function_list_frame = ui.rect(1, 80, frame.width - 2, math.max(frame.height - 85, 0))
	count := if app.filter.trim_space() == '' {
		app.functions.len.str()
	} else {
		'${app.matches.len} / ${app.functions.len}'
	}
	mut children := [
		label('Functions', 12, 7, frame.width - 94, 23, 14, text_fg, true),
		ui.label('', count, ui.rect(frame.width - 79, 7, 66, 23),
			ui.TextStyle{ color: muted, size: 12, align: .right }),
		ui.Element{
			...ui.text_field_with_change_and_submit(filter_id, 'select-first-match',
				'Filter name or address', app.filter, ui.rect(10, 38, frame.width - 20, 32),
				ui.BoxStyle{ bg: header_bg, radius: 5 }, ui.TextStyle{ color: text_fg, size: 13 },
				ui.keyboard_default)
			enabled:             app.functions.len > 0
			autocorrect:         false
			accessibility_label: 'Filter functions by name or address'
		},
	]
	if app.matches.len > 0 {
		children << app.function_list()
	} else {
		message := if app.functions.len > 0 {
			'No matching functions'
		} else if app.unsupported_architecture() {
			'Unsupported architecture'
		} else {
			'No functions'
		}
		children << label(message, 12, 81, frame.width - 24, 25, 13, muted, false)
	}
	return panel(frame, children)
}

fn code_panel_note(id string, note string, frame ui.Rect, size f64) ui.Element {
	style := ui.TextStyle{ color: muted, size: size, lines: 0, valign: .top }
	if !note.contains('\n') {
		return ui.label('', note, frame, style)
	}
	// Keep multiline progress selectable and scrollable in the native window.
	return ui.Element{
		...ui.text_area('${id}-note', note, frame, ui.BoxStyle{ bg: panel_bg }, style)
		readonly: true
	}
}

fn code_panel(id string, title string, frame ui.Rect, document CodeDocument, note string, line_numbers bool, actions ...ui.Element) ui.Element {
	title_width := if actions.len > 0 { actions[0].frame.x - 14 } else { frame.width - 24 }
	mut header := [label(title, 11, 0, title_width, 33, 14, text_fg, true)]
	header << actions
	mut children := [
		ui.view('', ui.rect(1, 1, frame.width - 2, 33), ui.BoxStyle{ bg: header_bg }, header),
	]
	if document.text != '' {
		mut code_y := 35.0
		if note != '' && frame.height >= 140 {
			children << code_panel_note(id, note, ui.rect(16, 44, frame.width - 32, 53), 12)
			code_y = 104
		}
		editor := ui.code_editor(
			id:            id
			frame:         ui.rect(1, code_y, frame.width - 2, math.max(frame.height - code_y - 1, 1))
			text:          document.text
			font_size:     code_font_size
			line_numbers:  line_numbers
			read_only:     true
			highlight:     false
			current_line:  false
			indent_guides: false
			bordered:      false
			label:         title
			theme:         code_theme()
		) or { panic(err) }
		children << apply_code_runs(editor, ui.code_editor_text_id(id), document.runs)
	} else {
		children << code_panel_note(id, note, ui.rect(16, 46, frame.width - 32,
			math.max(frame.height - 55, 18)), 13)
	}
	return panel(frame, children)
}

fn build() ui.Element {
	mut app := unsafe { workbench }
	app.collect_updates()
	app.debug_memory.collect()
	app.collect_translation()
	app.schedule_translation_clock()
	app.collect_parity_updates()
	app.collect_annotation_write()
	app.collect_project_types()
	app.collect_analysis_overrides()
	bounds := ui.bounds()
	width := math.max(bounds.width, 310)
	height := math.max(bounds.height, 275)
	side := math.min(270.0, width * 0.34)
	main_x := side + 23
	main_width := width - main_x - 12
	toolbar_height := if width < narrow_toolbar_width {
		151.0
	} else if width < compact_toolbar_width {
		105.0
	} else {
		67.0
	}
	body_y := toolbar_height + workspace_tab_height(width) + 9
	body_height := height - body_y - 39
	stacked := width < 870
	first_width := if stacked { main_width } else { (main_width - 9) * 0.47 }
	first_height := if stacked { (body_height - 9) / 2 } else { body_height }
	second := if stacked {
		ui.rect(main_x, body_y + first_height + 9, main_width, first_height)
	} else {
		ui.rect(main_x + first_width + 9, body_y, main_width - first_width - 9, body_height)
	}
	selection := '${app.generation}-${app.selected}'
	accounts := app.translation_account_picker(bounds)
	models := app.translation_model_picker(bounds)
	mut children := [
		toolbar(app, width, toolbar_height, accounts, models),
		workspace_tabs(app.page, toolbar_height, width),
	]
	tool_frame := ui.rect(13, body_y, width - 26, body_height)
	app.function_list_frame = ui.Rect{}
	match app.page {
		.code {
			children << app.function_panel(ui.rect(13, body_y, side, body_height))
			mut actions := []ui.Element{}
			if first_width >= 446 && app.selected >= 0 {
				actions << ui.Element{
					...workspace_button('instruction-info-open', 'Info…',
						ui.rect(first_width - 344, 3, 56, 27), false, true)
					tooltip: 'Instruction Info (Command or Control + I)'
				}
			}
			if first_width >= 415 && app.selected >= 0 {
				actions << workspace_button('workspace-function-tags', 'Tags…',
					ui.rect(first_width - 282, 3, 64, 27), false, true)
			}
			if first_width >= 335 && app.selected >= 0 {
				actions << workspace_button('annotate-selection', 'Annotate…',
					ui.rect(first_width - 212, 3, 89, 27), false, true)
			}
			if first_width >= 240 && app.selected >= 0 {
				actions << workspace_button('references-selection', 'Find References',
					ui.rect(first_width - 117, 3, 109, 27), false, !app.references.busy)
			}
			listing := app.memory_search.highlight_listing(app.listing)
			children << code_panel('listing-${selection}', 'Disassembly',
				ui.rect(main_x, body_y, first_width, first_height), listing,
				if app.listing.text != '' {
					''
				} else if app.listing_note != '' {
					app.listing_note
				} else {
					'Select a function to view its instructions.'
				}, false, ...actions)
			app.schedule_listing_reveal('listing-${selection}')
			children << app.decompiler_panel(selection, second)
		}
		.instruction_info { children << app.instruction_info_panel(tool_frame) }
		.comments { children << app.comments_panel(tool_frame) }
		.annotations {
			if app.annotations.data_address != '' {
				children << app.annotation_panel(tool_frame)
			} else {
				children << app.function_panel(ui.rect(13, body_y, side, body_height))
				children << app.annotation_panel(ui.rect(main_x, body_y, main_width, body_height))
			}
		}
		.function_tags {
			if width >= 880 {
				children << app.function_panel(ui.rect(13, body_y, side, body_height))
				children << app.function_tags_panel(ui.rect(main_x, body_y, main_width, body_height))
			} else {
				children << app.function_tags_panel(tool_frame)
			}
		}
		.types { children << app.project_types_panel(tool_frame) }
		.analysis_overrides { children << app.analysis_overrides_panel(tool_frame) }
		.control_flow {
			if width >= 600 {
				children << app.function_panel(ui.rect(13, body_y, side, body_height))
				children << app.control_flow_panel(ui.rect(main_x, body_y, main_width, body_height))
			} else {
				children << app.control_flow_panel(tool_frame)
			}
		}
		.call_tree {
			if width >= 660 {
				children << app.function_panel(ui.rect(13, body_y, side, body_height))
				children << app.call_tree_panel(ui.rect(main_x, body_y, main_width, body_height))
			} else {
				children << app.call_tree_panel(tool_frame)
			}
		}
		.references { children << app.references_panel(tool_frame) }
		.defined_data { children << app.defined_data_panel(tool_frame) }
		.relocations { children << app.relocations_panel(tool_frame) }
		.memory { children << app.memory_panel(tool_frame) }
		.debug_memory { children << app.debug_memory_panel(tool_frame) }
		.checksums { children << app.checksums_panel(tool_frame) }
		.sections { children << app.sections_panel(tool_frame) }
		.memory_search {
			app.request_memory_search_seed()
			app.request_memory_pattern_preview()
			children << app.memory_search_panel(tool_frame)
		}
		.program_text { children << app.program_text_panel(tool_frame) }
		.scalars { children << app.scalar_search_panel(tool_frame) }
		.strings { children << app.string_browser_panel(tool_frame) }
		.symbols { children << app.symbol_browser_panel(tool_frame) }
		.function_comparison { children << app.function_comparison_panel(tool_frame) }
		.program_diff { children << app.program_diff_panel(tool_frame) }
		.transfer { children << app.transfer_panel(tool_frame) }
		.bookmarks { children << app.bookmarks_panel(tool_frame) }
	}
	children << label(app.status, 14, height - 34, width - 28, 27, 12, muted, false)
	if app.function_tags.deleting {
		children << ui.alert_dialog(app.tag_delete_alert(ui.rect(0, 0, width, height))) or { panic(err) }
	} else if app.go_to.open {
		children << app.go_to_dialog(ui.rect(0, 0, width, height))
	} else if accounts.state.open {
		children << ui.select_popup(accounts) or { panic(err) }
	} else if models.state.open {
		children << ui.select_popup(models) or { panic(err) }
	}
	return ui.screen(workspace_bg, children)
}
