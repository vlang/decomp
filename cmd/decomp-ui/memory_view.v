module main

import math
import ui2

const memory_ranges_id = 'memory-ranges'
const memory_dump_id = 'memory-dump'
const memory_range_height = 66.0
const memory_row_height = 24.0
const memory_address_width = 143.0
const memory_byte_width = 27.0
const memory_ascii_x = 612.0
const memory_ascii_step = 8.0
const memory_dump_width = 752.0
const memory_match_bg = u32(0x503b21)
const memory_match_fg = u32(0xffdb8d)

fn (app &Workbench) memory_range_item(index int, frame ui2.Rect) ui2.Element {
	region := app.memory.ranges[index]
	active := index == app.memory.region
	start := '0x${region.start:x}'
	end := '0x${region.end:x}'
	permission := if region.relro { '${region.permissions} · RELRO' } else { region.permissions }
	fill := region.end - region.start - region.file_size
	backing := '${region.file_size} file bytes  ·  ${fill} zero-fill'
	return ui2.Element{
		...ui2.button_view('memory-region:${index}', frame, ui2.BoxStyle{
			bg:            if active { selected_bg } else { panel_bg }
			border_bottom: 1
			border_color:  border
		}, [
			label(start, 9, 3, frame.width - 105, 20, 13, if active { accent } else { text_fg }, true),
			ui2.label('', permission, ui2.rect(frame.width - 95, 3, 86, 20),
				ui2.TextStyle{ size: 11, color: muted, align: .right, font_family: ui2.code_editor_font_family() }),
			label('End ${end} (exclusive)', 9, 24, frame.width - 18, 18, 12, muted, false),
			label(backing, 9, 43, frame.width - 18, 18, 11, muted, false),
		])
		enabled:             !app.memory.reading
		accessibility_label: '${start} to ${end}, ${permission}, ${backing}'
	}
}

fn (mut app Workbench) scroll_memory_ranges() {
	app.memory.scroll = ui2.scroll_offset(memory_ranges_id)
	layout := ui2.virtual_list_fixed(app.memory.ranges.len, memory_range_height, 0) or { return }
	visible := layout.range(app.memory.viewport, app.memory.scroll, 3)
	if visible.start != app.memory.visible.start || visible.end != app.memory.visible.end {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) memory_ranges_panel(frame ui2.Rect) ui2.Element {
	count := app.memory.ranges.len
	mut children := [
		label(if app.memory.file { 'File Ranges' } else { 'Mapped Ranges' }, 12, 5,
			frame.width - 153, 27, 14, text_fg, true),
		ui2.label('', count.str(), ui2.rect(frame.width - 135, 5, 30, 27),
			ui2.TextStyle{ size: 12, color: muted, align: .right }),
		workspace_button('workspace-sections', 'Sections…',
			ui2.rect(frame.width - 99, 5, 87, 27), false, app.format != ''),
		workspace_button('workspace-relocations', 'Relocations…',
			ui2.rect(12, 38, 107, 27), false, app.format != ''),
		workspace_button('workspace-checksums', 'Checksums…',
			ui2.rect(125, 38, 104, 27), false, app.format != ''),
	]
	debug_y := if app.memory.alternate_ranges.len > 0 { 104.0 } else { 71.0 }
	list_y := debug_y + 35
	if app.memory.alternate_ranges.len > 0 {
		children << workspace_button('memory-switch-space', if app.memory.file {
			'Show Mapped Ranges'
		} else {
			'Show Unmapped File Ranges'
		}, ui2.rect(12, 71, 192, 27), false, !app.memory.reading)
	}
	children << workspace_button('workspace-debug-memory', 'Debug Memory…', ui2.rect(12, debug_y, 133, 27),
		false, app.format != '')
	if count > 0 {
		layout := ui2.virtual_list_fixed(count, memory_range_height, 0) or { panic(err) }
		app.memory.viewport = math.max(frame.height - list_y - 7, 1)
		app.memory.visible = layout.range(app.memory.viewport, app.memory.scroll, 3)
		children << ui2.virtual_list(
			id:                  memory_ranges_id
			frame:               ui2.rect(1, list_y, frame.width - 2, app.memory.viewport)
			layout:              layout
			offset:              app.memory.scroll
			theme:               ui2.ComponentTheme{ background: panel_bg }
			accessibility_label: if app.memory.file {
				'Unmapped file ranges'
			} else {
				'Mapped memory ranges'
			}
			item:                fn [app] (index int, row ui2.Rect) ui2.Element {
				return app.memory_range_item(index, row)
			}
		) or { panic(err) }
	} else if app.format != '' && !app.memory.map_loading && !app.memory.map_ready {
		children << workspace_button('memory-retry-map', 'Retry', ui2.rect(12, list_y, 65, 28), false, true)
	}
	return panel(frame, children)
}

fn memory_byte_x(column int) f64 {
	return memory_address_width + f64(column) * memory_byte_width + if column >= 8 {
		12.0
	} else {
		0.0
	}
}

fn memory_mono(text string, frame ui2.Rect, color u32, align ui2.Align, bold bool) ui2.Element {
	return ui2.label('', text, frame, ui2.TextStyle{
		size:        12
		color:       color
		align:       align
		font_family: ui2.code_editor_font_family()
		bold:        bold
	})
}

fn (memory &MemoryView) memory_hex_cell(index int, region MemoryRange, selection []MemorySelection, highlighted bool, frame ui2.Rect) ui2.Element {
	byte := memory.bytes[index]
	address := memory.page.start + u64(index)
	active := address == memory.selection
	in_range := selection.any(it.file == memory.file && address >= it.start && address < it.end)
	backed := address - region.start < region.file_size
	text := '${byte:02x}'
	caption := '${memory_location(address, memory.file)}, ${text}, ${if backed {
		'file backed'
	} else {
		'zero-fill'
	}}${if highlighted { ', search match' } else { '' }}'
	return ui2.Element{
		...ui2.button_view('memory-byte:${index}', frame, ui2.BoxStyle{
			bg:            if active || in_range {
				selected_bg
			} else if highlighted {
				memory_match_bg
			} else {
				workspace_bg
			}
			border_bottom: if highlighted && (active || in_range) { 2 } else { 0 }
			border_color:  memory_match_fg
			radius:        4
		}, [
			memory_mono(text, ui2.rect(0, 0, frame.width, frame.height),
				if active {
					accent
				} else if highlighted && !in_range {
					memory_match_fg
				} else if backed {
					text_fg
				} else {
					muted
				}, .center, active),
		])
		accessibility_label: caption
		tooltip:             caption
	}
}

fn (memory &MemoryView) memory_dump(frame ui2.Rect, highlights []bool, live bool) ui2.Element {
	region := if live { MemoryRange{} } else { memory.ranges[memory.region] }
	selection := memory.selected_ranges()
	mut cells := [
		memory_mono('Address', ui2.rect(12, 4, 126, memory_row_height), muted, .left, true),
		memory_mono('ASCII', ui2.rect(memory_ascii_x, 4, 122, memory_row_height), muted, .left, true),
	]
	for column in 0 .. 16 {
		cells << memory_mono('${column:x}', ui2.rect(memory_byte_x(column), 4,
			memory_byte_width, memory_row_height), muted, .center, true)
	}
	mut y := 32.0
	for start := 0; start < memory.bytes.len; start += 16 {
		end := math.min(start + 16, memory.bytes.len)
		address := memory.page.start + u64(start)
		cells << memory_mono('${address:016x}', ui2.rect(12, y, 126, memory_row_height),
			accent, .left, false)
		for index in start .. end {
			value := memory.bytes[index]
			glyph := if value >= 0x20 && value <= 0x7e { value } else { `.` }
			highlighted := highlights.len > 0 && highlights[index]
			byte_frame := ui2.rect(memory_byte_x(index - start), y + 1, memory_byte_width - 1, memory_row_height - 2)
			if live {
				cells << ui2.view('', byte_frame, ui2.BoxStyle{
					bg:     if highlighted {
						memory_match_bg
					} else {
						workspace_bg
					}
					radius: 2
				}, [
					memory_mono('${value:02x}', ui2.rect(0, 0, byte_frame.width, byte_frame.height),
						if highlighted { memory_match_fg } else { text_fg }, .center, highlighted),
				])
			} else {
				cells << memory.memory_hex_cell(index, region, selection, highlighted, byte_frame)
			}
			x := memory_ascii_x + f64(index - start) * memory_ascii_step
			if highlighted {
				cells << ui2.view('', ui2.rect(x, y + 1, memory_ascii_step, memory_row_height - 2),
					ui2.BoxStyle{ bg: memory_match_bg, radius: 2 }, [
						memory_mono(glyph.ascii_str(), ui2.rect(0, 0, memory_ascii_step, memory_row_height - 2),
							memory_match_fg, .center, false),
					])
			} else {
				cells << memory_mono(glyph.ascii_str(), ui2.rect(x, y, memory_ascii_step, memory_row_height),
					text_fg, .center, false)
			}
		}
		y += memory_row_height
	}
	canvas := ui2.view('', ui2.rect(0, 0, memory_dump_width, y + 8), ui2.BoxStyle{ bg: workspace_bg }, cells)
	return ui2.Element{
		...ui2.scroll_persistent(if live { 'debug-memory-dump' } else { memory_dump_id }, frame, workspace_bg, [canvas])
		accessibility_label: if live {
			'Captured process memory in hexadecimal and ASCII'
		} else if memory.file {
			'Unmapped file bytes in hexadecimal and ASCII'
		} else {
			'Mapped bytes in hexadecimal and ASCII'
		}
	}
}

fn (mut app Workbench) schedule_memory_reveal() {
	if !app.memory.reveal || app.memory.bytes.len == 0 {
		return
	}
	app.memory.reveal = false
	delta := int(app.memory.selection - app.memory.page.start)
	x := memory_byte_x(delta % 16)
	y := 32 + f64(delta / 16) * memory_row_height
	generation := app.generation
	selection := app.memory.selection
	region_y := f64(app.memory.region) * memory_range_height
	ui2.after(0.015, fn [x, y, generation, selection, region_y] () {
		current := workbench
		if current.generation == generation && current.page == .memory && current.memory.selection == selection {
			ui2.scroll_to_rect(memory_ranges_id, 0, region_y, 1, memory_range_height)
			ui2.scroll_to_rect(memory_dump_id, x, y, memory_byte_width, memory_row_height)
		}
	})
}

fn memory_selection_status(memory &MemoryView) string {
	ranges := memory.selected_ranges()
	if ranges.len == 1 {
		selection := ranges[0]
		length := selection.end - selection.start
		unit := if length == 1 { 'byte' } else { 'bytes' }
		return '${length} ${unit} selected · ${memory_location(selection.start, selection.file)}–0x${selection.end - 1:x}'
	}
	if ranges.len > 1 {
		mut length := u64(0)
		for range in ranges {
			length += range.end - range.start
		}
		return '${length} bytes selected across ${ranges.len} ranges'
	}
	region := memory.ranges[memory.region]
	index := int(memory.selection - memory.page.start)
	if memory.file { return 'File offset 0x${memory.selection:x}  ·  ${memory.bytes[index]:02x}' }
	delta := memory.selection - region.start
	backing := if delta < region.file_size {
		'File offset 0x${region.file_offset + delta:x}'
	} else {
		'Zero-fill'
	}
	return '0x${memory.selection:x}  ·  ${memory.bytes[index]:02x}  ·  ${backing}'
}

fn (mut app Workbench) memory_bytes_panel(frame ui2.Rect) ui2.Element {
	memory := &app.memory
	ready := memory.map_ready && memory.ranges.len > 0 && !memory.reading
	has_bytes := memory.bytes.len > 0
	wide := frame.width >= 390
	references_width := if wide { 112.0 } else { 89.0 }
	address := '0x${memory.selection:x}'
	title_type := if memory.file { 'Unmapped File Bytes' } else { 'Memory Bytes' }
	title := if has_bytes && frame.width >= 475 {
		end := memory.page.start + u64(memory.page.length) - 1
		'${title_type}  ·  0x${memory.page.start:x} – 0x${end:x}'
	} else {
		title_type
	}
	mut children := [
		label(title, 12, 5, frame.width - 132, 27, 14, text_fg, true),
		workspace_button('workspace-defined-data', 'Defined Data…', ui2.rect(frame.width - 114, 5, 102, 27),
			false, app.format != ''),
		ui2.Element{
			...ui2.text_field_with_change_and_submit(memory_address_id, 'memory-go',
				'Virtual address or file: offset', memory.query,
				ui2.rect(12, 40, frame.width - 90, 30), ui2.BoxStyle{ bg: header_bg, radius: 5 },
				ui2.TextStyle{ color: text_fg, size: 13 }, ui2.keyboard_default)
			enabled:             ready
			autocorrect:         false
			accessibility_label: 'Memory address'
		},
		workspace_button('memory-go', 'Go', ui2.rect(frame.width - 70, 40, 58, 30), true,
			ready && memory.query.trim_space() != ''),
		workspace_button('memory-prev', 'Previous', ui2.rect(12, 79, 69, 28), false,
			ready && memory.page_neighbor(false) != none),
		workspace_button('memory-next', 'Next', ui2.rect(87, 79, 48, 28), false,
			ready && memory.page_neighbor(true) != none),
		workspace_button('memory-references', if wide { 'Find References' } else { 'References' },
			ui2.rect(141, 79, references_width, 28), false, !memory.file && has_bytes && !app.references.busy),
	]
	if !memory.file && wide && has_bytes && app.function_index(address) >= 0 {
		children << workspace_button('memory-code', 'Open Code', ui2.rect(259, 79, 84, 28),
			false, true)
	}
	can_annotate := app.memory_data_address() != ''
	stacked := can_annotate && !wide
	if can_annotate {
		children << workspace_button('memory-annotate-data', 'Annotate Data…',
			ui2.rect(if stacked { 12 } else { 259 }, if stacked { 113 } else { 79 }, 117,
				28), false, !app.annotations.busy)
	}
	range_y := if stacked { 146.0 } else { 113.0 }
	children << [
		ui2.Element{
			...workspace_button('memory-select-range', if memory.match_selection.len > 0 {
				'Clear selection'
			} else {
				'Select range'
			}, ui2.rect(12, range_y, 110, 28), memory.selection_anchor != none, ready && has_bytes)
			tooltip: if memory.match_selection.len > 0 {
				'Clear the ranges selected from search results.'
			} else {
				'Anchor the current byte, then choose the other end of the range.'
			}
		},
		workspace_button('memory-search-selection', 'Search selection', ui2.rect(128, range_y, 134, 28),
			false, ready && memory.selected_ranges().len > 0 && !app.memory_search.busy),
	]
	show_toggle := app.memory_search.has_highlight_results()
	stack_toggle := show_toggle && frame.width < 450
	if show_toggle {
		children << diff_option('memory-highlight-matches', 'Highlight matches', app.memory_search.show_highlights,
			ui2.rect(if stack_toggle { 12 } else { 268 }, range_y + if stack_toggle {
				34.0
			} else {
				0.0
			},
				168, 28), true)
	}
	note := if app.path == '' {
		'Open an executable to inspect mapped bytes.'
	} else if memory.note != '' {
		memory.note
	} else if has_bytes {
		memory_selection_status(memory)
	} else if app.format == '' {
		app.status
	} else {
		'Select a mapped range or enter an address.'
	}
	note_y := range_y + 31 + if stack_toggle { 34.0 } else { 0.0 }
	children << label(note, 12, note_y, frame.width - 24, 25, 12, muted, false)
	if has_bytes {
		highlights := app.memory_search.memory_highlight_mask(memory.page, memory.file)
		children << memory.memory_dump(ui2.rect(11, note_y + 30, frame.width - 22,
			math.max(frame.height - note_y - 41, 1)), highlights, false)
		app.schedule_memory_reveal()
	}
	return panel(frame, children)
}

fn (mut app Workbench) memory_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 890
	minimum := if wide { 400.0 } else { 565.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('memory-panel-scroll', frame, workspace_bg, .vertical_only, [
			app.memory_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.memory_contents(frame, wide)
}

fn (mut app Workbench) memory_contents(frame ui2.Rect, wide bool) ui2.Element {
	range_width := if wide { math.min(315.0, frame.width * 0.3) } else { frame.width }
	range_height := if wide { frame.height } else { math.min(205.0, frame.height * 0.35) }
	bytes_frame := if wide {
		ui2.rect(range_width + 9, 0, frame.width - range_width - 9, frame.height)
	} else {
		ui2.rect(0, range_height + 9, frame.width, frame.height - range_height - 9)
	}
	return ui2.view('', frame, ui2.BoxStyle{ bg: workspace_bg }, [
		app.memory_ranges_panel(ui2.rect(0, 0, range_width, range_height)),
		app.memory_bytes_panel(bytes_frame),
	])
}
