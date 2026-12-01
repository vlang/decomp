module main

import math
import os
import ui2

fn (app &Workbench) memory_comparison_panel(frame ui2.Rect) ui2.Element {
	view := &app.memory_search.comparison
	width := frame.width
	stack := width < 730
	two_rows := width < 460
	actions_y := if stack { 39.0 } else { 8.0 }
	actions_x := if two_rows { 12.0 } else { width - 444 }
	second_y := actions_y + if two_rows { 33.0 } else { 0.0 }
	second_x := actions_x + if two_rows { 0.0 } else { 225.0 }
	info_y := second_y + 35
	has_selection := view.selected >= 0 && view.selected < view.rows.len
	mut children := [
		label('Search Memory Comparison', 12, 8, if stack { width - 24 } else { width - 462 }, 28, 15, text_fg, true),
		workspace_button('memory-search-compare-back', 'Back to Search', ui2.rect(actions_x, actions_y, 113, 28), false, true),
		workspace_button('memory-search-compare-open-source', 'Open Source', ui2.rect(actions_x + 119, actions_y, 100, 28), false, has_selection),
		workspace_button('memory-search-compare-open-target', 'Open Target', ui2.rect(second_x, second_y, 97, 28), false, has_selection),
		workspace_button('memory-search-compare-export', 'Export CSV…', ui2.rect(second_x + 103, second_y, 104, 28), false,
			view.rows.len > 0 && ui2.file_dialog_supported()),
	]
	for i, path in [app.path, view.target] {
		name := if i == 0 { 'Source' } else { 'Target' }
		children << ui2.Element{
			...label('${name} · ${os.file_name(path)}', 12, info_y + f64(i) * 22, width - 24, 22, 13, text_fg, false)
			tooltip: path
		}
	}
	summary := '${view.rows.len} ${view.mode} ${if view.rows.len == 1 { 'match' } else { 'matches' }}'
	skip_note := if view.skipped == 0 { '' } else { ' · ${view.skipped} unavailable in target' }
	children << label(summary + skip_note, 12, info_y + 46, width - 24, 22, 12, muted, false)
	y := info_y + 76
	children << view.comparison_match_list(ui2.rect(12, y, width - 24, math.max(frame.height - y - 12, 1)))
	return panel(frame, children)
}

fn (view &MemoryComparisonView) comparison_match_list(frame ui2.Rect) ui2.Element {
	width := frame.width
	narrow := width < 430
	header_height := if narrow { 44.0 } else { 24.0 }
	match_height := if narrow { 52.0 } else { 31.0 }
	half := if narrow { width } else { width / 2 }
	address_width := math.min(153.0, half * 0.55)
	target_x := if narrow { 0.0 } else { half }
	target_y := if narrow { 22.0 } else { 0.0 }
	columns := [ui2.rect(9, 0, address_width - 12, 23),
		ui2.rect(address_width, 0, half - address_width - 7, 23),
		ui2.rect(target_x + 9, target_y, address_width - 12, 23),
		ui2.rect(target_x + address_width, target_y, half - address_width - 7, 23)]
	titles := ['Source address', 'Source bytes', 'Target address', 'Target bytes']
	mut header := []ui2.Element{cap: 4}
	for i, area in columns {
		header << label(titles[i], area.x, area.y, area.width, area.height, 12, muted, true)
	}
	rows := view.rows
	selected := view.selected
	layout := ui2.virtual_list_fixed(rows.len, match_height, 0) or { panic(err) }
	list := ui2.virtual_list(
		id:                  memory_compare_list_id
		frame:               ui2.rect(0, header_height, width, math.max(frame.height - header_height, 1))
		layout:              layout
		offset:              ui2.scroll_offset(memory_compare_list_id)
		theme:               ui2.ComponentTheme{ background: workspace_bg }
		accessibility_label: 'Memory comparison matches'
		item:                fn [rows, columns, selected] (index int, row ui2.Rect) ui2.Element {
			hit := &rows[index]
			text := [hit.address, memory_search_preview(hit.previous_hex), hit.target_address,
				memory_search_preview(hit.hex)]
			mut cells := []ui2.Element{cap: 4}
			for i, area in columns {
				color := if i in [0, 2] {
					accent
				} else if i == 3 && hit.changed {
					memory_search_changed_fg
				} else {
					text_fg
				}
				cells << memory_mono(text[i], ui2.rect(area.x, area.y + 4, area.width, area.height), color, .left, false)
			}
			bg := if selected == index {
				selected_bg
			} else if index % 2 == 0 {
				workspace_bg
			} else {
				panel_bg
			}
			return ui2.Element{
				...ui2.button_view('${memory_compare_select_prefix}${index}', row, ui2.BoxStyle{ bg: bg }, cells)
				key:                 hit.address
				accessibility_label: 'Compare ${hit.address} to ${hit.target_address}'
				tooltip:             '${text[0]}  ${text[1]}\n${text[2]}  ${text[3]}'
			}
		}
	) or { panic(err) }
	return ui2.view('', frame, ui2.BoxStyle{ bg: workspace_bg }, [
		ui2.view('', ui2.rect(0, 0, width, header_height), ui2.BoxStyle{ bg: header_bg }, header),
		ui2.Element{ ...list, persistent_scrollbars: true },
	])
}
