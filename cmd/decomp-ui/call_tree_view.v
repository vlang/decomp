module main

import math
import ui2

const call_tree_row_height = 46.0

fn (link CallTreeLink) title() string {
	if link.name != '' { return link.name }
	if link.target != '' { return link.target }
	if link.slot != '' { return 'Pointer at ${link.slot}' }
	return 'Unresolved target'
}

fn (row CallTreeRow) caption() string {
	link := row.link
	kind := match link.kind {
		'tail-call' { 'Tail call' }
		'indirect-call' { 'Indirect call' }
		else { 'Call' }
	}
	mut parts := []string{}
	if link.function != '' { parts << link.function }
	parts << '${kind} at ${link.site}'
	if row.recursive { parts << 'Recursive' }
	if link.library != '' { parts << link.library }
	return parts.join('  ·  ')
}

fn (pane &CallTreePane) item(side int, index int, frame ui2.Rect) ui2.Element {
	row := pane.rows[index]
	inset := 8 + math.min(f64(row.depth) * 16, frame.width * 0.35)
	action := 'call-tree:${side}'
	if row.kind == .message {
		return label(row.note, frame.x + inset, frame.y, frame.width - inset - 8,
			frame.height, 12, muted, false)
	}
	if row.kind in [.more, .retry] {
		title := if row.kind == .retry { 'Retry · ${row.note}' } else { row.note }
		return workspace_button('${action}:load:${index}', title,
			ui2.rect(frame.x + inset, frame.y + 8, frame.width - inset - 12, 30), false,
			pane.pending == '')
	}
	active := pane.selected == row.key
	name := row.link.title()
	detail := row.caption()
	row_width := frame.width - inset - 30
	mut items := [
		ui2.Element{
			...ui2.button_view('${action}:select:${index}', ui2.rect(inset + 28, 0, row_width, frame.height),
				ui2.BoxStyle{ bg: if active { selected_bg } else { panel_bg }, radius: 4 }, [
					label(name, 7, 2, row_width - 14, 23, 13, text_fg, active),
					label(detail, 7, 24, row_width - 14, 18, 11, muted, false),
				])
			accessibility_label: '${name}, ${detail}'
			tooltip:             '${name} · ${detail}'
		},
	]
	branch := pane.branches[row.link.function] or { CallTreeBranch{} }
	expanded := pane.expanded[row.key]
	if row.link.function != '' && !row.recursive && (expanded || !branch.loaded || branch.total > 0) {
		items << ui2.Element{
			...workspace_button('${action}:expand:${index}', if expanded { '▾' } else { '▸' },
				ui2.rect(inset, 9, 25, 26), false, pane.pending == '')
			accessibility_label: '${if expanded { 'Collapse' } else { 'Expand' }} ${name} at ${row.link.site}'
		}
	}
	return ui2.view('', frame, ui2.BoxStyle{ bg: panel_bg }, items)
}

fn (mut app Workbench) scroll_call_tree(side int) {
	mut pane := app.call_tree.pane(side)
	pane.scroll = ui2.scroll_offset(call_tree_list_id(side))
	layout := ui2.virtual_list_fixed(pane.rows.len, call_tree_row_height, 0) or { return }
	visible := layout.range(pane.viewport, pane.scroll, 3)
	if visible.start != pane.visible.start || visible.end != pane.visible.end {
		ui2.request_refresh()
	}
}

fn (mut pane CallTreePane) call_tree_pane(side int, frame ui2.Rect) ui2.Element {
	title := if side == 0 { 'Callers' } else { 'Callees' }
	relative := if side == 0 { 'caller' } else { 'callee' }
	selection := pane.selected_link() or { CallTreeLink{} }
	action := 'call-tree:${side}'
	mut children := [
		label(title, 12, 5, frame.width - 213, 29, 14, text_fg, true),
		ui2.Element{
			...workspace_button('${action}:site', 'Open Site', ui2.rect(frame.width - 195, 7, 75, 27),
				false, selection.site != '')
			accessibility_label: 'Open ${call_tree_scopes[side]} call site'
		},
		ui2.Element{
			...workspace_button('${action}:function', 'Open Function', ui2.rect(frame.width - 114, 7, 104, 27),
				false, selection.function != '')
			accessibility_label: 'Open ${relative} function'
		},
	]
	if pane.rows.len > 0 {
		layout := ui2.virtual_list_fixed(pane.rows.len, call_tree_row_height, 0) or { panic(err) }
		pane.viewport = math.max(frame.height - 44, 1)
		pane.visible = layout.range(pane.viewport, pane.scroll, 3)
		children << ui2.virtual_list(
			id:                  call_tree_list_id(side)
			frame:               ui2.rect(1, 38, frame.width - 2, pane.viewport)
			layout:              layout
			offset:              pane.scroll
			theme:               ui2.ComponentTheme{ background: panel_bg }
			accessibility_label: title
			item:                fn [pane, side] (index int, row ui2.Rect) ui2.Element {
				return pane.item(side, index, row)
			}
		) or { panic(err) }
	} else {
		children << label('Select a function to see its calls.', 12, 40, frame.width - 24, 26,
			12, muted, false)
	}
	return panel(frame, children)
}

fn (mut app Workbench) call_tree_contents(frame ui2.Rect, wide bool) ui2.Element {
	title := if app.selected < 0 {
		'Call Tree'
	} else {
		f := app.functions[app.selected]
		name := if f.demangled == '' { f.name } else { f.demangled }
		'${name}  ·  ${f.address}'
	}
	x := if wide { (frame.width + 9) / 2 } else { 0.0 }
	y := if wide { 36.0 } else { (frame.height + 45) / 2 }
	return ui2.view('', frame, ui2.BoxStyle{ bg: workspace_bg }, [
		label(title, 2, 0, frame.width - 4, 29, 15, text_fg, true),
		app.call_tree.incoming.call_tree_pane(0,
			ui2.rect(0, 36, if wide { x - 9 } else { frame.width }, if wide {
				frame.height - 36
			} else {
				y - 45
			})),
		app.call_tree.outgoing.call_tree_pane(1, ui2.rect(x, y, frame.width - x, frame.height - y)),
	])
}

fn (mut app Workbench) call_tree_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 640
	minimum := if wide { 240.0 } else { 420.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('call-tree-panel', frame, workspace_bg, .vertical_only, [
			app.call_tree_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.call_tree_contents(frame, wide)
}
