module main

import math
import ui2

const flow_taken_color = u32(0x77d4a5)
const flow_not_taken_color = u32(0xebba85)
const flow_table_color = u32(0xb9adff)

fn flow_edge_color(kind string) u32 {
	return match kind {
		'taken' { flow_taken_color }
		'not-taken' { flow_not_taken_color }
		'table', 'tail_call', 'call', 'indirect_call' { flow_table_color }
		else { accent }
	}
}

fn flow_edge_name(kind string) string {
	return match kind {
		'taken' { 'Taken' }
		'not-taken' { 'Not taken' }
		'fallthrough' { 'Fallthrough' }
		'tail_call' { 'Tail call' }
		'ret' { 'Return' }
		else { kind.replace('_', ' ').capitalize() }
	}
}

fn (link FlowLink) caption() string {
	if link.cases.len == 0 {
		return flow_edge_name(link.kind)
	}
	mut ranges := []string{}
	mut first := link.cases[0]
	mut last := first
	for value in link.cases[1..] {
		if value != last + 1 {
			ranges << if first == last { first.str() } else { '${first}–${last}' }
			first = value
		}
		last = value
	}
	ranges << if first == last { first.str() } else { '${first}–${last}' }
	return if link.cases.len == 1 { 'Case ${ranges[0]}' } else { 'Cases ${ranges.join(', ')}' }
}

fn scaled_flow_rect(frame ui2.Rect, scale f64, inset f64) ui2.Rect {
	return ui2.rect(inset + frame.x * scale, frame.y * scale, frame.width * scale, frame.height * scale)
}

fn flow_rect_visible(frame ui2.Rect, viewport ui2.Rect) bool {
	return frame.x < viewport.x + viewport.width && frame.y < viewport.y + viewport.height
		&& frame.x + frame.width > viewport.x && frame.y + frame.height > viewport.y
}

fn flow_node_label(text string, x f64, y f64, width f64, height f64, scale f64, color u32, mono bool, bold bool) ui2.Element {
	return ui2.label('', text, ui2.rect(x * scale, y * scale, width * scale, height * scale),
		ui2.TextStyle{
			size:        (if mono { 11.5 } else { 13.0 }) * scale
			color:       color
			bold:        bold
			font_family: if mono { ui2.code_editor_font_family() } else { '' }
		})
}

fn (flow &ControlFlowView) flow_node(index int, frame ui2.Rect, scale f64) ui2.Element {
	node := flow.layout.nodes[index]
	selected := flow.selected == index
	is_entry := flow.layout.entry == index
	title := if is_entry { '${node.address}  ·  Entry' } else { node.address }
	mut detail := 'Outside function'
	mut items := [flow_node_label(title, 11, 5, flow_node_width - 22, 25, scale, accent, true, true)]
	mut warning := false
	if node.block >= 0 {
		block := flow.graph.blocks[node.block]
		count := math.min(block.instructions.len, flow_preview_lines)
		for line, instruction in block.instructions[..count] {
			items << flow_node_label(instruction.text, 11, 30 + f64(line) * 17,
				flow_node_width - 22, 17, scale, text_fg, true, false)
		}
		warning = block.unresolved
		detail = if warning { 'Unresolved transfer' } else { flow_edge_name(block.end) }
		if count < block.instructions.len {
			more := block.instructions.len - count
			detail += if more == 1 { '  ·  +1 instruction' } else { '  ·  +${more} instructions' }
		}
	}
	items << flow_node_label(detail, 11, frame.height / scale - 26, flow_node_width - 22, 21,
		scale, if warning { flow_not_taken_color } else { muted }, false, false)
	return ui2.Element{
		...ui2.button_view('flow-node:${index}', frame, ui2.BoxStyle{
			bg:            if selected { selected_bg } else { panel_bg }
			border_color:  if selected {
				accent
			} else if warning {
				flow_not_taken_color
			} else {
				border
			}
			border_left:   1
			border_right:  1
			border_top:    1
			border_bottom: 1
			radius:        7 * scale
		}, items)
		accessibility_label: '${title}, ${detail}'
	}
}

fn draw_flow_link(link FlowLink, frame ui2.Rect, scale f64, selected int) []ui2.Element {
	mut points := []ui2.PathPoint{cap: link.points.len}
	for point in link.points {
		points << ui2.path_point((point.x - link.frame.x) * scale, (point.y - link.frame.y) * scale)
	}
	mut path := ui2.path_polyline(points, false)
	tip := points.last()
	wing := 5 * scale
	path << [ui2.path_move_to(tip.x - wing, tip.y - 2 * wing), ui2.path_line_to(tip.x, tip.y),
		ui2.path_line_to(tip.x + wing, tip.y - 2 * wing)]
	color := flow_edge_color(link.kind)
	highlighted := link.source == selected || link.target == selected
	mut elements := [
		ui2.shape('', frame, path, ui2.ShapeStyle{
			stroke:         color
			stroke_width:   (if highlighted { 2.2 } else { 1.4 }) * scale
			stroke_opacity: if highlighted { 1.0 } else { 0.65 }
			line_join:      .round
			line_cap:       .round
		}),
	]
	if highlighted && scale >= 0.8 && link.points.len == 4
		&& link.kind in ['taken', 'not-taken', 'call', 'indirect_call'] {
		elements << label(link.caption(), frame.x + tip.x + 8 * scale, frame.y + tip.y - 22 * scale,
			90 * scale, 18 * scale, 11 * scale, color, false)
	}
	return elements
}

fn (mut app Workbench) flow_canvas(frame ui2.Rect) ui2.Element {
	flow := &app.flow
	scale := flow.scale()
	inset := math.max(0, (frame.width - flow.layout.width * scale) / 2)
	app.flow.viewport = frame
	app.flow.drawn_x = ui2.scroll_horizontal_offset(flow_scroll_id)
	app.flow.drawn_y = ui2.scroll_offset(flow_scroll_id)
	visible := ui2.rect(flow.drawn_x - flow_overscan, flow.drawn_y - flow_overscan,
		frame.width + 2 * flow_overscan, frame.height + 2 * flow_overscan)
	mut elements := [
		ui2.view('', ui2.rect(0, 0, math.max(frame.width, flow.layout.width * scale),
			math.max(frame.height, flow.layout.height * scale)), ui2.BoxStyle{ transparent: true }, []ui2.Element{}),
	]
	for link in flow.layout.links {
		bounds := scaled_flow_rect(link.frame, scale, inset)
		if flow_rect_visible(bounds, visible) {
			elements << draw_flow_link(link, bounds, scale, flow.selected)
		}
	}
	for i, node in flow.layout.nodes {
		bounds := scaled_flow_rect(node.frame, scale, inset)
		if flow_rect_visible(bounds, visible) {
			elements << flow.flow_node(i, bounds, scale)
		}
	}
	app.schedule_flow_reveal()
	return ui2.Element{
		...ui2.scroll_persistent(flow_scroll_id, frame, workspace_bg, elements)
		accessibility_label: 'Control flow graph'
	}
}

fn (flow &ControlFlowView) flow_neighbors(frame ui2.Rect) ui2.Element {
	mut rows := []ui2.Element{}
	for i, link in flow.layout.links {
		if link.source != flow.selected && link.target != flow.selected {
			continue
		}
		outgoing := link.source == flow.selected
		neighbor := if outgoing { link.target } else { link.source }
		direction := if outgoing { '→' } else { '←' }
		address := flow.layout.nodes[neighbor].address
		title := '${direction} ${address}  ·  ${link.caption()}'
		// The same neighbor can appear as an incoming and an outgoing edge.
		y := f64(rows.len) * 30
		rows << ui2.Element{
			...ui2.button_view('flow-neighbor:${neighbor}/${i}', ui2.rect(0, y, frame.width, 28),
				ui2.BoxStyle{ bg: header_bg, radius: 4 }, [
					label(title, 8, 0, frame.width - 16, 28, 12, flow_edge_color(link.kind), false),
				])
			key:                 '${link.source}:${link.target}:${link.kind}'
			accessibility_label: title
		}
	}
	if rows.len == 0 {
		rows << label('No recovered edges', 6, 0, frame.width - 12, 26, 12, muted, false)
	}
	return ui2.scroll_with_mode('flow-edges', frame, panel_bg, .vertical_only, rows)
}

fn (flow &ControlFlowView) flow_inspector(frame ui2.Rect) ui2.Element {
	node := flow.layout.nodes[flow.selected]
	title := if node.block < 0 {
		'External target ${node.address}'
	} else {
		'Block ${node.address}'
	}
	mut text := []string{}
	mut note := 'Outside the selected function.'
	if node.block >= 0 {
		block := flow.graph.blocks[node.block]
		for instruction in block.instructions {
			text << '${instruction.address}  ${instruction.text}'
		}
		note = if block.unresolved { 'Unresolved transfer' } else { flow_edge_name(block.end) }
	}
	edges_height := math.min(175.0, math.max(48.0, frame.height * 0.32))
	code_height := frame.height - edges_height - 30
	return panel(frame, [
		code_panel('flow-block-${flow.address}-${flow.selected}', title,
			ui2.rect(1, 1, frame.width - 2, code_height), CodeDocument{ text: text.join('\n') },
			if text.len == 0 { note } else { '' }, false),
		label('Edges  ·  ${note}', 10, code_height + 3, frame.width - 20, 25, 12, muted, true),
		flow.flow_neighbors(ui2.rect(9, code_height + 27, frame.width - 18, edges_height)),
	])
}

fn (mut app Workbench) control_flow_panel(frame ui2.Rect) ui2.Element {
	address := app.selected_function_address()
	if address == '' || app.flow.address != address || app.flow.layout.nodes.len == 0 {
		note := if address == '' {
			'Select a function to view its control flow.'
		} else if app.flow.address != address {
			'Loading control flow…'
		} else if app.flow.note != '' {
			app.flow.note
		} else {
			'No recovered blocks.'
		}
		return code_panel('flow-empty', 'Control Flow', frame, CodeDocument{}, note, false)
	}
	minimum := if frame.width < 730 { 500.0 } else { 235.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('flow-panel-scroll', frame, panel_bg, .vertical_only, [
			app.control_flow_contents(ui2.rect(0, 0, frame.width, minimum)),
		])
	}
	return app.control_flow_contents(frame)
}

fn (mut app Workbench) control_flow_contents(frame ui2.Rect) ui2.Element {
	flow := &app.flow
	node := flow.layout.nodes[flow.selected]
	wide := frame.width >= 730
	header_height := if wide { 48.0 } else { 80.0 }
	content_height := frame.height - header_height - 10
	inspector_width := if wide { math.min(350.0, frame.width * 0.34) } else { frame.width - 20 }
	canvas_width := if wide { frame.width - inspector_width - 28 } else { inspector_width }
	canvas_height := if wide { content_height } else { content_height * 0.52 }
	inspector := if wide {
		ui2.rect(canvas_width + 18, header_height, inspector_width, content_height)
	} else {
		ui2.rect(10, header_height + canvas_height + 8, inspector_width, content_height - canvas_height - 8)
	}
	button_x := if wide { frame.width - 234 } else { 9.0 }
	button_y := if wide { 9.0 } else { 41.0 }
	calls_x := if wide { button_x - 70 } else { frame.width - 73 }
	title_width := calls_x - 20
	title := '${flow.graph.name}  ·  ${flow.graph.blocks.len} blocks'
	open_code := node.block >= 0 || app.function_index(node.address) >= 0
	return panel(frame, [
		label(title, 11, 7, title_width, 34, 14, text_fg, true),
		ui2.checkbox('flow-calls', 'Calls', flow.show_calls, ui2.rect(calls_x, 9, 62, 28),
			ui2.TextStyle{ size: 13, color: text_fg }),
		workspace_button('flow-zoom-out', '−', ui2.rect(button_x, button_y, 25, 28), false, flow.zoom > 0),
		workspace_button('flow-zoom-reset', '${flow_zoom_levels[flow.zoom]}%', ui2.rect(button_x + 28,
			button_y, 47, 28), false, true),
		workspace_button('flow-zoom-in', '+', ui2.rect(button_x + 78, button_y, 23, 28), false,
			flow.zoom < flow_zoom_levels.len - 1),
		workspace_button('flow-entry', 'Entry', ui2.rect(button_x + 104, button_y, 41, 28), false, true),
		workspace_button('flow-open-code', 'Open Code', ui2.rect(button_x + 148, button_y, 77, 28),
			true, open_code),
		app.flow_canvas(ui2.rect(10, header_height, canvas_width, canvas_height)),
		flow.flow_inspector(inspector),
	])
}
