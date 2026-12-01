module main

import math
import ui2

struct FlowInstruction {
	address string
	text    string
}

struct FlowBlock {
	address      string
	end          string
	unresolved   bool
	instructions []FlowInstruction
}

struct FlowEdge {
	from       string
	to         string
	kind       string
	outside    bool
	case_index ?int
}

struct ControlFlowGraph {
	address string
	name    string
	blocks  []FlowBlock
	edges   []FlowEdge
}

const flow_zoom_levels = [60, 80, 100, 125, 150, 200]
const flow_scroll_id = 'control-flow-canvas'
const flow_preview_lines = 4
const flow_node_width = 276.0
const flow_margin = 24.0
const flow_column_gap = 44.0
const flow_row_gap = 76.0
const flow_overscan = 180.0

struct ControlFlowView {
mut:
	address    string
	pending    string
	note       string
	graph      ControlFlowGraph
	layout     FlowLayout
	selected   int = -1
	show_calls bool
	zoom       int = 2
	reveal     bool
	viewport   ui2.Rect
	drawn_x    f64
	drawn_y    f64
}

struct FlowNode {
	address string
	block   int = -1
mut:
	frame ui2.Rect
	rank  int = -1
}

struct FlowLink {
	source int
	target int
	kind   string
mut:
	cases  []int
	points []ui2.PathPoint
	frame  ui2.Rect
}

struct FlowLayout {
	nodes  []FlowNode
	links  []FlowLink
	entry  int = -1
	width  f64
	height f64
}

fn (app &Workbench) selected_function_address() string {
	return if app.selected < 0 { '' } else { app.functions[app.selected].address }
}

fn (mut app Workbench) request_control_flow() {
	address := app.selected_function_address()
	if address == '' || app.flow.pending != '' || app.flow.address == address {
		return
	}
	app.flow.pending = address
	app.requests <- ServiceRequest{ op: 'cfg', address: address, calls: true }
}

fn (mut app Workbench) receive_control_flow(update Update) {
	app.flow.pending = ''
	if update.address == app.selected_function_address() {
		app.flow.address = update.address
		app.flow.note = update.err
		app.flow.graph = update.flow
		app.flow.layout = layout_control_flow(update.flow, app.flow.show_calls)
		app.flow.selected = app.flow.layout.entry
		app.flow.reveal = true
		app.restore_result_selection(.control_flow)
	} else if app.page == .control_flow {
		app.request_control_flow()
	}
}

fn (mut app Workbench) handle_control_flow_event(event string) bool {
	match event {
		'workspace-flow' {
			app.page = .control_flow
			app.request_control_flow()
		}
		'flow-zoom-out', 'flow-zoom-in', 'flow-zoom-reset' {
			app.flow.zoom = match event {
				'flow-zoom-out' { math.max(0, app.flow.zoom - 1) }
				'flow-zoom-in' { math.min(flow_zoom_levels.len - 1, app.flow.zoom + 1) }
				else { 2 }
			}
			app.flow.reveal = true
		}
		'flow-entry' {
			app.flow.selected = app.flow.layout.entry
			app.flow.reveal = true
		}
		'flow-calls' {
			if app.flow.selected < 0 {
				return true
			}
			current := app.flow.layout.nodes[app.flow.selected].address
			app.flow.show_calls = !app.flow.show_calls
			app.flow.layout = layout_control_flow(app.flow.graph, app.flow.show_calls)
			app.flow.selected = app.flow.layout.entry
			for index, node in app.flow.layout.nodes {
				if node.address == current {
					app.flow.selected = index
					break
				}
			}
			app.flow.reveal = true
		}
		'flow-open-code' {
			if app.flow.selected >= 0 && app.flow.address == app.selected_function_address() {
				node := app.flow.layout.nodes[app.flow.selected]
				index := if node.block >= 0 {
					app.selected
				} else {
					app.function_index(node.address)
				}
				app.open_reference_location(index, node.address)
			}
		}
		else {
			if !event.starts_with('flow-node:') && !event.starts_with('flow-neighbor:') {
				return false
			}
			index := event.all_after(':').all_before('/').int()
			if index >= 0 && index < app.flow.layout.nodes.len && app.flow.address == app.selected_function_address() {
				app.flow.selected = index
				app.flow.reveal = event.starts_with('flow-neighbor:')
			}
		}
	}
	return true
}

fn (flow &ControlFlowView) scale() f64 {
	return f64(flow_zoom_levels[flow.zoom]) / 100
}

fn (app &Workbench) scroll_control_flow() {
	x := ui2.scroll_horizontal_offset(flow_scroll_id)
	y := ui2.scroll_offset(flow_scroll_id)
	if math.abs(x - app.flow.drawn_x) > flow_overscan / 2
		|| math.abs(y - app.flow.drawn_y) > flow_overscan / 2 {
		ui2.request_refresh()
	}
}

fn (mut app Workbench) schedule_flow_reveal() {
	if !app.flow.reveal || app.flow.selected < 0 {
		return
	}
	app.flow.reveal = false
	node := app.flow.layout.nodes[app.flow.selected]
	scale := app.flow.scale()
	view := app.flow.viewport
	x := math.max(0, (node.frame.x + node.frame.width / 2) * scale - view.width / 2)
	y := math.max(0, (node.frame.y + node.frame.height / 2) * scale - view.height / 2)
	generation := app.generation
	address := app.flow.address
	ui2.after(0.015, fn [x, y, generation, address] () {
		current := workbench
		if current.generation == generation && current.page == .control_flow && current.flow.address == address {
			ui2.scroll_to_horizontal_offset(flow_scroll_id, x)
			ui2.scroll_to_offset(flow_scroll_id, y)
		}
	})
}

fn layout_control_flow(graph ControlFlowGraph, show_calls bool) FlowLayout {
	if graph.blocks.len == 0 {
		return FlowLayout{}
	}
	mut nodes := []FlowNode{cap: graph.blocks.len}
	mut indices := map[string]int{}
	for i, block in graph.blocks {
		indices[block.address] = i
		nodes << FlowNode{ address: block.address, block: i }
	}
	mut links := []FlowLink{}
	mut by_edge := map[string]int{}
	mut successors := [][]int{len: nodes.len}
	for edge in graph.edges {
		if !show_calls && edge.kind in ['call', 'indirect_call'] {
			continue
		}
		source := indices[edge.from] or { continue }
		if edge.to !in indices {
			indices[edge.to] = nodes.len
			nodes << FlowNode{ address: edge.to }
			successors << []int{}
		}
		target := indices[edge.to]
		key := '${source}:${target}:${edge.kind}'
		if existing := by_edge[key] {
			if slot := edge.case_index {
				links[existing].cases << slot
			}
			continue
		}
		by_edge[key] = links.len
		links << FlowLink{
			source: source
			target: target
			kind:   edge.kind
			cases:  if slot := edge.case_index { [slot] } else { []int{} }
		}
		successors[source] << target
	}
	entry := indices[graph.address] or { 0 }
	mut ranks := [][]int{}
	append_flow_ranks(mut nodes, successors, entry, mut ranks)
	for i in 0 .. nodes.len {
		if nodes[i].rank < 0 {
			append_flow_ranks(mut nodes, successors, i, mut ranks)
		}
	}

	mut widest := 1
	for row in ranks {
		widest = math.max(widest, row.len)
	}
	content_width := f64(widest) * (flow_node_width + flow_column_gap) - flow_column_gap
	mut y := flow_margin
	for row in ranks {
		mut height := 56.0
		for i in row {
			if nodes[i].block >= 0 {
				count := graph.blocks[nodes[i].block].instructions.len
				lines := math.min(count, flow_preview_lines)
				height = math.max(height, 60 + f64(lines) * 17)
			}
		}
		row_width := f64(row.len) * (flow_node_width + flow_column_gap) - flow_column_gap
		x := flow_margin + (content_width - row_width) / 2
		for position, index in row {
			nodes[index].frame = ui2.rect(x + f64(position) * (flow_node_width + flow_column_gap),
				y, flow_node_width, height)
		}
		y += height + flow_row_gap
	}
	right := flow_margin + content_width
	mut canvas_height := y - flow_row_gap + flow_margin
	for i in 0 .. links.len {
		link := links[i]
		points := flow_link_points(nodes[link.source], nodes[link.target], right, i)
		links[i].points = points
		links[i].frame = flow_path_frame(points)
		canvas_height = math.max(canvas_height, links[i].frame.y + links[i].frame.height + flow_margin)
	}
	return FlowLayout{
		nodes:  nodes
		links:  links
		entry:  entry
		width:  right + 84
		height: canvas_height
	}
}

// Breadth-first layers keep the entry above forward branches. Visited blocks
// stay in their first layer when a loop returns to them.
fn append_flow_ranks(mut nodes []FlowNode, successors [][]int, root int, mut ranks [][]int) {
	nodes[root].rank = ranks.len
	mut queue := [root]
	for head := 0; head < queue.len; head++ {
		index := queue[head]
		rank := nodes[index].rank
		if rank == ranks.len {
			ranks << []int{}
		}
		ranks[rank] << index
		for next in successors[index] {
			if nodes[next].rank < 0 {
				nodes[next].rank = rank + 1
				queue << next
			}
		}
	}
}

fn flow_link_points(from FlowNode, to FlowNode, right f64, lane int) []ui2.PathPoint {
	a := from.frame
	b := to.frame
	sx := a.x + a.width / 2
	dx := b.x + b.width / 2
	bottom := a.y + a.height
	if to.rank == from.rank + 1 {
		mid := (bottom + b.y) / 2 + f64(lane % 3 - 1) * 10
		return [ui2.path_point(sx, bottom), ui2.path_point(sx, mid), ui2.path_point(dx, mid),
			ui2.path_point(dx, b.y)]
	}
	// Skip-layer and loop edges use the side of the graph and enter through
	// the gaps between layers so their strokes stay clear of other blocks.
	gutter := right + 16 + f64(lane % 5) * 10
	exit_y := bottom + 18 + f64(lane % 3) * 7
	entry_y := b.y - 15
	return [ui2.path_point(sx, bottom), ui2.path_point(sx, exit_y), ui2.path_point(gutter, exit_y),
		ui2.path_point(gutter, entry_y), ui2.path_point(dx, entry_y), ui2.path_point(dx, b.y)]
}

fn flow_path_frame(points []ui2.PathPoint) ui2.Rect {
	mut min_x := points[0].x
	mut max_x := min_x
	mut min_y := points[0].y
	mut max_y := min_y
	for point in points {
		min_x = math.min(min_x, point.x)
		max_x = math.max(max_x, point.x)
		min_y = math.min(min_y, point.y)
		max_y = math.max(max_y, point.y)
	}
	return ui2.rect(min_x - 8, min_y - 8, max_x - min_x + 16, max_y - min_y + 16)
}
