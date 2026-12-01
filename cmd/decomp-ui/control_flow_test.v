module main

fn test_control_flow_layout_keeps_loops_shared_cases_and_external_exits() {
	graph := ControlFlowGraph{
		address: '0x10'
		blocks:  [
			FlowBlock{ address: '0x10' },
			FlowBlock{ address: '0x20' },
			FlowBlock{ address: '0x30' },
			FlowBlock{ address: '0x40' },
		]
		edges:   [
			FlowEdge{ from: '0x10', to: '0x20', kind: 'table', case_index: 0 },
			FlowEdge{ from: '0x10', to: '0x20', kind: 'table', case_index: 1 },
			FlowEdge{ from: '0x10', to: '0x30', kind: 'table', case_index: 2 },
			FlowEdge{ from: '0x20', to: '0x10', kind: 'jump' },
			FlowEdge{ from: '0x30', to: '0x100', kind: 'tail_call', outside: true },
			FlowEdge{ from: '0x40', to: '0x40', kind: 'jump' },
			FlowEdge{ from: '0x30', to: '0x110', kind: 'call', outside: true },
		]
	}
	layout := layout_control_flow(graph, false)
	assert layout.nodes.len == 5
	assert layout.entry == 0
	assert layout.nodes[4].address == '0x100' && layout.nodes[4].block == -1
	assert layout.nodes[1].rank == layout.nodes[2].rank
	assert layout.nodes[1].frame.x + layout.nodes[1].frame.width < layout.nodes[2].frame.x
	assert layout.nodes[3].rank > layout.nodes[4].rank
	assert layout.links.len == 5
	assert layout.links[0].cases == [0, 1]
	assert layout.links[0].caption() == 'Cases 0–1'
	assert layout.links[2].points.len == 6
	assert layout.links[4].frame.y + layout.links[4].frame.height <= layout.height
	with_calls := layout_control_flow(graph, true)
	assert with_calls.nodes.last().address == '0x110'
	assert with_calls.links.last().kind == 'call'
}

fn test_control_flow_requests_follow_the_current_function() {
	mut app := Workbench{
		functions: [Function{ address: '0x10' }, Function{ address: '0x20' }]
		selected:  0
	}
	assert app.handle_control_flow_event('workspace-flow')
	assert app.page == .control_flow
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.op == 'cfg' && request.address == '0x10' && request.calls
	app.selected = 1
	app.receive_control_flow(Update{ kind: .control_flow, address: '0x10' })
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x20'
	app.receive_control_flow(Update{
		kind:    .control_flow
		address: '0x20'
		flow:    ControlFlowGraph{
			address: '0x20'
			blocks:  [FlowBlock{ address: '0x20' }, FlowBlock{ address: '0x24' }]
			edges:   [FlowEdge{ from: '0x20', to: '0x24', kind: 'taken' }]
		}
	})
	assert app.flow.address == '0x20' && app.flow.selected == 0
	assert app.handle_control_flow_event('flow-neighbor:1/0')
	assert app.flow.selected == 1 && app.flow.reveal
	assert app.handle_control_flow_event('flow-open-code')
	assert app.page == .code
	assert app.listing_site == '0x24' && app.reveal_listing_site
}
