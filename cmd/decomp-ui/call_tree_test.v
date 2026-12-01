module main

fn test_expanding_call_branches_marks_only_ancestor_cycles() {
	mut app := Workbench{
		format:    'elf'
		page:      .call_tree
		functions: [Function{ address: '0x1000' }, Function{ address: '0x2000' }]
		selected:  0
	}
	app.call_tree.root = '0x1000'
	app.call_tree.outgoing.branches['0x1000'] = CallTreeBranch{
		loaded: true
		total:  2
		links:  [
			CallTreeLink{ site: '0x1001', caller: '0x1000', function: '0x2000' },
			CallTreeLink{ site: '0x1006', caller: '0x1000', function: '0x2000' },
		]
	}
	app.call_tree.outgoing.branches['0x2000'] = CallTreeBranch{
		loaded: true
		total:  1
		links:  [CallTreeLink{ site: '0x2001', caller: '0x2000', function: '0x1000' }]
	}
	app.ensure_call_tree()
	assert app.handle_workbench_event('call-tree:1:expand:0')
	assert app.call_tree.outgoing.rows.len == 3
	assert app.call_tree.outgoing.rows.map(it.recursive) == [false, true, false]
	assert app.handle_workbench_event('call-tree:1:select:1')
	assert app.handle_workbench_event('call-tree:1:site')
	assert app.page == .code && app.listing_site == '0x2001'
	app.navigate_history(false)
	assert app.page == .call_tree && app.call_tree.root == '0x1000'
	assert app.call_tree.outgoing.rows.len == 3
	assert app.call_tree.outgoing.selected_link() or { panic('Selection lost') }.site == '0x2001'
}

fn test_late_call_branch_is_cached_under_its_own_address() {
	mut app := Workbench{
		format:    'elf'
		page:      .call_tree
		functions: [Function{ address: '0x1000' }, Function{ address: '0x2000' }]
		selected:  0
	}
	app.ensure_call_tree()
	app.selected = 1
	app.ensure_call_tree()
	app.receive_call_tree(Update{
		scope:     'outgoing'
		address:   '0x1000'
		call_tree: ServiceCallTreePage{
			total: 1
			links: [CallTreeLink{ site: '0x1001', caller: '0x1000', function: '0x2000' }]
		}
	})
	assert app.call_tree.outgoing.rows[0].kind == .message
	assert app.call_tree.outgoing.pending == '0x2000'
	assert app.call_tree.outgoing.branches['0x1000'].links.len == 1
}
