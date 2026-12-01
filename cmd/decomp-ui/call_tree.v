module main

import ui2

const call_tree_scopes = ['incoming', 'outgoing']
const call_tree_page_size = 200

struct CallTreeLink {
	site     string
	caller   string
	function string
	target   string
	slot     string
	name     string
	library  string
	kind     string
}

struct ServiceCallTreePage {
	links []CallTreeLink
	total int
}

struct CallTreeBranch {
mut:
	links  []CallTreeLink
	total  int
	loaded bool
	note   string
}

enum CallTreeRowKind {
	call
	more
	retry
	message
}

struct CallTreeRow {
	kind      CallTreeRowKind
	key       string
	depth     int
	link      CallTreeLink
	recursive bool
	address   string
	note      string
}

struct CallTreePane {
mut:
	branches map[string]CallTreeBranch
	expanded map[string]bool
	pending  string
	selected string
	rows     []CallTreeRow
	scroll   f64
	viewport f64
	visible  ui2.VirtualListRange
}

struct CallTreeView {
mut:
	root     string
	incoming CallTreePane
	outgoing CallTreePane
}

fn (mut view CallTreeView) pane(side int) &CallTreePane {
	return if side == 0 { &view.incoming } else { &view.outgoing }
}

fn call_tree_list_id(side int) string {
	return 'call-tree-list-${side}'
}

fn (pane &CallTreePane) append_branch(address string, prefix string, mut ancestors []string, mut rows []CallTreeRow) {
	depth := ancestors.len - 1
	branch := pane.branches[address] or { CallTreeBranch{} }
	if branch.links.len == 0 && branch.note == '' {
		note := if branch.loaded { 'No recovered call sites.' } else { 'Loading call sites…' }
		rows << CallTreeRow{ kind: .message, depth: depth, note: note }
		return
	}
	for index, link in branch.links {
		key := '${prefix}${index}/'
		recursive := link.function != '' && link.function in ancestors
		rows << CallTreeRow{ key: key, depth: depth, link: link, recursive: recursive }
		if !recursive && link.function != '' && pane.expanded[key] {
			ancestors << link.function
			pane.append_branch(link.function, key, mut ancestors, mut rows)
			ancestors.pop()
		}
	}
	if branch.note != '' {
		rows << CallTreeRow{ kind: .retry, address: address, depth: depth, note: branch.note }
	} else if branch.links.len < branch.total {
		rows << CallTreeRow{
			kind:    .more
			address: address
			depth:   depth
			note:    'Load more (${branch.links.len} of ${branch.total})'
		}
	}
}

fn (mut pane CallTreePane) rebuild(root string) {
	mut rows := []CallTreeRow{}
	if root != '' {
		mut ancestors := [root]
		pane.append_branch(root, '', mut ancestors, mut rows)
	}
	pane.rows = rows
	if !rows.any(it.kind == .call && it.key == pane.selected) {
		pane.selected = ''
	}
}

fn (pane &CallTreePane) selected_link() ?CallTreeLink {
	if pane.selected == '' { return none }
	for row in pane.rows {
		if row.kind == .call && row.key == pane.selected { return row.link }
	}
	return none
}

fn (mut app Workbench) request_call_branch(side int, address string) {
	mut pane := app.call_tree.pane(side)
	if address == '' || pane.pending != '' { return }
	branch := pane.branches[address] or { CallTreeBranch{} }
	pane.pending = address
	app.requests <- ServiceRequest{
		op:      'call_tree'
		scope:   call_tree_scopes[side]
		address: address
		cursor:  branch.links.len
		limit:   call_tree_page_size
	}
}

fn (mut app Workbench) ensure_call_tree() {
	root := app.selected_function_address()
	changed := app.call_tree.root != root
	app.call_tree.root = root
	for side in 0 .. 2 {
		mut pane := app.call_tree.pane(side)
		if changed {
			pane.expanded.clear()
			pane.selected = ''
			pane.scroll = 0
			ui2.scroll_to_offset(call_tree_list_id(side), 0)
		}
		if root != '' && root !in pane.branches {
			app.request_call_branch(side, root)
		}
		pane.rebuild(root)
	}
}

fn (mut app Workbench) receive_call_tree(update Update) {
	side := call_tree_scopes.index(update.scope)
	if side < 0 { return }
	mut pane := app.call_tree.pane(side)
	if pane.pending != update.address { return }
	pane.pending = ''
	mut branch := pane.branches[update.address] or { CallTreeBranch{} }
	branch.note = update.err
	if update.err == '' {
		branch.loaded = true
		branch.links << update.call_tree.links
		branch.total = update.call_tree.total
	}
	pane.branches[update.address] = branch
	if app.page == .call_tree {
		app.ensure_call_tree()
	}
}

fn (mut app Workbench) handle_call_tree_event(event string) bool {
	if event == 'workspace-call-tree' {
		app.page = .call_tree
		app.ensure_call_tree()
		return true
	}
	if app.page != .call_tree || !event.starts_with('call-tree:') { return false }
	parts := event.split(':')
	if parts.len < 3 { return false }
	side := parts[1].int()
	if side < 0 || side >= 2 { return false }
	mut pane := app.call_tree.pane(side)
	action := parts[2]
	if action in ['site', 'function'] {
		if link := pane.selected_link() {
			if action == 'site' {
				app.open_reference_location(app.function_index(link.caller), link.site)
			} else {
				app.open_reference_location(app.function_index(link.function), link.function)
			}
		}
		return true
	}
	if parts.len != 4 { return false }
	index := parts[3].int()
	if index < 0 || index >= pane.rows.len { return false }
	row := pane.rows[index]
	match action {
		'select' { pane.selected = row.key }
		'expand' {
			if row.kind != .call || row.recursive || row.link.function == '' || pane.pending != '' {
				return true
			}
			pane.expanded[row.key] = !pane.expanded[row.key]
			pane.selected = row.key
			if pane.expanded[row.key] && row.link.function !in pane.branches {
				app.request_call_branch(side, row.link.function)
			}
			pane.rebuild(app.call_tree.root)
		}
		'load' {
			if row.kind in [.more, .retry] {
				app.request_call_branch(side, row.address)
			}
		}
		else { return false }
	}
	return true
}
