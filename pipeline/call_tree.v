// SPDX-License-Identifier: MIT
module pipeline

import discover

pub struct CallTreeLink {
pub:
	site      string
	caller    string
	function  string
	target    string
	slot      string
	name      string
	library   string
	kind      string
	asserted  bool @[omitempty]
	complete  bool @[omitempty]
	candidate bool @[omitempty]
}

pub struct CallTreePage {
pub:
	links []CallTreeLink
	total int
}

struct CallTreeSite {
	caller    int
	address   u64
	target    u64
	slot      u64
	import_id int = -1
	tail      bool
	indirect  bool
	asserted  bool
	complete  bool
	candidate bool
}

fn collect_call_tree_sites(p &discover.Program, caller int, target u64, incoming bool, mut sites []CallTreeSite) {
	f := &p.functions[caller]
	mut tail_sites := map[string]bool{}
	for call in f.calls {
		mut destinations := call.targets.clone()
		if call.target != 0 && call.target !in destinations { destinations << call.target }
		if destinations.len == 0 { destinations << u64(0) }
		for destination in destinations {
			if incoming && (destination == 0 || destination != target) { continue }
			sites << CallTreeSite{
				caller:    caller
				address:   call.address
				target:    destination
				slot:      call.slot
				import_id: call.import_index
				tail:      call.tail
				indirect:  call.indirect
				asserted:  call.asserted
				complete:  call.targets_complete
				candidate: destination != 0 && call.target == 0
			}
			if call.tail { tail_sites['${call.address:x}:${destination:x}'] = true }
		}
	}
	for exit in f.exits {
		if incoming && exit.target != target { continue }
		key := '${exit.address:x}:${exit.target:x}'
		if key in tail_sites || p.function_at(exit.target) == none { continue }
		sites << CallTreeSite{ caller: caller, address: exit.address, target: exit.target, tail: true }
		tail_sites[key] = true
	}
}

fn (s &Session) call_tree_link(site &CallTreeSite, incoming bool) CallTreeLink {
	caller := &s.program.functions[site.caller]
	target := if site.target == 0 { '' } else { '0x${site.target:x}' }
	related := if incoming {
		?int(site.caller)
	} else if site.target != 0 {
		s.program.function_at(site.target)
	} else {
		none
	}
	mut name := ''
	mut function := ''
	if index := related {
		f := &s.program.functions[index]
		name = if f.demangled == '' { f.name.clone() } else { f.demangled.clone() }
		function = '0x${f.address:x}'
	}
	import_id := if site.import_id >= 0 {
		site.import_id
	} else {
		s.program.import_at(site.address) or { -1 }
	}
	mut library := ''
	if !incoming && import_id >= 0 && import_id < s.img.imports.len {
		imported := &s.img.imports[import_id]
		library = imported.library.clone()
		if function == '' {
			name = if imported.name == '' {
				'ordinal_${imported.ordinal}'
			} else {
				imported.name.clone()
			}
		}
	}
	return CallTreeLink{
		site:      '0x${site.address:x}'
		caller:    '0x${caller.address:x}'
		function:  function
		target:    target
		slot:      if site.slot != 0 { '0x${site.slot:x}' } else { '' }
		name:      name
		library:   library
		asserted:  site.asserted
		complete:  site.complete
		candidate: site.candidate
		kind:      if site.tail {
			'tail-call'
		} else if site.indirect {
			'indirect-call'
		} else {
			'call'
		}
	}
}

fn compare_call_tree_sites(left &CallTreeSite, right &CallTreeSite) int {
	if left.address != right.address { return if left.address < right.address { -1 } else { 1 } }
	if left.caller != right.caller { return left.caller - right.caller }
	if left.target != right.target { return if left.target < right.target { -1 } else { 1 } }
	if left.slot != right.slot { return if left.slot < right.slot { -1 } else { 1 } }
	if left.import_id != right.import_id { return left.import_id - right.import_id }
	if left.tail != right.tail { return int(left.tail) - int(right.tail) }
	return int(left.indirect) - int(right.indirect)
}

// List immediate relatives in instruction order. Each instruction has its own
// row, even when multiple calls connect the same two functions.
pub fn (s &Session) call_tree_page(address u64, incoming bool, cursor int, limit int) !CallTreePage {
	root := s.program.function_at(address) or { return error('No function starts at 0x${address:x}.') }
	if cursor < 0 || limit < 1 || limit > 5000 {
		return error('Invalid call tree cursor or limit (1..5000).')
	}
	mut sites := []CallTreeSite{}
	if incoming {
		// Discovery orders the function pairs by caller. Multiple kinds of edge
		// between the same pair still need just one scan of its instructions.
		mut previous := -1
		for edge in s.program.call_edges {
			if edge.callee != root || edge.caller == previous { continue }
			previous = edge.caller
			collect_call_tree_sites(&s.program, edge.caller, address, true, mut sites)
		}
	} else {
		collect_call_tree_sites(&s.program, root, address, false, mut sites)
	}
	sites.sort_with_compare(compare_call_tree_sites)
	mut total := 0
	mut links := []CallTreeLink{}
	for i, site in sites {
		if i > 0 && site == sites[i - 1] { continue }
		if total >= cursor && links.len < limit { links << s.call_tree_link(&site, incoming) }
		total++
	}
	if cursor > total { return error('The call tree cursor is past the end of the results.') }
	return CallTreePage{ links: links, total: total }
}
