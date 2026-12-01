module pipeline

import discover
import image

fn test_call_tree_retains_sites_and_distinguishes_tail_calls_and_imports() {
	session := Session{
		img:     image.Image{ imports: [image.Import{ name: 'puts', library: 'libc' }] }
		program: discover.Program{
			functions:  [
				discover.Function{
					address: 0x1000
					name:    'caller'
					calls:   [
						discover.Call{ address: 0x1010, target: 0x2000 },
						discover.Call{ address: 0x1015, target: 0x2000 },
						discover.Call{ address: 0x101a, slot: 0x4010, indirect: true, import_index: 0 },
						discover.Call{ address: 0x101e, indirect: true },
						discover.Call{ address: 0x1020, target: 0x2000, tail: true },
					]
					exits:   [
						discover.Exit{ address: 0x1020, target: 0x2000 },
						discover.Exit{ address: 0x1020, target: 0x3000 },
					]
				},
				discover.Function{ address: 0x2000, name: 'visited' },
				discover.Function{ address: 0x3000, name: 'other' },
			]
			call_edges: [
				discover.CallEdge{ caller: 0, callee: 1 },
				discover.CallEdge{ caller: 0, callee: 1, tail: true },
				discover.CallEdge{ caller: 0, callee: 2, tail: true },
			]
		}
	}
	incoming := session.call_tree_page(0x2000, true, 0, 2) or { panic(err) }
	assert incoming.total == 3
	assert incoming.links.map(it.site) == ['0x1010', '0x1015']
	assert incoming.links.all(it.function == '0x1000' && it.target == '0x2000')
	remaining := session.call_tree_page(0x2000, true, 2, 2) or { panic(err) }
	assert remaining.links[0].kind == 'tail-call'
	assert remaining.links[0].site == '0x1020'
	outgoing := session.call_tree_page(0x1000, false, 0, 10) or { panic(err) }
	assert outgoing.total == 6
	assert outgoing.links[2].name == 'puts' && outgoing.links[2].library == 'libc'
	assert outgoing.links[2].function == '' && outgoing.links[2].slot == '0x4010'
	assert outgoing.links[3].kind == 'indirect-call' && outgoing.links[3].target == ''
	assert outgoing.links[4..].map(it.function) == ['0x2000', '0x3000']
}

fn test_asserted_candidate_calls_are_visible_in_both_directions() {
	s := Session{
		program: discover.Program{
			functions:  [
				discover.Function{
					address: 0x1000
					calls:   [discover.Call{
						address:  0x1010
						indirect: true
						asserted: true
						targets:  [
							u64(0x2000),
							0x3000,
						]
					}]
				},
				discover.Function{ address: 0x2000 },
				discover.Function{ address: 0x3000 },
			]
			call_edges: [discover.CallEdge{ caller: 0, callee: 1 },
				discover.CallEdge{ caller: 0, callee: 2 }]
		}
	}
	outgoing := s.call_tree_page(0x1000, false, 0, 10) or { panic(err) }
	assert outgoing.total == 2 && outgoing.links.all(it.asserted && it.candidate && !it.complete)
	assert outgoing.links.map(it.target) == ['0x2000', '0x3000']
	incoming := s.call_tree_page(0x2000, true, 0, 10) or { panic(err) }
	assert incoming.total == 1 && incoming.links[0].candidate
	assert s.call_refs(0x3000, true).len == 1
	assert s.call_refs(0x1000, false).map(it.target) == ['0x2000', '0x3000']
}
