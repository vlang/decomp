// SPDX-License-Identifier: MIT
module pipeline

import discover
import x86

fn test_control_flow_keeps_table_slots_and_unresolved_transfers() {
	f := discover.Function{
		address:      0x1000
		name:         'graph "quoted"'
		instructions: [x86.Instruction{ address: 0x1000, text: 'jmp rax' },
			x86.Instruction{ address: 0x1004, text: 'jmp external' },
			x86.Instruction{ address: 0x1008, text: 'jmp rcx' }]
		blocks:       [
			discover.Block{ address: 0x1000, end_address: 0x1002, instructions: [0], end: .indirect_jump, table: 0 },
			discover.Block{ address: 0x1004, end_address: 0x1006, instructions: [1], end: .tail_call },
			discover.Block{ address: 0x1008, end_address: 0x100a, instructions: [2], end: .indirect_jump },
		]
		tables:       [discover.JumpTable{ targets: [u64(0x1004), 0x1004, 0x1008], bound_proven: false }]
		calls:        [discover.Call{ address: 0x1004, target: 0x2000, tail: true }]
	}
	s := Session{ program: discover.Program{ functions: [f] } }
	graph := s.control_flow(0) or { panic(err) }
	assert graph.blocks.map(it.unresolved) == [true, false, true]
	assert graph.edges.map(it.to) == ['0x1004', '0x1004', '0x1008', '0x2000']
	assert graph.edges[0].case_index? == 0
	assert graph.edges[1].case_index? == 1
	assert graph.edges[3].case_index == none
	assert graph.edges[3].outside && graph.edges[3].kind == 'tail_call'
	dot := graph.dot()
	assert dot.contains('graph \\"quoted\\" @ 0x1000')
	assert dot.contains('"0x1000" -> "0x1004" [label="case 1"]')
	assert dot.contains('"0x2000" [style=dashed]')
}

fn test_control_flow_reports_asserted_completeness_and_call_candidates() {
	s := Session{
		program: discover.Program{
			functions: [discover.Function{
				address:      0x1000
				instructions: [x86.Instruction{ address: 0x1000, text: 'call rax' },
					x86.Instruction{ address: 0x1002, text: 'jmp rcx' }]
				blocks:       [discover.Block{
					address:          0x1000
					end_address:      0x1004
					instructions:     [
						0,
						1,
					]
					end:              .indirect_jump
					override_targets: true
					targets_complete: true
					assertion:        'checked dispatch'
					edges:            [discover.Edge{ target: 0x1008, kind: 'indirect' }]
				}]
				calls:        [discover.Call{
					address:          0x1000
					indirect:         true
					targets:          [
						u64(0x2000),
						0x3000,
					]
					targets_complete: false
					asserted:         true
					assertion:        'two observed callees'
				}]
			}]
		}
	}
	graph := s.control_flow_with_calls(0, true) or { panic(err) }
	assert !graph.blocks[0].unresolved && graph.blocks[0].asserted && graph.blocks[0].complete
	assert graph.edges.map(it.to) == ['0x1008', '0x2000', '0x3000']
	assert graph.edges.all(it.asserted)
	assert !graph.edges[1].complete && graph.edges[1].provenance == 'two observed callees'
}
