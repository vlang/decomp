// SPDX-License-Identifier: MIT
module pipeline

import json2
import strings

pub struct GraphInstruction implements IClone {
pub:
	address string
	text    string
}

pub struct GraphBlock implements IClone {
pub:
	address      string
	end_address  string
	end          string
	unresolved   bool
	asserted     bool   @[omitempty]
	complete     bool   @[omitempty]
	provenance   string @[omitempty]
	instructions []GraphInstruction
}

pub struct GraphEdge implements IClone {
pub:
	from       string
	to         string
	kind       string
	outside    bool
	case_index ?int   @[json_null]
	asserted   bool   @[omitempty]
	complete   bool   @[omitempty]
	provenance string @[omitempty]
}

pub struct FlowGraph {
pub:
	address string
	name    string
	blocks  []GraphBlock
	edges   []GraphEdge
}

pub fn (s &Session) control_flow(index int) !FlowGraph {
	return s.control_flow_with_calls(index, false)
}

pub fn (s &Session) control_flow_with_calls(index int, include_calls bool) !FlowGraph {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	f := &s.program.functions[index]
	mut tails := map[u64]u64{}
	mut calls := map[u64][]int{}
	for i, call in f.calls {
		if call.tail && !call.indirect { tails[call.address] = call.target }
		if include_calls && !call.tail && (call.target != 0 || call.targets.len > 0) {
			calls[call.address] << i
		}
	}
	mut blocks := []GraphBlock{cap: f.blocks.len}
	mut edges := []GraphEdge{}
	for block in f.blocks {
		address := '0x${block.address:x}'
		mut instructions := []GraphInstruction{cap: block.instructions.len}
		for id in block.instructions {
			ins := &f.instructions[id]
			instructions << GraphInstruction{ address: '0x${ins.address:x}', text: ins.text.clone() }
		}
		has_table := block.table >= 0 && block.table < f.tables.len
		mut unresolved := block.unknown_flow || block.dangling || block.end == .invalid
		if has_table {
			table := &f.tables[block.table]
			unresolved = unresolved || (!table.bound_proven && !(block.override_targets && block.targets_complete))
			// Discovery stores each successor once. The table retains slot order
			// and repeated targets, allowing the consumer to label every case.
			for slot, target in table.targets {
				edges << GraphEdge{ from: address.clone(), to: '0x${target:x}', kind: 'table', outside: f.block_at(target) == none, case_index: slot, asserted: block.override_targets, complete: block.targets_complete, provenance: block.assertion.clone() }
			}
		} else {
			for edge in block.edges {
				kind := match block.end {
					.fallthrough { 'fallthrough' }
					.tail_call { 'tail_call' }
					else { edge.kind.clone() }
				}
				edges << GraphEdge{ from: address.clone(), to: '0x${edge.target:x}', kind: kind, outside: f.block_at(edge.target) == none, asserted: block.override_targets, complete: block.targets_complete, provenance: block.assertion.clone() }
			}
			if block.end == .tail_call && block.edges.len == 0 && block.instructions.len > 0 {
				last := f.instructions[block.instructions.last()].address
				if last in tails {
					target := tails[last]
					edges << GraphEdge{ from: address.clone(), to: '0x${target:x}', kind: 'tail_call', outside: f.block_at(target) == none }
				} else {
					unresolved = true
				}
			}
			unresolved = unresolved || (block.end == .indirect_jump && !(block.override_targets && block.targets_complete))
		}
		if include_calls {
			for id in block.instructions {
				site := f.instructions[id].address
				if site !in calls { continue }
				for call_index in calls[site] {
					call := &f.calls[call_index]
					mut destinations := call.targets.clone()
					if call.target != 0 && call.target !in destinations {
						destinations << call.target
					}
					for target in destinations {
						edges << GraphEdge{
							from:       address.clone()
							to:         '0x${target:x}'
							kind:       if call.indirect { 'indirect_call' } else { 'call' }
							outside:    f.block_at(target) == none
							asserted:   call.asserted
							complete:   call.targets_complete
							provenance: call.assertion.clone()
						}
					}
				}
			}
		}
		blocks << GraphBlock{
			address:      address
			end_address:  '0x${block.end_address:x}'
			end:          block.end.str()
			unresolved:   unresolved
			asserted:     block.override_targets
			complete:     block.targets_complete
			provenance:   block.assertion.clone()
			instructions: instructions
		}
	}
	return FlowGraph{ address: '0x${f.address:x}', name: f.name.clone(), blocks: blocks, edges: edges }
}

pub fn (graph &FlowGraph) dot() string {
	mut out := strings.new_builder(1024)
	out.writeln('digraph cfg {')
	out.writeln('  label=${json2.encode('${graph.name} @ ${graph.address}')};')
	out.writeln('  node [shape=box, fontname=monospace];')
	for block in graph.blocks {
		mut label := strings.new_builder(128)
		for ins in block.instructions { label.writeln('${ins.address}  ${ins.text}') }
		end := if block.unresolved { '${block.end} (unresolved)' } else { block.end.clone() }
		label.write_string(end)
		out.writeln('  ${json2.encode(block.address)} [label=${json2.encode(label.str())}];')
	}
	mut external := map[string]bool{}
	for edge in graph.edges {
		if edge.outside && edge.to !in external {
			out.writeln('  ${json2.encode(edge.to)} [style=dashed];')
			external[edge.to] = true
		}
		label := if slot := edge.case_index { 'case ${slot}' } else { edge.kind.clone() }
		out.writeln('  ${json2.encode(edge.from)} -> ${json2.encode(edge.to)} [label=${json2.encode(label)}];')
	}
	out.writeln('}')
	return out.str()
}
