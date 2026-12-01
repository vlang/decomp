// Copyright (c) 2026 Dimitri Fourny and contributors. SPDX-License-Identifier: MIT
// Independent region checker, ported from fd-structure/src/verify.rs. It checks
// tree ownership, block coverage, condition short-circuit destinations, labels,
// and the lexical destination of every original CFG edge.
module ir

struct RegionVerify {
mut:
	nodes  []bool
	blocks []int
	edges  []bool
	labels []bool
}

pub fn verify_regions(f &Function, tree &RegionTree) ! {
	if tree.block_node.len != f.blocks.len || tree.transfers.len != f.blocks.len * 2 || tree.labels.len != f.blocks.len {
		return error('region table size mismatch')
	}
	if tree.root < 0 || tree.entry(tree.root) != f.entry {
		return error('region entry differs from function entry')
	}
	mut state := RegionVerify{ nodes: []bool{len: tree.nodes.len}, blocks: []int{len: f.blocks.len}, edges: []bool{len: f.blocks.len * 2}, labels: []bool{len: f.blocks.len} }
	mut scopes := []RegionScope{}
	check_region_body(f, tree, tree.root, -1, -1, 0, mut scopes, mut state)!
	check_region_body(f, tree, tree.unreachable, -1, -1, 0, mut scopes, mut state)!
	for seen in state.nodes { if !seen { return error('unreachable node in region arena') } }
	for block, count in state.blocks {
		if count == 0 { return error('block ${block} missing from region tree') }
		for edge in region_edges(f, block) {
			if !state.edges[edge] { return error('edge ${edge} missing from region tree') }
		}
	}
	for block, required in state.labels {
		if required && !tree.labels[block] { return error('missing label for block ${block}') }
	}
}

fn check_region_body(f &Function, tree &RegionTree, first int, after int, parent int, depth int, mut scopes []RegionScope, mut state RegionVerify) ! {
	if depth > 514 || (!tree.flat && depth > tree.max_depth + 1) {
		return error('region nesting limit exceeded')
	}
	mut at := first
	for at >= 0 {
		if at >= tree.nodes.len || state.nodes[at] {
			return error('shared or cyclic region node ${at}')
		}
		state.nodes[at] = true
		node := tree.nodes[at]
		if node.parent != parent { return error('incorrect parent for region ${at}') }
		continuation := if node.next >= 0 { tree.entry(node.next) } else { after }
		if node.kind != .loop_node {
			if node.block < 0 || node.block >= f.blocks.len { return error('invalid region block') }
			if state.blocks[node.block] > 0 && !node.copy {
				return error('block ${node.block} repeated without copy marker')
			}
		}
		match node.kind {
			.block {
				state.blocks[node.block]++
				if f.blocks[node.block].term.kind == .branch {
					return error('branch represented as a plain block')
				}
				if f.blocks[node.block].term.kind == .jump {
					check_region_transfer(f, tree, node.block * 2, continuation, &scopes, mut state)!
				}
			}
			.if_node {
				if tree.condition_head(node.condition) != node.block {
					return error('condition head differs from region head')
				}
				left := if node.then_body >= 0 { tree.entry(node.then_body) } else { continuation }
				right := if node.else_body >= 0 { tree.entry(node.else_body) } else { continuation }
				check_region_condition(f, tree, node.condition, left, right, node.block, node.copy, 0, &scopes, mut state)!
				check_region_body(f, tree, node.then_body, continuation, at, depth + 1, mut scopes, mut state)!
				check_region_body(f, tree, node.else_body, continuation, at, depth + 1, mut scopes, mut state)!
			}
			.loop_node {
				if node.loop_index < 0 || node.loop_index >= tree.loops.len || node.body < 0 {
					return error('invalid loop region')
				}
				info := tree.loops[node.loop_index]
				if info.node != at || info.header != tree.entry(node.body) {
					return error('loop header record disagrees with tree')
				}
				scopes << RegionScope{ node: at, break_target: continuation, continue_target: info.header, is_loop: true }
				check_region_body(f, tree, node.body, info.header, at, depth + 1, mut scopes, mut state)!
				scopes.pop()
			}
			.switch_node {
				if node.num_tests < 3 || node.first_test < 0 || node.first_test + node.num_tests > tree.switch_tests.len {
					return error('invalid switch tests')
				}
				for i in node.first_test .. node.first_test + node.num_tests {
					test := tree.switch_tests[i]
					actual := region_switch_test(f, test.block) or { return error('switch test no longer compares a constant') }
					if actual != test || !region_same_selector(f, node.switch_value, test.selector) {
						return error('switch case disagrees with machine comparison')
					}
					if state.blocks[test.block] > 0 { return error('switch test appears twice') }
					state.blocks[test.block]++
					if i + 1 < node.first_test + node.num_tests {
						if region_edge_target(f, test.next_edge) != tree.switch_tests[i + 1].block || tree.transfers[test.next_edge].kind != .operand {
							return error('switch test chain changes control flow')
						}
						state.edges[test.next_edge] = true
					}
				}
				if node.num_cases <= 0 || node.first_case < 0 || node.first_case + node.num_cases > tree.cases.len {
					return error('invalid switch cases')
				}
				scopes << RegionScope{ node: at, break_target: continuation }
				mut values := map[u64]bool{}
				mut defaults := 0
				for i in node.first_case .. node.first_case + node.num_cases {
					case := &tree.cases[i]
					if case.is_default { defaults++ }
					for value in case.values {
						if value in values { return error('duplicate switch case value') }
						values[value] = true
						mut found := false
						for test in tree.switch_tests[node.first_test..node.first_test + node.num_tests] {
							if test.value == value && test.case_edge in case.edges { found = true }
						}
						if !found { return error('switch case value differs from comparison') }
					}
					for edge in case.edges {
						mut found := false
						for test in tree.switch_tests[node.first_test..node.first_test + node.num_tests] {
							if test.case_edge == edge && test.value in case.values { found = true }
						}
						last := tree.switch_tests[node.first_test + node.num_tests - 1]
						if case.is_default && edge == last.next_edge { found = true }
						if !found { return error('switch edge has no corresponding case') }
					}
					body := tree.cases[i].body
					case_after := if tree.cases[i].falls_through && i + 1 < node.first_case + node.num_cases {
						tree.entry(tree.cases[i + 1].body)
					} else {
						continuation
					}
					follow := if body >= 0 { tree.entry(body) } else { case_after }
					for edge in tree.cases[i].edges {
						check_region_transfer(f, tree, edge, follow, &scopes, mut state)!
					}
					check_region_body(f, tree, body, case_after, at, depth + 1, mut scopes, mut state)!
				}
				if defaults != 1 { return error('switch must have exactly one default') }
				scopes.pop()
			}
		}
		at = node.next
	}
}

fn check_region_transfer(f &Function, tree &RegionTree, edge int, continuation int, scopes &[]RegionScope, mut state RegionVerify) ! {
	if edge < 0 || edge >= tree.transfers.len { return error('invalid region edge') }
	transfer := tree.transfers[edge]
	target := region_edge_target(f, edge)
	if transfer.target != target { return error('region edge ${edge} changes target') }
	state.edges[edge] = true
	match transfer.kind {
		.next {
			if target != continuation { return error('edge ${edge} falls through to wrong block') }
		}
		.goto_node { state.labels[target] = true }
		.break_node, .continue_node {
			mut found := false
			for i, scope in scopes {
				if scope.node != transfer.scope { continue }
				expected := if transfer.kind == .break_node {
					scope.break_target
				} else {
					scope.continue_target
				}
				if expected != target || (transfer.kind == .continue_node && !scope.is_loop) {
					return error('invalid scoped transfer ${edge}')
				}
				found = true
				mut needs_label := i != scopes.len - 1
				if transfer.kind == .continue_node {
					// A switch is breakable, but continue still targets the
					// nearest enclosing loop without requiring a goto label.
					needs_label = false
					for inner in i + 1 .. scopes.len {
						if scopes[inner].is_loop { needs_label = true }
					}
				}
				if needs_label { state.labels[target] = true }
			}
			if !found { return error('transfer ${edge} leaves a scope it is outside') }
		}
		else { return error('unresolved transfer ${edge}') }
	}
}

fn check_region_condition(f &Function, tree &RegionTree, id int, on_true int, on_false int, head int, copied bool, depth int, scopes &[]RegionScope, mut state RegionVerify) ! {
	if id < 0 || id >= tree.conditions.len || depth >= 25 {
		return error('invalid or too deep condition')
	}
	node := tree.conditions[id]
	match node.kind {
		.leaf {
			block := node.block
			if block < 0 || block >= f.blocks.len || f.blocks[block].term.kind != .branch {
				return error('condition leaf is not a branch')
			}
			if state.blocks[block] > 0 && !copied { return error('condition block occurs twice') }
			if block != head {
				pure := condition_blocks(f)
				if !pure[block] { return error('condition operand has an effect or escaped value') }
			}
			state.blocks[block]++
			for side in 0 .. 2 {
				edge := block * 2 + side
				expected := if (side == 0) != node.negated { on_true } else { on_false }
				if tree.transfers[edge].kind == .operand {
					if region_edge_target(f, edge) != expected || tree.transfers[edge].target != expected {
						return error('wrong short-circuit operand edge')
					}
					state.edges[edge] = true
				} else {
					check_region_transfer(f, tree, edge, expected, scopes, mut state)!
				}
			}
		}
		.not_node {
			check_region_condition(f, tree, node.left, on_false, on_true, head, copied, depth + 1, scopes, mut state)!
		}
		.and_node {
			check_region_condition(f, tree, node.left, tree.condition_head(node.right), on_false, head, copied, depth + 1, scopes, mut state)!
			check_region_condition(f, tree, node.right, on_true, on_false, head, copied, depth + 1, scopes, mut state)!
		}
		.or_node {
			check_region_condition(f, tree, node.left, on_true, tree.condition_head(node.right), head, copied, depth + 1, scopes, mut state)!
			check_region_condition(f, tree, node.right, on_true, on_false, head, copied, depth + 1, scopes, mut state)!
		}
	}
}
