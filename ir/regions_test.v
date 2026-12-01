module ir

fn test_condition_values_observed_by_intrinsics_cannot_be_absorbed() {
	for pure in [false, true] {
		mut f := new_function('escaped_condition', 0x1000, .sysv)
		for i in 0 .. 3 { f.add_block(0x1000 + u64(i * 16)) }
		address := f.append(0, Inst{ op: .constant, bits: 64, imm: 0x4000 })
		loaded := f.append(0, Inst{ op: .load, bits: 64, a: address })
		zero := f.append(0, Inst{ op: .constant, bits: 64 })
		condition := f.append(0, Inst{ op: .ne, bits: 1, a: loaded, b: zero })
		f.set_term(0, Term{ kind: .branch, cond: condition, target: 1, other: 2 })
		site := f.add_intrinsic(IntrinsicSite{ name: 'observe_condition', args: [loaded], result_bits: [64], pure: pure })
		token := f.append(1, Inst{ op: .intrinsic, bits: 64, imm: u64(site) })
		result := f.append(1, Inst{ op: .intrinsic_result, bits: 64, a: token })
		f.set_term(1, Term{ kind: .ret, value: result })
		f.set_term(2, Term{ kind: .ret, value: zero })
		assert !condition_blocks(&f)[0]
		ast := lower_plain_ast(&f)!
		memory := ConstMemory(EmptyConstMemory{})
		trace := check_ast_equivalent(&f, &ast, &EquivOptions{ runs: 8 }, &memory)!
		assert trace.runs == 8 && trace.step_limited == 0
	}
}

// Graph shapes adapted from fd-structure/tests/shapes.rs, options.rs and the
// LoopForest source tests. Instructions are real verified IR, not graph mocks.
fn region_fixture(spec string) Function {
	mut f := new_function('region_test', 0x1000, .sysv)
	region_fill_fixture(&spec, mut f)
	return f
}

fn region_fill_fixture(spec &string, mut f Function) {
	lines := spec.split('\n').filter(it.trim_space().len > 0)
	for i in 0 .. lines.len { f.add_block(0x1000 + u64(i * 16)) }
	for i, line in lines {
		parts := line.fields()
		match parts[0] {
			'if' {
				cond := f.append(i, Inst{ op: .get_reg, bits: 1, reg: 17 })
				f.set_term(i, Term{ kind: .branch, cond: cond, target: parts[1].int(), other: parts[2].int() })
			}
			'jump' { f.set_term(i, Term{ kind: .jump, target: parts[1].int() }) }
			else {
				value := f.append(i, Inst{ op: .constant, imm: u64(i) })
				f.set_term(i, Term{ kind: .ret, value: value })
			}
		}
	}
}

fn test_region_nested_natural_loops_and_latches() {
	f := region_fixture('jump 1\nif 2 7\nif 3 4\njump 2\nif 5 6\njump 1\njump 1\nret')
	cfg := control_flow(&f)
	forest := loop_forest(&f, &cfg)
	assert forest.loops.len == 2
	assert forest.loops[0].header == 1
	assert forest.loops[0].num_latches == 2
	assert forest.loops[1].header == 2
	assert forest.loops[1].parent == 0
	assert forest.contains(0, 3)
	assert forest.contains(1, 3)
	assert !forest.contains(1, 4)
	assert forest.irreducible.len == 0
	tree := regions(&f) or { panic(err) }
	verify_regions(&f, &tree) or { panic(err) }
	assert tree.metrics().loops == 2
}

fn test_region_compound_conditions_and_shared_returns() {
	f := region_fixture('if 1 4\nif 2 4\nif 3 4\nret\nret')
	tree := regions(&f) or { panic(err) }
	assert tree.metrics().ifs == 1
	assert tree.metrics().condition_operands == 2
	verify_regions(&f, &tree) or { panic(err) }
}

fn test_region_irreducible_flow_remains_explicit() {
	f := region_fixture('if 1 2\nif 2 3\nif 1 3\nret')
	cfg := control_flow(&f)
	forest := loop_forest(&f, &cfg)
	assert forest.irreducible.len > 0
	tree := regions(&f) or { panic(err) }
	assert tree.metrics().gotos > 0
}

fn test_region_limits_and_unreachable_blocks() {
	f := region_fixture('if 1 2\nif 3 4\nret\nret\nret\njump 5')
	flat := regions_with(&f, &RegionOptions{ max_blocks: 1 }) or { panic(err) }
	assert flat.flat
	assert flat.unreachable >= 0
	verify_regions(&f, &flat) or { panic(err) }
	shallow := regions_with(&f, &RegionOptions{ max_depth: 1 }) or { panic(err) }
	assert shallow.metrics().depth <= 1
}

fn test_region_verifier_rejects_damage() {
	f := region_fixture('if 1 2\njump 3\njump 3\nret')
	mut tree := regions(&f) or { panic(err) }
	for i in 0 .. tree.transfers.len {
		if tree.transfers[i].kind == .unset { continue }
		saved := tree.transfers[i]
		tree.transfers[i].target = (saved.target + 1) % f.blocks.len
		if _ := verify_regions(&f, &tree) {
			assert false, 'checker accepted redirected edge'
		}
		tree.transfers[i] = saved
	}
	tree.nodes[tree.root].next = tree.root
	if _ := verify_regions(&f, &tree) {
		assert false, 'checker accepted cyclic tree'
	}
}

fn test_region_random_cfg_coverage_and_transfers() {
	mut seed := u64(0x8d17caa9)
	for sample in 0 .. 160 {
		mut text := ''
		n := 3 + sample % 18
		for block in 0 .. n {
			seed = seed * 6364136223846793005 + 1
			left := int((seed >> 32) % u64(n))
			seed = seed * 6364136223846793005 + 1
			right := int((seed >> 32) % u64(n))
			text += if block == n - 1 {
				'ret\n'
			} else if seed & 3 == 0 {
				'jump ${left}\n'
			} else {
				'if ${left} ${right}\n'
			}
		}
		f := region_fixture(text)
		tree := regions(&f) or { panic('sample ${sample}: ${err}') }
		verify_regions(&f, &tree) or { panic(err) }
		ast := lower_plain_ast(&f) or { panic('sample ${sample} AST: ${err}') }
		for flag in 0 .. 2 {
			mut regs := []u64{len: register_count}
			regs[17] = u64(flag)
			memory := map[u64]u8{}
			before := evaluate(&f, &regs, &memory, 2000) or { continue }
			after := evaluate_ast(&ast, &regs, &memory, 10000) or { panic('sample ${sample}, flag ${flag}: ${err}') }
			assert before.return_value == after.return_value
			assert before.registers == after.registers
		}
	}
}

fn test_region_switch_ladder_grouping_and_execution() {
	mut f := new_function('switch_test', 0x1000, .sysv)
	for i in 0 .. 7 { f.add_block(0x1000 + u64(i * 16)) }
	selector := f.append(0, Inst{ op: .get_reg, reg: 7 })
	for i in 0 .. 3 {
		value := f.append(i, Inst{ op: .constant, imm: u64(10 + i) })
		condition := f.append(i, Inst{ op: .eq, bits: 1, a: selector, b: value })
		f.set_term(i, Term{
			kind:   .branch
			cond:   condition
			target: 3 + i
			other:  if i < 2 {
				i + 1
			} else {
				6
			}
		})
	}
	for i in 3 .. 7 {
		result := f.append(i, Inst{ op: .constant, imm: u64(i * 7) })
		f.set_term(i, Term{ kind: .ret, value: result })
	}
	ast := lower_plain_ast(&f) or { panic(err) }
	assert ast.regions.metrics().switches == 1
	assert emit_ast(&ast, &Presentation{}).contains('switch (')
	for input in 0 .. 20 {
		mut regs := []u64{len: register_count}
		regs[7] = u64(input)
		memory := map[u64]u8{}
		before := evaluate(&f, &regs, &memory, 100) or { panic(err) }
		after := evaluate_ast(&ast, &regs, &memory, 100) or { panic(err) }
		assert before.return_value == after.return_value
	}
}

// fd-structure/tests/shapes.rs::switch_in_loop_continue_and_break, with a
// third comparison for this port's switch ladder and finite execution paths.
fn region_switch_loop_fixture() Function {
	mut f := new_function('switch_continue', 0x1000, .sysv)
	for block in 0 .. 11 { f.add_block(0x1000 + u64(block * 16)) }
	zero := f.append(0, Inst{ op: .constant, imm: 0 })
	for reg in [1, 2] { f.append(0, Inst{ op: .set_reg, reg: reg, a: zero }) }
	selector := f.append(0, Inst{ op: .get_reg, reg: 7 })
	f.set_term(0, Term{ kind: .jump, target: 1 })
	counter := f.append(1, Inst{ op: .get_reg, reg: 1 })
	one := f.append(1, Inst{ op: .constant, imm: 1 })
	next := f.append(1, Inst{ op: .add, a: counter, b: one })
	f.append(1, Inst{ op: .set_reg, reg: 1, a: next })
	limit := f.append(1, Inst{ op: .constant, imm: 4 })
	condition := f.append(1, Inst{ op: .ult, bits: 1, a: next, b: limit })
	f.set_term(1, Term{ kind: .branch, cond: condition, target: 2, other: 10 })
	for block in 2 .. 5 {
		value := f.append(block, Inst{ op: .constant, imm: u64(block - 1) })
		test := f.append(block, Inst{ op: .eq, bits: 1, a: selector, b: value })
		f.set_term(block, Term{
			kind:   .branch
			cond:   test
			target: block + 3
			other:  if block < 4 {
				block + 1
			} else {
				8
			}
		})
	}
	for position, amount in [u64(1), 10, 100, 1000, 10000] {
		block := position + 5
		old := f.append(block, Inst{ op: .get_reg, reg: 2 })
		step := f.append(block, Inst{ op: .constant, imm: amount })
		sum := f.append(block, Inst{ op: .add, a: old, b: step })
		f.append(block, Inst{ op: .set_reg, reg: 2, a: sum })
		f.set_term(block, Term{ kind: .jump, target: if block in [5, 9] { 1 } else { 9 } })
	}
	result := f.append(10, Inst{ op: .get_reg, reg: 2 })
	f.set_term(10, Term{ kind: .ret, value: result })
	return f
}

fn test_switch_continue_targets_nearest_loop_without_a_label() {
	f := region_switch_loop_fixture()
	tree := regions(&f)!
	assert tree.metrics().loops == 1 && tree.metrics().switches == 1
	assert tree.transfers[5 * 2].kind == .continue_node
	assert !tree.labels[1]
	verify_regions(&f, &tree)!
	ast := lower_plain_ast(&f)!
	text := emit_ast(&ast, &Presentation{})
	assert text.contains('switch (') && text.contains('continue;')
	memory := map[u64]u8{}
	for input, expected in [u64(33000), 3, 30030, 30300, 33000] {
		mut registers := []u64{len: register_count}
		registers[7] = u64(input)
		before := evaluate(&f, &registers, &memory, 1000)!
		after := evaluate_ast(&ast, &registers, &memory, 1000)!
		assert before.return_value == expected
		assert after.return_value == before.return_value
		assert after.registers == before.registers
	}
}

fn test_continue_across_an_inner_loop_still_requires_a_label() {
	f := region_fixture('jump 1\nif 2 7\nif 3 5\nif 1 4\njump 2\njump 6\njump 1\nret')
	mut tree := regions(&f)!
	assert tree.metrics().loops == 2
	assert tree.transfers[3 * 2].kind == .continue_node
	assert tree.labels[1]
	tree.labels[1] = false
	if _ := verify_regions(&f, &tree) {
		assert false, 'outer-loop continue without its label was accepted'
	} else {
		assert err.msg() == 'missing label for block 1'
	}
}
