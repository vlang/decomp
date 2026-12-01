// vtest vflags: -ownership
// The threaded and crossed-bit-test generators in fd-opt/tests/unthread.rs,
// translated directly to the V builder (loads use deterministic test memory).
module ir

struct ControlRng {
mut:
	state u64
}

fn (mut rng ControlRng) below(limit u64) u64 {
	rng.state ^= rng.state << 13
	rng.state ^= rng.state >> 7
	rng.state ^= rng.state << 17
	return rng.state % limit
}

fn control_const(mut f Function, block int, value u64) int {
	return f.append(block, Inst{ op: .constant, bits: 64, imm: value })
}

fn control_bin(mut f Function, block int, op Op, a int, b int) int {
	return f.append(block, Inst{ op: op, bits: if integer_comparison(op) { 1 } else { 64 }, a: a, b: b })
}

fn control_branch(mut f Function, block int, cond int, target int, other int) {
	f.set_term(block, Term{ kind: .branch, cond: cond, target: target, other: other })
}

fn control_jump(mut f Function, block int, target int) {
	f.set_term(block, Term{ kind: .jump, target: target })
}

fn threaded_control_program(seed u64) Function {
	mut rng := ControlRng{ state: seed * u64(0x9e3779b97f4a7c15) | 1 }
	segments := 1 + int(rng.below(5))
	mut f := new_function('threaded', 0, .sysv)
	f.form = .ssa
	for block in 0 .. 2 + segments * 10 { f.add_block(u64(block)) }
	v0 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 0 })
	v1 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 1 })
	v2 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 2 })
	mut heads := []int{}
	for index in 0 .. segments + 1 { heads << f.add_phi(1 + index * 10, 64) }
	f.set_phi_inputs(heads[0], [PhiInput{0, v0}])
	control_jump(mut f, 0, 1)
	for index in 0 .. segments {
		h := 1 + index * 10
		a, b, b1, b2, join, yes, no, a1, a2, next := h + 1, h + 2, h + 3, h + 4, h + 5, h + 6, h + 7, h + 8, h + 9, h + 10
		arm := rng.below(3)
		flag := [u64(0), 1, 5, 7][int(rng.below(4))]
		choice := int(rng.below(4))
		cc := [Op.ne, .eq, .ult, .ugt][choice]
		threshold := [u64(0), 5, 3, 4][choice]
		taken := eval_scalar(cc, 1, flag, threshold, 0, 64, 64, 0) or { panic(err) }
		s := heads[index]
		cond := control_bin(mut f, h, .ult, s, v1)
		control_branch(mut f, h, cond, a, b)
		f.append(a, Inst{ op: .store, bits: 64, a: v2, b: s })
		inner_cond := control_bin(mut f, a, .ult, s, v2)
		control_branch(mut f, a, inner_cond, a1, a2)
		k := control_const(mut f, a1, flag)
		fl := f.add_phi(join, 64)
		tv := f.add_phi(join, 64)
		u := f.add_phi(yes, 64)
		w := f.add_phi(no, 64)
		mut flag_inputs := []PhiInput{}
		mut value_inputs := []PhiInput{}
		mut yes_inputs := [PhiInput{join, tv}]
		mut no_inputs := [PhiInput{join, tv}]
		if arm == 1 {
			control_jump(mut f, a1, if taken != 0 { yes } else { no })
			if taken != 0 { yes_inputs << PhiInput{a1, s} } else { no_inputs << PhiInput{a1, s} }
		} else {
			control_jump(mut f, a1, join)
			flag_inputs << PhiInput{a1, k}
			value_inputs << PhiInput{a1, s}
		}
		y3 := f.append(a2, Inst{ op: .load, bits: 64, a: s })
		control_jump(mut f, a2, join)
		flag_inputs << PhiInput{a2, y3}
		value_inputs << PhiInput{a2, s}
		cond2 := control_bin(mut f, b, .eq, s, v0)
		control_branch(mut f, b, cond2, b1, b2)
		x := f.append(b1, Inst{ op: .load, bits: 64, a: v2 })
		control_jump(mut f, b1, join)
		flag_inputs << PhiInput{b1, x}
		value_inputs << PhiInput{b1, s}
		if arm == 2 {
			kc := control_const(mut f, b2, threshold)
			d := control_bin(mut f, b2, cc, s, kc)
			control_branch(mut f, b2, d, yes, no)
			yes_inputs << PhiInput{b2, s}
			no_inputs << PhiInput{b2, s}
		} else {
			control_jump(mut f, b2, join)
			flag_inputs << PhiInput{b2, s}
			value_inputs << PhiInput{b2, s}
		}
		f.set_phi_inputs(fl, flag_inputs)
		f.set_phi_inputs(tv, value_inputs)
		f.set_phi_inputs(u, yes_inputs)
		f.set_phi_inputs(w, no_inputs)
		kc := control_const(mut f, join, threshold)
		d := control_bin(mut f, join, cc, fl, kc)
		control_branch(mut f, join, d, yes, no)
		f.append(yes, Inst{ op: .store, bits: 64, a: v2, b: u })
		one := control_const(mut f, yes, 1)
		y := control_bin(mut f, yes, .add, u, one)
		control_jump(mut f, yes, next)
		z := control_bin(mut f, no, .bxor, w, v1)
		control_jump(mut f, no, next)
		f.set_phi_inputs(heads[index + 1], [PhiInput{yes, y}, PhiInput{no, z}])
	}
	last := 1 + segments * 10
	f.append(last, Inst{ op: .set_reg, bits: 64, reg: 0, a: heads.last() })
	f.set_term(last, Term{ kind: .ret, value: heads.last() })
	return f
}

fn bit_test_control_program(seed u64) Function {
	mut rng := ControlRng{ state: seed * u64(0x2545f4914f6cdd1d) | 1 }
	segments := 1 + int(rng.below(4))
	mut f := new_function('crossed_bit_tests', 0, .sysv)
	f.form = .ssa
	for block in 0 .. 2 + segments * 8 { f.add_block(u64(block)) }
	v0 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 0 })
	v1 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 1 })
	v2 := f.append(0, Inst{ op: .entry_reg, bits: 64, reg: 2 })
	zero := control_const(mut f, 0, 0)
	mut heads := []int{}
	for index in 0 .. segments + 1 { heads << f.add_phi(1 + index * 8, 64) }
	f.set_phi_inputs(heads[0], [PhiInput{0, v0}])
	control_jump(mut f, 0, 1)
	for index in 0 .. segments {
		h := 1 + index * 8
		a, b, yes, fa, fb, next := h + 1, h + 2, h + 3, h + 4, h + 5, h + 8
		m := heads[index]
		cond := control_bin(mut f, h, .ult, m, v1)
		control_branch(mut f, h, cond, a, b)
		sequential := rng.below(2) == 0
		pa := f.add_phi(a, 64)
		pb := f.add_phi(b, 64)
		f.set_phi_inputs(pa, [PhiInput{h, m}])
		f.set_phi_inputs(pb, if sequential {
			[PhiInput{h, m}, PhiInput{a, pa}]
		} else {
			[PhiInput{h, m}]
		})
		for arm in 0 .. 2 {
			block := if arm == 0 { a } else { b }
			p := if arm == 0 { pa } else { pb }
			other := if arm == 0 { fa } else { fb }
			mask := u64(1) << rng.below(3)
			set_is_true := rng.below(2) == 0
			bit := control_const(mut f, block, mask)
			masked := control_bin(mut f, block, .band, p, bit)
			test := control_bin(mut f, block, if set_is_true { .ne } else { .eq }, masked, zero)
			miss := if arm == 0 && sequential { b } else { other }
			control_branch(mut f, block, test, if set_is_true { yes } else { miss }, if set_is_true {
				miss
			} else {
				yes
			})
		}
		f.append(yes, Inst{ op: .store, bits: 64, a: v2, b: m })
		one := control_const(mut f, yes, 1)
		x := control_bin(mut f, yes, .add, m, one)
		control_jump(mut f, yes, next)
		f.append(fa, Inst{ op: .store, bits: 64, a: m, b: v2 })
		control_jump(mut f, fa, next)
		y := control_bin(mut f, fb, .bxor, m, v1)
		control_jump(mut f, fb, next)
		f.set_phi_inputs(heads[index + 1], [PhiInput{yes, x}, PhiInput{fa, v1}, PhiInput{fb, y}])
		for unused in [h + 6, h + 7] { f.set_term(unused, Term{ kind: .unreachable }) }
	}
	last := 1 + segments * 8
	f.append(last, Inst{ op: .set_reg, bits: 64, reg: 0, a: heads.last() })
	f.set_term(last, Term{ kind: .ret, value: heads.last() })
	return f
}

fn compare_control_runs(before &Function, after &Function, seed u64) {
	verify(after) or { panic('${err}\n${format_ir(after)}') }
	old_cfg := control_flow(before)
	new_cfg := control_flow(after)
	for block in old_cfg.order {
		assert new_cfg.rank[block] >= 0
	}
	for run in 0 .. 12 {
		mut regs := []u64{len: register_count}
		for reg in 0 .. register_count {
			regs[reg] = if run < 4 {
				u64((run + reg) % 5)
			} else {
				oracle_mix(seed * 99 + u64(run * 139 + reg))
			}
		}
		memory := map[u64]u8{}
		options := EvalOptions{ seed: seed, sample_undef: true, unknown_memory: true }
		a := evaluate_with(before, &regs, &memory, 10000, options) or { panic(err) }
		b := evaluate_with(after, &regs, &memory, 10000, options) or { panic('${err}\n${format_ir(after)}') }
		assert a.return_value == b.return_value, 'seed ${seed} run ${run}\n${format_ir(before)}\n${format_ir(after)}'
		assert a.registers == b.registers
		assert a.stores == b.stores, 'seed ${seed} run ${run}'
		assert a.memory == b.memory
	}
}

fn test_upstream_threaded_and_crossed_bit_test_generators() {
	mut redirected := 0
	mut merged := 0
	mut dropped := 0
	for seed in u64(0) .. 120 {
		for family in 0 .. 2 {
			before := if family == 0 {
				threaded_control_program(seed)
			} else {
				bit_test_control_program(seed)
			}
			verify(&before) or { panic('seed ${seed} family ${family}: ${err}') }
			mut after := before.clone()
			stats := recover_control_flow(mut after) or { panic('seed ${seed} family ${family}: ${err}') }
			redirected += stats.redirected
			merged += stats.merged
			dropped += stats.dropped
			compare_control_runs(&before, &after, seed)
			second := recover_control_flow(mut after)!
			assert second.redirected + second.merged == 0
			old_tree := regions(&before)!
			old_score := control_score(&before, &old_tree)
			mut structured := before.clone()
			prepare_structure(mut structured)!
			new_tree := regions(&structured)!
			new_score := control_score(&structured, &new_tree)
			assert new_score == old_score || new_score.better_than(old_score)
			compare_control_runs(&before, &structured, seed)
		}
	}
	assert redirected > 10, 'redirects ${redirected}'
	assert merged > 10, 'merges ${merged}'
	assert dropped > 0, 'crossed redirects ${dropped}'
}

fn test_ssa_tail_snapshot_keeps_untouched_abi_arguments_and_saved_roots() {
	mut f := new_function('tail', 0, .win64)
	f.add_block(0)
	f.set_term(0, Term{ kind: .tail_call, target_address: 0x1000 })
	build_ssa(mut f)!
	optimize(mut f)!
	for reg in tail_registers(.win64) {
		value := f.blocks[f.entry].register_out[reg]
		assert value >= 0
		assert f.insts[value].op == .entry_reg
		assert f.insts[value].reg == reg
	}
}

fn test_join_splitting_preserves_values_observed_only_by_exit_snapshots() {
	for exit_kind in [TermKind.ret, .tail_call] {
		for observed in [true, false] {
			mut f := new_function('snapshot_escape', 0, .sysv)
			for block in 0 .. 6 { f.add_block(u64(block)) }
			f.form = .ssa
			condition := f.append(0, Inst{ op: .entry_reg, bits: 1, reg: 19 })
			loop_condition := f.append(0, Inst{ op: .entry_reg, bits: 1, reg: 20 })
			zero := control_const(mut f, 0, 0)
			control_branch(mut f, 0, condition, 1, 2)
			left := control_const(mut f, 1, 101)
			right := control_const(mut f, 2, 202)
			control_jump(mut f, 1, 3)
			control_jump(mut f, 2, 3)
			phi := f.add_phi(3, 64)
			f.set_phi_inputs(phi, [PhiInput{1, left}, PhiInput{2, right}])
			control_jump(mut f, 3, 4)
			control_branch(mut f, 4, loop_condition, 4, 5)
			f.blocks[5].register_out = []int{len: register_count, init: -1}
			if observed { f.blocks[5].register_out[70] = phi }
			f.set_term(5, Term{ kind: exit_kind, value: zero, target_address: 0x1000 })
			verify(&f)!
			mut log := control_checkpoint(&f)
			mut copies := []ValueCopy{}
			split, _ := split_join(mut f, 3, 100, mut log, mut copies)
			assert split == if observed { 0 } else { 1 }
			// Expose the selected snapshot as an ordinary return operand. It
			// must still dominate the exit and carry either predecessor's value.
			value := if observed { f.blocks[5].register_out[70] } else { zero }
			f.set_term(5, Term{ kind: .ret, value: value })
			verify(&f)!
			memory := map[u64]u8{}
			for bit in [u64(0), 1] {
				mut registers := []u64{len: register_count}
				registers[19] = bit
				expected := if !observed {
					u64(0)
				} else if bit == 1 {
					u64(101)
				} else {
					u64(202)
				}
				assert evaluate(&f, &registers, &memory, 1000)!.return_value == expected
			}
		}
	}
}
