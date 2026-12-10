module ir

fn coalesce_sample(interference bool) Function {
	mut f := new_function('copies', 0, .sysv)
	f.form = .unthreaded
	f.local_bits = [64, 64]
	b := f.add_block(0)
	one := f.append(b, Inst{ op: .constant, imm: 1 })
	f.append(b, Inst{ op: .copy_out, a: one, imm: 0 })
	x := f.append(b, Inst{ op: .copy_in, imm: 0 })
	f.append(b, Inst{ op: .copy_out, a: x, imm: 1 })
	if interference {
		two := f.append(b, Inst{ op: .constant, imm: 2 })
		f.append(b, Inst{ op: .copy_out, a: two, imm: 1 })
		read := f.append(b, Inst{ op: .copy_in, imm: 0 })
		f.set_term(b, Term{ kind: .ret, value: read })
	} else {
		read := f.append(b, Inst{ op: .copy_in, imm: 1 })
		f.set_term(b, Term{ kind: .ret, value: read })
	}
	return f
}

fn test_copy_storage_coalesces_only_noninterfering_ranges() {
	for overlap in [false, true] {
		mut f := coalesce_sample(overlap)
		before := f.clone()
		stats := coalesce_locals(mut f)
		assert stats.merged == if overlap { 0 } else { 1 }
		assert f.local_bits.len == if overlap { 2 } else { 1 }
		memory := ConstMemory(EmptyConstMemory{})
		check_equivalent(&before, &f, &EquivOptions{ runs: 32 }, &memory) or { panic(err) }
		ast := lower_ast(&f) or { panic(err) }
		check_ast_equivalent(&before, &ast, &EquivOptions{ runs: 32 }, &memory) or { panic(err) }
	}
}

fn test_disjoint_storage_reuse_keeps_the_old_ssa_value() {
	mut f := new_function('reuse', 0, .sysv)
	f.form = .unthreaded
	f.local_bits = [64, 64, 32]
	b := f.add_block(0)
	seven := f.append(b, Inst{ op: .constant, imm: 7 })
	f.append(b, Inst{ op: .copy_out, a: seven, imm: 0 })
	old := f.append(b, Inst{ op: .copy_in, imm: 0 })
	eight := f.append(b, Inst{ op: .constant, imm: 8 })
	f.append(b, Inst{ op: .copy_out, a: eight, imm: 1 })
	current := f.append(b, Inst{ op: .copy_in, imm: 1 })
	result := f.append(b, Inst{ op: .add, a: old, b: current })
	f.set_term(b, Term{ kind: .ret, value: result })
	before := f.clone()
	assert coalesce_locals(mut f).merged == 1
	assert f.local_bits == [64, 32]
	memory := ConstMemory(EmptyConstMemory{})
	ast := lower_ast(&f) or { panic(err) }
	check_ast_equivalent(&before, &ast, &EquivOptions{ runs: 8 }, &memory) or { panic(err) }
}
