// vtest vflags: -ownership
module ir

fn assigned_test_function() Function {
	return Function{
		insts:      [
			Inst{ op: .constant, bits: 1, imm: 1 },
			Inst{ op: .constant, imm: 7 },
			Inst{ op: .copy_in, imm: 0 },
			Inst{ op: .copy_out, imm: 0, a: 1 },
			Inst{ op: .copy, a: 1 },
		]
		local_bits: [64]
	}
}

fn assigned_test_error(ast &AstProgram, unreachable_reads bool) string {
	check_assigned(ast, unreachable_reads) or { return err.msg() }
	return ''
}

fn test_assigned_sparse_ids_do_not_size_flow_by_eliminated_instructions() {
	// Optimized IR keeps stable instruction IDs. Only three values below are
	// read, including a local beyond the instruction arena. The old arena-sized
	// flow matrix exceeds 128 MiB despite this small definite-assignment domain.
	mut insts := []Inst{len: 300000}
	insts[299999] = Inst{ op: .constant, imm: 7 }
	insts[1] = Inst{ op: .copy_out, a: 299999, imm: 0 }
	insts[2] = Inst{ op: .copy_in, imm: 0 }
	mut statements := [Statement{ kind: .evaluate, value: 299999 },
		Statement{ kind: .evaluate, value: 1 }]
	for _ in 0 .. 5000 {
		statements << Statement{ kind: .jump, target: statements.len + 1 }
	}
	statements << Statement{ kind: .evaluate, value: 2 }
	statements << Statement{ kind: .return_value, value: 2 }
	ast := AstProgram{
		function:   Function{ insts: insts, local_bits: [64] }
		statements: statements
	}
	check_assigned(&ast, true)!
}

fn test_assigned_join_requires_a_definition_on_every_incoming_path() {
	mut ast := AstProgram{
		function:   assigned_test_function()
		statements: [Statement{ kind: .evaluate, value: 0 },
			Statement{ kind: .branch, value: 0, target: 2, other: 4 },
			Statement{ kind: .evaluate, value: 1 }, Statement{ kind: .jump, target: 5 },
			Statement{ kind: .jump, target: 5 }, Statement{ kind: .return_value, value: 1 }]
	}
	assert assigned_test_error(&ast, true) == 'assigned: value 1 read before assignment at statement 5'
	ast.statements[4] = Statement{ kind: .evaluate, value: 1 }
	check_assigned(&ast, true)!
}

fn test_assigned_loop_checks_the_first_iteration_before_the_back_edge() {
	bad := AstProgram{
		function:   assigned_test_function()
		statements: [Statement{ kind: .evaluate, value: 0 }, Statement{ kind: .evaluate, value: 2 },
			Statement{ kind: .evaluate, value: 1 }, Statement{ kind: .evaluate, value: 3 },
			Statement{ kind: .branch, value: 0, target: 1, other: 5 },
			Statement{ kind: .return_value, value: 2 }]
	}
	assert assigned_test_error(&bad, true) == 'assigned: value 5 read before assignment at statement 1'
	good := AstProgram{
		function:   assigned_test_function()
		statements: [Statement{ kind: .evaluate, value: 0 }, Statement{ kind: .evaluate, value: 1 },
			Statement{ kind: .evaluate, value: 3 }, Statement{ kind: .evaluate, value: 2 },
			Statement{ kind: .evaluate, value: 1 }, Statement{ kind: .evaluate, value: 3 },
			Statement{ kind: .branch, value: 0, target: 3, other: 7 },
			Statement{ kind: .return_value, value: 2 }]
	}
	check_assigned(&good, true)!
}

fn test_assigned_unreachable_reads_keep_the_anywhere_definition_policy() {
	mut ast := AstProgram{
		function:   assigned_test_function()
		statements: [Statement{ kind: .terminal }, Statement{ kind: .return_value, value: 1 },
			Statement{ kind: .evaluate, value: 1 }, Statement{ kind: .terminal }]
	}
	// A different, later unreachable block defines the queried value.
	check_assigned(&ast, true)!
	ast.statements[1].value = 0
	assert assigned_test_error(&ast, true) == 'assigned: value 0 read before assignment at statement 1'
	check_assigned(&ast, false)!
	ast.statements[1].value = ast.function.insts.len + ast.function.local_bits.len
	assert assigned_test_error(&ast, true).contains('read before assignment')
	check_assigned(&ast, false)!
}

fn test_assigned_empty_domain_still_validates_checked_reads() {
	invalid := AstProgram{
		statements: [Statement{ kind: .return_value, value: 0 }]
	}
	assert assigned_test_error(&invalid, true) == 'assigned: value 0 read before assignment at statement 0'
	empty := AstProgram{
		statements: [Statement{ kind: .terminal }]
	}
	check_assigned(&empty, true)!
}

fn test_assigned_unused_results_keep_rhs_reads_and_diagnostic_order() {
	ast := AstProgram{
		function:   assigned_test_function()
		statements: [Statement{ kind: .evaluate, value: 4 },
			Statement{ kind: .return_value, value: 99 }]
	}
	// The unused copy still reads value 1 before assignment. Report this first,
	// rather than the later invalid ID found while collecting queried values.
	assert assigned_test_error(&ast, true) == 'assigned: value 1 read before assignment at statement 0'
}

fn test_assigned_reverse_layout_does_not_propagate_padding_bits() {
	// The full 64-value domain is defined at entry, but only value zero is read.
	// Undefined padding in its one-bit projection must not consume iterations
	// while flowing through a chain laid out opposite to its execution order.
	jumps := 10002
	mut insts := []Inst{}
	mut statements := []Statement{}
	for value in 0 .. 64 {
		insts << Inst{ op: .constant, bits: 64, imm: u64(value) }
		statements << Statement{ kind: .evaluate, value: value }
	}
	statements << Statement{ kind: .jump, target: 65 + jumps }
	statements << Statement{ kind: .return_value, value: 0 }
	for _ in 0 .. jumps {
		statements << Statement{ kind: .jump, target: statements.len - 1 }
	}
	ast := AstProgram{
		function:   Function{ insts: insts }
		statements: statements
	}
	check_assigned(&ast, true)!
}

fn assigned_domain_boundary_ast(values int, define_last bool) AstProgram {
	mut insts := []Inst{}
	mut statements := []Statement{}
	for value in 0 .. values {
		insts << Inst{ op: .constant, bits: 64, imm: u64(value) }
		if define_last || value != values - 1 {
			statements << Statement{ kind: .evaluate, value: value }
		}
	}
	statements << Statement{ kind: .jump, target: statements.len + 1 }
	for value in 0 .. values {
		insts << Inst{ op: .copy, a: value }
		statements << Statement{ kind: .evaluate, value: values + value }
	}
	statements << Statement{ kind: .terminal }
	return AstProgram{
		function:   Function{ insts: insts }
		statements: statements
	}
}

fn test_assigned_top_keeps_every_valid_bit_at_word_boundaries() {
	for values in [63, 64, 65] {
		good := assigned_domain_boundary_ast(values, true)
		check_assigned(&good, true)!
		bad := assigned_domain_boundary_ast(values, false)
		assert assigned_test_error(&bad, true) == 'assigned: value ${values - 1} read before assignment at statement ${bad.statements.len - 2}'
	}
}
