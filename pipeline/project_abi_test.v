// SPDX-License-Identifier: MIT
// fd-pipeline/project.rs ABI placement regression cases.
module pipeline

import analysis
import project

fn placed_fixture(header string, prototype string, windows bool) PlacedSig {
	types := project.parse_types(&header, windows) or { panic(err) }
	signature := project.validate_signature(&prototype, &types) or { panic(err) }
	return place_signature(&signature.types, &signature, if windows { .win64 } else { .sysv })
}

fn test_signature_scalar_register_classes_are_independent_on_sysv() {
	placed := placed_fixture('', 'double f(int a, float b, int c, double d)', false)
	assert placed.params.map(it.loc.reg) == [7, 70, 6, 74]
	assert placed.params.map(it.name) == ['a', 'b', 'c', 'd']
	assert placed.params.all(it.part == -1 && !it.indirect)
	assert placed.result?.reg == 70
	assert !placed.hidden_result
}

fn test_signature_windows_uses_parameter_positions_and_shadow_space() {
	placed := placed_fixture('', 'int f(int a, float b, int c, double d, int e)', true)
	assert placed.params[..4].map(it.loc.reg) == [1, 74, 8, 82]
	assert placed.params[4].loc == analysis.Location{ kind: .stack, offset: 40 }
	assert placed.result?.reg == 0
}

fn test_sysv_mixed_aggregate_eightbytes_and_names_are_preserved() {
	placed := placed_fixture('struct Mix { double x; uint64_t y; };', 'struct Mix f(struct Mix m, int n, float z)', false)
	assert placed.params.map(it.loc.reg) == [70, 7, 6, 74]
	assert placed.params.map(it.name) == ['m', 'm_1', 'n', 'z']
	assert placed.params.map(it.index) == [0, 0, 1, 2]
	assert placed.params.map(it.part) == [0, 1, -1, -1]
	assert placed.result?.reg == 70
	assert !placed.hidden_result
}

fn test_sysv_whole_record_rollback_does_not_consume_remaining_sse_register() {
	placed := placed_fixture('struct Mix { double x; uint64_t y; };',
		'void f(int a, int b, int c, int d, int e, int f, struct Mix m, double z, int last)', false)
	assert placed.params[..6].map(it.loc.reg) == [7, 6, 2, 1, 8, 9]
	assert placed.params[6].loc == analysis.Location{ kind: .stack, offset: 8 }
	assert placed.params[7].loc == analysis.Location{ kind: .stack, offset: 16 }
	assert placed.params[8].loc == analysis.Location{ kind: .register, reg: 70 }
	assert placed.params[9].loc == analysis.Location{ kind: .stack, offset: 24 }
	assert placed.result == none
}

fn test_sysv_vector_exhaustion_rolls_back_integer_half_too() {
	placed := placed_fixture('struct Mix { uint64_t x; double y; };',
		'void f(double a, double b, double c, double d, double e, double f, double g, double h, struct Mix m, int last)', false)
	assert placed.params[..8].map(it.loc.reg) == [70, 74, 78, 82, 86, 90, 94, 98]
	assert placed.params[8].loc == analysis.Location{ kind: .stack, offset: 8 }
	assert placed.params[9].loc == analysis.Location{ kind: .stack, offset: 16 }
	assert placed.params[10].loc == analysis.Location{ kind: .register, reg: 7 }
}

fn test_hidden_result_shifts_only_the_required_argument_locations() {
	for windows in [false, true] {
		placed := placed_fixture('struct Large { uint64_t a; uint64_t b; uint64_t c; };',
			'struct Large f(int value, double scale)', windows)
		assert placed.hidden_result
		assert placed.result?.reg == 0
		assert placed.params.map(it.loc.reg) == if windows { [2, 78] } else { [6, 70] }
	}
}

fn test_windows_small_record_is_integer_and_other_records_are_indirect() {
	placed := placed_fixture('struct Float { double value; }; struct Bytes { char value[3]; };',
		'struct Float f(struct Float value, struct Bytes bytes)', true)
	assert placed.result?.reg == 0
	assert !placed.hidden_result
	assert placed.params.map(it.loc.reg) == [1, 2]
	assert !placed.params[0].indirect
	assert placed.params[1].indirect
	assert placed.params.all(it.part == -1)
}

fn test_stack_aggregate_limit_keeps_later_arguments_at_the_full_extent() {
	placed := placed_fixture('struct Large { char bytes[72]; };',
		'void f(struct Large data, long double wide, int a, int b, int c, int d, int e, int f, int last)', false)
	assert placed.params[..8].map(it.loc.offset) == [i64(8), 16, 24, 32, 40, 48, 56, 64]
	assert placed.params[..8].map(it.name) == ['data', 'data_1', 'data_2', 'data_3', 'data_4',
		'data_5', 'data_6', 'data_7']
	assert placed.unplaced == ['data (beyond its first 64 bytes)', 'wide']
	assert placed.params.last().loc == analysis.Location{ kind: .stack, offset: 96 }
	assert placed.params.last().index == 8
}

fn test_record_classification_walks_nested_array_and_union_leaves() {
	for header in ['struct F { float v[4]; };',
		'struct Inner { double x; }; struct F { struct Inner first; double next; };'] {
		placed := placed_fixture(header.clone(), 'struct F f(struct F value)', false)
		assert placed.params.map(it.loc.reg) == [70, 74]
		assert placed.result?.reg == 70
	}
	mixed := placed_fixture('union F { double floating; uint64_t integer; };', 'union F f(union F value)', false)
	assert mixed.params[0].loc.reg == 7
	assert mixed.result?.reg == 0
}

fn test_void_result_and_enum_parameters_keep_scalar_width_class() {
	placed := placed_fixture('enum Small : uint8_t { One = 1 };', 'void f(enum Small v, bool flag, void *p)', false)
	assert placed.result == none
	assert placed.params.map(it.loc.reg) == [7, 6, 2]
}

fn test_vector_storage_uses_one_register_per_vector_and_aligns_spills() {
	regs := placed_fixture('', '__m256 f(__m128 a, int b, __m256 c)', false)
	assert regs.params.map(it.loc.reg) == [70, 71, 7, 74, 75, 76, 77]
	assert regs.result_regs == [70, 71, 72, 73]

	spill := placed_fixture('', 'void f(double a, double b, double c, double d, double e, double f, double g, double h, double ninth, __m256 value)', false)
	assert spill.params[8].loc.offset == 8
	assert spill.params[9..].map(it.loc.offset) == [i64(40), 48, 56, 64]

	windows := placed_fixture('', '__m128 f(__m128 x, double y)', true)
	assert windows.params[0].loc.reg == 1 && windows.params[0].indirect
	assert windows.params[1].loc.reg == 74
	assert windows.result_regs == [70, 71]
}

fn test_signature_storage_and_calling_convention_override_default_placement() {
	rc := placed_fixture('', 'uint64_t f(uint64_t a, uint64_t b);\n@storage r10, stack+0x8 -> r11', false)
	assert rc.params[0].loc.reg == 10
	assert rc.params[1].loc == analysis.Location{ kind: .stack, offset: 8 }
	assert rc.result_regs == [11]
	win := placed_fixture('', 'uint64_t f(uint64_t a, double b);\n@abi win64', false)
	assert win.params.map(it.loc.reg) == [1, 74]
	assert win.result?.reg == 0
}
