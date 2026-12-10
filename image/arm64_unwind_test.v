// SPDX-License-Identifier: MIT
module image

struct UnwindStack {
	words map[u64]u64
}

fn (stack &UnwindStack) read_u64(address u64) ?u64 {
	return stack.words[address] or { none }
}

fn test_arm64_unwind_selects_partial_prologue_body_and_explicit_epilogues() {
	// add_fp #16; restore x29/lr +32; save_next; restore x19/x20
	// +32; end. The second epilogue starts at the non-extended x19 pair.
	code := [u8(0xe2), 2, 0x83, 0xe6, 0xcc, 3, 0xe4, 0xe3]
	scopes := [u32(8), 13 | (2 << 22)]
	mut record := arm64_xdata_unwind(&code, &scopes, none, 80)?
	record.address = 0x1000
	record.size = 80
	record.handler = 0x2000
	record.handler_data = 0x3000
	mut img := Image{}
	img.arm64_unwinds[0x1000] = record
	img.arm64_unwinds[0x8000] = Arm64UnwindRecord{ address: 0x8000, parent: 0x1000 }
	summary := img.arm64_unwind_summary(0x1000)?
	assert summary.prologue_bytes == 16
	assert summary.epilogues == [u64(0x1020), 0x1034]
	assert img.arm64_unwind_epilogue_depths(0x1000) == {
		u64(0x1024): i32(64)
		0x1034:      64
	}

	memory := Arm64UnwindMemory(UnwindStack{
		words: {
			u64(0x3000): u64(29)
			0x3008:      0x4000
			0x3020:      19
			0x3028:      20
			0x3030:      21
			0x3038:      22
		}
	})
	options := Arm64UnwindOptions{}
	mut state := Arm64UnwindState{ sp: 0x2fc0 }
	state.x[29] = 0x3010
	body := img.arm64_unwind_plan(0x1000, 0x1010)!
	assert body.phase == .body && body.handler == 0x2000 && body.handler_data == 0x3000
	for plan in [body.clone(), img.arm64_unwind_plan(0x1000, 0x1020)!,
		img.arm64_unwind_plan(0x8000, 0x8000)!] {
		next := plan.apply(&state, &memory, &options)!
		assert next.sp == 0x3040 && next.pc == 0x4000
		assert next.x[19..23] == [u64(19), 20, 21, 22]
		assert next.x[29] == 29
	}
	assert state.sp == 0x2fc0 && state.x[29] == 0x3010
	first := img.arm64_unwind_plan(0x1000, 0x1004)!
	assert first.phase == .prologue && first.steps.len == 1 && first.handler == 0
	mid := img.arm64_unwind_plan(0x1000, 0x1028)!
	assert mid.phase == .epilogue && mid.steps.len == 2 && mid.steps[0].reg == 21
	ret := img.arm64_unwind_plan(0x1000, 0x1040)!
	assert ret.phase == .epilogue && ret.steps.len == 0
	for invalid in [u64(0xfff), 0x1001, 0x1050] {
		if _ := img.arm64_unwind_plan(0x1000, invalid) {
			assert false
		}
	}
}

fn test_arm64_unwind_reads_a_saved_native_context() {
	mut words := map[u64]u64{}
	base := u64(0x6000)
	for offset := u64(0); offset < 0x318; offset += 8 {
		words[base + offset] = offset
	}
	words[base] = 0x1234567820000000
	words[base + 0x310] = 0x7654321000000001
	memory := Arm64UnwindMemory(UnwindStack{ words: words })
	code := [u8(0xea), 0xe4]
	scopes := []u32{}
	record := arm64_xdata_unwind(&code, &scopes, none, 4)?
	assert record.prologue == 0
	assert record.frame_depth() == none
	plan := record.plan(.body, 0, record.body_end, 0)
	state := Arm64UnwindState{ sp: base }
	out := plan.apply(&state, &memory, &Arm64UnwindOptions{})!
	assert out.unwound_to_call && out.pc == 0x108 && out.sp == 0x100
	assert out.x[30] == 0xf8 && out.cpsr == 0x12345678
	assert out.v_low[31] == 0x300 && out.v_high[31] == 0x308
	assert out.fpcr == 1 && out.fpsr == 0x76543210
}

fn test_arm64_unwind_validates_scope_indices_and_chained_boundaries() {
	code := [u8(0xe0), 0, 0, 2, 0xe4, 0xe3, 0xe3, 0xe3]
	for scope in [u32(0x400000) | 4, 0x40000 | 4, 7] {
		scopes := [scope]
		assert arm64_xdata_unwind(&code, &scopes, none, 32) == none
	}
	scopes := []u32{}
	fragment := [u8(0xe5), 2, 0xe4]
	record := arm64_xdata_unwind(&fragment, &scopes, none, 16)?
	assert record.fragment && record.prologue == 0
	assert record.frame_depth()? == 32
}

fn test_arm64_unwind_restores_q_registers_and_checked_dynamic_state() {
	// Restore q8/q9 with post-increment of 32, then skip twice the SVE VL.
	code := [u8(0xe7), 0x68, 0x81, 0xdf, 2, 0xe4]
	scopes := []u32{}
	record := arm64_xdata_unwind(&code, &scopes, none, 24)?
	assert record.frame_depth() == none
	plan := record.plan(.body, 0, record.body_end, 0)
	memory := Arm64UnwindMemory(UnwindStack{
		words: {
			u64(16): u64(8)
			24:      88
			32:      9
			40:      99
		}
	})
	mut state := Arm64UnwindState{ sp: 16 }
	state.x[30] = 0xabc
	options := Arm64UnwindOptions{ vector_length: 64 }
	out := plan.apply(&state, &memory, &options)!
	assert out.pc == 0xabc && out.sp == 176 && out.unwound_to_call
	assert out.v_low[8] == 8 && out.v_high[8] == 88 && out.v_low[9] == 9 && out.v_high[9] == 99
	if _ := plan.apply(&state, &memory, &Arm64UnwindOptions{}) {
		assert false
	}
	empty := Arm64UnwindMemory(UnwindStack{})
	if _ := plan.apply(&state, &empty, &options) {
		assert false
	}
	assert state.sp == 16 && state.v_low[8] == 0

	machine := Arm64UnwindPlan{ steps: [Arm64UnwindStep{ op: .machine_frame }] }
	converted := machine.apply(&state, &memory, &options)!
	assert converted.sp == 8 && converted.pc == 88 && !converted.unwound_to_call
}

fn unwind_test_auth(lr u64, sp u64) ?u64 {
	if sp != 0x3040 { return none }
	return lr ^ 0xff
}

fn sve_predicate_byte(address u64) ?u8 {
	return match address {
		0x4292 { u8(0x99) }
		0x4293 { u8(0xaa) }
		else { none }
	}
}

fn test_arm64_sve_unwind_uses_restored_mode_and_reads_exact_predicate_width() {
	// VG/SM at SP+72, P15 at SP+65*PL, Z23 at SP+129*VL, then add 3*VL.
	code := [u8(0xe7), 0x10, 0xc9, 0xe7, 0x3f, 0xc1, 0xe7, 0x4f, 0xc1, 0xdf, 3, 0xe4]
	scopes := []u32{}
	record := arm64_xdata_unwind(&code, &scopes, 0, 64)?
	assert record.prologue == 16 && record.epilogues[0].start == 44
	assert record.frame_depth() == none
	plan := record.plan(.body, 0, record.body_end, 0)
	mut words := map[u64]u64{}
	words[0x4048] = 10 // 80-byte vectors, non-streaming.
	words[0x428a] = 0x8877665544332211
	for i in u64(0) .. 10 { words[0x4000 + 129 * 80 + i * 8] = i + 100 }
	memory := Arm64UnwindMemory(UnwindStack{ words: words })
	mut state := Arm64UnwindState{ sp: 0x4000 }
	state.sve.vector_length = 32
	state.sve.streaming = true
	state.sve.z_valid[22] = true
	state.sve.predicate_valid[4] = true
	state.x[30] = 0x1234
	options := Arm64UnwindOptions{ read_u8: sve_predicate_byte }
	out := plan.apply(&state, &memory, &options)!
	assert out.sp == 0x40f0 && out.pc == 0x1234
	assert out.sve.vector_length == 80 && !out.sve.streaming
	assert out.sve.z_valid[23] && !out.sve.z_valid[22]
	assert out.v_low[23] == 100 && out.v_high[23] == 101
	assert out.sve.z_upper[23][0] == 102 && out.sve.z_upper[23][7] == 109
	assert out.sve.z_upper[23][8] == 0
	assert out.sve.predicate_valid[15] && !out.sve.predicate_valid[4]
	assert out.sve.predicates[15] == [u64(0x8877665544332211), 0xaa99, 0, 0]!
	if _ := plan.apply(&state, &memory, &Arm64UnwindOptions{}) {
		assert false
	}
	assert state.sve.vector_length == 32 && state.sve.z_valid[22] && state.sp == 0x4000

	mut later := state
	later.sve.vector_length = 80
	later.sve.streaming = false
	epilogue := record.epilogues[0]
	partial := record.plan(.epilogue, epilogue.index, epilogue.stop, 1)
	assert partial.apply(&later, &memory, &options)!.sp == out.sp
}

fn test_arm64_sve_unwind_validates_granules_and_reserved_encodings() {
	scopes := []u32{}
	for reg in [u8(0x11), 0x12, 0x13, 0x80] {
		reserved := [u8(0xe7), reg, 0xc0, 0xe4]
		assert arm64_xdata_unwind(&reserved, &scopes, none, 32) == none
	}
	mode := Arm64UnwindPlan{ steps: [Arm64UnwindStep{ op: .restore_vg_sm }] }
	state := Arm64UnwindState{ sp: 0x4000 }
	options := Arm64UnwindOptions{}
	for value in [u64(0), 1, 3, 34, 0x44] {
		bad := Arm64UnwindMemory(UnwindStack{
			words: {
				u64(0x4000): value
			}
		})
		if _ := mode.apply(&state, &bad, &options) {
			assert false
		}
	}
	streaming_value := u64(1) << 63 | 32
	valid := Arm64UnwindMemory(UnwindStack{
		words: {
			u64(0x4000): streaming_value
		}
	})
	out := mode.apply(&state, &valid, &options)!
	assert out.sve.streaming && out.sve.vector_length == 256
}

fn test_arm64_packed_unwind_homes_parameters_after_the_prologue() {
	// An unchained frame allocates all 96 bytes at once.
	word := u32(1 | (1 << 20) | (6 << 23))
	record := arm64_packed_unwind(word, 36)?
	assert record.prologue == 4 && record.frame_depth()? == 96
	assert record.steps[0] == arm64_alloc(96)
	assert record.epilogues[0].start == 28
	// A 528-byte chained frame needs a separate allocation and FP/LR save.
	chained := arm64_packed_unwind(u32(1 | (1 << 20) | (3 << 21) | (33 << 23)), 48)?
	assert chained.prologue == 12 && chained.frame_depth()? == 528
	assert chained.steps[0].op == .from_fp && chained.steps[1].reg == 29
	assert chained.steps[2] == arm64_alloc(528)
}

fn test_arm64_packed_unwind_restores_nonadjacent_lr_pair_and_authenticates_at_caller_sp() {
	// Two integer registers plus a final x21/LR pair, with d8/d9 following.
	word := u32(1 | (3 << 16) | (1 << 13) | (1 << 21) | (6 << 23))
	record := arm64_packed_unwind(word, 80)?
	assert record.frame_depth()? == 96
	assert record.prologue == 16
	assert record.epilogues[0].start == 60
	assert record.steps[2].reg == 21 && record.steps[2].second == 30

	// A PAC-chained frame allocates 64 bytes and restores x29/LR together.
	pac_word := u32(1 | (2 << 21) | (4 << 23))
	authenticated := arm64_packed_unwind(pac_word, 64)?
	memory := Arm64UnwindMemory(UnwindStack{
		words: {
			u64(0x3000): u64(29)
			0x3008:      0x80
		}
	})
	mut state := Arm64UnwindState{ sp: 0x3000 }
	state.x[29] = 0x3000
	plan := authenticated.plan(.body, 0, authenticated.body_end, 0)
	assert plan.apply(&state, &memory, &Arm64UnwindOptions{ authenticate_lr: unwind_test_auth })!.pc == 0x7f
	if _ := plan.apply(&state, &memory, &Arm64UnwindOptions{}) {
		assert false
	}
}
