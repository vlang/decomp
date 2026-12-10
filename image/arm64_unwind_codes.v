// SPDX-License-Identifier: MIT
module image

fn arm64_restore(op Arm64UnwindOp, reg int, second int, offset u32, advance u32) Arm64UnwindStep {
	limit := if op == .restore_x { 30 } else { 31 }
	if reg > limit || second > limit { return Arm64UnwindStep{ op: .invalid } }
	return Arm64UnwindStep{ op: op, reg: u8(reg), second: u8(second), offset: offset, advance: advance }
}

fn arm64_stack_save(op Arm64UnwindOp, reg int, pair bool, offset u32, preindexed bool) Arm64UnwindStep {
	return arm64_restore(op, reg, if pair { reg + 1 } else { -1 }, if preindexed {
		u32(0)
	} else {
		offset
	}, if preindexed { offset } else { u32(0) })
}

fn arm64_alloc(bytes u32) Arm64UnwindStep {
	return Arm64UnwindStep{ op: .adjust_sp, advance: bytes }
}

fn arm64_unwind_width(op u8) int {
	return match op {
		0xc0...0xdf, 0xe2, 0xf8 { 2 }
		0xe7, 0xf9 { 3 }
		0xe0, 0xfa { 4 }
		0xfb { 5 }
		else { 1 }
	}
}

fn arm64_unwind_code(codes &[]u8, at int) Arm64UnwindStep {
	op := (*codes)[at]
	width := arm64_unwind_width(op)
	if width > codes.len - at { return Arm64UnwindStep{ op: .invalid } }
	second := if width > 1 { u32((*codes)[at + 1]) } else { u32(0) }
	word := u32(op) << 8 | second
	reg := int((word >> 6) & 15)
	offset := (word & 63) * 8
	pre := ((word & 63) + 1) * 8
	return match op {
		0x00...0x1f { arm64_alloc(u32(op & 31) * 16) }
		0x20...0x3f { arm64_stack_save(.restore_x, 19, true, u32(op & 31) * 8, true) }
		0x40...0x7f { arm64_stack_save(.restore_x, 29, true, u32(op & 63) * 8, false) }
		0x80...0xbf { arm64_stack_save(.restore_x, 29, true, (u32(op & 63) + 1) * 8, true) }
		0xc0...0xc7 { arm64_alloc((word & 0x7ff) * 16) }
		0xc8...0xcb { arm64_stack_save(.restore_x, 19 + reg, true, offset, false) }
		0xcc...0xcf { arm64_stack_save(.restore_x, 19 + reg, true, pre, true) }
		0xd0...0xd3 { arm64_stack_save(.restore_x, 19 + reg, false, offset, false) }
		0xd4...0xd5 {
			arm64_stack_save(.restore_x, 19 + int((word >> 5) & 15), false, ((word & 31) + 1) * 8, true)
		}
		0xd6...0xd7 { arm64_restore(.restore_x, 19 + 2 * (reg & 7), 30, offset, 0) }
		0xd8...0xd9 { arm64_stack_save(.restore_d, 8 + (reg & 7), true, offset, false) }
		0xda...0xdb { arm64_stack_save(.restore_d, 8 + (reg & 7), true, pre, true) }
		0xdc...0xdd { arm64_stack_save(.restore_d, 8 + (reg & 7), false, offset, false) }
		0xde {
			arm64_stack_save(.restore_d, 8 + int(second >> 5), false, ((second & 31) + 1) * 8, true)
		}
		0xdf { Arm64UnwindStep{ op: .adjust_sp_sve, advance: second } }
		0xe0 {
			arm64_alloc((second << 16 | u32((*codes)[at + 2]) << 8 | u32((*codes)[at + 3])) * 16)
		}
		0xe1, 0xe2 { Arm64UnwindStep{ op: .from_fp, offset: second * 8 } }
		0xe3 { Arm64UnwindStep{ op: .nop } }
		0xe4 { Arm64UnwindStep{ op: .end } }
		0xe5 { Arm64UnwindStep{ op: .chained_end } }
		0xe7 { arm64_save_any(second, u32((*codes)[at + 2])) }
		0xe9 { Arm64UnwindStep{ op: .machine_frame } }
		0xea { Arm64UnwindStep{ op: .saved_context } }
		0xec { Arm64UnwindStep{ op: .clear_unwound_to_call } }
		0xfc { Arm64UnwindStep{ op: .authenticate_lr } }
		0xe8, 0xeb { Arm64UnwindStep{ op: .unsupported, offset: op } }
		else { Arm64UnwindStep{ op: .invalid } }
	}
}

fn arm64_save_any(reg u32, operand u32) Arm64UnwindStep {
	if reg & 0x80 != 0 { return Arm64UnwindStep{ op: .invalid } }
	kind := operand >> 6
	if kind == 3 { return arm64_sve_unwind_code(reg, operand) }
	pair := reg & 0x40 != 0
	pre := reg & 0x20 != 0
	scale := if kind == 2 || pair || pre { u32(16) } else { u32(8) }
	offset := ((operand & 63) + if pre { u32(1) } else { u32(0) }) * scale
	op := match kind {
		0 { Arm64UnwindOp.restore_x }
		1 { Arm64UnwindOp.restore_d }
		else { Arm64UnwindOp.restore_q }
	}
	return arm64_stack_save(op, int(reg & 31), pair, offset, pre)
}

fn arm64_sve_unwind_code(reg u32, operand u32) Arm64UnwindStep {
	offset := ((reg & 0x60) << 1) | (operand & 63)
	number := u8(reg & 15)
	if reg & 0x10 == 0 {
		return Arm64UnwindStep{ op: .restore_z, reg: number + 8, offset: offset }
	}
	if number == 0 { return Arm64UnwindStep{ op: .restore_vg_sm, offset: offset * 8 } }
	if number < 4 { return Arm64UnwindStep{ op: .invalid } }
	return Arm64UnwindStep{ op: .restore_p, reg: number, offset: offset }
}

struct Arm64UnwindCodes {
	steps   []Arm64UnwindStep
	indices []int
}

fn decode_arm64_unwind(codes &[]u8) Arm64UnwindCodes {
	mut steps := []Arm64UnwindStep{cap: codes.len}
	mut indices := []int{len: codes.len, init: -1}
	mut at := 0
	for at < codes.len {
		first := at
		for at < codes.len && (*codes)[at] == 0xe6 { at++ }
		if at == codes.len {
			indices[first] = steps.len
			steps << Arm64UnwindStep{ op: .invalid }
			break
		}
		base := arm64_unwind_code(codes, at)
		if at != first {
			opcode := (*codes)[at]
			pair := opcode in [u8(0xc8), 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd8, 0xd9,
				0xda, 0xdb, 0xe7] || opcode >= 0x20 && opcode < 0x40
			stride := if base.op == .restore_q { u32(32) } else { u32(16) }
			for i in first .. at {
				indices[i] = steps.len
				delta := at - i
				reg := int(base.reg) + 2 * delta
				limit := if opcode in [u8(0xd8), 0xd9, 0xda, 0xdb] { 15 } else { 31 }
				steps << if pair && base.op in [.restore_x, .restore_d, .restore_q]
					&& base.second != 255 && reg + 1 <= limit {
					arm64_stack_save(base.op, reg, true, base.offset + u32(delta) * stride, false)
				} else {
					Arm64UnwindStep{ op: .invalid }
				}
			}
		}
		indices[at] = steps.len
		steps << base
		at += arm64_unwind_width((*codes)[at])
	}
	return Arm64UnwindCodes{ steps: steps, indices: indices }
}

struct Arm64UnwindSequence {
	count   int
	stop    int = -1
	chained bool
}

fn arm64_unwind_sequences(steps &[]Arm64UnwindStep) []Arm64UnwindSequence {
	mut sequences := []Arm64UnwindSequence{len: steps.len + 1}
	for i := steps.len - 1; i >= 0; i-- {
		tail := sequences[i + 1]
		step := (*steps)[i]
		sequences[i] = match step.op {
			.end { Arm64UnwindSequence{ stop: i } }
			.invalid { Arm64UnwindSequence{} }
			.chained_end {
				if tail.chained || tail.stop < 0 {
					Arm64UnwindSequence{}
				} else {
					Arm64UnwindSequence{ stop: tail.stop, chained: true }
				}
			}
			else {
				Arm64UnwindSequence{
					...tail
					count: tail.count + if step.counts_instruction() {
						1
					} else {
						0
					}
				}
			}
		}
	}
	return sequences
}

fn arm64_epilogue_scope(code &Arm64UnwindCodes, sequences &[]Arm64UnwindSequence, byte_index u32, offset u32, size u32, implicit bool) ?Arm64UnwindScope {
	if byte_index >= u32(code.indices.len) { return none }
	index := code.indices[byte_index]
	if index < 0 { return none }
	sequence := (*sequences)[index]
	if sequence.stop < 0 { return none }
	length := u32(sequence.count + 1) * 4 // The terminating instruction is included.
	if length > size { return none }
	start := if implicit { size - length } else { offset }
	if start > size - length { return none }
	return Arm64UnwindScope{ start: start, end: start + length, index: index, stop: sequence.stop }
}

fn arm64_xdata_unwind(codes &[]u8, scopes &[]u32, implicit ?u32, size u32) ?Arm64UnwindRecord {
	decoded := decode_arm64_unwind(codes)
	sequences := arm64_unwind_sequences(&decoded.steps)
	body := sequences[0]
	if body.stop < 0 { return none }
	prologue := u32(body.count) * 4
	if prologue > size { return none }
	mut epilogues := []Arm64UnwindScope{cap: scopes.len}
	if index := implicit {
		scope := arm64_epilogue_scope(&decoded, &sequences, index, 0, size, true)?
		if scope.start < prologue { return none }
		epilogues << scope
	} else {
		mut end := prologue
		for scope in *scopes {
			if scope & 0x003c0000 != 0 { return none }
			epilogue := arm64_epilogue_scope(&decoded, &sequences, scope >> 22, (scope & 0x3ffff) * 4, size, false)?
			if epilogue.start < end { return none }
			end = epilogue.end
			epilogues << epilogue
		}
	}
	return Arm64UnwindRecord{
		steps:     decoded.steps.clone()
		body_end:  body.stop
		prologue:  prologue
		fragment:  body.chained && body.count == 0
		epilogues: epilogues
	}
}
