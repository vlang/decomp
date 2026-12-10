// SPDX-License-Identifier: MIT
module image

// Packed records describe the canonical save area from low to high addresses.
// Build the operations in prologue order, then reverse them for unwinding.
fn arm64_packed_unwind(word u32, size u32) ?Arm64UnwindRecord {
	integers := int((word >> 16) & 15)
	floating := int((word >> 13) & 7)
	chain := int((word >> 21) & 3)
	home := word & (1 << 20) != 0
	frame := (word >> 23) * 16
	fragment := word & 3 == 2
	if integers > 10 { return none }
	int_bytes := u32(integers * 8 + if chain == 1 { 8 } else { 0 })
	fp_count := if floating == 0 { 0 } else { floating + 1 }
	saves := (int_bytes + u32(fp_count * 8) + if home { u32(64) } else { u32(0) } + 15) & ~u32(15)
	if saves > frame || (chain >= 2 && frame - saves < 16) { return none }
	// With no preceding integer, LR, or floating-point save, the frame
	// allocation includes the home area. Homing follows the unwind prologue.
	homes_in_prologue := home && (int_bytes > 0 || fp_count > 0)

	mut prologue := []Arm64UnwindStep{}
	if chain == 2 { prologue << Arm64UnwindStep{ op: .authenticate_lr } }
	first_save := prologue.len
	for n := 0; n < integers; n += 2 {
		reg := 19 + n
		second := if n + 1 < integers {
			reg + 1
		} else if chain == 1 {
			30
		} else {
			-1
		}
		prologue << arm64_restore(.restore_x, reg, second, u32(n * 8), 0)
	}
	if chain == 1 && integers % 2 == 0 {
		prologue << arm64_restore(.restore_x, 30, -1, int_bytes - 8, 0)
	}
	for n := 0; n < fp_count; n += 2 {
		prologue << arm64_stack_save(.restore_d, 8 + n, n + 1 < fp_count, int_bytes + u32(n * 8), false)
	}
	if prologue.len > first_save {
		if integers == 1 && chain == 1 {
			// The first pair has nonconsecutive registers and can't write back.
			prologue.insert(first_save, arm64_alloc(saves))
		} else {
			first := prologue[first_save]
			prologue[first_save] = Arm64UnwindStep{ ...first, advance: saves }
		}
	}
	home_start := prologue.len
	if homes_in_prologue {
		for _ in 0 .. 4 { prologue << Arm64UnwindStep{ op: .nop } }
	}
	locals := if home && !homes_in_prologue { frame } else { frame - saves }
	if chain >= 2 && locals <= 512 {
		prologue << arm64_stack_save(.restore_x, 29, true, locals, true)
	} else {
		if locals > 4080 {
			prologue << arm64_alloc(4080)
			prologue << arm64_alloc(locals - 4080)
		} else if locals > 0 {
			prologue << arm64_alloc(locals)
		}
		if chain >= 2 { prologue << arm64_stack_save(.restore_x, 29, true, 0, false) }
	}
	if chain >= 2 { prologue << Arm64UnwindStep{ op: .from_fp } }

	mut steps := prologue.reverse()
	body_end := steps.len
	mut epilogues := []Arm64UnwindScope{}
	prologue_bytes := if fragment { u32(0) } else { u32(prologue.len) * 4 }
	if !fragment {
		epilogue_index := steps.len
		for i := prologue.len - 1; i >= 0; i-- {
			step := prologue[i]
			if step.op == .from_fp || (homes_in_prologue && i >= home_start && i < home_start + 4) {
				continue
			}
			steps << step
		}
		length := u32(steps.len - epilogue_index + 1) * 4
		if length > size || size - length < prologue_bytes { return none }
		epilogues << Arm64UnwindScope{ start: size - length, end: size, index: epilogue_index, stop: steps.len }
	}
	return Arm64UnwindRecord{ packed: true, fragment: fragment, prologue: prologue_bytes, body_end: body_end, steps: steps, epilogues: epilogues }
}
