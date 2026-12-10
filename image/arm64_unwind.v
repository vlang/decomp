// SPDX-License-Identifier: MIT
// Windows ARM64 PE unwind codes are big-endian bytecode, independent of the
// machine words in the image. Interpret their effects on a supplied snapshot.
module image

pub enum Arm64UnwindPhase {
	prologue
	body
	epilogue
}

pub enum Arm64UnwindOp {
	adjust_sp
	adjust_sp_sve
	from_fp
	restore_x
	restore_d
	restore_q
	restore_z
	restore_p
	restore_vg_sm
	authenticate_lr
	machine_frame
	saved_context
	clear_unwound_to_call
	nop
	chained_end
	end
	unsupported
	invalid
}

pub struct Arm64UnwindStep {
pub:
	op      Arm64UnwindOp
	reg     u8
	second  u8 = 255
	offset  u32 // Bytes, or a register-size multiple for restore_z and restore_p.
	advance u32 // Bytes, or a vector-length multiple for adjust_sp_sve.
}

pub struct Arm64UnwindPlan implements IClone {
pub:
	phase        Arm64UnwindPhase
	steps        []Arm64UnwindStep
	handler      u64
	handler_data u64
}

pub struct Arm64UnwindState {
pub mut:
	pc              u64
	sp              u64
	x               [31]u64
	v_low           [32]u64
	v_high          [32]u64
	sve             Arm64UnwindSveState
	cpsr            u32
	fpcr            u32
	fpsr            u32
	unwound_to_call bool
}

pub interface Arm64UnwindMemory {
	read_u64(address u64) ?u64
}

pub type Arm64AuthenticateLr = fn (lr u64, sp u64) ?u64

pub struct Arm64UnwindOptions {
pub:
	vector_length   u32                  // Initial SVE vector length in bytes when absent from the snapshot.
	read_u8         ?Arm64UnwindReadByte // Needed when a predicate ends in a partial word.
	authenticate_lr ?Arm64AuthenticateLr
}

fn arm64_unwind_read(memory &Arm64UnwindMemory, address u64) !u64 {
	if address > ~u64(0) - 7 { return error('ARM64 unwind read overflows the address space') }
	return memory.read_u64(address) or { error('missing ARM64 unwind memory at 0x${address:x}') }
}

fn (s &Arm64UnwindStep) restore(mut state Arm64UnwindState, memory &Arm64UnwindMemory) ! {
	last := if s.op == .restore_x { u8(30) } else { u8(31) }
	if s.reg > last || (s.second != 255 && s.second > last) {
		return error('invalid ARM64 unwind register')
	}
	mut address := checked_add(state.sp, u64(s.offset)) or { return error('ARM64 unwind save address overflow') }
	for i, reg in [s.reg, s.second] {
		if reg == 255 { break }
		value := arm64_unwind_read(memory, address)!
		if s.op == .restore_x {
			state.x[reg] = value
		} else {
			state.v_low[reg] = value
			if s.op == .restore_q {
				high := checked_add(address, 8) or { return error('ARM64 unwind save address overflow') }
				state.v_high[reg] = arm64_unwind_read(memory, high)!
			}
		}
		if i == 0 && s.second != 255 {
			address = checked_add(address, if s.op == .restore_q { u64(16) } else { u64(8) }) or {
				return error('ARM64 unwind save address overflow')
			}
		}
	}
}

fn restore_arm64_context(mut state Arm64UnwindState, memory &Arm64UnwindMemory) ! {
	base := state.sp
	// The fixed ARM64_NT_CONTEXT prefix ends with FPCR and FPSR.
	if base > ~u64(0) - 0x317 { return error('ARM64 saved context address overflow') }
	control := arm64_unwind_read(memory, base)!
	state.unwound_to_call = control & 0x20000000 != 0
	state.cpsr = u32(control >> 32)
	for reg in 0 .. 31 { state.x[reg] = arm64_unwind_read(memory, base + 8 + u64(reg) * 8)! }
	state.sp = arm64_unwind_read(memory, base + 0x100)!
	state.pc = arm64_unwind_read(memory, base + 0x108)!
	for reg in 0 .. 32 {
		address := base + 0x110 + u64(reg) * 16
		state.v_low[reg] = arm64_unwind_read(memory, address)!
		state.v_high[reg] = arm64_unwind_read(memory, address + 8)!
	}
	float_control := arm64_unwind_read(memory, base + 0x310)!
	state.fpcr = u32(float_control)
	state.fpsr = u32(float_control >> 32)
	state.sve = Arm64UnwindSveState{}
}

// apply returns the caller snapshot. A failed memory read, authentication, or
// unsupported operation leaves the input snapshot intact.
pub fn (plan &Arm64UnwindPlan) apply(input &Arm64UnwindState, memory &Arm64UnwindMemory, options &Arm64UnwindOptions) !Arm64UnwindState {
	mut state := *input
	if state.sve.vector_length == 0 { state.sve.vector_length = options.vector_length }
	state.unwound_to_call = true
	mut use_lr := true
	for step in plan.steps {
		mut advance := u64(step.advance)
		match step.op {
			.restore_x, .restore_d, .restore_q { step.restore(mut state, memory)! }
			.restore_z { step.restore_scalable_vector(mut state, memory)! }
			.restore_p { step.restore_predicate(mut state, memory, options)! }
			.restore_vg_sm { step.restore_sve_mode(mut state, memory)! }
			.from_fp {
				if state.x[29] < step.offset {
					return error('ARM64 unwind frame pointer underflow')
				}
				state.sp = state.x[29] - step.offset
			}
			.adjust_sp_sve {
				vl := state.sve.checked_vector_length()!
				advance = u64(vl) * step.advance
			}
			.authenticate_lr {
				auth := options.authenticate_lr or { return error('ARM64 unwind requires LR authentication') }
				state.x[30] = auth(state.x[30], state.sp) or { return error('ARM64 unwind LR authentication failed') }
			}
			.machine_frame {
				pc_slot := checked_add(state.sp, 8) or { return error('ARM64 machine frame address overflow') }
				state.pc = arm64_unwind_read(memory, pc_slot)!
				state.sp = arm64_unwind_read(memory, state.sp)!
				state.unwound_to_call = false
				use_lr = false
			}
			.saved_context {
				restore_arm64_context(mut state, memory)!
				use_lr = false
			}
			.clear_unwound_to_call {
				state.pc = state.x[30]
				state.unwound_to_call = false
				use_lr = false
			}
			.unsupported { return error('unsupported ARM64 unwind opcode 0x${step.offset:x}') }
			.invalid { return error('invalid ARM64 unwind operation') }
			.adjust_sp, .nop, .chained_end, .end {}
		}
		state.sp = checked_add(state.sp, advance) or { return error('ARM64 unwind stack pointer overflow') }
	}
	if use_lr { state.pc = state.x[30] }
	return state
}

struct Arm64UnwindScope {
	start u32
	end   u32
	index int
	stop  int
}

struct Arm64UnwindRecord implements IClone {
mut:
	address      u64
	size         u64
	parent       u64
	handler      u64
	handler_data u64
	packed       bool
	fragment     bool
	prologue     u32
	body_end     int
	steps        []Arm64UnwindStep
	epilogues    []Arm64UnwindScope
}

pub struct Arm64UnwindSummary implements IClone {
pub:
	format         string
	prologue_bytes u32
	epilogues      []u64
	parent         u64
	handler        u64
}

// arm64_unwind_summary reports validated unwind metadata at a function entry.
pub fn (img &Image) arm64_unwind_summary(entry u64) ?Arm64UnwindSummary {
	record := img.arm64_unwinds[entry] or { return none }
	return Arm64UnwindSummary{
		format:         if record.parent != 0 {
			'linked'
		} else if record.packed {
			'packed'
		} else {
			'xdata'
		}
		prologue_bytes: record.prologue
		epilogues:      record.epilogues.map(record.address + it.start)
		parent:         record.parent
		handler:        record.handler
	}
}

// arm64_unwind_epilogue_depths supplies SP depths where the remaining
// epilogue consists of fixed stack operations. After an SP-from-FP
// instruction this can reestablish the depth following a dynamic allocation.
pub fn (img &Image) arm64_unwind_epilogue_depths(entry u64) map[u64]i32 {
	mut depths := map[u64]i32{}
	record := img.arm64_unwinds[entry] or { return depths }
	for scope in record.epilogues {
		steps := record.steps[scope.index..scope.stop]
		if steps.any(it.op !in [.adjust_sp, .restore_x, .restore_d, .restore_q, .restore_z, .restore_p,
			.restore_vg_sm, .nop, .authenticate_lr, .from_fp]) {
			continue
		}
		mut index := scope.stop
		mut bytes := u64(0)
		for index > scope.index {
			step := record.steps[index - 1]
			if step.op == .from_fp { break }
			bytes += step.advance
			index--
		}
		if bytes <= 0x7fffffff && bytes & 15 == 0 {
			depths[entry + scope.start + u64(index - scope.index) * 4] = i32(bytes)
		}
	}
	return depths
}

fn (s Arm64UnwindStep) counts_instruction() bool {
	return s.op !in [.end, .chained_end, .machine_frame, .saved_context, .clear_unwound_to_call]
		&& !(s.op == .unsupported && s.offset in [u32(0xe8), 0xeb])
}

fn (record &Arm64UnwindRecord) plan(phase Arm64UnwindPhase, start int, stop int, skip int) Arm64UnwindPlan {
	mut index := start
	mut left := skip
	for index < stop && left > 0 {
		if record.steps[index].counts_instruction() { left-- }
		index++
	}
	return Arm64UnwindPlan{
		phase:        phase
		steps:        record.steps[index..stop].clone()
		handler:      if phase == .body { record.handler } else { u64(0) }
		handler_data: if phase == .body { record.handler_data } else { u64(0) }
	}
}

// arm64_unwind_plan selects the operations that remain at an instruction PC
// within an ARM64 PE runtime-function record.
pub fn (img &Image) arm64_unwind_plan(entry u64, pc u64) !Arm64UnwindPlan {
	record := img.arm64_unwinds[entry] or { return error('no supported ARM64 unwind record at 0x${entry:x}') }
	if record.parent != 0 {
		if pc != entry { return error('ARM64 unwind link only describes its entry PC') }
		parent := img.arm64_unwinds[record.parent] or { return error('missing ARM64 parent unwind record') }
		if parent.parent != 0 { return error('unresolved ARM64 parent unwind record') }
		return parent.plan(.body, 0, parent.body_end, 0)
	}
	if pc < entry || pc - entry >= record.size || pc & 3 != 0 {
		return error('PC outside the ARM64 unwind record')
	}
	offset := u32(pc - entry)
	if offset < record.prologue {
		return record.plan(.prologue, 0, record.body_end, int((record.prologue - offset) / 4))
	}
	mut low := 0
	mut high := record.epilogues.len
	for low < high {
		mid := low + (high - low) / 2
		if record.epilogues[mid].start <= offset { low = mid + 1 } else { high = mid }
	}
	if low > 0 {
		scope := record.epilogues[low - 1]
		if offset < scope.end {
			return record.plan(.epilogue, scope.index, scope.stop, int((offset - scope.start) / 4))
		}
	}
	return record.plan(.body, 0, record.body_end, 0)
}

fn (record &Arm64UnwindRecord) frame_depth() ?i32 {
	mut bytes := u64(0)
	for i in 0 .. record.body_end {
		step := record.steps[i]
		if step.op in [.unsupported, .invalid, .machine_frame, .saved_context, .adjust_sp_sve] {
			return none
		}
		bytes += step.advance
	}
	if bytes > 0x7fffffff || bytes & 15 != 0 { return none }
	return i32(bytes)
}
