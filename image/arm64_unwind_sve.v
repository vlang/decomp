// SPDX-License-Identifier: MIT
module image

pub struct Arm64UnwindSveState {
pub mut:
	vector_length u32 // Active vector length in bytes.
	streaming     bool
	// The first two words of each Z register are v_low and v_high.
	z_upper         [32][30]u64
	z_valid         [32]bool
	predicates      [16][4]u64
	predicate_valid [16]bool
}

pub type Arm64UnwindReadByte = fn (address u64) ?u8

fn valid_sve_vector_length(length u32) bool {
	return length >= 16 && length <= 256 && length % 16 == 0
}

fn (s &Arm64UnwindSveState) checked_vector_length() !u32 {
	if !valid_sve_vector_length(s.vector_length) {
		return error('ARM64 SVE unwind requires the current vector length')
	}
	return s.vector_length
}

fn arm64_sve_slot(sp u64, offset u32, bytes u32) !u64 {
	address := checked_add(sp, u64(offset) * bytes) or {
		return error('ARM64 SVE unwind save address overflow')
	}
	if address > ~u64(0) - (bytes - 1) {
		return error('ARM64 SVE unwind save address overflow')
	}
	return address
}

fn (step &Arm64UnwindStep) restore_scalable_vector(mut state Arm64UnwindState, memory &Arm64UnwindMemory) ! {
	reg := int(step.reg)
	if reg < 8 || reg > 23 { return error('invalid ARM64 SVE unwind vector register') }
	length := state.sve.checked_vector_length()!
	address := arm64_sve_slot(state.sp, step.offset, length)!
	state.v_low[reg] = arm64_unwind_read(memory, address)!
	state.v_high[reg] = arm64_unwind_read(memory, address + 8)!
	mut upper := [30]u64{}
	for i in 0 .. int(length / 8) - 2 {
		upper[i] = arm64_unwind_read(memory, address + 16 + u64(i) * 8)!
	}
	state.sve.z_upper[reg] = upper
	state.sve.z_valid[reg] = true
}

fn (step &Arm64UnwindStep) restore_predicate(mut state Arm64UnwindState, memory &Arm64UnwindMemory, options &Arm64UnwindOptions) ! {
	reg := int(step.reg)
	if reg < 4 || reg > 15 { return error('invalid ARM64 SVE unwind predicate register') }
	bytes := state.sve.checked_vector_length()! / 8
	address := arm64_sve_slot(state.sp, step.offset, bytes)!
	mut words := [4]u64{}
	full_words := bytes / 8
	for i in u32(0) .. full_words {
		words[i] = arm64_unwind_read(memory, address + u64(i) * 8)!
	}
	if bytes % 8 != 0 {
		read_byte := options.read_u8 or { return error('ARM64 SVE predicate unwind requires byte reads') }
		tail := address + u64(full_words) * 8
		for i in u32(0) .. bytes % 8 {
			byte_address := tail + i
			value := read_byte(byte_address) or {
				return error('missing ARM64 unwind memory at 0x${byte_address:x}')
			}
			words[full_words] |= u64(value) << (i * 8)
		}
	}
	state.sve.predicates[reg] = words
	state.sve.predicate_valid[reg] = true
}

fn (step &Arm64UnwindStep) restore_sve_mode(mut state Arm64UnwindState, memory &Arm64UnwindMemory) ! {
	address := checked_add(state.sp, step.offset) or { return error('ARM64 SVE unwind save address overflow') }
	value := arm64_unwind_read(memory, address)!
	length := u32(value & 63) * 8
	if value & 0x7fffffffffffffc0 != 0 || !valid_sve_vector_length(length) {
		return error('invalid saved ARM64 SVE granule or streaming mode')
	}
	streaming := value >> 63 != 0
	if state.sve.vector_length != length || state.sve.streaming != streaming {
		// Scalable register values belong to the mode and size at capture.
		state.sve = Arm64UnwindSveState{ vector_length: length, streaming: streaming }
	}
}
