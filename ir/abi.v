// SPDX-License-Identifier: MIT
// Architecture and calling-convention facts shared by lifting and analysis.
module ir

import x86

pub fn (abi Abi) is_arm64() bool {
	return abi in [.aapcs64, .darwin_arm64, .windows_arm64]
}

// Storage overrides name scalar register roots. Vector registers use their
// existing low-to-high 64-bit limbs; a source scalar occupies the low limb.
pub fn valid_storage_register(reg int, arm64 bool) bool {
	if arm64 {
		return (reg >= 134 && reg < 165) || (reg >= 170 && reg < 234)
	}
	return (reg >= 0 && reg < 16 && reg != 4) || (reg >= 70 && reg < 134)
}

pub fn valid_effect_register(reg int, arm64 bool) bool {
	// Opaque x87/AVX-512 state is supported as a clobber even though it cannot
	// be a scalar argument. Legacy whole-vector aliases are not independent roots.
	return reg >= 0 && reg < register_count
		&& if arm64 {
			reg >= 134 && reg != 165
		} else {
			reg < 134 && reg != 4 && (reg < 23 || reg >= 55)
		}
}

pub fn effect_register(name string, abi Abi) !int {
	value := name.to_lower()
	for reg in 0 .. register_count {
		if valid_effect_register(reg, abi.is_arm64()) && register_name(reg) == value { return reg }
	}
	return storage_register(name, abi)
}

pub fn storage_register(name string, abi Abi) !int {
	value := name.to_lower()
	for reg in 0 .. register_count {
		if valid_storage_register(reg, abi.is_arm64()) && register_name(reg) == value { return reg }
	}
	for index in 0 .. if abi.is_arm64() { 32 } else { 16 } {
		if value == if abi.is_arm64() { 'v${index}' } else { 'xmm${index}' } {
			return vector_register(abi, index)
		}
	}
	return error('unsupported scalar storage register ${name} for ${abi}')
}

pub fn named_abi(name string, fallback Abi) !Abi {
	return match name.to_lower() {
		'', 'default' { fallback }
		'sysv', 'sysv_amd64' { .sysv }
		'win64' { .win64 }
		'aapcs64' { .aapcs64 }
		'darwin_arm64', 'apple_arm64' { .darwin_arm64 }
		'windows_arm64' { .windows_arm64 }
		else { return error('unsupported calling convention ${name}') }
	}
}

pub fn stack_register(abi Abi) int { return if abi.is_arm64() { 165 } else { 4 } }

pub fn frame_register(abi Abi) int { return if abi.is_arm64() { 163 } else { 5 } }

pub fn result_register(abi Abi) int { return if abi.is_arm64() { 134 } else { 0 } }

pub fn vector_result_register(abi Abi) int { return vector_register(abi, 0) }

pub fn vector_register(abi Abi, index int) int {
	return if abi.is_arm64() { 170 + 2 * index } else { 70 + 4 * index }
}

pub fn vector_register_lane(abi Abi, register int, lane int) int {
	return if abi.is_arm64() {
		vector_register(abi, register) + lane
	} else {
		x86.vector_lane(register, lane)
	}
}

pub fn vector_argument_count(abi Abi) int { return if abi == .win64 { 4 } else { 8 } }

// The indirect result address in AAPCS64 is an input to calls even though it
// does not occupy one of the sixteen ordinary parameter-shape slots.
pub fn call_input_registers(abi Abi) []int {
	mut out := candidate_argument_registers(abi)
	if abi.is_arm64() { out << 142 }
	return out
}

pub fn return_address_size(abi Abi) i64 { return if abi.is_arm64() { i64(0) } else { i64(8) } }

pub fn stack_argument_offset(abi Abi) i64 {
	return return_address_size(abi) + if abi == .win64 { i64(32) } else { i64(0) }
}

pub fn is_integer_register(reg int) bool {
	return (reg >= 0 && reg < 16) || (reg >= 134 && reg < 165)
}

pub fn is_vector_register(reg int) bool {
	return (reg >= 70 && reg < 134) || (reg >= 170 && reg < 234)
		|| (reg >= x86.root_zmm0_upper && reg < x86.root_k0)
}

pub fn is_flag_register(reg int) bool {
	return (reg >= 16 && reg <= 22) || (reg >= 166 && reg <= 169)
}

pub fn is_arithmetic_flag(reg int) bool { return is_flag_register(reg) && reg != 22 }

// Default FP modes are the same assumptions used by scalar FP evaluation.
// Arithmetic condition flags remain unconstrained at function entry.
pub fn default_environment(abi Abi) map[int]u64 {
	return if abi.is_arm64() {
		{
			234: u64(0)
		} // FPCR: round to nearest, exceptions masked
	} else {
		{
			22: u64(0)
			55: u64(0x1f80)
			66: u64(0x037f)
		}
	}
}

pub fn callee_saved_registers(abi Abi) []int {
	if abi.is_arm64() {
		mut out := []int{len: 11, init: 153 + index} // x19-x29
		if abi in [.darwin_arm64, .windows_arm64] { out << 152 }
		for n in 8 .. 16 { out << 170 + 2 * n }
		return out
	}
	mut out := [3, 5, 12, 13, 14, 15]
	if abi == .win64 {
		out << 6
		out << 7
		for n in 6 .. 16 {
			out << 70 + 4 * n
			out << 71 + 4 * n
		}
	}
	return out
}

pub fn result_registers(abi Abi) []int {
	if abi.is_arm64() {
		mut out := [134, 135]
		// HFA/HVA results can occupy v0-v3.
		for n in 0 .. 8 { out << 170 + n }
		return out
	}
	if abi == .win64 { return [0, 70, 71] }
	mut out := [0, 2]
	for lane in 0 .. 8 { out << vector_register_lane(abi, 0, lane) }
	out << 74
	out << 75
	return out
}
