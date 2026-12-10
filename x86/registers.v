// Register roots and calling-convention state are ported from fast-decomp fd-x86.
module x86

pub const root_zmm0_upper = 236
pub const root_zmm16 = root_zmm0_upper + 16 * 4
pub const root_k0 = root_zmm16 + 16 * 8
pub const num_roots = root_k0 + 8
pub const register_set_words = (num_roots + 63) / 64
// AArch64 has a separate bank from x86 roots and the scalarized x86 SIMD lanes.
pub const arm_x0 = 134
pub const arm_sp = 165
pub const arm_n = 166
pub const arm_z = 167
pub const arm_c = 168
pub const arm_v = 169
pub const arm_v0 = 170
pub const arm_fpcr = 234
pub const arm_fpsr = 235
pub const root_rax = 0
pub const root_rcx = 1
pub const root_rdx = 2
pub const root_rbx = 3
pub const root_rsp = 4
pub const root_rbp = 5
pub const root_rsi = 6
pub const root_rdi = 7
pub const root_cf = 16
pub const root_pf = 17
pub const root_af = 18
pub const root_zf = 19
pub const root_sf = 20
pub const root_of = 21
pub const root_df = 22
pub const root_xmm0 = 23
pub const root_ymm0h = 39
pub const root_mxcsr = 55
pub const root_fs_base = 56
pub const root_gs_base = 57
pub const root_fpr0 = 58
pub const root_fpcw = 66
pub const root_fpsw = 67
pub const root_fptw = 68
pub const root_avx512 = 69

pub const flag_cf = u32(1)
pub const flag_pf = u32(1 << 2)
pub const flag_af = u32(1 << 4)
pub const flag_zf = u32(1 << 6)
pub const flag_sf = u32(1 << 7)
pub const flag_df = u32(1 << 10)
pub const flag_of = u32(1 << 11)

// RegSet is a copyable, allocation-free set of disjoint machine-state roots.
pub struct RegSet {
pub mut:
	lo u64
mut:
	upper [register_set_words - 1]u64
}

pub fn (s RegSet) contains(root int) bool {
	if root < 0 || root >= num_roots { return false }
	if root < 64 { return s.lo & (u64(1) << root) != 0 }
	return s.upper[root / 64 - 1] & (u64(1) << (root % 64)) != 0
}

pub fn (mut s RegSet) insert(root int) {
	if root < 0 || root >= num_roots { return }
	if root < 64 {
		s.lo |= u64(1) << root
	} else {
		s.upper[root / 64 - 1] |= u64(1) << (root % 64)
	}
}

pub fn (s RegSet) union(other RegSet) RegSet {
	mut result := s
	result.lo |= other.lo
	for i in 0 .. s.upper.len { result.upper[i] |= other.upper[i] }
	return result
}

pub fn (s RegSet) intersection(other RegSet) RegSet {
	mut result := s
	result.lo &= other.lo
	for i in 0 .. s.upper.len { result.upper[i] &= other.upper[i] }
	return result
}

pub fn (s RegSet) difference(other RegSet) RegSet {
	mut result := s
	result.lo &= ~other.lo
	for i in 0 .. s.upper.len { result.upper[i] &= ~other.upper[i] }
	return result
}

pub fn (s RegSet) is_empty() bool {
	if s.lo != 0 { return false }
	for word in s.upper { if word != 0 { return false } }
	return true
}

pub fn (s RegSet) roots() []int {
	mut out := []int{}
	for root in 0 .. num_roots { if s.contains(root) { out << root } }
	return out
}

pub fn (reg Register) vector_number() int {
	r := int(reg)
	if r < int(Register.xmm0) || r > int(Register.zmm31) { return -1 }
	return (r - int(Register.xmm0)) % 32
}

// Preserve the existing XMM/YMM lane numbering used by the ABI and IR.
pub fn vector_lane(number int, lane int) int {
	if number >= 16 { return root_zmm16 + (number - 16) * 8 + lane }
	if lane < 4 { return 70 + number * 4 + lane }
	return root_zmm0_upper + number * 4 + lane - 4
}

pub fn (reg Register) is_mask() bool {
	return int(reg) >= int(Register.k0) && int(reg) <= int(Register.k7)
}

pub fn (reg Register) is_gpr() bool {
	return (int(reg) >= int(Register.al) && int(reg) <= int(Register.r15)) || (int(reg) >= int(Register.x0) && int(reg) <= int(Register.wzr))
}

pub fn (reg Register) low_bit() int {
	return if reg in [.ah, .ch, .dh, .bh] { 8 } else { 0 }
}

pub fn (reg Register) width() int {
	r := int(reg)
	if r >= int(Register.x0) && r <= int(Register.x30) { return 64 }
	if r >= int(Register.w0) && r <= int(Register.w30) { return 32 }
	if reg in [.arm_sp, .xzr] { return 64 }
	if reg in [.wsp, .wzr] { return 32 }
	if r >= int(Register.b0) && r <= int(Register.b31) { return 8 }
	if r >= int(Register.h0) && r <= int(Register.h31) { return 16 }
	if r >= int(Register.s0) && r <= int(Register.s31) { return 32 }
	if r >= int(Register.d0) && r <= int(Register.d31) { return 64 }
	if r >= int(Register.q0) && r <= int(Register.q31) { return 128 }
	if r >= int(Register.al) && r <= int(Register.r15b) { return 8 }
	if r >= int(Register.ax) && r <= int(Register.r15w) { return 16 }
	if r >= int(Register.eax) && r <= int(Register.r15d) { return 32 }
	if r >= int(Register.rax) && r <= int(Register.r15) { return 64 }
	if r >= int(Register.xmm0) && r <= int(Register.xmm31) { return 128 }
	if r >= int(Register.ymm0) && r <= int(Register.ymm31) { return 256 }
	if r >= int(Register.zmm0) && r <= int(Register.zmm31) { return 512 }
	if r >= int(Register.st0) && r <= int(Register.st7) { return 80 }
	if r >= int(Register.mm0) && r <= int(Register.mm7) { return 64 }
	if r >= int(Register.k0) && r <= int(Register.k7) { return 64 }
	return match reg {
		.flags, .ip, .es, .cs, .ss, .ds, .fs, .gs, .x87control, .x87status, .x87tag { 16 }
		.eflags, .eip, .mxcsr, .pkru { 32 }
		.none { 0 }
		else { 64 }
	}
}

// root returns the first root containing reg, or -1 for state outside the IR model.
// Use add_register for vector and x87 operands which can span several roots.
pub fn (reg Register) root() int {
	r := int(reg)
	if r >= int(Register.x0) && r <= int(Register.x30) { return arm_x0 + r - int(Register.x0) }
	if r >= int(Register.w0) && r <= int(Register.w30) { return arm_x0 + r - int(Register.w0) }
	if reg in [.arm_sp, .wsp] { return arm_sp }
	if r >= int(Register.b0) && r <= int(Register.q31) {
		return arm_v0 + 2 * ((r - int(Register.b0)) % 32)
	}
	if r >= int(Register.rax) && r <= int(Register.r15) { return r - int(Register.rax) }
	if r >= int(Register.eax) && r <= int(Register.r15d) { return r - int(Register.eax) }
	if r >= int(Register.ax) && r <= int(Register.r15w) { return r - int(Register.ax) }
	if r >= int(Register.al) && r <= int(Register.bl) { return r - int(Register.al) }
	if r >= int(Register.ah) && r <= int(Register.bh) { return r - int(Register.ah) }
	if r >= int(Register.spl) && r <= int(Register.r15b) { return r - int(Register.spl) + 4 }
	number := reg.vector_number()
	if number >= 0 { return if number < 16 { root_xmm0 + number } else { vector_lane(number, 0) } }
	if reg.is_mask() { return root_k0 + r - int(Register.k0) }
	if r >= int(Register.mm0) && r <= int(Register.mm7) { return root_fpr0 + r - int(Register.mm0) }
	if r >= int(Register.st0) && r <= int(Register.st7) { return root_fpr0 }
	return match reg {
		.mxcsr { root_mxcsr }
		.fs { root_fs_base }
		.gs { root_gs_base }
		.x87control { root_fpcw }
		.x87status { root_fpsw }
		.x87tag { root_fptw }
		else { -1 }
	}
}

pub fn (mut s RegSet) add_register(reg Register) {
	r := int(reg)
	if r >= int(Register.q0) && r <= int(Register.q31) {
		s.insert(reg.root())
		s.insert(reg.root() + 1)
		return
	}
	if r >= int(Register.st0) && r <= int(Register.st7) {
		for n in 0 .. 8 { s.insert(root_fpr0 + n) }
		return
	}
	number := reg.vector_number()
	if number >= 0 {
		s.add_vector_lanes(number, 0, reg.width() / 64)
	} else {
		s.insert(reg.root())
	}
}

pub fn (mut s RegSet) add_vector_lanes(number int, first int, end int) {
	for lane in first .. end {
		if number < 16 && lane < 4 {
			s.insert((if lane < 2 { root_xmm0 } else { root_ymm0h }) + number)
		} else {
			s.insert(vector_lane(number, lane))
		}
	}
}

fn (mut s RegSet) add_flags(mask u32) {
	if mask & flag_cf != 0 { s.insert(root_cf) }
	if mask & flag_pf != 0 { s.insert(root_pf) }
	if mask & flag_af != 0 { s.insert(root_af) }
	if mask & flag_zf != 0 { s.insert(root_zf) }
	if mask & flag_sf != 0 { s.insert(root_sf) }
	if mask & flag_of != 0 { s.insert(root_of) }
	if mask & flag_df != 0 { s.insert(root_df) }
}

pub fn root_name(root int) string {
	if root >= arm_x0 && root < arm_sp { return 'x${root - arm_x0}' }
	if root >= arm_v0 && root < arm_fpcr {
		return 'v${(root - arm_v0) / 2}_${if (root - arm_v0) % 2 == 0 { 'lo' } else { 'hi' }}'
	}
	if root == arm_sp { return 'sp' }
	if root == arm_n { return 'n' }
	if root == arm_z { return 'z' }
	if root == arm_c { return 'c' }
	if root == arm_v { return 'v' }
	if root == arm_fpcr { return 'fpcr' }
	if root == arm_fpsr { return 'fpsr' }
	if root >= root_zmm0_upper && root < root_zmm16 {
		offset := root - root_zmm0_upper
		return 'zmm${offset / 4}_lane${4 + offset % 4}'
	}
	if root >= root_zmm16 && root < root_k0 {
		offset := root - root_zmm16
		return 'zmm${16 + offset / 8}_lane${offset % 8}'
	}
	if root >= root_k0 && root < num_roots { return 'k${root - root_k0}' }
	if root >= 0 && root < 16 {
		return ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11',
			'r12', 'r13', 'r14', 'r15'][root]
	}
	if root >= root_xmm0 && root < root_ymm0h { return 'xmm${root - root_xmm0}' }
	if root >= root_ymm0h && root < root_mxcsr { return 'ymm${root - root_ymm0h}h' }
	if root >= root_fpr0 && root < root_fpcw { return 'fpr${root - root_fpr0}' }
	return match root {
		16 { 'cf' }
		17 { 'pf' }
		18 { 'af' }
		19 { 'zf' }
		20 { 'sf' }
		21 { 'of' }
		22 { 'df' }
		55 { 'mxcsr' }
		56 { 'fs_base' }
		57 { 'gs_base' }
		66 { 'fpcw' }
		67 { 'fpsw' }
		68 { 'fptw' }
		69 { 'avx512' }
		else { 'unknown' }
	}
}

pub fn root_width(root int) int {
	if root >= arm_n && root <= arm_v { return 1 }
	if root in [arm_fpcr, arm_fpsr] { return 32 }
	if root >= root_cf && root <= root_df { return 1 }
	if root >= root_xmm0 && root < root_mxcsr { return 128 }
	if root >= root_fpr0 && root < root_fpcw { return 80 }
	if root >= root_fpcw && root <= root_fptw { return 16 }
	return if root == root_mxcsr { 32 } else { 64 }
}
