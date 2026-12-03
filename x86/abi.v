// Calling-convention descriptors ported from fast-decomp fd-x86/src/abi.rs.
module x86

pub enum Abi {
	sysv
	win64
}

pub fn (abi Abi) int_args() []int {
	return if abi == .sysv {
		[root_rdi, root_rsi, root_rdx, root_rcx, 8, 9]
	} else {
		[root_rcx, root_rdx, 8, 9]
	}
}

pub fn (abi Abi) vector_args() []int {
	mut out := []int{}
	for n in 0 .. if abi == .sysv { 8 } else { 4 } { out << root_xmm0 + n }
	return out
}

pub fn (abi Abi) int_results() []int {
	return if abi == .sysv { [root_rax, root_rdx] } else { [root_rax] }
}

pub fn (abi Abi) vector_results() []int {
	return if abi == .sysv { [root_xmm0, root_xmm0 + 1] } else { [root_xmm0] }
}

pub fn (abi Abi) shadow_space() int { return if abi == .win64 { 32 } else { 0 } }

pub fn (abi Abi) red_zone() int { return if abi == .sysv { 128 } else { 0 } }

pub fn (abi Abi) args_share_positions() bool { return abi == .win64 }

pub fn (abi Abi) callee_saved() RegSet {
	mut out := RegSet{}
	for root in [root_rbx, root_rbp, 12, 13, 14, 15] { out.insert(root) }
	if abi == .win64 {
		out.insert(root_rsi)
		out.insert(root_rdi)
		for n in 6 .. 16 { out.insert(root_xmm0 + n) }
	}
	return out
}

pub fn (abi Abi) call_clobbers() RegSet {
	mut out := RegSet{}
	for root in [root_rax, root_rcx, root_rdx, 8, 9, 10, 11] { out.insert(root) }
	if abi == .sysv {
		out.insert(root_rsi)
		out.insert(root_rdi)
	}
	for n in 0 .. if abi == .sysv { 16 } else { 6 } { out.insert(root_xmm0 + n) }
	// Both ABIs preserve DF (clear on entry), control words and FS/GS base.
	for root in root_cf .. root_df { out.insert(root) }
	for n in 0 .. 16 { out.insert(root_ymm0h + n) }
	for n in 0 .. 8 { out.insert(root_fpr0 + n) }
	out.insert(root_fpsw)
	out.insert(root_fptw)
	out.insert(root_avx512)
	for root in root_zmm0h .. num_roots { out.insert(root) }
	return out
}

// call_sets separates possible result writes from volatile values with no ABI meaning.
pub fn (abi Abi) call_sets() (RegSet, RegSet) {
	mut writes := RegSet{}
	for root in abi.int_results() { writes.insert(root) }
	for root in abi.vector_results() {
		writes.insert(root)
		writes.insert(root_ymm0h + root - root_xmm0)
	}
	for n in 0 .. 8 {
		writes.insert(root_fpr0 + n)
		writes.insert(root_fpr0h + n)
	}
	writes.insert(root_fpsw)
	writes.insert(root_fptw)
	writes = writes.intersection(abi.call_clobbers())
	return writes, abi.call_clobbers().difference(writes)
}

pub fn (abi Abi) call_reads() []int {
	mut out := abi.int_args()
	out << abi.vector_args()
	out << root_rsp
	return out
}

pub fn (abi Abi) return_reads() []int {
	mut out := abi.int_results()
	out << abi.vector_results()
	out << abi.callee_saved().roots()
	out << root_rsp
	return out
}
