// vtest vflags: -ownership
module x86

fn test_abi_preserved_and_clobbered_sets_are_disjoint() {
	for abi in [Abi.sysv, .win64] {
		clobbers := abi.call_clobbers()
		preserved := abi.callee_saved()
		assert clobbers.intersection(preserved).is_empty()
		assert !clobbers.contains(root_rsp)
		assert !preserved.contains(root_rsp)
		for root in 0 .. 16 {
			assert clobbers.contains(root) || preserved.contains(root) || root == root_rsp
		}
		for root in abi.int_args() {
			assert clobbers.contains(root)
		}
		for root in abi.vector_args() {
			assert clobbers.contains(root)
		}
		assert !clobbers.contains(root_df)
		assert clobbers.contains(root_cf)
		assert clobbers.contains(root_ymm0h + 15)
	}
}

fn test_unknown_call_result_and_clobber_separation() {
	writes, clobbers := Abi.sysv.call_sets()
	assert writes.contains(root_rax)
	assert writes.contains(root_rdx)
	assert writes.contains(root_xmm0 + 1)
	assert writes.contains(root_fpr0 + 7)
	assert clobbers.contains(root_rcx)
	assert clobbers.contains(root_zf)
	assert !clobbers.contains(root_rax)
	assert writes.intersection(clobbers).is_empty()
	assert writes.union(clobbers) == Abi.sysv.call_clobbers()
	win_writes, win_clobbers := Abi.win64.call_sets()
	assert win_writes.contains(root_rax)
	assert !win_writes.contains(root_rdx)
	assert win_clobbers.contains(root_rdx)
	assert !win_clobbers.contains(root_rsi)
}

fn test_abi_shadow_space_red_zone_and_argument_order() {
	assert Abi.sysv.int_args() == [root_rdi, root_rsi, root_rdx, root_rcx, 8, 9]
	assert Abi.win64.int_args() == [root_rcx, root_rdx, 8, 9]
	assert Abi.sysv.red_zone() == 128
	assert Abi.sysv.shadow_space() == 0
	assert Abi.win64.red_zone() == 0
	assert Abi.win64.shadow_space() == 32
	assert Abi.win64.args_share_positions()
	assert Abi.win64.callee_saved().contains(root_xmm0 + 15)
	assert Abi.sysv.call_reads().len == 15
	assert Abi.win64.return_reads().len == 21
}

fn test_possible_x87_call_results_include_both_physical_register_fragments() {
	for abi in [Abi.sysv, .win64] {
		writes, clobbers := abi.call_sets()
		for index in 0 .. 8 {
			assert writes.contains(root_fpr0 + index)
			assert writes.contains(root_fpr0h + index)
			assert !clobbers.contains(root_fpr0 + index)
			assert !clobbers.contains(root_fpr0h + index)
		}
		assert clobbers.contains(root_k0 + 7)
		assert writes.intersection(clobbers).is_empty()
		assert writes.union(clobbers) == abi.call_clobbers()
	}
}
