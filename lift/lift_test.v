// vtest vflags: -ownership
module lift

import discover
import encoding.hex
import image
import ir

fn machine_function(code []u8) !ir.Function {
	size := u64(code.len)
	img := image.Image{ data: code, arch: .x86_64, format: .elf, abi: .sysv, entry: 0x1000, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true, executable: true }] }
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	return function(&img, &p, &p.functions[0])
}

fn test_add_wraps_at_operand_width_before_and_after_optimization() {
	original := machine_function([u8(0x89), 0xf8, 0x01, 0xf0, 0xc3])!
	ir.verify(&original)!
	mut optimized := original.clone()
	ir.optimize(mut optimized)!
	mem := map[u64]u8{}
	for x in [u64(0), 1, 0x7fffffff, 0xffffffff, 0x1234567800000001] {
		for y in [u64(0), 1, 0x80000000, 0xffffffff] {
			mut regs := []u64{len: 70}
			regs[7] = x
			regs[6] = y
			expected := (x + y) & 0xffffffff
			before := ir.evaluate(&original, &regs, &mem, 1000)!
			after := ir.evaluate(&optimized, &regs, &mem, 1000)!
			assert before.return_value == expected
			assert after.return_value == expected
		}
	}
}

fn test_loop_matches_reference_sum() {
	original := machine_function([u8(0x31), 0xc0, 0x85, 0xff, 0x7e, 0x06, 0x01, 0xf8, 0xff, 0xcf,
		0x75, 0xfa, 0xc3])!
	mut optimized := original.clone()
	ir.optimize(mut optimized)!
	mem := map[u64]u8{}
	for n in 0 .. 101 {
		mut regs := []u64{len: 70}
		regs[7] = u64(n)
		before := ir.evaluate(&original, &regs, &mem, 100000)!
		after := ir.evaluate(&optimized, &regs, &mem, 100000)!
		assert before.return_value == u64(n * (n + 1) / 2)
		assert after.return_value == before.return_value
	}
}

fn test_subregister_writes_and_sign_extension() {
	mem := map[u64]u8{}
	// mov ah,0x12; mov al,0x34; ret, preserving the upper 48 bits.
	f := machine_function([u8(0xb4), 0x12, 0xb0, 0x34, 0xc3])!
	mut regs := []u64{len: 70}
	regs[0] = 0xabcdef9876543210
	r := ir.evaluate(&f, &regs, &mem, 1000)!
	assert r.return_value == 0xabcdef9876541234
	// movsxd rax,edi; ret
	g := machine_function([u8(0x48), 0x63, 0xc7, 0xc3])!
	regs[7] = 0xffffffff
	result := ir.evaluate(&g, &regs, &mem, 1000)!
	assert result.return_value == ~u64(0)
}

fn test_unsupported_instruction_is_an_observable_effect() {
	// RDPMC remains unsupported. CPUID is now a named processor intrinsic.
	f := machine_function([u8(0x0f), 0x33, 0xc3])! // rdpmc; ret
	ir.verify(&f)!
	assert f.effects.len == 1
	assert 0 in f.effects[0].writes && 2 in f.effects[0].writes
	assert f.effects[0].reads == [1]
	assert f.effects[0].writes == [0, 2]
	assert !f.effects[0].reads_memory && !f.effects[0].writes_memory
	text := ir.emit(&f)
	assert text.contains('__unknown(')
	assert text.contains('rdpmc')
	mut optimized := f.clone()
	ir.optimize(mut optimized)!
	assert optimized.effects.len == 1 && optimized.insts.any(it.op == .unknown)
	assert ir.emit(&optimized).contains('__unknown(')
	registers := []u64{len: ir.register_count}
	memory := map[u64]u8{}
	if _ := ir.evaluate(&f, &registers, &memory, 100) {
		assert false, 'ordinary interpretation executed an unsupported instruction'
	} else {
		assert err.msg().contains('unknown effect') && err.msg().contains('rdpmc')
	}
	if _ := ir.evaluate(&optimized, &registers, &memory, 100) {
		assert false, 'optimization discarded an observable unknown effect'
	} else {
		assert err.msg().contains('unknown effect') && err.msg().contains('rdpmc')
	}
}

// fd-x86/tests/lift.rs::unlifted_instructions_are_bounded, extended with the
// exact x87 encodings in the upstream Lua corpus. Arithmetic stays unsupported.
fn test_unlifted_x87_preserves_upstream_state_and_memory_bounds() {
	for encoded in ['dd442408', 'dd442410', 'd9f8', 'dfe0', 'ddd9', 'dd5c2418', 'dd5c2410', 'dd07',
		'd9fa', 'dd1e'] {
		mut code := hex.decode(encoded.clone())!
		code << 0xc3
		f := machine_function(code)!
		assert f.effects.len == 1
		effect := &f.effects[0]
		mut expected_reads := []int{}
		mut expected_writes := []int{}
		if encoded == 'dfe0' {
			// FNSTSW AX preserves the other 48 bits of RAX.
			expected_reads << 0
			expected_writes << 0
		} else if encoded in ['dd442408', 'dd442410', 'dd5c2418', 'dd5c2410'] {
			expected_reads << 4
		} else if encoded == 'dd07' {
			expected_reads << 7
		} else if encoded == 'dd1e' {
			expected_reads << 6
		}
		for root in 58 .. 69 {
			expected_reads << root
			expected_writes << root
		}
		assert effect.reads == expected_reads, encoded
		assert effect.writes == expected_writes, encoded
		assert effect.reads_memory == (encoded in ['dd442408', 'dd442410', 'dd5c2418', 'dd5c2410',
			'dd07', 'dd1e']), encoded
		assert effect.writes_memory == (encoded in ['dd5c2418', 'dd5c2410', 'dd1e']), encoded
		mut optimized := f.clone()
		ir.optimize(mut optimized)!
		assert optimized.effects.len == 1
		assert optimized.insts.any(it.op == .unknown)
		if encoded == 'dfe0' {
			old_rax := optimized.effects[0].state[0]
			assert old_rax >= 0
			assert optimized.insts[old_rax].op == .entry_reg
			assert optimized.insts[old_rax].reg == 0
		}
	}
}

struct UnknownBoundsCase {
	encoded       string
	reads         []int
	writes        []int
	reads_memory  bool
	writes_memory bool
}

fn check_unknown_bounds(case &UnknownBoundsCase) ! {
	mut code := hex.decode(case.encoded.clone())!
	code << 0xc3
	f := machine_function(code)!
	ir.verify(&f)!
	assert f.effects.len == 1, case.encoded
	effect := &f.effects[0]
	mut reads := effect.reads.clone()
	mut writes := effect.writes.clone()
	reads.sort()
	writes.sort()
	assert reads == case.reads, case.encoded
	assert writes == case.writes, case.encoded
	assert effect.reads_memory == case.reads_memory, case.encoded
	assert effect.writes_memory == case.writes_memory, case.encoded
	mut optimized := f.clone()
	ir.optimize(mut optimized)!
	ir.verify(&optimized)!
	assert optimized.effects.len == 1 && optimized.insts.any(it.op == .unknown), case.encoded
	assert optimized.effects[0].reads == effect.reads, case.encoded
	assert optimized.effects[0].writes == effect.writes, case.encoded
	for root in case.reads {
		// Scalar SSA snapshots roots up to 64 bits; wide bounds remain effect metadata.
		if ir.register_bits(root) <= 64 {
			assert optimized.effects[0].state[root] >= 0, '${case.encoded}: input root ${root}'
		}
	}
}

fn test_unlifted_state_save_and_restore_preserve_upstream_bounds() {
	// Original roots: XMM0..15, YMM upper halves, MXCSR, all x87 state,
	// AVX-512 state. Roots 70..133 are the V IR's corresponding scalar lanes.
	mut state := []int{}
	for root in 23 .. 56 { state << root }
	for root in 58 .. 134 { state << root }
	for encoded in ['0fae07', '480fae07', '0fae27', '480fae27', '0fc727', '480fc727', '0fae37',
		'480fae37', '0fc72f', '480fc72f'] {
		mut reads := if encoded.ends_with('0fae07') { [7] } else { [0, 2, 7] }
		reads << state
		check_unknown_bounds(&UnknownBoundsCase{
			encoded:       encoded.clone()
			reads:         reads
			reads_memory:  true
			writes_memory: true
		})!
	}
	for encoded in ['0fae0f', '480fae0f', '0fae2f', '480fae2f', '0fc71f', '480fc71f'] {
		check_unknown_bounds(&UnknownBoundsCase{
			encoded:      encoded.clone()
			reads:        if encoded.ends_with('0fae0f') { [7] } else { [0, 2, 7] }
			writes:       state.clone()
			reads_memory: true
		})!
	}
}

fn test_unlifted_mmx_bounds_include_status_and_tag_words() {
	for case in [
		UnknownBoundsCase{ encoded: '0f77', writes: [67, 68] }, // EMMS
		UnknownBoundsCase{ encoded: '0f0e', writes: [67, 68] }, // FEMMS
		UnknownBoundsCase{ encoded: '0f6fc1', reads: [59], writes: [58, 67, 68] }, // MOVQ MM0,MM1
		UnknownBoundsCase{ encoded: '0f6ec0', reads: [0], writes: [58, 67, 68] }, // MOVD MM0,EAX
		UnknownBoundsCase{ encoded: '0f7f07', reads: [7, 58], writes: [67, 68], reads_memory: true, writes_memory: true }, // MOVQ [RDI],MM0
	] {
		check_unknown_bounds(&case)!
	}
}

fn test_unlifted_partial_roots_and_memory_preserve_upstream_dependencies() {
	for case in [
		UnknownBoundsCase{ encoded: 'ec', reads: [0, 2], writes: [0] }, // IN AL,DX preserves upper RAX.
		UnknownBoundsCase{ encoded: '66ed', reads: [0, 2], writes: [0] }, // IN AX,DX preserves upper RAX.
		UnknownBoundsCase{ encoded: 'ed', reads: [2], writes: [0] }, // IN EAX,DX replaces the whole root.
		// PCMPISTRM XMM1,XMM2,0 implicitly writes XMM0, a partial-root write in fd-x86.
		UnknownBoundsCase{
			encoded: '660f3a62ca00'
			reads:   [23, 24, 25, 70, 71, 74, 75, 78, 79]
			writes:  [16, 17, 18, 19, 20, 21, 23, 70, 71]
		},
		// VPMASKMOVD YMM0,YMM1,[RDI] replaces YMM0: its old root is not an input.
		UnknownBoundsCase{
			encoded:      'c4e2758c07'
			reads:        [7, 24, 40, 74, 75, 76, 77]
			writes:       [23, 39, 70, 71, 72, 73]
			reads_memory: true
		},
		// Unsupported EVEX VMOVDQA32 [RDI],XMM16 has a conservative opaque memory write.
		UnknownBoundsCase{ encoded: '62e17d087f07', reads: [7, 69], reads_memory: true, writes_memory: true },
	] {
		check_unknown_bounds(&case)!
	}
}

fn test_unlifted_system_calls_preserve_upstream_kernel_abi_bounds() {
	for case in [
		UnknownBoundsCase{
			encoded:       '0f05'
			reads:         [0, 2, 4, 6, 7, 8, 9, 10]
			writes:        [0, 1, 11, 16, 17, 18, 19, 20, 21, 22]
			reads_memory:  true
			writes_memory: true
		},
		UnknownBoundsCase{
			encoded:       '0f34'
			reads:         [0, 2, 4, 6, 7, 8, 9, 10]
			writes:        [0, 1, 4, 11]
			reads_memory:  true
			writes_memory: true
		},
		UnknownBoundsCase{ encoded: 'cd80', reads: [0, 2, 4, 6, 7, 8, 9, 10], writes: [0, 1, 11], reads_memory: true, writes_memory: true },
	] {
		check_unknown_bounds(&case)!
	}
}
