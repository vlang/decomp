// vtest vflags: -ownership
module lift

import encoding.hex
import ir
import os
import strconv
import x86

fn run_vector_test(code &[]u8, regs &[]u64, mem &map[u64]u8) !ir.EvalResult {
	ins := x86.decode(code, 0x1000)!
	mut f := ir.new_function('vector_test', 0x1000, .sysv)
	block := f.add_block(0x1000)
	if !lift_vector(mut f, block, &ins) { return error('not lifted: ${ins.text}') }
	zero := constant(mut f, block, 0, 64, 0x1000)
	f.set_term(block, ir.Term{ kind: .ret, value: zero })
	before := ir.evaluate(&f, regs, mem, 10000)!
	ir.optimize(mut f)!
	after := ir.evaluate(&f, regs, mem, 10000)!
	assert before.registers == after.registers
	assert before.stores == after.stores
	assert before.memory == after.memory
	return after
}

fn test_vector_lifter_against_native_cpu() {
	$if amd64 && !windows {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'vector_native.c')
		binary_path := os.join_path(os.vtmp_dir(), 'decomp_vector_native_${os.getpid()}')
		defer { os.rm(binary_path) or {} }
		build := os.exec(['cc', '-O2', '-mno-red-zone', '-mavx', source, '-o', binary_path.clone()])
		assert build.exit_code == 0, build.output
		run := os.exec([binary_path.clone()])
		assert run.exit_code == 0, run.output
		// This oracle also checks VEX upper lanes and requires AVX2. The V-only
		// semantic tests below continue to run on hosts without that feature.
		if run.output.len == 0 { return }
		mut cases := 0
		for line in run.output.split_into_lines() {
			parts := line.fields()
			assert parts.len == 24
			code := hex.decode(parts[0].clone()) or { panic(err) }
			mut v := []u64{}
			for part in parts[1..] { v << strconv.parse_uint(part, 16, 64) or { panic(err) } }
			mut regs := []u64{len: ir.register_count}
			regs[0] = v[20]
			for i in 0 .. 12 { regs[70 + i] = v[i] }
			for flag in 16 .. 22 { regs[flag] = 1 }
			mut mem := map[u64]u8{}
			for lane in 0 .. 4 {
				for byte in 0 .. 8 {
					mem[v[20] + u64(lane * 8 + byte)] = u8(v[4 + lane] >> (8 * byte))
				}
			}
			result := run_vector_test(&code, &regs, &mem) or { panic('${parts[0]}: ${err}') }
			for lane in 0 .. 4 {
				assert !result.undefined_registers[70 + lane]
				assert result.registers[70 + lane] == v[12 + lane], '${parts[0]} lane ${lane}: got ${result.registers[70 + lane]:x}, expected ${v[12 + lane]:x}'
				for byte in 0 .. 8 {
					assert result.memory[v[20] + u64(lane * 8 + byte)] == u8(v[16 + lane] >> (8 * byte)), '${parts[0]} memory lane ${lane} byte ${byte}'
				}
			}
			assert result.registers[0] == v[21], '${parts[0]} RAX mismatch'
			for root, bit in [0, 2, 4, 6, 7, 11] {
				assert result.registers[16 + root] == (v[22] >> bit) & 1, '${parts[0]} flag ${root}'
			}
			cases++
		}
		assert cases >= 1000
	}
}

fn test_vex_zeroes_upper_lanes_and_legacy_preserves_them() {
	mut regs := []u64{len: ir.register_count}
	for i in 70 .. 82 { regs[i] = u64(i) }
	for lane in 4 .. 8 { regs[lane_root(0, lane)] = u64(lane) }
	mem := map[u64]u8{}
	legacy := [u8(0x66), 0x0f, 0xef, 0xc0] // pxor xmm0,xmm0
	a := run_vector_test(&legacy, &regs, &mem) or { panic(err) }
	assert a.registers[70] == 0 && a.registers[71] == 0
	assert a.registers[72] == 72 && a.registers[73] == 73
	for lane in 4 .. 8 {
		assert a.registers[lane_root(0, lane)] == u64(lane)
	}
	vex := [u8(0xc5), 0xf9, 0xef, 0xc0] // vpxor xmm0,xmm0,xmm0
	b := run_vector_test(&vex, &regs, &mem) or { panic(err) }
	assert b.registers[70] == 0 && b.registers[71] == 0
	assert b.registers[72] == 0 && b.registers[73] == 0
	for lane in 4 .. 8 {
		assert b.registers[lane_root(0, lane)] == 0
	}
}

fn test_float_nan_minimum_and_unordered_flags() {
	mut regs := []u64{len: ir.register_count}
	regs[70] = 0x7ff8000012345678
	regs[74] = 0x8000000000000000 // -0.0, returned unchanged by SSE min with NaN
	mem := map[u64]u8{}
	minimum := [u8(0xf2), 0x0f, 0x5d, 0xc1]
	a := run_vector_test(&minimum, &regs, &mem) or { panic(err) }
	assert a.registers[70] == 0x8000000000000000
	compare := [u8(0x66), 0x0f, 0x2e, 0xc1]
	b := run_vector_test(&compare, &regs, &mem) or { panic(err) }
	assert b.registers[16] == 1 && b.registers[17] == 1 && b.registers[19] == 1
	assert b.registers[18] == 0 && b.registers[20] == 0 && b.registers[21] == 0
}

fn test_unsupported_evex_forms_stay_unknown() {
	for code in [
		[u8(0x62), 0xf1, 0x74, 0x18, 0x58, 0xda], // VADDPS with embedded rounding
		[u8(0x62), 0xf1, 0x7c, 0xca, 0x10, 0x18], // masked VMOVUPS from memory
	] {
		ins := x86.decode(&code, 0x1000) or { panic(err) }
		mut f := ir.new_function('unsupported_evex', 0x1000, .sysv)
		block := f.add_block(0x1000)
		assert !lift_vector(mut f, block, &ins)
		assert f.insts.len == 0
	}
}

fn test_unknown_effects_expand_vector_aliases() {
	roots := expand_vector_roots([23, 39, 16])
	assert 70 in roots && 71 in roots && 72 in roots && 73 in roots
	assert 16 in roots && 23 in roots && 39 in roots
}

fn test_packed_square_root_does_not_read_the_old_destination() {
	code := [u8(0x0f), 0x51, 0xc1] // sqrtps xmm0,xmm1
	ins := x86.decode(&code, 0x1000) or { panic(err) }
	mut f := ir.new_function('packed_sqrt', 0x1000, .sysv)
	block := f.add_block(0x1000)
	assert lift_vector(mut f, block, &ins)
	for inst in f.insts {
		assert inst.op != .get_reg || inst.reg !in [70, 71, 72, 73]
	}
}

fn test_aligned_move_checks_the_effective_address() {
	code := [u8(0x0f), 0x28, 0x00] // movaps xmm0,[rax]
	mut regs := []u64{len: ir.register_count}
	regs[0] = 0x1001
	mut memory := map[u64]u8{}
	for i in 0 .. 16 { memory[0x1001 + u64(i)] = u8(i) }
	if _ := run_vector_test(&code, &regs, &memory) {
		assert false, 'unaligned MOVAPS must trap'
	} else {
		assert err.msg().contains('explicit trap')
	}
}

fn test_evex_wide_aliases_broadcasts_and_register_masks() {
	mut regs := []u64{len: ir.register_count}
	for lane in 0 .. 8 {
		regs[lane_root(17, lane)] = u64(lane + 1) << 32 | 0xffffffff
		regs[lane_root(31, lane)] = 0x0000000700000002
	}
	mem := map[u64]u8{}
	add := run_vector_test(&[u8(0x62), 0x01, 0x75, 0x40, 0xfe, 0xf7], &regs, &mem)! // vpaddd zmm30,zmm17,zmm31
	for lane in 0 .. 8 {
		assert add.registers[lane_root(30, lane)] == (u64(lane + 8) << 32 | 1)
	}
	xor := run_vector_test(&[u8(0x62), 0xa1, 0x75, 0x00, 0xef, 0xc9], &regs, &mem)! // vpxord xmm17,xmm17,xmm17
	for lane in 0 .. 8 {
		assert xor.registers[lane_root(17, lane)] == 0
	}

	for lane in 0 .. 8 {
		regs[lane_root(1, lane)] = 0x3f8000003f800000 // 1.0
		regs[lane_root(2, lane)] = 0x4000000040000000 // 2.0
		regs[lane_root(3, lane)] = 0x4080000040800000 // 4.0
	}
	regs[x86.root_k0 + 2] = 0x5555
	zeroed := run_vector_test(&[u8(0x62), 0xf1, 0x74, 0xca, 0x58, 0xda], &regs, &mem)!
	merged := run_vector_test(&[u8(0x62), 0xf1, 0x74, 0x4a, 0x58, 0xda], &regs, &mem)!
	for lane in 0 .. 8 {
		assert zeroed.registers[lane_root(3, lane)] == 0x40400000
		assert merged.registers[lane_root(3, lane)] == 0x4080000040400000
	}
	fused := run_vector_test(&[u8(0x62), 0xf2, 0x75, 0x48, 0xb8, 0xda], &regs, &mem)!
	for lane in 0 .. 8 {
		assert fused.registers[lane_root(3, lane)] == 0x40c0000040c00000
	}
	regs[0] = 0x8000
	broadcast := run_vector_test(&[u8(0x62), 0xf1, 0x74, 0x58, 0x58, 0x18], &regs, &{
		u64(0x8000): u8(0)
		0x8001:      0
		0x8002:      0
		0x8003:      0x40
	})!
	for lane in 0 .. 8 {
		assert broadcast.registers[lane_root(3, lane)] == 0x4040000040400000
	}
}

fn test_evex_extract_and_kmov_zero_extended_results() {
	mut regs := []u64{len: ir.register_count}
	for lane in 0 .. 8 { regs[lane_root(4, lane)] = u64(lane + 1) }
	mem := map[u64]u8{}
	extract := run_vector_test(&[u8(0x62), 0xf3, 0x7d, 0x48, 0x1b, 0xe4, 0x01], &regs, &mem)!
	for lane in 0 .. 8 {
		assert extract.registers[lane_root(4, lane)] == (if lane < 4 {
			u64(lane + 5)
		} else {
			u64(0)
		})
	}
	regs[0] = 0xcafe12345678
	move := run_vector_test(&[u8(0xc5), 0xf8, 0x92, 0xd0], &regs, &mem)!
	assert move.registers[x86.root_k0 + 2] == 0x5678
}
