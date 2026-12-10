// vtest vflags: -ownership
module pipeline

import ir
import math.bits as fbits
import os
import x86

fn extension_fixture(name string) !Session {
	path := os.join_path(@VMODROOT, 'tests', 'fixtures', name)
	return open(&path, &Options{ no_project: true, no_debug: true, libsig: LibsigOptions{ off: true } })
}

fn extension_decompile(s &Session, name string, expected &[]string) !int {
	index := s.select(&name, 0, false)!
	result := s.decompile(index)!
	assert result.structurally_valid && result.unknown_effects == 0, name
	assert !result.text.contains('__unknown(')
	for marker in *expected {
		assert result.text.contains(marker), '${name}: missing ${marker}'
	}
	return index
}

fn test_arm64_extension_fixture_recovers_authenticated_control_flow() {
	s := extension_fixture('arm64_extensions.elf')!
	ret := extension_decompile(&s, 'bench_pac_return', &['arm64_pacibsp', 'arm64_retab', 'return '])!
	assert s.program.functions[ret].blocks.last().end == .ret
	call := extension_decompile(&s, 'bench_pac_call', &['arm64_paciasp', 'arm64_blraaz', 'arm64_retaa',
		'return'])!
	assert s.program.functions[call].calls.len == 1
	assert s.program.functions[call].calls[0].indirect
	jump := extension_decompile(&s, 'bench_pac_jump', &['arm64_braa'])!
	assert s.program.functions[jump].instructions[0].flow == .indirect_jump
}

fn put_extension_value(mut memory map[u64]u8, address u64, value u64, bytes int) {
	for i in 0 .. bytes { memory[address + u64(i)] = u8(value >> (8 * i)) }
}

fn extension_execute(s &Session, index int, regs &[]u64, memory &map[u64]u8) !ir.EvalResult {
	lifted := s.lifted(index, false)!
	original := ir.evaluate(&lifted, regs, memory, 10000)!
	optimized := s.lifted(index, true)!
	ast := ir.lower_ast(&optimized)!
	ir.check_ast(&ast)!
	result := ir.evaluate_ast(&ast, regs, memory, 10000)!
	assert result.return_value == original.return_value
	assert result.memory == original.memory
	return result
}

fn test_arm64_extension_fixture_preserves_lse_memory_and_neon_values() {
	s := extension_fixture('arm64_extensions.elf')!
	lse := extension_decompile(&s, 'bench_lse', &['__store64'])!
	reduce := extension_decompile(&s, 'bench_reduce', &['return '])!
	mut regs := []u64{len: ir.register_count}
	regs[x86.arm_x0] = 0x8000
	regs[x86.arm_x0 + 3] = 64
	regs[x86.arm_sp] = 0x10000
	mut mem := map[u64]u8{}
	put_extension_value(mut mem, 0x8000, 10, 8)
	for delta in [u64(0), 7] {
		regs[x86.arm_x0 + 1] = delta
		result := extension_execute(&s, lse, &regs, &mem)!
		assert result.return_value == 10 + delta
		assert result.memory[0x8000] == (if delta == 0 { u8(64) } else { u8(17) })
	}
	put_extension_value(mut mem, 0x8000, 0xffff000000000001, 8) // 1 - 1 - 1
	put_extension_value(mut mem, 0x8008, 0xff00000000000000, 8) // -1
	result := extension_execute(&s, reduce, &regs, &mem)!
	assert result.return_value == 0xfffffffe
}

fn test_x86_evex_fixture_preserves_wide_loads_and_stores() {
	s := extension_fixture('x86_evex.elf')!
	axpy := extension_decompile(&s, 'bench_axpy', &['__ffma('])!
	extract := extension_decompile(&s, 'bench_extract', &['return'])!
	mask := extension_decompile(&s, 'bench_evex_mask', &['return'])!

	mut regs := []u64{len: ir.register_count}
	regs[x86.root_rdi] = 0x8000
	regs[x86.root_rsi] = 0x9000
	regs[x86.root_rdx] = 0xa000
	regs[x86.root_rsp] = 0x10000
	regs[x86.vector_lane(0, 0)] = u64(fbits.f32_bits(2))
	mut mem := map[u64]u8{}
	for i in 0 .. 16 {
		put_extension_value(mut mem, 0x8000 + u64(4 * i), u64(fbits.f32_bits(f32(i))), 4)
		put_extension_value(mut mem, 0x9000 + u64(4 * i), u64(fbits.f32_bits(0.5)), 4)
	}
	product := extension_execute(&s, axpy, &regs, &mem)!
	mut expected := map[u64]u8{}
	for i in 0 .. 16 {
		put_extension_value(mut expected, 0xa000 + u64(4 * i), u64(fbits.f32_bits(f32(2 * i) + 0.5)), 4)
	}
	for address, byte in expected {
		assert product.memory[address] == byte
	}

	for i in 0 .. 64 { mem[0x8040 + u64(i)] = u8(i + 1) }
	copied := extension_execute(&s, extract, &regs, &mem)!
	for i in 0 .. 32 {
		assert copied.memory[0x9000 + u64(i)] == u8(i + 33)
	}

	regs[x86.root_rdx] = 0xaaaa
	for i in 0 .. 16 { put_extension_value(mut mem, 0x8000 + u64(4 * i), u64(i + 1), 4) }
	masked := extension_execute(&s, mask, &regs, &mem)!
	for i in 0 .. 16 {
		assert masked.memory[0x9000 + u64(4 * i)] == (if i % 2 == 0 {
			u8(0)
		} else {
			u8(2 * (i + 1))
		})
	}
}
