// vtest vflags: -ownership
module lift

import encoding.hex
import ir
import os
import strconv
import x86

fn run_extended_test(bytes &[]u8, registers &[]u64, memory &map[u64]u8) !ir.EvalResult {
	ins := x86.decode(bytes, 0x1000)!
	mut f := ir.new_function('extended_test', 0x1000, .sysv)
	block := f.add_block(0x1000)
	if !lift_instruction(mut f, block, &ins) { return error('not lifted: ${ins.text}') }
	zero := constant(mut f, block, 0, 64, 0x1000)
	f.set_term(block, ir.Term{ kind: .ret, value: zero })
	before := ir.evaluate(&f, registers, memory, 10000)!
	ir.optimize(mut f)!
	after := ir.evaluate(&f, registers, memory, 10000)!
	assert before.undefined_registers == after.undefined_registers
	for root in 0 .. ir.register_count {
		if !before.undefined_registers[root] {
			assert before.registers[root] == after.registers[root]
		}
	}
	assert before.stores == after.stores
	assert before.memory == after.memory
	return after
}

fn test_scalar_lifter_against_native_cpu() {
	$if amd64 && !windows {
		source := os.join_path(@VMODROOT, 'lift', 'testdata', 'extended_native.c')
		binary_path := os.join_path(os.vtmp_dir(), 'decomp_extended_native_${os.getpid()}')
		defer { os.rm(binary_path) or {} }
		build := os.exec(['cc', '-O2', '-mno-red-zone', source, '-o', binary_path.clone()])
		assert build.exit_code == 0, build.output
		run := os.exec([binary_path.clone()])
		assert run.exit_code == 0, run.output
		memory := map[u64]u8{}
		mut cases := 0
		for line in run.output.split_into_lines() {
			parts := line.fields()
			assert parts.len == 12
			code := hex.decode(parts[0].clone()) or { panic(err) }
			mut values := []u64{}
			for part in parts[1..] { values << strconv.parse_uint(part, 16, 64) or { panic(err) } }
			mut regs := []u64{len: ir.register_count}
			regs[0] = values[0]
			regs[3] = values[1]
			regs[1] = values[2]
			regs[2] = values[3]
			for root, bit in [0, 2, 4, 6, 7, 11] { regs[16 + root] = (values[4] >> bit) & 1 }
			result := run_extended_test(&code, &regs, &memory) or { panic('${parts[0]}: ${err}') }
			for index, root in [0, 3, 1, 2] {
				assert !result.undefined_registers[root], '${parts[0]} undefined register ${root}'
				assert result.registers[root] == values[5 + index], '${parts[0]} r${root} input=${line}: got ${result.registers[root]:x}'
			}
			for root, bit in [0, 2, 4, 6, 7, 11] {
				if values[10] & (u64(1) << bit) != 0 {
					assert !result.undefined_registers[16 + root], '${parts[0]} unexpectedly undefined flag ${root}'
					assert result.registers[16 + root] == (values[9] >> bit) & 1, '${parts[0]} flag ${root} input=${line}'
				}
			}
			cases++
		}
		assert cases >= 600
	}
}

fn test_division_traps_and_byte_register_preservation() {
	mut regs := []u64{len: ir.register_count}
	mem := map[u64]u8{}
	regs[0] = 0x1122334400000310
	regs[1] = 7
	bytes := [u8(0xf6), 0xf1]
	result := run_extended_test(&bytes, &regs, &mem) or { panic(err) }
	assert result.registers[0] == 0x1122334400000070
	div64 := [u8(0x48), 0xf7, 0xf1]
	regs[2] = 3
	regs[1] = 3
	if _ := run_extended_test(&div64, &regs, &mem) {
		assert false, 'quotient overflow must trap'
	}
	regs[1] = 0
	if _ := run_extended_test(&div64, &regs, &mem) {
		assert false, 'division by zero must trap'
	}
}

fn test_zero_immediate_shifts_and_rotates_preserve_store_trace() {
	mut regs := []u64{len: ir.register_count}
	regs[0] = 0x1122334455667788
	regs[3] = 0x1000
	for root in 16 .. 22 { regs[root] = u64(root & 1) }
	mut memory := map[u64]u8{}
	for offset in 0 .. 8 { memory[0x1000 + u64(offset)] = u8(0x80 + offset) }
	// fd-x86::zero_count reads memory but does not write it. Counts are
	// checked after x86 masking, so 32/64 can be zero as well as literal 0.
	for encoded in ['48c12300', '48c12b40', '48c13b00', '48c10300', '48c10b40', '48c11300', '48c11b40',
		'480fa40300', '480fac0340', 'c02300', 'c02b20', '66c10320', 'c12320'] {
		bytes := hex.decode(encoded.clone())!
		result := run_extended_test(&bytes, &regs, &memory)!
		assert result.stores.len == 0, '${encoded}: zero immediate must not add a store event'
		assert result.memory == memory
		assert result.registers == regs
		for root in 16 .. 22 {
			assert !result.undefined_registers[root]
		}
	}
	missing := map[u64]u8{}
	bytes := hex.decode('48c12300')!
	if _ := run_extended_test(&bytes, &regs, &missing) {
		assert false, 'zero-count memory shift still reads the operand'
	}
}

fn test_zero_immediate_shifts_still_zero_extend_32_bit_registers() {
	mut regs := []u64{len: ir.register_count}
	regs[0] = 0xaabbccdd11223344
	regs[2] = 0x8877665544332211
	for root in 16 .. 22 { regs[root] = u64(root & 1) }
	memory := map[u64]u8{}
	for encoded in ['c1e000', 'c1e820', 'c1f800', 'c1c020', 'c1c800', 'c1d020', 'c1d800', '0fa4d020',
		'0facd000'] {
		bytes := hex.decode(encoded.clone())!
		result := run_extended_test(&bytes, &regs, &memory)!
		assert result.registers[0] == 0x11223344, encoded
		for root in 16 .. 22 {
			assert !result.undefined_registers[root]
			assert result.registers[root] == regs[root]
		}
	}
}

fn test_bit_string_negative_memory_index() {
	mut regs := []u64{len: ir.register_count}
	regs[3] = 0x1008
	regs[1] = ~u64(0) // -1: previous word, last bit
	regs[19] = 1
	mut mem := map[u64]u8{}
	for i in 0 .. 16 { mem[0x1000 + u64(i)] = 0 }
	mem[0x1007] = 0x80
	bytes := [u8(0x48), 0x0f, 0xb3, 0x0b] // btr qword [rbx],rcx
	result := run_extended_test(&bytes, &regs, &mem) or { panic(err) }
	assert result.registers[16] == 1
	assert result.registers[19] == 1
	assert result.memory[0x1007] == 0
	assert result.stores.len == 1
	assert result.stores[0].address == 0x1000
}

fn test_xadd_uses_address_before_source_register_changes() {
	mut regs := []u64{len: ir.register_count}
	regs[3] = 0x1000
	mut mem := map[u64]u8{}
	for i in 0 .. 8 { mem[0x1000 + u64(i)] = if i == 0 { u8(7) } else { u8(0) } }
	bytes := [u8(0x48), 0x0f, 0xc1, 0x1b] // xadd qword [rbx],rbx
	result := run_extended_test(&bytes, &regs, &mem) or { panic(err) }
	assert result.registers[3] == 7
	assert result.stores[0].address == 0x1000
	assert result.stores[0].value == 0x1007
}

fn test_double_shift_16_bit_excess_is_explicitly_undefined() {
	mut regs := []u64{len: ir.register_count}
	regs[0] = 1
	regs[2] = 2
	regs[1] = 17
	mem := map[u64]u8{}
	bytes := [u8(0x66), 0x0f, 0xa5, 0xd0]
	result := run_extended_test(&bytes, &regs, &mem) or { panic(err) }
	assert result.undefined_registers[0]
	for root in 16 .. 22 {
		assert result.undefined_registers[root]
	}
}

fn test_segment_base_is_added_after_resolving_and_wrapping_the_offset() {
	mut regs := []u64{len: ir.register_count}
	regs[56] = 0x5000
	regs[57] = 0x800000000
	mut mem := map[u64]u8{}
	for i in 0 .. 8 {
		mem[0x6028 + u64(i)] = u8(i + 1)
		mem[0x8fffffff8 + u64(i)] = u8(i + 9)
		mem[0x4ff8 + u64(i)] = u8(i + 17)
	}
	fs_rip := [u8(0x64), 0x48, 0x8b, 0x05, 0x20, 0, 0, 0]
	a := run_extended_test(&fs_rip, &regs, &mem) or { panic(err) }
	assert a.registers[0] == 0x0807060504030201
	gs_32 := [u8(0x65), 0x67, 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff]
	b := run_extended_test(&gs_32, &regs, &mem) or { panic(err) }
	assert b.registers[0] == 0x100f0e0d0c0b0a09
	fs_64 := [u8(0x64), 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff]
	c := run_extended_test(&fs_64, &regs, &mem) or { panic(err) }
	assert c.registers[0] == 0x1817161514131211
	lea_fs := [u8(0x64), 0x48, 0x8d, 0x05, 0x20, 0, 0, 0]
	d := run_extended_test(&lea_fs, &regs, &mem) or { panic(err) }
	assert d.registers[0] == 0x1028
}

fn test_unimplemented_leave16_and_undefined_bswap16_stay_unknown() {
	for bytes in [[u8(0x66), 0xc9], [u8(0x66), 0x0f, 0xc8]] {
		ins := x86.decode(&bytes, 0x1000) or { panic(err) }
		assert ins.operand_width == 16
		mut f := ir.new_function('unsupported_operand_width', 0x1000, .sysv)
		block := f.add_block(0x1000)
		assert !lift_instruction(mut f, block, &ins)
		assert f.insts.len == 0
		unknown(mut f, block, &ins)
		assert f.effects.len == 1
		assert f.insts[0].op == .unknown
	}
}
