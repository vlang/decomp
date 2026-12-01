// vtest vflags: -ownership
module lift

import discover
import image
import ir

fn recovered_switch_fixture(guarded bool) image.Image {
	mut data := []u8{len: 0x118}
	// A mask proves two entries; without it the same table is heuristic.
	code := if guarded {
		[u8(0x83), 0xe7, 1, 0xff, 0x24, 0xfd, 0, 0x11, 0, 0]
	} else {
		[u8(0x90), 0x90, 0x90, 0xff, 0x24, 0xfd, 0, 0x11, 0, 0]
	}
	for i, b in code { data[i] = b }
	for offset, value in {
		0x10: u8(17)
		0x18: u8(34)
	} {
		data[offset] = 0xb8
		data[offset + 1] = value
		data[offset + 5] = 0xc3
	}
	for i in 0 .. 8 {
		data[0x100 + i] = u8(u64(0x1010) >> (8 * i))
		data[0x108 + i] = u8(u64(0x1018) >> (8 * i))
		data[0x110 + i] = u8(u64(0x1010) >> (8 * i))
	}
	return image.Image{
		data:     data
		arch:     .x86_64
		format:   .elf
		abi:      .sysv
		entry:    0x1000
		mappings: [
			image.Mapping{ va: 0x1000, size: 0x40, file_size: 0x40, readable: true, executable: true },
			image.Mapping{ va: 0x1100, size: 0x18, file_offset: 0x100, file_size: 0x18, readable: true },
		]
	}
}

fn test_proven_switch_uses_runtime_pointer_and_exhaustive_successors() {
	img := recovered_switch_fixture(true)
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false, unproven_tables: false })!
	assert p.functions[0].tables.len == 1
	assert p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets == [u64(0x1010), 0x1018]
	mut f := function(&img, &p, &p.functions[0])!
	ir.verify(&f)!
	ir.optimize(mut f)!
	mut static_ir := static_function(&img, &p, &p.functions[0])!
	ir.verify(&static_ir)!
	ir.optimize_with(mut static_ir, &img)!
	assert static_ir.blocks.all(it.term.kind != .indirect_jump)
	assert static_ir.insts.all(it.op != .load)
	mut unproven := p.functions[0].clone()
	unproven.tables[0].bound_proven = false
	fallback := static_function(&img, &p, &unproven)!
	assert fallback.blocks.any(it.term.kind == .indirect_jump)
	mut regs := []u64{len: ir.register_count}
	mut memory := map[u64]u8{}
	for i in 0 .. 0x18 { memory[u64(0x1100 + i)] = img.data[0x100 + i] }
	for index, expected in [u64(17), 34] {
		regs[7] = u64(index)
		result := ir.evaluate(&f, &regs, &memory, 1000)!
		assert result.return_value == expected
		static_result := ir.evaluate(&static_ir, &regs, &memory, 1000)!
		assert static_result.return_value == expected
	}
	// Mutating immutable table bytes violates the proof. The dynamic pointer
	// checks still reject the impossible destination instead of choosing a case.
	for i in 0 .. 8 { memory[u64(0x1100 + i)] = u8(u64(0x12345678) >> (8 * i)) }
	regs[7] = 0
	if _ := ir.evaluate(&f, &regs, &memory, 1000) {
		assert false
	} else {
		assert err.msg().contains('unreachable')
	}
	text := ir.emit(&f)
	assert !text.contains('__indirect_jump(')
	assert text.contains('__unreachable(')
}

fn test_heuristic_switch_retains_dynamic_fallback_and_duplicate_targets() {
	img := recovered_switch_fixture(false)
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	assert p.functions[0].tables.len == 1
	assert !p.functions[0].tables[0].bound_proven
	assert p.functions[0].tables[0].targets == [u64(0x1010), 0x1018, 0x1010]
	mut f := function(&img, &p, &p.functions[0])!
	ir.optimize(mut f)!
	mut regs := []u64{len: ir.register_count}
	mut memory := map[u64]u8{}
	for i in 0 .. 0x18 { memory[u64(0x1100 + i)] = img.data[0x100 + i] }
	for index, expected in [u64(17), 34, 17] {
		regs[7] = u64(index)
		result := ir.evaluate(&f, &regs, &memory, 1000)!
		assert result.return_value == expected
	}
	for i in 0 .. 8 { memory[u64(0x1100 + i)] = u8(u64(0x12345678) >> (8 * i)) }
	regs[7] = 0
	if _ := ir.evaluate(&f, &regs, &memory, 1000) {
		assert false
	} else {
		assert err.msg().contains('indirect_jump')
	}
	assert ir.emit(&f).contains('__indirect_jump(')
}

fn test_incomplete_or_mutable_switch_cannot_use_exhaustive_proof() {
	img := recovered_switch_fixture(true)
	p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	mut graph := p.functions[0].clone()
	for index in 0 .. graph.blocks.len {
		if graph.blocks[index].table >= 0 { graph.blocks[index].edges.delete(0) }
	}
	incomplete := function(&img, &p, &graph)!
	ir.verify(&incomplete)!
	assert incomplete.blocks.any(it.term.kind == .indirect_jump)
	mut writable := recovered_switch_fixture(true)
	writable.mappings[1] = image.Mapping{ ...writable.mappings[1], writable: true }
	mutable_table := function(&writable, &p, &p.functions[0])!
	ir.verify(&mutable_table)!
	assert mutable_table.blocks.any(it.term.kind == .indirect_jump)
	static_mutable := static_function(&writable, &p, &p.functions[0])!
	ir.verify(&static_mutable)!
	assert static_mutable.blocks.any(it.term.kind == .indirect_jump)
}

fn test_heuristic_scan_cap_is_not_a_selector_bound() {
	for guarded in [false, true] {
		mut img := recovered_switch_fixture(false)
		img.data << []u8{len: 1022 * 8}
		img.mappings[1] = image.Mapping{ ...img.mappings[1], size: 1025 * 8, file_size: 1025 * 8 }
		if guarded {
			// and edi,1023; jmp [rdi*8+0x1100]: this really proves 1024 cases.
			for i, byte in [u8(0x81), 0xe7, 0xff, 3, 0, 0, 0xff, 0x24, 0xfd, 0, 0x11, 0, 0] {
				img.data[i] = byte
			}
			for i in 13 .. 16 { img.data[i] = 0x90 }
		}
		// The discovery scan stops after 1024 plausible entries, although an
		// unbounded selector can reach a different target in the next slot.
		for entry in 0 .. 1025 {
			target := if entry < 1024 { u64(0x1010) } else { u64(0x1018) }
			for byte in 0 .. 8 { img.data[0x100 + entry * 8 + byte] = u8(target >> (8 * byte)) }
		}
		p := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
		assert p.functions[0].tables.len == 1, 'guarded=${guarded}: ${p.functions[0].diagnostics}'
		assert p.functions[0].tables[0].targets.len == 1024
		assert p.functions[0].tables[0].bound_proven == guarded
		f := function(&img, &p, &p.functions[0])!
		ir.verify(&f)!
		assert f.blocks.any(it.term.kind == .indirect_jump) == !guarded
		mut regs := []u64{len: ir.register_count}
		mut memory := map[u64]u8{}
		for i in 0 .. 1025 * 8 { memory[u64(0x1100 + i)] = img.data[0x100 + i] }
		for index in [u64(0), 1023] {
			regs[7] = index
			result := ir.evaluate(&f, &regs, &memory, 20000)!
			assert result.return_value == 17
		}
		regs[7] = 1024
		if guarded {
			result := ir.evaluate(&f, &regs, &memory, 20000)!
			assert result.return_value == 17
		} else {
			if _ := ir.evaluate(&f, &regs, &memory, 20000) {
				assert false
			} else {
				assert err.msg().contains('indirect_jump')
			}
		}
	}
}
