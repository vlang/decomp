module dataindex

import image
import ir

fn data_image(ro []u8, rw []u8) image.Image {
	mut bytes := ro.clone()
	bytes << rw
	return image.Image{
		data:     bytes
		mappings: [
			image.Mapping{ va: 0x1000, size: 0x100, readable: true, executable: true },
			image.Mapping{ va: 0x2000, size: u64(ro.len), file_size: u64(ro.len), readable: true },
			image.Mapping{ va: 0x3000, size: 0x100, file_size: u64(rw.len), file_offset: u64(ro.len), readable: true, writable: true },
		]
		sections: [image.Section{ address: 0x1000, size: 0x100, kind: .code },
			image.Section{ address: 0x2000, size: u64(ro.len), file_size: u64(ro.len), kind: .readonly },
			image.Section{ address: 0x3000, size: u64(rw.len), file_size: u64(rw.len), kind: .data },
			image.Section{ address: 0x3000 + u64(rw.len), size: 0x100 - u64(rw.len), kind: .bss }]
	}
}

fn test_source_strings_globals_and_xrefs() {
	img := data_image('player_health\x00rb\x00\x01\x02\x03\x04\x05\x06\x07\x08unused text\x00@@@@\x00'.bytes(), []u8{len: 16})
	list := [
		[Use{0x2000, argument, 0}, Use{0x200e, address, 0}, Use{0x3008, write, 4}],
		[Use{0x1000, call, 0}, Use{0x2000, argument, 0}, Use{0x2011, read, 8}, Use{0x3008, read, 4},
			Use{0x3020, read, 1}],
	]
	static_data := statics(&img)
	index := build(&img, &static_data, &list)
	assert index.strings.map(it.va) == [u64(0x2000), 0x200e, 0x2019]
	assert index.strings.map(it.referenced) == [true, true, false]
	assert index.globals.map(it.va) == [u64(0x2011), 0x3008, 0x3020]
	assert index.globals[1].kinds == read | write
	assert index.uses_of(0).len == 3 && index.uses_of(9).len == 0
	assert index.uses_at(0x2000).map(it.function) == [0, 1]
	assert index.uses_in(0x3000, 0x3100).len == 3
}

fn test_utf8_utf16_validation_suffix_and_writable_literals() {
	bytes := '\x01\x02hello\x00abc\x00café au lait\x00\xff\xfeworld!\x00unterminated'.bytes()
	runs := scan_runs(0x1000, &bytes)
	assert runs.map(it.va) == [u64(0x1002), 0x100c, 0x101c]
	assert runs.map(it.len) == [5, 13, 6]
	invalid := 'ab\xc0\xafcdef\x00gh\x80ijkl\x00mn\xc2\x85opqr\x00st\x7fuvwx\x00'.bytes()
	assert scan_runs(0, &invalid).map(it.len) == [4, 4, 4, 4]
	wide := [u8(0x48), 0, 0xe9, 0, 0x6c, 0, 0x6c, 0, 0x6f, 0, 0, 0]
	wruns := scan_runs(0x2000, &wide)
	assert wruns.len == 1 && wruns[0].encoding == .utf16
	assert text(&wide[..10], .utf16) == 'Héllo'
	img := data_image('prefix café world\x00'.bytes(), 'mutable text\x00'.bytes())
	s := statics(&img)
	assert s.literal(&img, 0x2007) or { '' } == 'café world'
	assert s.literal(&img, 0x200b) == none // inside é
	assert s.literal(&img, 0x3000) == none
	assert string_at(&img, 0x3000) or { panic('writable referenced text lost') }.len == 12
}

fn test_object_symbols_import_slots_and_table_text() {
	mut img := data_image('array text\x00'.bytes(), []u8{len: 16})
	img.symbols = [image.Symbol{ name: 'whole', address: 0x3000, size: 16, kind: .object }]
	img.imports = [image.Import{ slot: 0x3008, name: 'printf' }]
	lists := [[Use{0x2000, read | indexed, 4}, Use{0x3004, write, 4}, Use{0x3008, read, 8}]]
	static_data := statics(&img)
	index := build(&img, &static_data, &lists)
	assert index.strings.len == 1
	assert index.globals.map(it.va) == [u64(0x2000), 0x3000]
	assert index.global_containing(0x300c) or { panic('sized object lost') }.size == 16
	assert !used_as_table(&[Use{0x100, read | indexed, 1}], 0x100, 4, .utf8)
	assert used_as_table(&[Use{0x100, read | indexed, 2}], 0x100, 8, .utf16)
	assert !used_as_table(&[Use{0x100, read, 2}], 0x100, 8, .utf16)
}

fn test_referenced_wide_string_does_not_borrow_the_previous_string_byte() {
	mut ro := 'abcde\x00'.bytes()
	ro << [u8(0x57), 0, 0x69, 0, 0x64, 0, 0x65, 0, 0xe9, 0, 0, 0]
	img := data_image(ro, []u8{})
	static_data := statics(&img)
	uses := [[Use{0x2006, address, 0}]]
	index := build(&img, &static_data, &uses)
	assert index.strings.map(it.va) == [u64(0x2000), 0x2006]
	assert index.strings[1].referenced && index.strings[1].encoding == .utf16

	both := [[Use{0x2004, address, 0}, Use{0x2006, address, 0}]]
	assert build(&img, &static_data, &both).strings.map(it.va) == [u64(0x2000), 0x2004, 0x2006]
}

fn test_provenance_two_pass_and_indexed_access() {
	img := data_image([]u8{len: 0x800}, []u8{len: 16})
	mut f := ir.new_function('addresses', 0x1000, .sysv)
	b := f.add_block(0x1000)
	base := f.append(b, ir.Inst{ op: .constant, bits: 64, imm: 0x2200, address: 0x10 })
	derived := f.append(b, ir.Inst{ op: .constant, bits: 64, imm: 0x2300, address: 0x30 })
	integer := f.append(b, ir.Inst{ op: .constant, bits: 64, imm: 0x2600, address: 0x40 })
	x := f.append(b, ir.Inst{ op: .entry_reg, bits: 64, reg: 7 })
	f.append(b, ir.Inst{ op: .store, bits: 64, a: x, b: base })
	f.append(b, ir.Inst{ op: .store, bits: 64, a: x, b: derived })
	f.append(b, ir.Inst{ op: .store, bits: 64, a: x, b: integer })
	addr := f.append(b, ir.Inst{ op: .add, bits: 64, a: x, b: base })
	value := f.append(b, ir.Inst{ op: .load, bits: 32, a: addr })
	f.set_term(b, ir.Term{ kind: .ret, value: value })
	proof := Evidence{
		addresses:     {
			u64(0x10): [u64(0x2200)]
		}
		displacements: {
			u64(0x30): [u64(0x100)]
		}
	}
	uses := scan_function(&img, &f, &proof)
	assert uses.map(it.va) == [u64(0x2200), 0x2300]
	assert uses[0].kinds & (stored | indexed | read) == stored | indexed | read
	assert uses[0].widths == 4 && uses[1].kinds == stored
	assert width_bit(24) == 4 && width_bit(512) == 64
	assert widths(1 | 4 | 64) == [1, 4, 64]
}

fn test_virtual_calls_sorted_by_caller_and_slot() {
	a := [VirtualSite{ function: 0, site: 0x10, class_id: 3, slot: 5 },
		VirtualSite{ function: 0, site: 0x20, slot: 2 }]
	b := [VirtualSite{ function: 1, site: 0x40, class_id: 3, slot: 5 },
		VirtualSite{ function: 1, site: 0x50, class_id: 3, slot: 6 }]
	index := virtual_index(&[b, a])
	assert index.of_function(0).len == 2 && index.of_function(2).len == 0
	assert index.at_slot(3, 0, 5).map(it.site) == [u64(0x10), 0x40]
	assert index.at_slot(3, 8, 5).len == 0
}
