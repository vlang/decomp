module libid

fn location_integer(mut bytes []u8, value u64, width int) {
	for i in 0 .. width { bytes << u8(value >> (8 * i)) }
}

fn test_pdb_lifetimes_remove_gaps_and_preserve_register_storage() {
	mut bytes := []u8{}
	location_integer(mut bytes, 328, 2) // RAX
	location_integer(mut bytes, 0, 2)
	location_integer(mut bytes, 0x10, 4)
	location_integer(mut bytes, 1, 2)
	location_integer(mut bytes, 0x20, 2)
	location_integer(mut bytes, 4, 2)
	location_integer(mut bytes, 4, 2)
	record := PdbRecord{ kind: 0x1141, end: bytes.len }
	rvas := [u64(0x1000)]
	frame := 'rbp'
	function := DebugName{ address: 0x1010, size: 0x20 }
	locations := pdb_location(&bytes, record, 0x8664, &frame, 0, &rvas, &function)
	assert locations.len == 2
	assert locations[0].supported && locations[0].start == 0x1010 && locations[0].end == 0x1014
	assert locations[1].start == 0x1018 && locations[1].end == 0x1030
	assert locations[0].pieces[0].kind == .register && locations[0].pieces[0].register == 'rax'
	mut invalid := bytes.clone()
	invalid[12] = 0x21
	bad := pdb_location(&invalid, record, 0x8664, &frame, 0, &rvas, &function)
	assert bad.len == 1 && !bad[0].supported
}

fn test_pdb_frame_base_and_primitive_widths_are_machine_specific() {
	assert pdb_frame_register(0x8664, 3) == 'r13'
	assert pdb_frame_register(0xaa64, 3) == ''
	assert pdb_register(0xaa64, 50) == 'x0'
	assert pdb_register(0xaa64, 140) == 'v0'
	assert simple_type(0x12).scalar.bits == 32 // Windows long, including 64-bit binaries
	assert simple_type(0x13).scalar.bits == 64
	assert simple_type(0x603).scalar.kind == .pointer
	assert simple_type(0x603).scalar.spelling == 'void *'
	assert simple_type(0x403).scalar.kind == .unknown // near32 storage is not an LP64 pointer
	mut bytes := []u8{}
	location_integer(mut bytes, u64(u32(-24)), 4)
	rvas := []u64{}
	function := DebugName{ address: 0x1000, size: 0x20 }
	frame := 'rbp'
	locations := pdb_location(&bytes, PdbRecord{ kind: 0x1144, end: bytes.len }, 0x8664, &frame, 0, &rvas, &function)
	assert locations.len == 1 && locations[0].supported
	assert locations[0].pieces[0].kind == .register_offset
	assert locations[0].pieces[0].offset == -24
}
