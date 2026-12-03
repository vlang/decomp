// Synthetic MSF fixture adapted from fd-names/tests/pdb.rs.
module libid

fn pdb_words(values []u32) []u8 {
	mut out := []u8{}
	for value in values { put_integer(mut out, u64(value), 4) }
	return out
}

fn pdb_record(kind u16, body &[]u8) []u8 {
	mut out := []u8{}
	put_integer(mut out, u64(body.len + 2), 2)
	put_integer(mut out, u64(kind), 2)
	out << *body
	return out
}

fn pdb_msf(streams &[][]u8) []u8 {
	mut blocks := [][]u8{len: 3}
	mut lists := [][]u32{}
	for stream in streams {
		mut list := []u32{}
		for start := 0; start < stream.len; start += 512 {
			end := if stream.len - start < 512 { stream.len } else { start + 512 }
			list << u32(blocks.len)
			blocks << (*stream)[start..end].clone()
		}
		lists << list
	}
	mut directory := pdb_words([u32(streams.len)])
	for stream in streams { put_integer(mut directory, u64(stream.len), 4) }
	for list in lists {
		for value in list { put_integer(mut directory, u64(value), 4) }
	}
	mut dir_blocks := []u32{}
	for start := 0; start < directory.len; start += 512 {
		end := if directory.len - start < 512 { directory.len } else { start + 512 }
		dir_blocks << u32(blocks.len)
		blocks << directory[start..end].clone()
	}
	map_block := blocks.len
	blocks << pdb_words(dir_blocks.clone())
	mut superblock := 'Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00'.bytes()
	superblock << pdb_words([u32(512), 1, u32(blocks.len), u32(directory.len), 0, u32(map_block)])
	blocks[0] = superblock
	mut out := []u8{}
	for block in blocks {
		out << block
		for _ in block.len .. 512 { out << u8(0) }
	}
	return out
}

fn pdb_sample(info_age u32) []u8 {
	mut info := pdb_words([u32(20000404), 0x5f5e1000, info_age])
	info << '0123456789abcdef'.bytes()
	args := pdb_words([u32(2), 0x0074, 0x0670])
	mut types := pdb_record(0x1201, &args)
	mut proc_type := pdb_words([u32(0x0074)])
	proc_type << [u8(0), 0, 2, 0]
	proc_type << pdb_words([u32(0x1000)])
	types << pdb_record(0x1008, &proc_type)
	mut tpi := pdb_words([u32(20040203), 56, 0x1000, 0x1002, u32(types.len)])
	for _ in tpi.len .. 56 { tpi << u8(0) }
	tpi << types
	mut ipi := pdb_words([u32(20040203), 56, 0x1000, 0x1000, 0])
	for _ in ipi.len .. 56 { ipi << u8(0) }
	mut symbols_module := pdb_words([u32(4)])
	mut compile_body := []u8{len: 14}
	for number in [u16(19), 38, 33030, 0] { put_integer(mut compile_body, u64(number), 2) }
	symbols_module << pdb_record(0x113c, &compile_body)
	mut proc_body := pdb_words([u32(0), 0, 0, 0x20, 0, 0, 0x1001, 0x10])
	proc_body << [u8(1), 0, 0]
	proc_body << 'add\x00'.bytes()
	symbols_module << pdb_record(0x1110, &proc_body)
	for i, name in ['a', 's', 'temporary'] {
		mut local := pdb_words([if i == 1 { u32(0x0670) } else { u32(0x0074) }])
		put_integer(mut local, if i == 2 { u64(0) } else { u64(1) }, 2)
		local << name.bytes()
		local << u8(0)
		symbols_module << pdb_record(0x113e, &local)
	}
	empty := []u8{}
	symbols_module << pdb_record(0x114d, &empty)
	mut nested := pdb_words([u32(0x0074)])
	nested << [u8(1), 0]
	nested << 'ignored\x00'.bytes()
	symbols_module << pdb_record(0x113e, &nested)
	symbols_module << pdb_record(0x114e, &empty)
	symbols_module << pdb_record(0x0006, &empty)
	mut symbols := []u8{}
	for i, name in ['add', 'counter', 'table'] {
		mut body := pdb_words([
			if i == 0 {
				u32(2)
			} else if i == 1 {
				u32(0)
			} else {
				u32(0x0074)
			},
			if i == 1 { u32(8) } else { u32(0x10) },
		])
		put_integer(mut body, if i == 0 { u64(1) } else { u64(2) }, 2)
		body << name.bytes()
		body << u8(0)
		symbols << pdb_record(if i == 2 { u16(0x110d) } else { u16(0x110e) }, &body)
	}
	mut sections := []u8{len: 80}
	for i in 0 .. 4 {
		sections[12 + i] = u8(u32(0x1000) >> (8 * i))
		sections[52 + i] = u8(u32(0x3000) >> (8 * i))
	}
	mut modinfo := []u8{len: 64}
	modinfo[34] = 7
	for i in 0 .. 4 { modinfo[36 + i] = u8(u32(symbols_module.len) >> (8 * i)) }
	modinfo << 'mod.obj\x00C:\\lib\\libcmt.lib\x00'.bytes()
	for modinfo.len % 4 != 0 { modinfo << u8(0) }
	mut contrib := pdb_words([u32(0xf12eba2d)])
	contrib << [u8(1), 0, 0, 0]
	contrib << pdb_words([u32(0x10), 0x20, 0x20, 0, 0, 0])
	mut optional := []u8{len: 22, init: 0xff}
	optional[10] = 6
	optional[11] = 0
	mut dbi := pdb_words([u32(0xffffffff), 19990903, 3])
	for value in [u16(0), 0, 0, 0, 5, 0] { put_integer(mut dbi, u64(value), 2) }
	dbi << pdb_words([u32(modinfo.len), u32(contrib.len), 0, 0, 0, 0, u32(optional.len), 0])
	dbi << [u8(0), 0, 0x64, 0x86]
	dbi << pdb_words([u32(0)])
	assert dbi.len == 64
	dbi << modinfo
	dbi << contrib
	dbi << optional
	streams := [empty.clone(), info, tpi, dbi, ipi, symbols, sections, symbols_module]
	return pdb_msf(&streams)
}

fn test_pdb_scalar_callback_prototype_keeps_unknown_types_unknown() {
	args := pdb_words([u32(1), 0x0076])
	mut records := pdb_record(0x1201, &args)
	mut procedure := pdb_words([u32(0x0076)])
	procedure << [u8(0), 0, 1, 0]
	procedure << pdb_words([u32(0x1000)])
	records << pdb_record(0x1008, &procedure)
	pointer := pdb_words([u32(0x1001), 12])
	records << pdb_record(0x1002, &pointer)
	mut bytes := pdb_words([u32(20040203), 20, 0x1000, 0x1003, u32(records.len)])
	bytes << records
	types := read_pdb_types(bytes)
	callback := type_name(&types, 0x1002, 0)
	assert callback.scalar.kind == .pointer && callback.scalar.bits == 64
	assert callback.callable.known && callback.callable.normal_calling_convention
	assert callback.callable.params.len == 1 && callback.callable.params[0].bits == 64
	assert callback.callable.result_type.signed && !callback.callable.result_void
	assert !type_name(&types, 0x1234, 0).callable.known
}

fn test_pdb_names_types_parameters_modules_and_identity() {
	bytes := pdb_sample(7)
	rvas := []u64{}
	facts := read_pdb(&bytes, 0x140000000, &rvas) or { panic(err) }
	assert facts.identity.age == 7 && facts.identity.dbi_age == 3
	assert facts.identity.matches(facts.identity.guid, 3)
	assert !facts.identity.matches(facts.identity.guid, 7)
	assert facts.functions.len == 1
	f := &facts.functions[0]
	assert f.address == u64(0x140001010) && f.name == 'add' && f.size == 0x20
	assert f.return_type == 'int' && f.params_known && !f.variadic
	assert f.result_type.kind == .integer && f.result_type.bits == 32 && f.result_type.signed
	assert f.normal_calling_convention
	assert f.locals.len == 1 && f.locals[0].name == 'temporary'
	assert f.params.len == 2
	assert f.params[0] == DebugParam{ name: 'a', typ: 'int', class: .integer, scalar: DebugType{ kind: .integer, bits: 32, signed: true, spelling: 'int32_t' } }
	assert f.params[1] == DebugParam{ name: 's', typ: 'char*', class: .integer, scalar: DebugType{ kind: .pointer, bits: 64, spelling: 'int8_t *' } }
	assert facts.data.len == 2 && facts.data[0].name == 'counter' && facts.data[1].name == 'table'
	assert facts.modules.modules.len == 1
	assert facts.modules.modules[0].compiler == [u16(19), 38, 33030, 0]!
	assert (facts.modules.module_at(0x140001015) or { -1 }) == 0
	assert module_class(&facts.modules.modules[0]) == .crt
	assert (pdb_identity(&bytes) or { panic(err) }) == facts.identity
}

fn test_pdb_truncations_and_mutations_are_bounded() {
	bytes := pdb_sample(3)
	rvas := []u64{}
	for cut := 0; cut < bytes.len; cut += 37 {
		if _ := read_pdb(&bytes[..cut], 0x140000000, &rvas) {
			assert false
		}
	}
	for i := 0; i < bytes.len; i += 13 {
		mut changed := bytes.clone()
		changed[i] ^= 0xff
		if facts := read_pdb(&changed, 0x140000000, &rvas) {
			for function in facts.functions {
				assert function.name.len < changed.len
			}
		}
	}
}
