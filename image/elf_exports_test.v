// SPDX-License-Identifier: MIT
module image

fn test_elf_exports_require_dynamic_symbols_with_eligible_visibility() {
	names := '\x00public\x00hidden\x00protected\x00'
	mut bytes := []u8{len: 72}
	for index, name_offset in [u8(1), 8, 15] {
		entry := index * 24
		bytes[entry] = name_offset
		bytes[entry + 4] = 0x11 // STB_GLOBAL and STT_OBJECT.
		bytes[entry + 5] = [u8(0), 2, 3][index]
		bytes[entry + 6] = 1
		bytes[entry + 8] = u8(16 + index)
	}
	bytes << names.bytes()
	table := ElfSymbols{ count: 3, strings: 72, string_size: u64(names.len) }
	mut file := Image{ data: bytes.clone() }
	elf_symbols(mut file, table, false) or { panic(err) }
	assert file.symbols.map(it.name) == ['public', 'hidden', 'protected']
	assert file.exports.len == 0

	mut dynamic := Image{ data: bytes }
	elf_symbols(mut dynamic, table, true) or { panic(err) }
	assert dynamic.symbols.map(it.name) == ['public', 'hidden', 'protected']
	assert dynamic.exports.map(it.name) == ['public', 'protected']
}
