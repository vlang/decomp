// vtest vflags: -ownership
module libdata

fn test_windows_arm64_declarations_keep_llp64_without_x64_layouts() {
	cat := builtin(.windows_arm64) or { panic(err) }
	assert cat.abi.name() == 'windows-arm64'
	assert cat.prototypes.len >= 10000
	assert cat.records.len == 0
	assert cat.constants.len == 0
	name := '__imp_CreateFileW'
	kernel := 'C:\\Windows\\System32\\KERNEL32.DLL'
	file := cat.lookup(&name, &kernel) or { panic('ARM64 CreateFileW missing') }
	assert file.params.len == 7
	assert file.return_type.bits == 64
	assert file.params[0].typ.pointee_bits == 16
	assert !file.params[0].typ.pointee_signed
	assert file.params[1].typ.bits == 32
	plugin := 'game_helpers.dll'
	assert cat.lookup_index(&name, &plugin) == none
	context_name := 'GetThreadContext'
	context := cat.lookup(&context_name, &kernel) or { panic('ARM64 context prototype missing') }
	assert context.params[1].typ.kind == .pointer
	assert cat.pointee_record(&context.params[1].typ) == none
	context_record := 'CONTEXT'
	assert cat.record_index(&context_record) == none
	generic_read := 'GENERIC_READ'
	assert cat.constant(&generic_read) == none
	crt := 'ucrtbase.dll'
	alias := 'wcsnset_s'
	assert (cat.lookup(&alias, &crt) or { panic('ARM64 CRT alias missing') }).name == '_wcsnset_s'
	stop := 'RaiseFailFastException'
	assert cat.is_noreturn(&stop, &kernel)
	for code, width in {
		`l`: 32
		`w`: 16
		`e`: 64
		`z`: 64
	} {
		typ := scalar_type(.windows_arm64, code) or { panic(err) }
		assert typ.bits == width
	}
}

fn test_arm64_catalogues_do_not_inherit_other_architecture_metadata() {
	text := [
		'!fd-libdata 1',
		'!headers fixture.h',
		'!family kernel32 win64 dll',
		'shared|l|arg:w||0',
		'!family arm_api windows-arm64 dll',
		'arm_only|i|||0',
		'!records win64',
		'Context|8|8|s|0|Rsp:0:k',
		'!constants win64',
		'ARCH_CONSTANT=2',
		'!records windows-arm64',
		'Context|8|8|s|0|Sp:0:k',
		'!constants windows-arm64',
		'ARCH_CONSTANT=1',
	].join('\n')
	sources := [Source{ name: 'architectures', text: text }]
	arm := from_sources(.windows_arm64, &sources) or { panic(err) }
	x64 := from_sources(.win64, &sources) or { panic(err) }
	name := 'Context'
	assert (arm.record(&name) or { panic('ARM record missing') }).fields[0].name == 'Sp'
	assert (x64.record(&name) or { panic('x64 record missing') }).fields[0].name == 'Rsp'
	constant := 'ARCH_CONSTANT'
	assert (arm.constant(&constant) or { panic('ARM constant missing') }).lo == 1
	assert (x64.constant(&constant) or { panic('x64 constant missing') }).lo == 2
	assert arm.prototypes.len == 2
	assert x64.prototypes.len == 1
	linux := builtin(.aapcs64) or { panic(err) }
	assert linux.prototypes.len >= 2800
	assert linux.records.len == 0 && linux.constants.len == 0
	copy_name := 'memcpy@@GLIBC_2.17'
	loader := 'ld-linux-aarch64.so.1'
	assert linux.lookup_index(&copy_name, &loader) != none
}

fn test_arm64_exact_typedef_column_takes_priority_over_shared_declarations() {
	for header, row in {
		'windows-arm64,win64,sysv-amd64': 'u|k|t'
		'win64,windows-arm64,sysv-amd64': 'k|u|t'
	} {
		text := '!fd-libdata 1\n!abi-typedefs ${header}\nplatform_t|${row}\n!headers h\n!family kernel32 win64 dll\nf|\$platform_t;|||0\n'
		sources := [Source{ name: 'typedefs', text: text }]
		cat := from_sources(.windows_arm64, &sources) or { panic(err) }
		assert cat.prototypes[0].return_type.bits == 32
	}
}
