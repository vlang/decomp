// vtest vflags: -ownership
module libdata

import os

struct ConstantCase {
	function string
	param    int
	value    u64
	bits     int = 32
	text     string
}

fn constant_missing(cat &Catalogue, function &string, param int, value u64, bits int) bool {
	_ := cat.constant_expression(function, param, value, bits) or { return true }
	return false
}

fn test_all_record_tables_and_constants() {
	for abi in [Abi.sysv_amd64, .win64, .darwin_arm64] {
		cat := builtin(abi) or { panic(err) }
		cat.validate() or { panic(err) }
		println('${abi.name()}: ${cat.records.len} records, ${cat.constants.len} constants, ${cat.constant_sets.len} sets')
		if abi == .sysv_amd64 {
			check_sysv_metadata(&cat)
			sysv_library_headers(&cat)
		}
		if abi == .win64 { check_windows_metadata(&cat) }
		if abi == .darwin_arm64 { check_darwin_metadata(&cat) }
		missing := '__darwin_no_such_record'
		assert cat.record_index(&missing) == none
	}
}

fn check_constants(cat &Catalogue, cases &[]ConstantCase) {
	for case in *cases {
		actual := cat.constant_expression(&case.function, case.param, case.value, case.bits) or { panic('${case.function} expression missing') }
		assert actual == case.text
	}
}

fn check_sysv_metadata(cat &Catalogue) {
	name := 'struct stat'
	record := cat.record(&name) or { panic('stat missing') }
	assert record.size == 144 && record.align == 8 && !record.is_union
	assert record.fields[0].name == 'st_dev' && record.fields[1].offset == 8
	assert record.header.ends_with('struct_stat.h')
	file := 'FILE'
	assert (cat.record(&file) or { panic('FILE alias missing') }).name == 'struct _IO_FILE'
	event := 'struct epoll_event'
	packed := cat.record(&event) or { panic('epoll_event missing') }
	assert packed.size == 12 && packed.align == 1
	cases := [ConstantCase{'open', 1, 0x241, 32, 'O_WRONLY | O_CREAT | O_TRUNC'},
		ConstantCase{'open', 1, 0, 32, 'O_RDONLY'}, ConstantCase{'open', 2, 0o644, 32, '0644'},
		ConstantCase{'mmap', 2, 3, 32, 'PROT_READ | PROT_WRITE'},
		ConstantCase{'mmap', 3, 0x22, 32, 'MAP_PRIVATE | MAP_ANONYMOUS'},
		ConstantCase{'lseek', 2, 2, 32, 'SEEK_END'}, ConstantCase{'kill', 1, 9, 32, 'SIGKILL'},
		ConstantCase{'mmap', 2, 0x103, 32, 'PROT_READ | PROT_WRITE | 0x100'}]
	check_constants(cat, &cases)
	mapping := 'mmap'
	assert cat.constant_names_for(&mapping, 3, 0x20, 32) == ['MAP_ANONYMOUS', 'MAP_ANON']
	assert constant_missing(cat, &mapping, 2, 0x100, 32)
	open_name := 'open'
	assert constant_missing(cat, &open_name, 2, 3, 32)
}

fn check_windows_metadata(cat &Catalogue) {
	name := 'POINT'
	point := cat.record(&name) or { panic('POINT missing') }
	assert point.name == 'struct tagPOINT' && point.size == 8 && point.align == 4
	assert point.fields[0].typ.bits == 32 && point.fields[0].typ.signed
	overlap_name := 'OVERLAPPED'
	overlap := cat.record(&overlap_name) or { panic('OVERLAPPED missing') }
	assert overlap.size == 32
	assert overlap.fields.any(it.name == 'Offset') && overlap.fields.any(it.name == 'Pointer')
	function := 'WindowFromPoint'
	dll := 'user32.dll'
	prototype := cat.lookup(&function, &dll) or { panic('WindowFromPoint missing') }
	layout := cat.layout(&prototype.params[0].typ) or { panic('record parameter layout missing') }
	assert layout == Layout{ size: 8, align: 4 }
	cases := [
		ConstantCase{'CreateFileW', 1, 0xc0000000, 32, 'GENERIC_READ | GENERIC_WRITE'},
		ConstantCase{'CreateFileW', 4, 3, 32, 'OPEN_EXISTING'},
		ConstantCase{'VirtualAlloc', 2, 0x3000, 32, 'MEM_COMMIT | MEM_RESERVE'},
		ConstantCase{'MessageBoxW', 3, 0x14, 32, 'MB_YESNO | MB_ICONERROR'},
		ConstantCase{'GetWindowLongPtrW', 1, 0xffffffeb, 32, 'GWLP_USERDATA'},
	]
	check_constants(cat, &cases)
}

fn check_darwin_metadata(cat &Catalogue) {
	name := 'struct stat'
	record := cat.record(&name) or { panic('Darwin stat missing') }
	assert record.size == 144 && record.fields[1].name != 'st_ino'
	mutex := '__darwin_pthread_mutex_t'
	assert cat.record_index(&mutex) != none
	cases := [ConstantCase{'open', 1, 0x601, 32, 'O_WRONLY | O_CREAT | O_TRUNC'}]
	check_constants(cat, &cases)
}

fn sysv_library_headers(cat &Catalogue) {
	// The bundled records are x86-64 Linux layouts. AAPCS64 intentionally has no
	// record/constant table, so an ARM host must compile these same assertions
	// against the x86 guest headers rather than compare them with native layouts.
	mut source := '#if !defined(__x86_64__) || !defined(__linux__)\n#error sysv-amd64 metadata requires an x86-64 Linux compiler target\n#endif\n#define _GNU_SOURCE\n#include <stddef.h>\n#include <stdint.h>\n#include <sys/stat.h>\n#include <sys/epoll.h>\n#include <sys/socket.h>\n#include <netinet/in.h>\n#include <poll.h>\n#include <fcntl.h>\n#include <sys/mman.h>\n#include <signal.h>\n#include <time.h>\n'
	for name in ['struct stat', 'struct timespec', 'struct epoll_event', 'struct pollfd',
		'struct sockaddr_in'] {
		record := cat.record(&name) or { panic('native header record missing') }
		source += '_Static_assert(sizeof(${name}) == ${record.size}, "size ${name}");\n_Static_assert(_Alignof(${name}) == ${record.align}, "align ${name}");\n'
		for field in record.fields {
			if field.name.starts_with('__') { continue }
			source += '_Static_assert(offsetof(${name}, ${field.name}) == ${field.offset}, "field ${name}.${field.name}");\n'
		}
	}
	for name in ['O_CREAT', 'O_TRUNC', 'PROT_READ', 'PROT_WRITE', 'MAP_ANONYMOUS', 'SIGKILL',
		'PROT_EXEC'] {
		value := cat.constant(&name) or { panic('native constant missing') }
		source += '_Static_assert((uint64_t)${name} == ${value.hex()}ULL, "constant ${name}");\n'
	}
	source += 'int main(void) { return 0; }\n'
	// DECOMP_LIBDATA_CC names one executable, without shell arguments. CI
	// installs the x86 cross compiler on ARM; a missing/wrong target is a failure.
	mut compiler := os.getenv('DECOMP_LIBDATA_CC')
	if compiler == '' {
		compiler = $if arm64 { 'x86_64-linux-gnu-gcc' } $else { 'cc' }
	}
	$if arm64 {
		// All checks are static assertions; executing an empty foreign main adds
		// no evidence and would require an unrelated emulator.
		compile_library_headers(&source, &compiler, 'sysv', false)
	} $else {
		compile_library_headers(&source, &compiler, 'sysv', true)
	}
}

fn test_native_scalar_metadata_matches_header_sizes_and_alignment() {
	abi := $if arm64 { Abi.aapcs64 } $else { Abi.sysv_amd64 }
	mut source := '#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <sys/types.h>\n'
	for code in [`a`, `h`, `s`, `t`, `i`, `u`, `l`, `m`, `q`, `r`, `j`, `k`, `z`, `y`, `w`, `o`,
		`f`, `d`, `e`] {
		typ := scalar_type(abi, code) or { panic(err) }
		source += '_Static_assert(sizeof(${typ.spelling}) == ${typ.size}, "size ${typ.spelling}");\n_Static_assert(_Alignof(${typ.spelling}) == ${typ.alignment}, "align ${typ.spelling}");\n'
	}
	source += 'int main(void) { return 0; }\n'
	compiler := 'cc'
	compile_library_headers(&source, &compiler, 'native_scalars', true)
}

fn compile_library_headers(source &string, compiler &string, label string, run_native bool) {
	dir := os.join_path(os.vtmp_dir(), 'decomp_libdata_${label}_${os.getpid()}')
	os.mkdir_all(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	file := os.join_path(dir, 'headers.c')
	object := os.join_path(dir, 'headers.o')
	binary := os.join_path(dir, 'headers')
	os.write_file(file, *source) or { panic(err) }
	compiled := os.exec([compiler.clone(), '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-c',
		file.clone(), '-o', object.clone()])
	assert compiled.exit_code == 0, compiled.output
	if run_native {
		linked := os.exec([compiler.clone(), object.clone(), '-o', binary.clone()])
		assert linked.exit_code == 0, linked.output
		ran := os.exec([binary])
		assert ran.exit_code == 0
	}
}

fn test_full_width_constant_values_and_mask_priority() {
	text := '!fd-libdata 1\n!constants sysv-amd64\nZERO=0\nREAD=1\nWRITE=2\nRW=3\nOTHER=4\nMASK=3\nNEG=-1\nUNSIGNED=ffffffffffffffff\n!constant-sets\nall|flags|READ,WRITE,RW,OTHER|\nfield|flags|OTHER|MASK:ZERO,READ,WRITE\nfallback|flags||UNKNOWN:READ,WRITE\nnegative|values|NEG,UNSIGNED|\n!constant-args\nf|0:all,1:field,2:fallback,3:negative\n'
	sources := [Source{ name: 'constants', text: text }]
	cat := from_sources(.sysv_amd64, &sources) or { panic(err) }
	f := 'f'
	assert (cat.constant_expression(&f, 0, 3, 32) or { panic('combined flags missing') }) == 'RW'
	assert (cat.constant_expression(&f, 1, 5, 32) or { panic('field missing') }) == 'READ | OTHER'
	assert (cat.constant_expression(&f, 1, 0, 32) or { panic('zero field missing') }) == 'ZERO'
	assert constant_missing(&cat, &f, 1, 8, 32)
	assert (cat.constant_expression(&f, 2, 3, 32) or { panic('missing mask fallback missing') }) == 'READ | WRITE'
	assert (cat.constant_expression(&f, 3, ~u64(0), 64) or { panic('signed constant missing') }) == 'NEG'
	assert (cat.constant_expression(&f, 3, ~u64(0), 128) or { panic('wide constant missing') }) == 'UNSIGNED'
	maximum := '7fffffffffffffffffffffffffffffff'
	parsed := parse_constant_value(&maximum) or { panic(err) }
	assert parsed.hi == 0x7fffffffffffffff && parsed.lo == ~u64(0)
	assert parsed.hex() == '0x7fffffffffffffffffffffffffffffff'
	negative := '-10000000000000000'
	signed := parse_constant_value(&negative) or { panic(err) }
	assert signed.hi == ~u64(0) && signed.lo == 0
}

fn rejects_library_metadata(text &string) bool {
	sources := [Source{ name: 'malformed', text: text.clone() }]
	_ := from_sources(.sysv_amd64, &sources) or { return true }
	return false
}

fn test_malformed_metadata_and_record_aliases_are_checked() {
	for row in ['R|8|x|s|0|', 'R|8|3|s|0|', 'R|8|8|s|0|x:0', 'R|8|8|s|0|x:9:i', 'R|8|8|s|0|x:6:i',
		'=A|B\n=B|A'] {
		text := '!fd-libdata 1\n!headers h\n!records sysv-amd64\n${row}\n'
		assert rejects_library_metadata(&text), row
	}
	for row in ['!constants sysv-amd64\nA=xyz',
		'!constants sysv-amd64\nA=80000000000000000000000000000000', '!constant-sets\ns|unknown||',
		'!constant-sets\ns|flags||MASK:', '!constant-args\nf|0:absent',
		'!constant-sets\ns|values||\n!constant-args\nf|0:s,0:s'] {
		text := '!fd-libdata 1\n${row}\n'
		assert rejects_library_metadata(&text), row
	}
	text := '!fd-libdata 1\n!headers h\n#Alias=@struct R;\n!family libc sysv-amd64 libc\nread|v|r:*#Alias;||0\n!records sysv-amd64\n=A|B\n=B|struct R\nstruct R|16|8|s|0|x:0:k,y:8:k\nstruct Holder|32|8|s|0|values:0:[2]#Alias;\n'
	sources := [Source{ name: 'aliases', text: text }]
	cat := from_sources(.sysv_amd64, &sources) or { panic(err) }
	name := 'read'
	empty := ''
	proto := cat.lookup(&name, &empty) or { panic('prototype missing') }
	index := cat.pointee_record(&proto.params[0].typ) or { panic('pointer alias layout missing') }
	assert cat.records[index].name == 'struct R'
	holder_name := 'struct Holder'
	holder := cat.record(&holder_name) or { panic('array record missing') }
	layout := cat.layout(&holder.fields[0].typ) or { panic('array layout missing') }
	assert layout == Layout{ size: 32, align: 8 }
}
