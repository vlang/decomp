// vtest vflags: -ownership
module project

fn test_c_type_abi_layout() {
	text := 'struct Sample { char c; long value; wchar_t w; long double extended; };'
	sysv := parse_types(&text, false) or { panic(err) }
	assert sysv.records[0].size == 48
	assert sysv.records[0].alignment == 16
	assert sysv.records[0].fields[1].offset == 8
	assert sysv.records[0].fields[2].offset == 16
	assert sysv.records[0].fields[3].offset == 32
	windows := parse_types(&text, true) or { panic(err) }
	assert windows.records[0].size == 24
	assert windows.records[0].alignment == 8
	assert windows.records[0].fields[1].offset == 4
	assert windows.records[0].fields[2].offset == 8
	assert windows.records[0].fields[3].offset == 16
}

fn test_records_arrays_offsets_and_size() {
	text := 'typedef struct Node Node; struct Node @size(0x40) { int32_t key; uint8_t bytes[4]; Node *next @ 0x10; float position[3] @ 0x20; };'
	lib := parse_types(&text, false) or { panic(err) }
	assert lib.records.len == 1
	assert lib.records[0].size == 64
	assert lib.records[0].fields[2].offset == 16
	assert lib.records[0].fields[3].size == 12
	leaves := lib.leaves(0)
	assert leaves.any(it.path == 'position[2]' && it.offset == 40 && it.bits == 32)
	output := lib.render_record(0) or { panic(err) }
	assert output.contains('_pad_8[8]')
	assert output.contains('sizeof(struct Node) == 64')
}

fn test_union_enum_typedef_and_function_pointer() {
	text := 'enum Flags @flags : uint32_t { Read = 1, Write = 1 << 1, Both = Read | Write }; typedef void (*Callback)(int code, const char *message); union Value { uint64_t bits; double value; }; struct Event { enum Flags flags; Callback callback; union Value data; };'
	lib := parse_types(&text, false) or { panic(err) }
	assert lib.enums.len == 1
	assert lib.enums[0].flags
	assert lib.enums[0].values[2].value == 3
	assert lib.records[0].is_union
	assert lib.records[0].size == 8
	assert lib.records[1].size == 24
	callback := lib.names['Callback']
	size, alignment := lib.size_align(callback) or { panic(err) }
	assert size == 8
	assert alignment == 8
	base := lib.strip(callback)
	assert lib.types[base].kind == .pointer
	assert lib.types[lib.types[base].target].kind == .function
}

fn test_packed_alignment_flexible_and_sizeof() {
	text := 'struct __attribute__((packed)) Packed { char tag; uint32_t value; }; enum { Count = sizeof(struct Packed) + 1 }; struct Buffer { uint64_t size; uint8_t data[]; }; struct alignas(16) Aligned { uint8_t data[Count]; };'
	lib := parse_types(&text, false) or { panic(err) }
	assert lib.records[0].size == 5
	assert lib.records[0].fields[1].offset == 1
	assert lib.constants['Count'] == 6
	assert lib.records[1].size == 8
	assert lib.records[1].fields[1].size == 0
	assert lib.records[2].alignment == 16
	assert lib.records[2].size == 16
}

fn test_signature_parameter_decay_and_validation() {
	types := 'struct Item { int key; }; typedef struct Item Item;'
	lib := parse_types(&types, false) or { panic(err) }
	text := 'int64_t Item::scan(Item *items, uint32_t count, void (*visit)(Item *item), ...)'
	sig := validate_signature(&text, &lib) or { panic(err) }
	assert sig.name == 'Item::scan'
	assert sig.return_type == 'int64_t'
	assert sig.params.len == 3
	assert sig.params[0].type_name == 'Item *'
	assert sig.params[2].type_name.contains('(*)(Item *item)')
	assert sig.variadic
	decay := 'void f(int items[4], void callback(int))'
	array_sig := validate_signature(&decay, &lib) or { panic(err) }
	assert array_sig.params[0].type_name == 'int *'
	assert array_sig.params[1].type_name == 'void (*)(int)'
	assert lib.types.len < sig.types.types.len
}

fn test_invalid_types_fail_explicitly() {
	for text in [
		'struct Bad { struct Bad self; };',
		'struct Bad { int a @ 0; int b @ 2; };',
		'struct Bad @size(2) { int a; };',
		'struct Bad { Unknown *x; };',
		'struct Bad { int x:3; };',
		'struct Bad { int data[1 << 63]; };',
		'struct Bad { int data[2/0]; };',
		'struct Bad { int data[-1]; };',
		'struct Bad { int data[9223372036854775807 + 1]; };',
		'struct alignas(3) Bad { int x; };',
		'enum Bad : uint8_t { Value = 256 };',
		'#pragma pack(1)\nstruct Bad { int x; };',
		'typedef int uint64_t;',
		'struct Bad { int a; int a; };',
	] {
		if _ := parse_types(&text, false) {
			assert false, 'invalid type declaration accepted: ${text}'
		}
	}
	base := ''
	lib := parse_types(&base, false) or { panic(err) }
	for text in ['int value', 'int f(int x) junk', 'int f(Unknown *x)', 'void f(void x)',
		'int f(int a, int a)', 'int f(int a = 2)'] {
		if _ := validate_signature(&text, &lib) {
			assert false, 'invalid signature accepted: ${text}'
		}
	}
}

fn test_rendered_storage_preserves_windows_width_and_anonymous_members() {
	text := 'struct Value { long count; union { uint64_t bits; double number; }; uint8_t tail; };'
	lib := parse_types(&text, true) or { panic(err) }
	assert lib.records[0].size == 24
	leaves := lib.leaves(0)
	assert leaves.any(it.path == 'bits' && it.offset == 8 && it.bits == 64)
	output := lib.render_record(0) or { panic(err) }
	assert output.contains('uint32_t count;')
	assert output.contains('union {')
	assert output.contains('uint64_t bits;')
	assert output.contains('_pad_4[4]')
	assert !output.contains('long count')
}

fn test_abstract_types_and_last_maximum_enum_constant() {
	text := 'enum Limit : int64_t { Maximum = 9223372036854775807 }; struct Item { int value; };'
	lib := parse_types(&text, false) or { panic(err) }
	assert lib.enums[0].values[0].value == 0x7fffffffffffffff
	array_type := 'struct Item[8]'
	parsed := parse_type(&array_type, &lib) or { panic(err) }
	size, _ := parsed.types.size_align(parsed.type_id) or { panic(err) }
	assert size == 32
	for bad in ['int named', 'int; int', 'int[-1]', 'typedef int', 'Unknown *'] {
		if _ := parse_type(&bad, &lib) {
			assert false, bad
		}
	}
}

fn test_signature_storage_validates_architecture_width_and_overlap() {
	empty := ''
	types := parse_types_for_target(&empty, .sysv_amd64)!
	for declaration in [
		'int f(int a);\n@abi aapcs64',
		'int f(int a);\n@storage sp -> rax',
		'int f(int a);\n@storage rsp -> rax',
		'int f(int a);\n@storage x0 -> rax',
		'int f(int a, int b);\n@storage rax, rax -> rdx',
		'int f(long a, int b);\n@storage stack+8, stack+12 -> rdx',
		'int f(int a);\n@storage stack+4 -> rdx',
		'int f(int a, ...);\n@storage rdi -> rax',
		'void f(void);\n@storage - -> rax',
		'int f(__m128 a);\n@storage xmm0 -> rax',
	] {
		if _ := validate_signature(&declaration, &types) {
			assert false, declaration
		}
	}
	ok := 'void f(void);\n@storage - -> -'
	sig := validate_signature(&ok, &types)!
	assert sig.has_storage && sig.parameter_storage.len == 0 && sig.result_register < 0
}
