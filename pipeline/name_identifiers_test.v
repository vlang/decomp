// vtest vflags: -ownership
module pipeline

import discover
import image
import ir
import metadata
import project
import x86

fn test_register_names_are_reserved_only_for_their_architecture() {
	arm := c_name_rules_for_arch(.aarch64)
	x64 := c_name_rules_for_arch(.x86_64)
	for reg in 0 .. ir.register_count {
		name := ir.register_name(reg)
		is_arm := reg >= x86.arm_x0 && reg <= x86.arm_fpsr
		assert (name in arm.exact) == is_arm, name
		assert (name in x64.exact) == !is_arm, name
	}
}

fn identifier_fixture(raw &[]string) map[string]string {
	mut parsed := []metadata.Name{}
	for name in *raw { parsed << metadata.demangle_for(&name, .elf) }
	chosen := assign_name_identifiers(&parsed, .elf)
	mut out := map[string]string{}
	for index, name in *raw { out[name] = chosen[index].clone() }
	return out
}

fn test_source_overload_identifier_types_qualifiers_hashes_and_versions() {
	expect := {
		'_ZN4Rect4areaEv':                                 'Rect__area_void'
		'_ZN4Rect4areaEi':                                 'Rect__area_int'
		'_ZNK4Rect4areaEv':                                'Rect__area_void_const'
		'_ZN4Rect5widthEv':                                'Rect__width'
		'_ZN4RectC1Eii':                                   'Rect__Rect'
		'_ZN4RectC2Eii':                                   'Rect__Rect_base'
		'_ZN4RectD0Ev':                                    'Rect__dtor_deleting'
		'_ZN4RectD1Ev':                                    'Rect__dtor'
		'Rect__height':                                    'Rect__height'
		'_ZN4Rect6heightEv':                               'Rect__height_void'
		'stdout@GLIBC_2.2.5':                              'stdout'
		'stdout':                                          'stdout'
		'v1':                                              'v1_'
		'local_x':                                         'x_local_x_'
		'_ZN4core3ptr13drop_in_place17h0000000011111111E': 'core__ptr__drop_in_place_h00000000'
		'_ZN4core3ptr13drop_in_place17h0000000022222222E': 'core__ptr__drop_in_place_h00000000_2'
		'_ZN4core3ptr13drop_in_place17h1234567833333333E': 'core__ptr__drop_in_place_h12345678'
	}
	keys := expect.keys()
	assert identifier_fixture(&keys) == expect
}

fn test_source_identifier_resolution_is_independent_of_input_order_and_addresses() {
	names := ['_ZN4Rect4areaEv', '_ZN4Rect4areaEi', '_ZN5Shape4nameEv', 'main', 'main.cold', 'main_cold',
		'_Z3foov', 'foo', '_Z3foov.isra.0']
	base := identifier_fixture(&names)
	mut reversed := names.clone()
	reversed.reverse_in_place()
	reversed << ['_ZN5Other4areaEv', 'unrelated', '_ZN5Shape4sizeEv']
	expanded := identifier_fixture(&reversed)
	mut distinct := map[string]bool{}
	for raw in names {
		assert base[raw] == expanded[raw]
		distinct[base[raw]] = true
	}
	assert distinct.len == names.len
	assert base['foo'] == 'foo'
	assert base['_Z3foov'] == 'foo_void'
	assert base['main_cold'] == 'main_cold'
	assert base['main.cold'].starts_with('main_cold_h')
}

fn test_source_disambiguator_spellings_and_emitter_reserved_names() {
	raw := 'raw'
	for params, expected in {
		'(int)':                        'int'
		'()':                           'void'
		'() const':                     'void_const'
		'(char const*, unsigned long)': 'char_const_ptr_unsigned_long'
		'(void) const':                 'void_const'
		'h0123456789abcdef':            'h01234567'
	} {
		assert name_disambiguator(&params, &raw) == expected
	}
	empty := ''
	long := '(' + 'std::vector<int, std::allocator<int> >, '.repeat(3) + ')'
	assert name_disambiguator(&empty, &raw) == name_disambiguator(&long, &raw)
	rules := c_name_rules()
	for name in ['main', '_ZN4core3fmt5write17h', '__libc_start_main', 'sqlite3_open', 'value',
		'subtract', 'v', 'a1b', 'sub_main', 'g_xyz', 'shl', 'shlx'] {
		assert rules.usable(&name), name
	}
	for name in ['foo.cold', 'memcpy@plt', '3d', '', 'v1', 'a12', 'rdi', 'xmm0', 'local_18',
		'stack_arg_8', 'ret_addr', 'sub_401000', 'g_14000a0c0', 'int', 'uint64_t', 'shl32', 'clz_w',
		'parity8', 'sext', '__undef64', '__clobbered_rax', '__trap', 'v_add32x4', 'f64_to_i32_trunc',
		'__load64', '__intrinsic', 'xmm0_lo64'] {
		assert !rules.usable(&name), name
	}
	for name, expected in {
		'v1':            'v1_'
		'local_counter': 'x_local_counter_'
		'main':          'main'
	} {
		assert rules.unreserved(&name) == expected
	}
}

fn test_runtime_function_names_use_the_overload_resolution_and_preserve_unnamed_fallbacks() {
	mut program := discover.Program{
		functions: [
			discover.Function{ address: 0x1000, name: '_ZN4Rect4areaEv', source: 'symbol' },
			discover.Function{ address: 0x2000, name: '_ZN4Rect4areaEi', source: 'symbol' },
			discover.Function{ address: 0x3000, name: 'sub_3000', source: 'call' },
		]
	}
	index := metadata.Index{}
	apply_function_names(mut program, &index, .elf)
	assert program.functions.map(it.c_name) == ['Rect__area_void', 'Rect__area_int', 'sub_3000']
}

fn test_machine_register_name_reservations_follow_the_image_architecture() {
	amd64 := c_name_rules()
	arm64 := c_name_rules_for_arch(.aarch64)
	names := ['v', 'x0', 'x30', 'sp', 'n', 'z', 'c', 'v0_lo64', 'v31_hi64', 'fpcr', 'fpsr']
	mut parsed := []metadata.Name{}
	for name in names {
		assert amd64.usable(&name), name
		assert !arm64.usable(&name), name
		parsed << metadata.demangle_for(&name, .elf)
	}
	assert assign_name_identifiers(&parsed, .elf) == names
	assert assign_name_identifiers_for_arch(&parsed, .elf, .aarch64) == ['x_v_', 'x0_', 'x30_',
		'sp_', 'n_', 'z_', 'c_', 'v0_lo64_', 'v31_hi64_', 'fpcr_', 'fpsr_']
	for name in ['rax', 'rsp', 'rdi', 'xmm0', 'xmm15_hi64'] {
		assert !amd64.usable(&name), name
		assert arm64.usable(&name), name
	}
	// SSA temporaries and shared C helpers remain reserved on both targets.
	for name in ['v0', 'v31', '__load64', 'local_0', 'uint64_t'] {
		assert !amd64.usable(&name) && !arm64.usable(&name), name
	}
}

fn test_arm64_session_function_import_and_global_names_avoid_machine_registers() {
	mut program := discover.Program{
		functions: [
			discover.Function{ address: 0x1000, name: 'v', source: 'symbol' },
			discover.Function{ address: 0x1100, name: 'x0', source: 'symbol' },
		]
	}
	mut amd64 := discover.Program{ functions: program.functions.clone() }
	index := metadata.Index{}
	apply_function_names(mut amd64, &index, .elf)
	assert amd64.functions.map(it.c_name) == ['v', 'x0']
	apply_function_names_for_arch(mut program, &index, .elf, .aarch64)
	assert program.functions.map(it.c_name) == ['x_v_', 'x0_']
	s := Session{
		img:         image.Image{
			arch:    .aarch64
			imports: [
				image.Import{ name: 'sp', slot: 0x2000 },
				image.Import{ name: 'v0_lo64', slot: 0x2010 },
			]
			symbols: [
				image.Symbol{ name: 'n', address: 0x3000, kind: .object },
				image.Symbol{ name: 'z', address: 0x3010, kind: .object },
				image.Symbol{ name: 'c', address: 0x3020, kind: .object },
				image.Symbol{ name: 'fpcr', address: 0x3030, kind: .object },
				image.Symbol{ name: 'fpsr', address: 0x3040, kind: .object },
			]
		}
		program:     program
		annotations: {
			'global:0x3050': project.Facts{ name: 'v31_hi64' }
		}
	}
	names := s.presentation_names()
	assert names.imports[0x2000] == 'sp_'
	assert names.imports[0x2010] == 'v0_lo64_'
	assert names.global_name(0x3000) == 'n_'
	assert names.global_name(0x3010) == 'z_'
	assert names.global_name(0x3020) == 'c_'
	assert names.global_name(0x3030) == 'fpcr_'
	assert names.global_name(0x3040) == 'fpsr_'
	assert names.global_name(0x3050) == 'v31_hi64_'
	assert names.issues[0x3050].contains('printed as `v31_hi64_`')
	x64 := Session{
		img: image.Image{
			imports: [image.Import{ name: 'v', slot: 0x2000 }]
			symbols: [image.Symbol{ name: 'x0', address: 0x3000, kind: .object }]
		}
	}
	x64_names := x64.presentation_names()
	assert x64_names.imports[0x2000] == 'v'
	assert x64_names.global_name(0x3000) == 'x0'
}
