// vtest vflags: -ownership
module metadata

import discover
import image
import os

fn test_real_reporter_call_wins_over_a_synthetic_fallthrough_at_the_same_address() {
	img := image.Image{}
	for tail_first in [false, true] {
		actual := discover.Call{ caller: 0x1000, address: 0x1004, target: 0x2000 }
		tail := discover.Call{ caller: 0x1000, address: 0x1004, target: 0x1008, tail: true }
		calls := if tail_first {
			[tail.clone(), actual.clone()]
		} else {
			[actual.clone(), tail.clone()]
		}
		program := discover.Program{
			functions: [
				discover.Function{ address: 0x1000, calls: calls },
				discover.Function{ address: 0x1008 },
				discover.Function{ address: 0x2000 },
			]
		}
		index := source_call_index(&img, &program)
		callee := index.callees[u64(0x1004)] or { panic('missing reporter call') }
		assert callee == SourceCallee{.function, 2}
		assert index.counts[source_callee_key(callee)] == 1
		assert source_callee_key(SourceCallee{.function, 1}) !in index.counts
	}
}

fn test_source_path_grammar() {
	p := 'scene/gui/control.cpp'
	parsed_p := source_path(&p)?
	assert parsed_p.path == p && parsed_p.line == 0 && parsed_p.implementation
	q := './core/templates/vector.h'
	parsed_q := source_path(&q)?
	assert parsed_q.path == 'core/templates/vector.h' && !parsed_q.implementation
	r := '../src/node.cc:123'
	parsed_r := source_path(&r)?
	assert parsed_r.path == '../src/node.cc' && parsed_r.line == 123 && parsed_r.implementation
	s := 'src\\x.cpp(77)'
	parsed_s := source_path(&s)?
	assert parsed_s.path == 'src\\x.cpp' && parsed_s.line == 77 && parsed_s.implementation
	paths := ['lapi.c', 'D:\\a\\OpenTTD\\OpenTTD\\src\\window.cpp', 'C:\\Program Files\\x\\a.cc']
	for path in paths {
		assert source_path(&path) != none
	}
	bad_paths := ['', '.c', '/.h', '%s.c', 'a.txt', 'control', 'x.cpp ', ' x.c', 'file "x.c"',
		'a.c:0', 'a.so', 'hello world.', 'x.cpp:', '...h']
	for path in bad_paths {
		assert source_path(&path) == none, path
	}
}

fn test_function_plain_grammar() {
	plain := ['get_combined_minimum_size', 'Control::get_minimum_size', '~Control',
		'Foo::bar::<lambda_1>::operator ()', 'operator()', 'Vector<int>::push_back',
		"`anonymous namespace'::helper", '(anonymous namespace)::helper']
	for text in plain {
		parsed := function_text(&text) or { panic('rejected ${text}') }
		assert parsed.qualified == text
		assert parsed.params == ''
		assert parsed.return_type == ''
	}
}

fn test_function_signature_grammar() {
	cases := [
		['void Foo::bar(int) const', 'Foo::bar', '(int) const', 'void'],
		['virtual Size2 Control::get_minimum_size() const', 'Control::get_minimum_size', '() const',
			'virtual Size2'],
		['void Vector<T>::push_back(T) [with T = int]', 'Vector<T>::push_back', '(T)', 'void'],
		['int main(int, char**)', 'main', '(int, char**)', 'int'],
		['bool Foo::operator==(const Foo&) const', 'Foo::operator==', '(const Foo&) const', 'bool'],
		['Foo::operator bool() const', 'Foo::operator bool', '() const', ''],
		['Foo::Foo(int)', 'Foo::Foo', '(int)', ''],
		['auto f(const int *, int)::(anonymous class)::operator()(int) const',
			'f(const int *, int)::(anonymous class)::operator()', '(int) const', 'auto'],
		['auto f(const int *, int)::(lambda)::operator()(int) const',
			'f(const int *, int)::(lambda)::operator()', '(int) const', 'auto'],
		['T Vec<double>::get(int) const [T = double]', 'Vec<double>::get', '(int) const', 'T'],
		['void __cdecl Foo::bar(int)', 'Foo::bar', '(int)', 'void __cdecl'],
		['static void* Memory::alloc_static(size_t, bool)', 'Memory::alloc_static', '(size_t, bool)',
			'static void*'],
		['Foo::bar(int)::{lambda(int)#1}::operator()(int) const',
			'Foo::bar(int)::{lambda(int)#1}::operator()', '(int) const', ''],
	]
	for c in cases {
		parsed := function_text(&c[0]) or { panic('rejected ${c[0]}') }
		assert parsed.qualified == c[1]
		assert parsed.params == c[2]
		assert parsed.return_type == c[3]
	}
}

fn test_operator_component_ownership_paths() {
	for suffix in [' bool', ' Widget*', ' int&', '==', '()', '[]', '()<int>'] {
		component := 'operator' + suffix
		assert source_valid_component(&component), component
	}
	for suffix in ['', ' 17', '==unfinished', '()<unclosed'] {
		component := 'operator' + suffix
		assert !source_valid_component(&component), component
	}
}

fn test_function_message_rejection() {
	bad_names := ['', 'Check failed', 'Condition "!is_readable_from_caller_thread()" is true.',
		'x > 0', 'n >= 0 && n < size', '%s: %d', 'Index p_index = 5 is out of bounds (size() = 3).',
		'ptr != NULL', 'a::', '::a', 'a b c', 'Foo::bar(int', '1abc', 'Parameter "p" is null.',
		'cannot open file', 'lua_checkstack(L, 1)']
	for text in bad_names {
		assert function_text(&text) == none, text
	}
}

fn test_function_methods_and_scopes() {
	method := 'void a::B<int>::f(int)'
	parsed := function_text(&method)?
	assert parsed.method() == 'f'
	assert parsed.scope()? == 'a::B<int>'
}

fn source_fixture_strings(texts &[]string) (image.Image, []u64) {
	mut data := []u8{}
	mut at := []u64{}
	for text in texts {
		at << u64(0x1000 + data.len)
		data << text.bytes()
		data << u8(0)
	}
	size := u64(data.len)
	return image.Image{ data: data, mappings: [image.Mapping{ va: 0x1000, size: size, file_size: size, readable: true }] }, at
}

fn source_fixture_site(function int, address u64, args &[]SourceArg) SourceSite {
	mut all := [10]SourceArg{}
	for i in 0 .. args.len { all[i] = (*args)[i] }
	return SourceSite{ function: function, address: address, callee: SourceCallee{.function, 99}, args: all }
}

fn test_reporter_role_thresholds_and_text_bounds() {
	values := ['scene/gui/control.cpp', 'get_size', 'set_size', 'Condition is true.', 'x.h']
	img, at := source_fixture_strings(&values)
	mut sites := []SourceSite{}
	for i in 0 .. 6 {
		args := [SourceArg{.address, at[1 + i % 2]},
			SourceArg{.address, at[if i == 5 { 4 } else { 0 }]}, SourceArg{.integer, u64(100 + i)},
			SourceArg{.address, at[3]}, SourceArg{.integer, 1}]
		sites << source_fixture_site(i / 2, u64(i * 16), &args)
	}
	mut texts := SourceTexts{}
	runs := source_string_runs(&img)
	source_read_all(&img, &runs, &sites, mut texts)
	r := source_classify(sites[0].callee, 6, &sites, &texts)?
	assert r.file == 1 && r.line == 2 && r.function == 0
	assert r.roles[0] == .function && r.roles[1] == .file && r.roles[2] == .line && r.roles[3] == .message && r.roles[4] == .other
	assert r.stats[1] == PositionStats{ paths: 6, strings: 6, distinct: 2 }
	assert r.stats[4].lines == 6 && r.stats[4].distinct == 1
	assert source_classify(sites[0].callee, 13, &sites, &texts) == none
	short := sites[..3].clone()
	assert source_classify(sites[0].callee, 3, &short, &texts) == none
	mut one := []SourceSite{}
	for site in sites { one << SourceSite{ ...site, function: 0 } }
	assert source_classify(one[0].callee, 6, &one, &texts) == none
	assert source_read_text(&img, 0x10, false) == none
	unterminated := image.Image{ data: 'abc'.bytes(), mappings: [image.Mapping{ va: 0x1000, size: 3, file_size: 3, readable: true }] }
	assert source_read_text(&unterminated, 0x1000, false) == none
	writable := image.Image{ data: 'abc\x00'.bytes(), mappings: [image.Mapping{ va: 0x1000, size: 4, file_size: 4, readable: true, writable: true }] }
	assert source_read_text(&writable, 0x1000, false) == none
	wide := image.Image{ data: [u8(`f`), 0, `o`, 0, `o`, 0, `.`, 0, `c`, 0, 0, 0], mappings: [image.Mapping{ va: 0x2000, size: 12, file_size: 12, readable: true }] }
	assert source_read_text(&wide, 0x2000, true)? == 'foo.c'
	assert source_read_text(&wide, 0x2001, true) == none
	wide_runs := source_string_runs(&wide)
	assert source_run_wide(&wide_runs, 0x2002)
}

fn source_fixture_reporter() Reporter {
	return Reporter{ callee: SourceCallee{.function, 99}, file: 1, line: 2, function: 0 }
}

fn source_named_site(function int, address u64, name u64, file u64, line u64) SourceSite {
	args := [SourceArg{.address, name}, SourceArg{.address, file}, SourceArg{.integer, line}]
	return source_fixture_site(function, address, &args)
}

fn test_reporter_name_rules_separate_inlining_headers_lambdas_and_line_ranges() {
	values := ['w.cpp', 'own_a', 'own_b', 'helper', 'resize', 'util.h', 'inline_fn', 'f::<lambda(int)>',
		'lonely']
	img, at := source_fixture_strings(&values)
	sites := [source_named_site(0, 0x10, at[1], at[0], 10),
		source_named_site(0, 0x11, at[3], at[0], 5), source_named_site(1, 0x20, at[2], at[0], 20),
		source_named_site(1, 0x21, at[3], at[0], 5), source_named_site(2, 0x30, at[3], at[0], 5),
		source_named_site(3, 0x40, at[4], at[0], 100), source_named_site(3, 0x41, at[4], at[0], 102),
		source_named_site(4, 0x50, at[4], at[0], 300), source_named_site(5, 0x60, at[6], at[5], 7),
		source_named_site(6, 0x70, at[7], at[0], 50), source_named_site(7, 0x80, at[8], at[0], 0)]
	runs := source_string_runs(&img)
	mut texts := SourceTexts{}
	source_read_all(&img, &runs, &sites, mut texts)
	reporters := [source_fixture_reporter()]
	facts := source_facts(&reporters, &sites, mut texts, 1)
	expected := ['own_a', 'own_b', '', 'resize', 'resize', '', '', 'lonely']
	assert facts.len == 8
	for i, fact in facts {
		name := if fact.chosen >= 0 {
			texts.texts[fact.names[fact.chosen].text].clone()
		} else {
			''
		}
		assert name == expected[i]
		if i < 2 {
			assert fact.rule == .unique_among
		}
	}
	assert facts[2].names[0].users == 3
	assert facts[3].files[0].first == 100 && facts[3].files[0].last == 102
	assert facts[7].files[0].first == 0
	stricter := source_facts(&reporters, &sites, mut texts, 2)
	assert stricter[3].chosen >= 0 && stricter[4].chosen < 0 && stricter[7].chosen < 0
	overlapping := [source_named_site(0, 0, at[4], at[0], 10),
		source_named_site(0, 1, at[4], at[0], 20), source_named_site(1, 2, at[4], at[0], 15)]
	merged := source_facts(&reporters, &overlapping, mut texts, 1)
	assert merged[0].names[0].users == 2 && merged[1].names[0].users == 2
	assert merged[0].chosen < 0 && merged[1].chosen < 0
	unknown_line := [source_named_site(0, 0, at[4], at[0], 10),
		source_named_site(1, 1, at[4], at[0], 900), source_named_site(2, 2, at[4], at[0], 0)]
	joined := source_facts(&reporters, &unknown_line, mut texts, 1)
	for f in joined {
		assert f.names[0].users == 3
	}
}

fn source_registration_fixture(repeated bool, ambiguous bool) (image.Image, discover.Program) {
	mut data := 'print\x00pairs\x00next\x00'.bytes()
	mut pointers := []image.PointerSlot{}
	addresses := [u64(0x1000), 0x1006, 0x100c]
	for i in 0 .. 3 {
		pointers << image.PointerSlot{ slot: 0x2008 + u64(i * 16), target: addresses[i] }
		pointers << image.PointerSlot{
			slot:   0x2010 + u64(i * 16)
			target: if repeated {
				u64(0x9000)
			} else {
				u64(0x9000 + i * 16)
			}
		}
	}
	if ambiguous { pointers << image.PointerSlot{ slot: 0x2000, target: 0x9000 } }
	pointers.sort(a.slot < b.slot)
	offset := u64(data.len)
	data << []u8{len: 64}
	img := image.Image{
		data:     data
		pointers: pointers
		mappings: [
			image.Mapping{ va: 0x1000, size: offset, file_size: offset, readable: true },
			image.Mapping{ va: 0x2000, size: 64, file_size: 64, file_offset: offset, readable: true },
		]
		sections: [image.Section{ address: 0x2000, size: 64 }]
	}
	program := discover.Program{
		functions: [discover.Function{ address: 0x9000 }, discover.Function{ address: 0x9010 },
			discover.Function{ address: 0x9020 }]
	}
	return img, program
}

fn test_registration_tables_require_distinct_functions_and_unambiguous_pairing() {
	img, program := source_registration_fixture(false, false)
	registrations := source_registrations(&img, &program)
	assert registrations.len == 3
	assert registrations[0].name == 'print' && registrations[1].name == 'pairs' && registrations[2].name == 'next'
	assert registrations[0].function == 0x9000 && registrations[2].function == 0x9020
	assert registrations[0].entries == 3 && registrations[0].table == 0x2008
	repeated, repeated_program := source_registration_fixture(true, false)
	assert source_registrations(&repeated, &repeated_program).len == 0
	ambiguous, ambiguous_program := source_registration_fixture(false, true)
	assert source_registrations(&ambiguous, &ambiguous_program).len == 0
}

fn source_symbol(program &discover.Program, symbol string) int {
	for i, function in program.functions { if function.name == symbol { return i } }
	panic('no symbol ${symbol}')
}

fn source_choice_symbol(names &StringNames, program &discover.Program, symbol string) string {
	id := source_symbol(program, symbol)
	if choice := names.choice(id, program.functions[id].address) { return choice.name.clone() }
	return ''
}

fn source_check_real_cpp_reporter_calls(shared_executable_segment bool) {
	cxx := os.find_abs_path_of_executable('c++') or { return }
	source_check_real_cpp_reporter_calls_with_compiler(cxx, shared_executable_segment)
}

fn source_check_real_cpp_reporter_calls_with_compiler(cxx string, shared_executable_segment bool) {
	$if linux {
		dir := os.join_path(os.vtmp_dir(), 'decomp_reporters_${os.getpid()}')
		os.mkdir_all(dir) or { panic(err) }
		defer { os.rmdir_all(dir) or {} }
		source := os.join_path(dir, 'reporters.cpp')
		binary := os.join_path(dir, 'reporters')
		os.write_file(source, $embed_file('testdata/reporters.cpp').to_string()) or { panic(err) }
		build := if shared_executable_segment {
			os.exec([cxx.clone(), '-O2', '-Wl,-z,noseparate-code', '-o', binary.clone(),
				source.clone()])
		} else {
			os.exec([cxx.clone(), '-O2', '-o', binary.clone(), source.clone()])
		}
		assert build.exit_code == 0, build.output
		img := image.open(binary.clone()) or { panic(err) }
		if shared_executable_segment {
			mut readonly_in_code_mapping := false
			for section in img.sections {
				if section.name == '.rodata' && section.kind == .readonly {
					mapping := img.mapping_at(section.address) or { continue }
					readonly_in_code_mapping = mapping.executable
				}
			}
			assert readonly_in_code_mapping
		}
		program := discover.discover(&img, &discover.Options{}) or { panic(err) }
		names := string_names(&img, &program, 1)
		assert names.reporters.len == 2, '${names.stats} ${names.reporters}'
		for reporter in names.reporters {
			assert reporter.callee.kind == .function
			name := program.functions[reporter.callee.index].name
			if name == 'check_failed' {
				assert reporter.roles[0] == .message && reporter.roles[1] == .file && reporter.roles[2] == .line && reporter.roles[3] == .function
			} else {
				assert name == 'report_error'
				assert reporter.roles[0] == .function && reporter.roles[1] == .file && reporter.roles[2] == .line && reporter.roles[3] == .message
			}
		}
		assert source_choice_symbol(&names, &program, '_Z12parse_numberPKc') == 'parse_number'
		assert source_choice_symbol(&names, &program, '_ZN5Label8set_textEPKc') == 'set_text'
		assert source_choice_symbol(&names, &program, '_ZNK6Widget4areaEv') == 'Widget::area'
		assert source_choice_symbol(&names, &program, '_ZN6Widget6resizeEii') == 'resize'
		assert source_choice_symbol(&names, &program, '_ZN5Label6resizeEii') == 'resize'
		assert source_choice_symbol(&names, &program, '_Z10pick_firstPKiii') == 'pick_first'
		assert source_choice_symbol(&names, &program, '_Z9pick_lastPKiii') == 'pick_last'
		assert source_choice_symbol(&names, &program, '_Z17count_if_positivePKii') == ''
		resize := names.facts_index(source_symbol(&program, '_ZN6Widget6resizeEii')) or { panic('missing Widget::resize source facts') }
		assert names.text(names.functions[resize].files[0].file) == 'engine/widget.cpp'
		assert names.functions[resize].files[0].first == 49 && names.functions[resize].files[0].last == 50
		assert names.text(names.functions[resize].files[1].file) == 'engine/container.h'
		assert names.functions[resize].files[1].first == 6 && names.functions[resize].files[1].last == 10
		stripped_path := os.join_path(dir, 'reporters-stripped')
		stripped_build := if shared_executable_segment {
			os.exec([cxx.clone(), '-O2', '-Wl,-z,noseparate-code', '-s', '-o', stripped_path.clone(),
				source.clone()])
		} else {
			os.exec([cxx.clone(), '-O2', '-s', '-o', stripped_path.clone(), source.clone()])
		}
		assert stripped_build.exit_code == 0, stripped_build.output
		stripped := image.open(stripped_path.clone()) or { panic(err) }
		stripped_program := discover.discover(&stripped, &discover.Options{}) or { panic(err) }
		stripped_names := string_names(&stripped, &stripped_program, 1)
		assert stripped_names.stats.functions_named == names.stats.functions_named
		for fact in names.functions {
			address := program.functions[fact.function].address
			id := stripped_program.find_address(address) or { panic('missing stripped function at 0x${address:x}') }
			other := stripped_names.facts_index(id) or { panic('missing stripped source facts at 0x${address:x}') }
			assert fact.files.len == stripped_names.functions[other].files.len
			for k, file in fact.files {
				other_file := stripped_names.functions[other].files[k]
				assert names.text(file.file) == stripped_names.text(other_file.file)
				assert file.first == other_file.first && file.last == other_file.last
			}
		}
	}
}

fn test_real_cpp_reporter_calls_roles_names_and_source_lines() {
	source_check_real_cpp_reporter_calls(false)
}

fn test_real_cpp_reporters_in_readonly_sections_of_executable_segments() {
	source_check_real_cpp_reporter_calls(true)
}

fn test_arm64_cpp_reporters_with_and_without_symbols_on_every_host() {
	$if linux {
		cxx := os.find_abs_path_of_executable('aarch64-linux-gnu-g++') or { return }
		source_check_real_cpp_reporter_calls_with_compiler(cxx.clone(), false)
		source_check_real_cpp_reporter_calls_with_compiler(cxx, true)
	}
}

fn test_win64_reporter_stack_arguments_shared_call_and_utf16() {
	data := $embed_file('testdata/reporters_pe.exe').to_bytes()
	img := image.parse(data) or { panic(err) }
	program := discover.discover(&img, &discover.Options{}) or { panic(err) }
	names := string_names(&img, &program, 1)
	assert names.reporters.len == 2, '${names.stats} ${names.reporters}'
	mut chosen := []string{}
	for r in names.reporters {
		if r.callee.kind == .import_ {
			assert img.imports[r.callee.index].name == '_wassert'
			assert r.file == 1 && r.line == 2 && r.function == -1
		} else {
			assert r.file == 2 && r.line == 3 && r.function == 5
		}
	}
	for f in names.functions {
		if f.chosen < 0 {
			assert names.text(f.files[0].file) == 'reporters_pe.c'
			assert f.files[0].first == 40 && f.files[0].last == 41
			continue
		}
		text := names.text(f.names[f.chosen].text)
		chosen << text.clone()
		if text == 'parse_digit' {
			assert f.sites == 2
			assert f.files[0].first == 28 && f.files[0].last == 29
		}
	}
	chosen.sort()
	assert chosen == ['checked_div', 'clamp_value', 'parse_digit', 'table_sum']
}

fn test_source_string_runs_keep_readonly_section_bounds_in_executable_mappings() {
	code := 'not_source.cpp\x00'
	readonly := 'engine/widget.cpp\x00'
	outside := 'outside.cpp\x00'
	data := (code + readonly + outside).bytes()
	base := u64(0x5000)
	address := base + u64(code.len)
	for arch in [image.Arch.x86_64, .aarch64] {
		for writable in [false, true] {
			img := image.Image{
				arch:     arch
				data:     data.clone()
				mappings: [image.Mapping{ va: base, size: u64(data.len), file_size: u64(data.len), readable: true, executable: true, writable: writable }]
				sections: [
					image.Section{ name: '.text', address: base, size: u64(code.len), file_size: u64(code.len), readable: true, executable: true, kind: .code },
					image.Section{ name: '.rodata', address: address, size: u64(readonly.len), file_size: u64(readonly.len), readable: true, kind: .readonly },
					image.Section{ name: '.rodata.alias', address: address, size: u64(readonly.len), file_size: u64(readonly.len), readable: true, kind: .readonly },
					image.Section{ name: '.mutable', address: address + u64(readonly.len), size: u64(outside.len), file_size: u64(outside.len), readable: true, writable: true, kind: .data },
				]
			}
			runs := source_string_runs(&img)
			paths := source_path_runs(&img, &runs)
			if writable {
				assert paths.len == 0
			} else {
				assert paths.len == 1
				assert paths[0] == SourceRange{address, address + u64(readonly.len) - 1}
			}
		}
	}
}
