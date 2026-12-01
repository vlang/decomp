// vtest vflags: -ownership
module pipeline

import os
import project

fn project_name_word(mut bytes []u8, offset int, width int, value u64) {
	for byte in 0 .. width { bytes[offset + byte] = u8(value >> (8 * byte)) }
}

fn project_name_image() []u8 {
	mut bytes := []u8{len: 256}
	project_name_word(mut bytes, 0, 4, 0x464c457f)
	bytes[4] = 2
	bytes[5] = 1
	bytes[6] = 1
	project_name_word(mut bytes, 16, 2, 2)
	project_name_word(mut bytes, 18, 2, 62)
	project_name_word(mut bytes, 20, 4, 1)
	project_name_word(mut bytes, 24, 8, 0x400080)
	project_name_word(mut bytes, 32, 8, 64)
	project_name_word(mut bytes, 52, 2, 64)
	project_name_word(mut bytes, 54, 2, 56)
	project_name_word(mut bytes, 56, 2, 1)
	project_name_word(mut bytes, 58, 2, 64)
	project_name_word(mut bytes, 64, 4, 1)
	project_name_word(mut bytes, 68, 4, 5)
	project_name_word(mut bytes, 80, 8, 0x400000)
	project_name_word(mut bytes, 96, 8, 256)
	project_name_word(mut bytes, 104, 8, 256)
	project_name_word(mut bytes, 112, 8, 4096)
	for offset in [128, 144, 160] {
		bytes[offset] = 0xb8
		bytes[offset + 1] = 42
		bytes[offset + 5] = 0xc3
	}
	return bytes
}

fn test_open_keeps_project_function_display_and_protects_generated_c_names() {
	root := os.join_path(os.vtmp_dir(), 'decomp-project-names-${os.getpid()}')
	os.mkdir_all(root)!
	defer { os.rmdir_all(root) or {} }
	path := os.join_path(root, 'names.elf')
	project_path := path + '.fdproj'
	bytes := project_name_image()
	os.write_file_array(path, bytes.clone())!
	project.init(&path, &project_path, &bytes)!
	project.append(&project_path, &project.Annotation{ func: '0x400080', name: 'rdi' })!
	project.append(&project_path, &project.Annotation{ func: '0x400090', name: 'local_0' })!
	project.append(&project_path, &project.Annotation{ func: '0x4000a0', name: 'rdi_' })!
	s := open(&path, &Options{
		gap_scan:        false
		no_debug:        true
		no_string_names: true
		extra_entries:   [
			u64(0x400090),
			0x4000a0,
		]
	})!
	first := s.program.function_at(0x400080)?
	second := s.program.function_at(0x400090)?
	third := s.program.function_at(0x4000a0)?
	assert s.program.functions[first].name == 'rdi'
	assert s.program.functions[first].c_name == 'rdi_'
	assert s.program.functions[second].name == 'local_0'
	assert s.program.functions[second].c_name == 'x_local_0_'
	assert s.program.functions[third].name == 'rdi_'
	assert s.program.functions[third].c_name == 'rdi__2'
	assert s.program.functions[first].diagnostics.any(it.contains('reserves `rdi`'))
	assert s.program.functions[second].diagnostics.any(it.contains('reserves `local_0`'))
	assert s.program.functions[third].diagnostics.any(it.contains('distinct C identifier'))
	result := s.decompile(first)!
	assert result.name == 'rdi'
	assert result.text.contains('rdi_(')
	assert result.diagnostics.any(it.contains('reserves `rdi`'))
	assert result.description.name == 'rdi'
	assert result.description.c_name == 'rdi_'
	assert result.description.diagnostics.any(it.message.contains('reserves `rdi`'))
}
