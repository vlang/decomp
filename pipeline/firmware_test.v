// vtest vflags: -ownership
module pipeline

import image
import os
import project

fn test_firmware_round_trip_project_binding_and_decompilation() {
	directory := os.join_path(os.temp_dir(), 'decomp-firmware-${os.getpid()}')
	os.mkdir_all(directory)!
	defer { os.rmdir_all(directory) or {} }
	path := os.join_path(directory, 'answer.hex')
	project_dir := '${path}.fdproj'
	source := ':06100000B82A000000C345\n:0400000500001000E7\n:00000001FF\n'
	os.write_file(path, source)!
	bytes := source.bytes()
	options := Options{ input: image.LoadOptions{ format: 'ihex', architecture: 'x86_64' }, project_dir: project_dir, gap_scan: false, no_debug: true, no_string_names: true, libsig: LibsigOptions{ off: true } }
	img := image.parse_with_options(bytes.clone(), &options.input)!
	identity := img.input_identity()
	project.init_with_input_identity(&path, &project_dir, &bytes, &identity)!
	session := open(&path, &options)!
	assert session.has_project && session.project.verified
	assert session.program.functions.len == 1
	assert session.program.functions[0].address == 0x1000
	result := session.decompile(0)!
	assert result.structurally_valid
	assert result.unknown_effects == 0
	assert result.text.contains('0x2a'), result.text
	// Metadata editing/reopening must still use the original text file identity.
	editor := analysis_project(&path, &options)!
	assert editor.project.sha256 == session.project.sha256
	assert editor.img.source_size() == source.len
}

fn test_firmware_project_rejects_interpretation_drift_even_with_force() {
	directory := os.join_path(os.temp_dir(), 'decomp-input-binding-${os.getpid()}')
	os.mkdir_all(directory)!
	defer { os.rmdir_all(directory) or {} }
	path := os.join_path(directory, 'answer.bin')
	project_dir := '${path}.fdproj'
	bytes := [u8(0xb8), 42, 0, 0, 0, 0xc3]
	os.write_file_array(path, bytes.clone())!
	input := image.LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x1000, has_base: true }
	img := image.parse_with_options(bytes.clone(), &input)!
	identity := img.input_identity()
	project.init_with_input_identity(&path, &project_dir, &bytes, &identity)!
	options := firmware_binding_options(&input, &project_dir, false)
	valid := analysis_project(&path, &options)!
	assert valid.project.input_identity == identity
	for changed in [
		image.LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x2000, has_base: true },
		image.LoadOptions{ format: 'raw', architecture: 'x86_64', abi: 'win64', base: 0x1000, has_base: true },
	] {
		for force in [false, true] {
			mismatch := firmware_binding_options(&changed, &project_dir, force)
			if _ := open(&path, &mismatch) {
				assert false, 'project accepted a changed firmware interpretation'
			}
			if _ := analysis_project(&path, &mismatch) {
				assert false, 'analysis editor accepted a changed firmware interpretation'
			}
		}
	}
	legacy_dir := '${path}.legacy.fdproj'
	project.init(&path, &legacy_dir, &bytes)!
	legacy := firmware_binding_options(&input, &legacy_dir, true)
	if _ := analysis_project(&path, &legacy) {
		assert false, 'unbound firmware project was silently upgraded'
	}
}

fn firmware_binding_options(input &image.LoadOptions, project_dir &string, force bool) Options {
	return Options{ input: input.clone(), project_dir: project_dir.clone(), force: force, gap_scan: false, no_debug: true, no_string_names: true, libsig: LibsigOptions{ off: true } }
}

fn test_raw_firmware_zero_entry_is_a_real_function() {
	path := os.join_path(os.temp_dir(), 'decomp-zero-entry-${os.getpid()}.bin')
	os.write_file_array(path, [u8(0xb8), 42, 0, 0, 0, 0xc3])!
	defer { os.rm(path) or {} }
	session := open(&path, &Options{ input: image.LoadOptions{ format: 'raw', architecture: 'x86_64', has_base: true }, no_project: true, no_debug: true, gap_scan: false, libsig: LibsigOptions{ off: true } })!
	assert session.program.functions.len == 1
	assert session.program.functions[0].address == 0
	text := session.decompile(0)!.text
	assert text.contains('0x2a'), text
}

fn firmware_test_loader(data []u8, options &image.LoadOptions) !image.Image {
	if data.len < 4 || data[..4].bytestr() != 'WRAP' { return error('invalid wrapper') }
	return image.parse_with_options(data[4..].clone(), &image.LoadOptions{ ...options, format: 'raw' })
}

fn firmware_test_analyzer(img &image.Image) !AnalyzerOutput {
	return AnalyzerOutput{ functions: [image.FunctionHint{ address: img.entry, name: 'answer_from_extension', size: 6 }], diagnostics: ['recognized wrapper payload'] }
}

fn firmware_invalid_analyzer(img &image.Image) !AnalyzerOutput {
	return AnalyzerOutput{ functions: [image.FunctionHint{ address: img.entry + 0x1000 }] }
}

fn test_registered_loader_and_analyzer_affect_discovery_and_survive_options_clone() {
	path := os.join_path(os.temp_dir(), 'decomp-loader-extension-${os.getpid()}.bin')
	mut bytes := 'WRAP'.bytes()
	bytes << [u8(0xb8), 42, 0, 0, 0, 0xc3]
	os.write_file_array(path, bytes)!
	defer { os.rm(path) or {} }
	mut extensions := Extensions{}
	extensions.loaders.register(image.LoaderExtension{ name: 'wrapped', api_version: image.loader_api_version, load: firmware_test_loader })!
	extensions.register_analyzer(AnalyzerExtension{ name: 'names', api_version: analyzer_api_version, analyze: firmware_test_analyzer })!
	options := Options{ input: image.LoadOptions{ format: 'wrapped', architecture: 'x86_64', base: 0x1000, has_base: true }, extensions: extensions, no_project: true, no_debug: true, gap_scan: false, no_string_names: true, libsig: LibsigOptions{ off: true } }
	session := open(&path, &options)!
	assert session.img.loader_name == 'wrapped'
	assert session.program.functions.len == 1
	assert session.program.functions[0].name == 'answer_from_extension'
	assert session.decompile(0)!.text.contains('answer_from_extension')
	assert session.img.warnings.contains('extension:names: recognized wrapper payload')
	cloned := session.options.clone()
	reopened := open(&path, &cloned)!
	assert reopened.program.functions[0].name == 'answer_from_extension'
	assert reopened.img.source_bytes() == session.img.source_bytes()
	mut invalid := Extensions{}
	invalid.register_analyzer(AnalyzerExtension{ name: 'invalid', api_version: 1, analyze: firmware_invalid_analyzer })!
	invalid_options := Options{ input: image.LoadOptions{ format: 'raw', architecture: 'x86_64', base: 0x1000, has_base: true }, extensions: invalid, no_project: true }
	if _ := open(&path, &invalid_options) {
		assert false, 'unmapped analyzer hint reached discovery'
	}
}
