// SPDX-License-Identifier: MIT
module image

import os

pub const loader_api_version = 1

// Loader extensions are explicitly registered by a host application. Opening a
// file never searches its directory for scripts or loads code implicitly.
pub type LoaderFunction = fn (data []u8, options &LoadOptions) !Image

pub struct LoaderExtension implements IClone {
pub:
	name        string
	api_version int
	load        LoaderFunction @[required]
}

pub struct LoaderRegistry implements IClone {
mut:
	loaders []LoaderExtension
}

pub fn (mut registry LoaderRegistry) register(extension LoaderExtension) ! {
	if extension.api_version != loader_api_version {
		return error('loader `${extension.name}` uses API ${extension.api_version}; supported API is ${loader_api_version}')
	}
	if extension.name == '' || extension.name in ['auto', 'raw', 'ihex', 'srec', 'elf', 'pe', 'macho'] {
		return error('extension loader name is empty or reserved')
	}
	for byte in extension.name.bytes() {
		if !(byte >= `a` && byte <= `z`) && !(byte >= `0` && byte <= `9`) && byte !in [
			`-`,
			`_`,
		] {
			return error('extension loader names use lowercase letters, digits, hyphen, or underscore')
		}
	}
	for existing in registry.loaders {
		if existing.name == extension.name {
			return error('loader `${extension.name}` is already registered')
		}
	}
	registry.loaders << extension
}

pub fn (registry &LoaderRegistry) names() []string {
	mut names := []string{}
	for extension in registry.loaders { names << extension.name.clone() }
	return names
}

pub fn (registry &LoaderRegistry) open(path string, options &LoadOptions) !Image {
	return registry.parse(os.read_bytes(path)!, options)
}

pub fn (registry &LoaderRegistry) parse(data []u8, options &LoadOptions) !Image {
	for extension in registry.loaders {
		if extension.name != options.format { continue }
		original := data.clone()
		mut img := extension.load(data, options)!
		img.source_data = original
		img.has_source_data = true
		img.format = .extension
		img.loader_name = extension.name.clone()
		validate_extension_image(mut img)!
		return img
	}
	return parse_with_options(data, options)
}

// Validate the common memory model after every custom loader, before discovery
// or metadata consumers can borrow the decoded bytes.
fn validate_extension_image(mut img Image) ! {
	if img.mappings.len == 0 || img.mappings.len > 1000000 {
		return error('extension loader must provide 1..1000000 memory mappings')
	}
	if (img.abi in [.aapcs64, .darwin_arm64, .windows_arm64]) != (img.arch == .aarch64) {
		return error('extension loader ABI does not match its processor')
	}
	img.finish()!
	for section in img.sections {
		if section.size > ~u64(0) - section.address || section.file_size > section.size {
			return error('extension loader returned an invalid section range')
		}
		check_range(&img.data, section.file_offset, section.file_size)!
	}
	if img.entry_present || img.entry != 0 {
		if !img.is_executable(img.entry) {
			return error('extension loader entry is not executable')
		}
		if img.arch == .aarch64 && img.entry & 3 != 0 {
			return error('extension loader ARM64 entry is unaligned')
		}
	}
	for hint in img.functions {
		if !img.is_executable(hint.address) || hint.size > ~u64(0) - hint.address {
			return error('extension loader returned an invalid function hint')
		}
	}
}
