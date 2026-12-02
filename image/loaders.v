// SPDX-License-Identifier: MIT
// Explicit firmware loaders and the checked native loader extension boundary.
module image

import json2
import os

pub const loader_api_version = 1

const firmware_input_limit = 64 * 1024 * 1024
const firmware_record_limit = 1000000
const firmware_mapping_limit = 65536

// Raw and text firmware do not identify a processor or ABI. Selecting one is an
// explicit analyst assertion; no processor is guessed from machine-code bytes.
pub struct LoadOptions implements IClone {
pub:
	loader      string = 'auto'
	arch        string
	abi         string
	base        u64
	entry       ?u64
	permissions string
}

pub struct LoaderInfo {
pub:
	id            string
	description   string
	auto_detect   bool
	architectures []string
	api_version   int = loader_api_version
}

pub fn loader_catalogue() []LoaderInfo {
	return [
		LoaderInfo{
			id:            'elf'
			description:   'Linked little-endian ELF64 executables and shared objects'
			auto_detect:   true
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
		LoaderInfo{
			id:            'pe'
			description:   'PE32+ executables'
			auto_detect:   true
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
		LoaderInfo{
			id:            'macho'
			description:   'Mach-O64 and supported universal binaries'
			auto_detect:   true
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
		LoaderInfo{
			id:            'raw'
			description:   'Explicit contiguous firmware byte mapping'
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
		LoaderInfo{
			id:            'ihex'
			description:   'Checked Intel HEX records with sparse byte-addressed mappings'
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
		LoaderInfo{
			id:            'srec'
			description:   'Checked Motorola S-records with sparse byte-addressed mappings'
			architectures: [
				'x86_64',
				'aarch64',
			]
		},
	]
}

// LoaderDecoder is a source-level extension point. Extensions own their parser
// and metadata, then pass through parse_using's mandatory mapped-image checks.
// It is not a dynamically loaded library or a processor-emulation interface.
pub type LoaderDecoder = fn (data []u8, options &LoadOptions) !Image

pub fn parse_using(data []u8, options &LoadOptions, decoder LoaderDecoder) !Image {
	mut img := decoder(data, options)!
	img.validate_loaded()!
	img.finish()!
	if img.format in [.elf, .pe, .macho] { img.toolchain = identify_toolchain(&img) }
	return img
}

pub fn open_with_options(path string, options &LoadOptions) !Image {
	if options.loader in ['raw', 'ihex', 'srec'] {
		if !os.is_file(path) || os.file_size(path.clone()) > firmware_input_limit {
			return error('firmware input must be a regular file of at most 64 MiB')
		}
	}
	return parse_with_options(os.read_bytes(path)!, options)
}

pub fn parse_with_options(data []u8, options &LoadOptions) !Image {
	if options.loader in ['', 'auto', 'elf', 'pe', 'macho'] {
		if options.arch != '' || options.abi != '' || options.base != 0
			|| options.entry != none || options.permissions != '' {
			return error('architecture, ABI, base, entry and permissions overrides require an explicit firmware loader')
		}
		img := parse(data)!
		if options.loader !in ['', 'auto'] && img.format.str() != options.loader {
			return error('input format ${img.format} does not match selected loader ${options.loader}')
		}
		return img
	}
	if options.loader !in ['raw', 'ihex', 'srec'] {
		return error('unknown loader ${options.loader}; expected auto, elf, pe, macho, raw, ihex or srec')
	}
	if data.len == 0 || data.len > firmware_input_limit {
		return error('firmware input must contain between 1 byte and 64 MiB')
	}
	arch, abi := firmware_target(options)!
	permissions := if options.permissions == '' { 'rx' } else { options.permissions.clone() }
	if permissions !in ['r', 'rw', 'rx', 'rwx'] {
		return error('firmware permissions must be r, rw, rx or rwx')
	}
	mut img := if options.loader == 'raw' {
		Image{ data: data, format: .raw, arch: arch, abi: abi }
	} else {
		Image{
			source_data: data
			format:      if options.loader == 'ihex' {
				Format.ihex
			} else {
				Format.srec
			}
			arch:        arch
			abi:         abi
		}
	}
	mut record_entry := ?u64(none)
	if options.loader == 'raw' {
		_ = checked_add(options.base, u64(img.data.len))!
		img.firmware_mapping(options.base, 0, u64(img.data.len), &permissions)
	} else {
		parsed := if options.loader == 'ihex' {
			parse_ihex(&img.source_data)!
		} else {
			parse_srec(&img.source_data)!
		}
		if entry := parsed.entry { record_entry = checked_add(options.base, entry)! }
		img.pack_firmware(parsed.chunks, options.base, &permissions)!
	}
	img.image_base = img.mappings[0].va
	if permissions.contains('x') {
		entry := options.entry or { record_entry or { img.image_base } }
		if !img.is_executable(entry) {
			return error('firmware entry 0x${entry:x} is outside executable mappings; select --entry explicitly')
		}
		if arch == .aarch64 && entry & 3 != 0 {
			return error('AArch64 entry must be aligned to four bytes')
		}
		img.entry = entry
		// Unlike native executable formats, zero is a valid explicit firmware VA.
		img.entries << EntryPoint{ address: entry, kind: 'firmware_entry' }
		img.functions << FunctionHint{ address: entry, source: 'entry' }
		if options.entry == none && record_entry == none {
			img.warnings << 'firmware has no start record; entry defaults to the first mapped byte (override with --entry)'
		}
	} else if options.entry != none {
		return error('an explicit firmware entry requires executable permissions')
	}
	img.load_spec = json2.encode(FirmwareSpec{
		loader:      img.format.str()
		arch:        arch.str()
		abi:         abi.str()
		base:        options.base
		entry:       if img.entries.len > 0 {
			?u64(img.entry)
		} else {
			none
		}
		permissions: permissions.clone()
	})
	img.validate_loaded()!
	img.finish()!
	return img
}

fn firmware_target(options &LoadOptions) !(Arch, Abi) {
	arch := match options.arch {
		'x86_64' { Arch.x86_64 }
		'aarch64' { Arch.aarch64 }
		else {
			return error('firmware loading requires --arch x86_64 or --arch aarch64 (little-endian, 64-bit only)')
		}
	}
	abi := match options.abi {
		'' {
			if arch == .x86_64 { Abi.sysv } else { Abi.aapcs64 }
		}
		'sysv' { Abi.sysv }
		'win64' { Abi.win64 }
		'darwin' { Abi.darwin }
		'aapcs64' { Abi.aapcs64 }
		'darwin_arm64' { Abi.darwin_arm64 }
		'windows_arm64' { Abi.windows_arm64 }
		else { return error('unsupported firmware ABI ${options.abi}') }
	}
	if (arch == .x86_64 && abi !in [.sysv, .win64, .darwin])
		|| (arch == .aarch64 && abi !in [.aapcs64, .darwin_arm64, .windows_arm64]) {
		return error('firmware ABI ${abi} is incompatible with architecture ${arch}')
	}
	return arch, abi
}

fn (mut img Image) firmware_mapping(address u64, offset u64, size u64, permissions &string) {
	writable := permissions.contains('w')
	executable := permissions.contains('x')
	img.mappings << Mapping{ va: address, size: size, file_offset: offset, file_size: size, readable: true, writable: writable, executable: executable }
	img.sections << Section{
		name:        '.firmware${img.sections.len}'
		address:     address
		size:        size
		file_offset: offset
		file_size:   size
		readable:    true
		writable:    writable
		executable:  executable
		kind:        if executable {
			SectionKind.code
		} else if writable {
			SectionKind.data
		} else {
			SectionKind.readonly
		}
	}
}

// Sparse record addresses never allocate gaps. Adjacent records share a mapping
// so an instruction may straddle two records. Every overlap, even an identical
// duplicate, is rejected rather than choosing one producer's bytes silently.
fn (mut img Image) pack_firmware(chunks []FirmwareChunk, base u64, permissions &string) ! {
	mut ordered := chunks.clone()
	if ordered.len == 0 { return error('firmware contains no data bytes') }
	ordered.sort(a.address < b.address)
	mut start := u64(0)
	mut end := u64(0)
	mut offset := u64(0)
	for i, chunk in ordered {
		address := checked_add(base, chunk.address)!
		limit := checked_add(address, u64(chunk.data.len))!
		if i > 0 && address < end {
			return error('overlapping firmware data at 0x${address:x} (line ${chunk.line})')
		}
		if i == 0 || address != end {
			if i > 0 { img.firmware_mapping(start, offset, end - start, permissions) }
			if img.mappings.len >= firmware_mapping_limit {
				return error('firmware exceeds 65536 sparse mappings')
			}
			start = address
			offset = u64(img.data.len)
		}
		img.data << chunk.data
		end = limit
	}
	img.firmware_mapping(start, offset, end - start, permissions)
}

// Required for externally supplied loaders too: mapping extents and backing
// bytes must be valid before discovery obtains a slice or follows an entry.
fn (img &Image) validate_loaded() ! {
	if img.mappings.len == 0 { return error('loader returned no mapped memory') }
	if (img.arch == .x86_64 && img.abi !in [.sysv, .win64, .darwin])
		|| (img.arch == .aarch64 && img.abi !in [.aapcs64, .darwin_arm64, .windows_arm64]) {
		return error('loader returned an incompatible processor and ABI')
	}
	for mapping in img.mappings {
		if mapping.size == 0 { return error('loader returned an empty mapping') }
		_ = checked_add(mapping.va, mapping.size)!
		if mapping.file_size > mapping.size {
			return error('mapping backing exceeds memory extent')
		}
		check_range(&img.data, mapping.file_offset, mapping.file_size)!
	}
	for section in img.sections {
		_ = checked_add(section.address, section.size)!
		check_range(&img.data, section.file_offset, section.file_size)!
	}
	for entry in img.entries {
		if !img.is_executable(entry.address) { return error('loader entry is not executable') }
		if img.arch == .aarch64 && entry.address & 3 != 0 {
			return error('loader entry is not AArch64 instruction aligned')
		}
	}
}

pub fn (img &Image) source_bytes() []u8 {
	if img.source_data.len > 0 { return img.source_data.clone() }
	return img.data.clone()
}

pub fn (img &Image) source_size() int {
	return if img.source_data.len > 0 { img.source_data.len } else { img.data.len }
}

struct FirmwareSpec {
	version     int = loader_api_version
	loader      string
	arch        string
	abi         string
	base        u64
	entry       ?u64
	permissions string
}

// Project hashes bind the original source bytes; loader.json binds their
// interpretation. Reopening identical bytes at a different VA must not reuse
// analyst assertions from the old address space, even with --force.
pub fn verify_project_loader(path string, img &Image) ! {
	file := os.join_path(path, 'loader.json')
	if !os.exists(file) {
		if img.load_spec != '' {
			return error('firmware project is missing loader.json; initialize a project with the selected loader configuration')
		}
		return
	}
	if !os.is_file(file) || os.file_size(file) > 4096 {
		return error('invalid project loader.json')
	}
	saved := os.read_file(file)!.trim_space()
	if saved != img.load_spec {
		return error('project loader configuration differs; use the original loader, architecture, ABI, base, entry and permissions')
	}
}

pub fn save_project_loader(path string, img &Image) ! {
	file := os.join_path(path, 'loader.json')
	if os.exists(file) { return error('project loader.json already exists') }
	if img.load_spec == '' { return }
	if img.load_spec.len > 4096 { return error('loader configuration exceeds 4096 bytes') }
	os.write_file(file, img.load_spec + '\n')!
}
