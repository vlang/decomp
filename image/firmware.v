// SPDX-License-Identifier: MIT
// Checked flat/sparse firmware inputs. Addresses remain sparse: an isolated
// high address never allocates the gap between it and the preceding record.
module image

import os

pub struct LoadOptions implements IClone {
pub:
	format       string = 'auto'
	architecture string
	abi          string
	base         u64
	has_base     bool
	entry        u64
	has_entry    bool
	byte_order   string = 'little'
}

pub fn open_with_options(path string, options &LoadOptions) !Image {
	return parse_with_options(os.read_bytes(path)!, options)
}

pub fn parse_with_options(data []u8, options &LoadOptions) !Image {
	mut format := options.format.clone()
	if format in ['', 'auto'] {
		if data.len > 0 && data[0] == `:` {
			format = 'ihex'
		} else if data.len > 1 && data[0] == `S` && data[1] in [`0`, `1`, `2`, `3`] {
			format = 'srec'
		} else {
			if options.architecture != '' || options.abi != '' || options.has_base || options.has_entry || options.byte_order != 'little' {
				return error('firmware target options require --format raw, ihex, or srec')
			}
			return parse(data)
		}
	}
	if format !in ['raw', 'ihex', 'srec'] {
		return error('unsupported input format `${format}`; use auto, raw, ihex, or srec')
	}
	arch, abi := firmware_target(options)!
	if format == 'raw' {
		if !options.has_base { return error('raw input requires an explicit base address') }
		if data.len == 0 { return error('raw input is empty') }
		mut img := Image{
			data:          data
			format:        .raw
			arch:          arch
			abi:           abi
			image_base:    options.base
			entry:         if options.has_entry {
				options.entry
			} else {
				options.base
			}
			entry_present: true
		}
		size := u64(img.data.len)
		img.mappings << Mapping{ va: options.base, size: size, file_size: size, readable: true, executable: true }
		img.sections << Section{ name: '.firmware', address: options.base, size: size, file_size: size, readable: true, executable: true, kind: .code }
		finish_firmware(mut img)!
		return img
	}
	if options.has_base {
		return error('HEX and S-record addresses are absolute; --base is only valid for raw input')
	}
	if data.len > 256 * 1024 * 1024 {
		return error('text firmware exceeds the 256 MiB input limit')
	}
	parsed := if format == 'ihex' { parse_ihex(&data)! } else { parse_srec(&data)! }
	entry := if options.has_entry {
		options.entry
	} else {
		parsed.entry or { return error('firmware has no start record; supply an explicit entry address') }
	}
	mut img := firmware_image(data, parsed.fragments, arch, abi, if format == 'ihex' {
		Format.ihex
	} else {
		Format.srec
	}, entry)!
	finish_firmware(mut img)!
	return img
}

fn firmware_target(options &LoadOptions) !(Arch, Abi) {
	if options.byte_order != 'little' {
		return error('the implemented x86-64 and ARM64 processors require little-endian input')
	}
	arch := match options.architecture {
		'x86_64', 'amd64' { Arch.x86_64 }
		'aarch64', 'arm64' { Arch.aarch64 }
		'' { return error('firmware input requires an explicit architecture: x86_64 or aarch64') }
		else {
			return error('unsupported firmware processor `${options.architecture}`; implemented processors are x86_64 and aarch64')
		}
	}
	abi := if options.abi == '' {
		if arch == .aarch64 { Abi.aapcs64 } else { Abi.sysv }
	} else {
		match options.abi {
			'sysv' { Abi.sysv }
			'win64' { Abi.win64 }
			'darwin' { Abi.darwin }
			'aapcs64' { Abi.aapcs64 }
			'darwin_arm64' { Abi.darwin_arm64 }
			'windows_arm64' { Abi.windows_arm64 }
			else { return error('unsupported firmware ABI `${options.abi}`') }
		}
	}
	if (abi in [.aapcs64, .darwin_arm64, .windows_arm64]) != (arch == .aarch64) {
		return error('firmware ABI does not match the selected processor')
	}
	return arch, abi
}

fn finish_firmware(mut img Image) ! {
	img.finish()!
	if !img.is_executable(img.entry) { return error('firmware entry is outside the loaded bytes') }
	if img.arch == .aarch64 && img.entry & 3 != 0 {
		return error('ARM64 firmware entry must be four-byte aligned')
	}
	img.entries << EntryPoint{ address: img.entry, kind: '${img.format}-entry' }
	img.functions << FunctionHint{ address: img.entry, source: '${img.format}-entry' }
	img.warnings << 'Firmware bytes are mapped read/execute; use analysis code/data overrides to refine discovery.'
	img.toolchain = Toolchain{ compiler: .unknown, evidence: 'firmware has no compiler identity' }
}

struct FirmwareFragment {
	address u64
	bytes   []u8
}

struct FirmwareRecords {
	fragments []FirmwareFragment
	entry     ?u64
}

fn firmware_image(source []u8, fragments []FirmwareFragment, arch Arch, abi Abi, format Format, entry u64) !Image {
	if fragments.len == 0 { return error('firmware contains no data records') }
	mut ordered := fragments.clone()
	ordered.sort(a.address < b.address)
	mut img := Image{ source_data: source, has_source_data: true, format: format, arch: arch, abi: abi, image_base: ordered[0].address, entry: entry, entry_present: true }
	mut previous_end := u64(0)
	mut run_start := u64(0)
	mut run_offset := 0
	for index, fragment in ordered {
		if fragment.bytes.len == 0 { continue }
		if u64(fragment.bytes.len) > ~u64(0) - fragment.address {
			return error('firmware address range overflows')
		}
		if index > 0 && fragment.address < previous_end {
			return error('overlapping firmware data records at 0x${fragment.address:x}')
		}
		if index == 0 || fragment.address != previous_end {
			if index > 0 {
				append_firmware_mapping(mut img, run_start, run_offset, img.data.len - run_offset)
			}
			run_start = fragment.address
			run_offset = img.data.len
		}
		img.data << fragment.bytes
		previous_end = fragment.address + u64(fragment.bytes.len)
	}
	append_firmware_mapping(mut img, run_start, run_offset, img.data.len - run_offset)
	return img
}

fn append_firmware_mapping(mut img Image, address u64, offset int, size int) {
	img.mappings << Mapping{ va: address, size: u64(size), file_offset: u64(offset), file_size: u64(size), readable: true, executable: true }
	img.sections << Section{ name: '.firmware.${img.sections.len}', address: address, size: u64(size), file_offset: u64(offset), file_size: u64(size), readable: true, executable: true, kind: .code }
}

fn firmware_hex(text &string, start int, line int) ![]u8 {
	if start > text.len || (text.len - start) % 2 != 0 {
		return error('firmware line ${line}: odd hexadecimal length')
	}
	mut bytes := []u8{cap: (text.len - start) / 2}
	for at := start; at < text.len; at += 2 {
		hi := firmware_nibble((*text)[at]) or { return error('firmware line ${line}: invalid hexadecimal digit') }
		lo := firmware_nibble((*text)[at + 1]) or { return error('firmware line ${line}: invalid hexadecimal digit') }
		bytes << hi * 16 + lo
	}
	return bytes
}

fn firmware_nibble(byte u8) ?u8 {
	return match byte {
		`0`...`9` { byte - `0` }
		`a`...`f` { byte - `a` + 10 }
		`A`...`F` { byte - `A` + 10 }
		else { return none }
	}
}

// Intel HEX record fields and checksums follow the Keil format reference:
// https://www.keil.com/support/docs/1584/_hlp_hexfile.htm
fn parse_ihex(data &[]u8) !FirmwareRecords {
	mut fragments := []FirmwareFragment{}
	mut entry := ?u64(none)
	mut base := u64(0)
	mut ended := false
	for index, raw in data.bytestr().split_into_lines() {
		line := raw.trim_space()
		if line == '' { continue }
		if ended { return error('Intel HEX line ${index + 1}: record after EOF') }
		if line.len < 11 || line.len > 521 || line[0] != `:` {
			return error('Intel HEX line ${index + 1}: invalid record')
		}
		bytes := firmware_hex(&line, 1, index + 1)!
		count := int(bytes[0])
		if bytes.len != count + 5 {
			return error('Intel HEX line ${index + 1}: byte count mismatch')
		}
		mut sum := u32(0)
		for byte in bytes { sum += byte }
		if sum & 255 != 0 { return error('Intel HEX line ${index + 1}: checksum mismatch') }
		offset := u64(bytes[1]) << 8 | u64(bytes[2])
		kind := bytes[3]
		if kind != 0 && offset != 0 {
			return error('Intel HEX line ${index + 1}: control record has a nonzero address')
		}
		match kind {
			0 {
				if count == 0 { continue }
				address := base + offset
				if offset + u64(count) > 0x10000 || address + u64(count) > u64(0x100000000) {
					return error('Intel HEX line ${index + 1}: data record crosses its address window')
				}
				fragments << FirmwareFragment{ address: address, bytes: bytes[4..4 + count].clone() }
			}
			1 {
				if count != 0 { return error('Intel HEX EOF must have no data') }
				ended = true
			}
			2, 4 {
				if count != 2 { return error('Intel HEX extended address must contain two bytes') }
				value := u64(bytes[4]) << 8 | u64(bytes[5])
				base = value << if kind == 2 { 4 } else { 16 }
			}
			3, 5 {
				if count != 4 { return error('Intel HEX start address must contain four bytes') }
				if entry != none { return error('Intel HEX has multiple start records') }
				value := if kind == 3 {
					((u64(bytes[4]) << 8 | u64(bytes[5])) << 4) + (u64(bytes[6]) << 8 | u64(bytes[7]))
				} else {
					u64(bytes[4]) << 24 | u64(bytes[5]) << 16 | u64(bytes[6]) << 8 | u64(bytes[7])
				}
				entry = value
			}
			else { return error('unsupported Intel HEX record type ${kind}') }
		}
		if fragments.len > 1000000 { return error('firmware exceeds one million data records') }
	}
	if !ended { return error('Intel HEX is missing its EOF record') }
	return FirmwareRecords{ fragments: fragments, entry: entry }
}

// Motorola record field/count rules:
// https://srecord.sourceforge.net/man/man5/srec_motorola.5.html
fn parse_srec(data &[]u8) !FirmwareRecords {
	mut fragments := []FirmwareFragment{}
	mut entry := ?u64(none)
	mut declared_count := ?u64(none)
	mut data_count := u64(0)
	mut data_kind := u8(0)
	mut ended := false
	for index, raw in data.bytestr().split_into_lines() {
		line := raw.trim_space()
		if line == '' { continue }
		if ended { return error('S-record line ${index + 1}: record after termination') }
		if line.len < 10 || line.len > 514 || line[0] != `S` || line[1] < `0` || line[1] > `9` {
			return error('S-record line ${index + 1}: invalid record')
		}
		kind := line[1] - `0`
		width := match kind {
			0, 1, 5, 9 { 2 }
			2, 6, 8 { 3 }
			3, 7 { 4 }
			else { return error('unsupported S-record type S${kind}') }
		}
		bytes := firmware_hex(&line, 2, index + 1)!
		count := int(bytes[0])
		if bytes.len != count + 1 || count < width + 1 {
			return error('S-record line ${index + 1}: byte count mismatch')
		}
		mut sum := u32(0)
		for byte in bytes { sum += byte }
		if sum & 255 != 255 { return error('S-record line ${index + 1}: checksum mismatch') }
		mut address := u64(0)
		for byte in bytes[1..1 + width] { address = address << 8 | u64(byte) }
		length := count - width - 1
		match kind {
			0 {
				if address != 0 { return error('S0 header address must be zero') }
				if data_count > 0 || declared_count != none {
					return error('S0 header follows data records')
				}
			}
			1, 2, 3 {
				if declared_count != none { return error('S-record data follows its count record') }
				if data_kind != 0 && data_kind != kind {
					return error('mixed S1/S2/S3 data widths are not supported')
				}
				data_kind = kind
				data_count++
				if address + u64(length) > (u64(1) << (width * 8)) {
					return error('S-record data crosses its address width')
				}
				if length > 0 {
					fragments << FirmwareFragment{ address: address, bytes: bytes[1 + width..count].clone() }
				}
			}
			5, 6 {
				if length != 0 || declared_count != none {
					return error('invalid or repeated S-record count')
				}
				if address != data_count {
					return error('S-record declared count does not match its data records')
				}
				declared_count = address
			}
			7, 8, 9 {
				if length != 0 { return error('S-record termination must have no data') }
				if data_kind != 0 && int(kind) + int(data_kind) != 10 {
					return error('S-record termination width does not match its data records')
				}
				entry = address
				ended = true
			}
			else {}
		}
		if data_count > 1000000 { return error('firmware exceeds one million data records') }
	}
	// A missing termination may be resolved by an explicit --entry; all supplied
	// records still pass strict framing, checksum, and count validation.
	return FirmwareRecords{ fragments: fragments, entry: entry }
}
