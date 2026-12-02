// SPDX-License-Identifier: MIT
module image

struct FirmwareChunk implements IClone {
	address u64
	data    []u8
	line    int
}

struct FirmwareRecords {
mut:
	chunks []FirmwareChunk
	entry  ?u64
}

fn firmware_nibble(value u8) !u8 {
	return match value {
		`0`...`9` { value - `0` }
		`a`...`f` { value - `a` + 10 }
		`A`...`F` { value - `A` + 10 }
		else { return error('non-hexadecimal character in firmware record') }
	}
}

fn firmware_hex(text &string) ![]u8 {
	if text.len % 2 != 0 { return error('odd number of hexadecimal digits') }
	mut bytes := []u8{len: text.len / 2}
	for i in 0 .. bytes.len {
		bytes[i] = (firmware_nibble((*text)[i * 2])! << 4) | firmware_nibble((*text)[i * 2 + 1])!
	}
	return bytes
}

fn firmware_big_endian(bytes &[]u8) u64 {
	mut value := u64(0)
	for byte in *bytes { value = (value << 8) | u64(byte) }
	return value
}

fn (mut records FirmwareRecords) start(address u64) ! {
	if prior := records.entry {
		if prior != address { return error('conflicting firmware start addresses') }
		return error('duplicate firmware start record')
	}
	records.entry = address
}

fn parse_ihex(data &[]u8) !FirmwareRecords {
	mut records := FirmwareRecords{}
	mut base := u64(0)
	mut ended := false
	mut count := 0
	text := data.bytestr()
	for line_index, raw in text.split_into_lines() {
		line := raw.trim_space()
		if line == '' { continue }
		count++
		if count > firmware_record_limit { return error('Intel HEX exceeds 1000000 records') }
		if ended { return error('Intel HEX line ${line_index + 1}: record after EOF') }
		if line.len < 11 || line.len > 521 || line[0] != `:` {
			return error('Intel HEX line ${line_index + 1}: invalid record framing')
		}
		hex := line[1..]
		bytes := firmware_hex(&hex) or { return error('Intel HEX line ${line_index + 1}: ${err.msg()}') }
		length := int(bytes[0])
		if bytes.len != length + 5 {
			return error('Intel HEX line ${line_index + 1}: byte count does not match record length')
		}
		mut sum := u32(0)
		for byte in bytes { sum += u32(byte) }
		if sum & 255 != 0 { return error('Intel HEX line ${line_index + 1}: checksum mismatch') }
		offset := u64(bytes[1]) << 8 | u64(bytes[2])
		kind := bytes[3]
		payload := bytes[4..bytes.len - 1]
		if kind != 0 && offset != 0 {
			return error('Intel HEX line ${line_index + 1}: non-data record address must be zero')
		}
		match kind {
			0 {
				if length == 0 {
					return error('Intel HEX line ${line_index + 1}: empty data record')
				}
				// Wrapping a 16-bit record offset is producer-dependent. Require a
				// new extended-address record instead of guessing how it wraps.
				if offset + u64(length) > 0x10000 {
					return error('Intel HEX line ${line_index + 1}: data record crosses a 64 KiB boundary')
				}
				address := base + offset
				if address + u64(length) > 0x100000000 {
					return error('Intel HEX line ${line_index + 1}: address exceeds 32 bits')
				}
				records.chunks << FirmwareChunk{ address: address, data: payload.clone(), line: line_index + 1 }
			}
			1 {
				if length != 0 { return error('Intel HEX EOF record must be empty') }
				ended = true
			}
			2, 4 {
				if length != 2 { return error('Intel HEX extended address requires two bytes') }
				value := firmware_big_endian(&payload)
				base = value << if kind == 2 { 4 } else { 16 }
			}
			3 {
				if length != 4 { return error('Intel HEX start segment requires four bytes') }
				segment := u64(payload[0]) << 8 | u64(payload[1])
				ip := u64(payload[2]) << 8 | u64(payload[3])
				records.start((segment << 4) + ip)!
			}
			5 {
				if length != 4 { return error('Intel HEX start linear requires four bytes') }
				records.start(firmware_big_endian(&payload))!
			}
			else {
				return error('Intel HEX line ${line_index + 1}: unsupported record type ${kind}')
			}
		}
	}
	if !ended { return error('Intel HEX is missing its EOF record') }
	return records
}

fn parse_srec(data &[]u8) !FirmwareRecords {
	mut records := FirmwareRecords{}
	mut ended := false
	mut header := false
	mut counted := false
	mut count := 0
	mut data_count := u64(0)
	mut widest := u8(0)
	text := data.bytestr()
	for line_index, raw in text.split_into_lines() {
		line := raw.trim_space()
		if line == '' { continue }
		count++
		if count > firmware_record_limit { return error('S-record input exceeds 1000000 records') }
		if ended { return error('S-record line ${line_index + 1}: record after termination') }
		if line.len < 10 || line.len > 514 || line[0] != `S` || line[1] < `0` || line[1] > `9` {
			return error('S-record line ${line_index + 1}: invalid record framing')
		}
		kind := line[1] - `0`
		width := match kind {
			0, 1, 5, 9 { 2 }
			2, 6, 8 { 3 }
			3, 7 { 4 }
			else {
				return error('S-record line ${line_index + 1}: unsupported record type S${kind}')
			}
		}
		hex := line[2..]
		bytes := firmware_hex(&hex) or { return error('S-record line ${line_index + 1}: ${err.msg()}') }
		length := int(bytes[0])
		if length < width + 1 || bytes.len != length + 1 {
			return error('S-record line ${line_index + 1}: byte count does not match record length')
		}
		mut sum := u32(0)
		for byte in bytes { sum += u32(byte) }
		if sum & 255 != 255 { return error('S-record line ${line_index + 1}: checksum mismatch') }
		address_bytes := bytes[1..1 + width]
		address := firmware_big_endian(&address_bytes)
		payload := bytes[1 + width..bytes.len - 1]
		match kind {
			0 {
				if header || data_count > 0 || counted || address != 0 {
					return error('S0 header must occur at most once before data, at address zero')
				}
				header = true
			}
			1, 2, 3 {
				if counted { return error('S-record data follows a record-count assertion') }
				if payload.len == 0 { return error('S-record data must not be empty') }
				if address + u64(payload.len) > u64(1) << (width * 8) {
					return error('S-record line ${line_index + 1}: data wraps its address width')
				}
				if kind > widest { widest = kind }
				data_count++
				records.chunks << FirmwareChunk{ address: address, data: payload.clone(), line: line_index + 1 }
			}
			5, 6 {
				if counted || payload.len > 0 || address != data_count {
					return error('S-record count does not match preceding data records, or repeats a count')
				}
				counted = true
			}
			7, 8, 9 {
				if payload.len > 0 || widest == 0 || kind != 10 - widest {
					return error('S-record termination must be empty and match the widest data address')
				}
				records.start(address)!
				ended = true
			}
			else {}
		}
	}
	if !ended { return error('S-record input is missing its termination record') }
	return records
}
