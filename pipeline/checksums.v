// SPDX-License-Identifier: MIT
module pipeline

import crypto.md5
import crypto.sha1
import crypto.sha256
import crypto.sha512
import hash.adler32
import hash.crc32
import math

pub struct MemoryChecksumQuery {
pub:
	start      string
	end        string
	mode       string
	complement string
}

pub struct MemoryChecksumValue {
pub:
	name       string
	hex        string
	decimal    string
	byte_order string
}

pub struct MemoryChecksumReport {
pub:
	start  string
	end    string
	bytes  u64
	spans  int
	values []MemoryChecksumValue
}

struct ChecksumState {
mut:
	count        u64
	basic        [3]u64
	arc          u16
	ccitt        u16 = 0xffff
	adler        u32 = 1
	crc          u32
	md2          ChecksumMd2
	md5_state    &md5.Digest    = md5.new()
	sha1_state   &sha1.Digest   = sha1.new()
	sha256_state &sha256.Digest = sha256.new()
	sha384_state &sha512.Digest = sha512.new384()
	sha512_state &sha512.Digest = sha512.new()
}

const checksum_crc16_arc = checksum_crc16_table(true)
const checksum_crc16_ccitt = checksum_crc16_table(false)
const checksum_masks = [u64(0xff), 0xffff, 0xffffffff]!
const checksum_crc32 = crc32.new(crc32.ieee)

fn checksum_crc16_table(reflected bool) [256]u16 {
	mut table := [256]u16{}
	for i in 0 .. 256 {
		mut state := if reflected { u16(i) } else { u16(i << 8) }
		for _ in 0 .. 8 {
			state = if reflected {
				(state >> 1) ^ if state & 1 != 0 { u16(0xa001) } else { u16(0) }
			} else {
				u16(state << 1) ^ if state & 0x8000 != 0 { u16(0x1021) } else { u16(0) }
			}
		}
		table[i] = state
	}
	return table
}

fn checksum_end_around(value u64, shift int, mask u64) u64 {
	mut sum := value
	for sum > mask { sum = (sum & mask) + (sum >> shift) }
	return sum
}

@[direct_array_access]
fn (mut state ChecksumState) update_numbers(data &[]u8, mode &string) {
	mut sum8 := state.basic[0]
	mut sum16 := state.basic[1]
	mut sum32 := state.basic[2]
	mut arc := state.arc
	mut ccitt := state.ccitt
	mut position := int(state.count & 3)
	xor_mode := *mode == 'xor'
	for byte in *data {
		word16 := u64(byte) << ((1 - (position & 1)) * 8)
		word32 := u64(byte) << ((3 - position) * 8)
		if xor_mode {
			sum8 ^= u64(byte)
			sum16 ^= word16
			sum32 ^= word32
		} else {
			sum8 += u64(byte)
			sum16 += word16
			sum32 += word32
		}
		position = (position + 1) & 3
		arc = checksum_crc16_arc[u8(arc) ^ byte] ^ (arc >> 8)
		ccitt = checksum_crc16_ccitt[u8(ccitt >> 8) ^ byte] ^ u16(ccitt << 8)
	}
	state.basic = [sum8, sum16, sum32]!
	for i in 0 .. 3 {
		width := (1 << i) * 8
		mask := checksum_masks[i]
		state.basic[i] = if *mode == 'carry' {
			checksum_end_around(state.basic[i], width, mask)
		} else {
			state.basic[i] & mask
		}
	}
	state.arc = arc
	state.ccitt = ccitt
}

fn (mut state ChecksumState) update(data &[]u8, mode &string) ! {
	state.update_numbers(data, mode)
	state.adler = adler32.update_state(state.adler, (*data)[..])
	state.crc = checksum_crc32.update(state.crc, (*data)[..])
	state.md2.update(data)
	state.md5_state.write((*data)[..])!
	state.sha1_state.write((*data)[..])!
	state.sha256_state.write((*data)[..])!
	state.sha384_state.write((*data)[..])!
	state.sha512_state.write((*data)[..])!
	state.count += u64(data.len)
}

fn checksum_number(name string, value u64, size int, complement &string) MemoryChecksumValue {
	transform := match *complement {
		'ones' { ~value }
		'twos' { ~value + 1 }
		else { value }
	}
	mask := (u64(1) << (size * 8)) - 1
	number := transform & mask
	little := []u8{len: size, init: u8(number >> (index * 8))}
	hex := number.hex()
	return MemoryChecksumValue{
		name:       name
		hex:        '0'.repeat(size * 2 - hex.len) + hex
		decimal:    number.str()
		byte_order: little.hex()
	}
}

fn checksum_digest(name string, hex string) MemoryChecksumValue {
	return MemoryChecksumValue{ name: name, hex: hex, byte_order: hex }
}

fn (mut state ChecksumState) finish(complement &string) []MemoryChecksumValue {
	return [
		checksum_number('Checksum-8', state.basic[0], 1, complement),
		checksum_number('Checksum-16', state.basic[1], 2, complement),
		checksum_number('Checksum-32', state.basic[2], 4, complement),
		checksum_number('CRC-16', u64(state.arc), 2, complement),
		checksum_number('CRC-16-CCITT', u64(state.ccitt), 2, complement),
		checksum_number('CRC-32', u64(state.crc), 4, complement),
		checksum_number('Adler-32', u64(state.adler), 4, complement),
		checksum_digest('MD2', state.md2.finish()),
		checksum_digest('MD5', state.md5_state.sum([]u8{}).hex()),
		checksum_digest('SHA-1', state.sha1_state.sum([]u8{}).hex()),
		checksum_digest('SHA-256', state.sha256_state.sum([]u8{}).hex()),
		checksum_digest('SHA-384', state.sha384_state.sum([]u8{}).hex()),
		checksum_digest('SHA-512', state.sha512_state.sum([]u8{}).hex()),
	]
}

// Process initialized mapped bytes in increasing virtual address order. A
// selection can cross mapping gaps, but gaps and zero-fill contribute no bytes.
pub fn (s &Session) memory_checksums(query &MemoryChecksumQuery) !MemoryChecksumReport {
	if query.mode !in ['', 'sum', 'carry', 'xor'] { return error('Use sum, carry, or xor.') }
	if query.complement !in ['', 'ones', 'twos'] {
		return error('Use ones or twos for the complement, or leave it empty.')
	}
	lower := memory_bound_address(&query.start, 0)!
	upper := memory_bound_address(&query.end, ~u64(0))!
	if lower >= upper { return error('The start address must be less than the end address.') }
	mut state := ChecksumState{}
	mut first := u64(0)
	mut last := u64(0)
	mut spans := 0
	file_size := u64(s.img.data.len)
	for mapping in s.img.mappings {
		start := math.max(lower, mapping.va)
		end := math.min(upper, mapping.va + mapping.file_size)
		if end <= start { continue }
		delta := start - mapping.va
		length := end - start
		if mapping.file_offset > file_size || delta > file_size - mapping.file_offset
			|| length > file_size - mapping.file_offset - delta {
			return error('Mapped file bytes are truncated.')
		}
		begin := mapping.file_offset + delta
		// Keep intermediate sums within u64 even for very large mapped images.
		for offset := u64(0); offset < length; {
			size := math.min(length - offset, u64(1024 * 1024))
			chunk := s.img.data[int(begin + offset)..int(begin + offset + size)]
			state.update(&chunk, &query.mode)!
			offset += size
		}
		if spans == 0 { first = start }
		if spans == 0 || last != start { spans++ }
		last = end
	}
	if spans == 0 { return error('No file-backed mapped bytes in this range.') }
	return MemoryChecksumReport{
		start:  '0x${first:x}'
		end:    '0x${last:x}'
		bytes:  state.count
		spans:  spans
		values: state.finish(&query.complement)
	}
}
