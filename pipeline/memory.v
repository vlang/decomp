// SPDX-License-Identifier: MIT
module pipeline

import strconv
import strings
import image
import math

pub const memory_read_limit = 65536

pub struct MemoryMapping {
pub:
	start       string
	end         string
	permissions string
	file_offset u64
	file_size   u64
	zero_fill   u64
	relro       bool
}

pub struct MemoryBytes {
pub:
	address string
	length  int
	hex     string
	value   string              @[omitempty]
	context ?MemoryMatchContext @[omitempty]
}

fn memory_permissions(readable bool, writable bool, executable bool) string {
	read := if readable { 'r' } else { '-' }
	write := if writable { 'w' } else { '-' }
	execute := if executable { 'x' } else { '-' }
	return read + write + execute
}

pub fn (s &Session) memory_map() []MemoryMapping {
	mut rows := []MemoryMapping{cap: s.img.mappings.len}
	for mapping in s.img.mappings {
		rows << MemoryMapping{
			start:       '0x${mapping.va:x}'
			end:         '0x${mapping.va + mapping.size:x}'
			permissions: memory_permissions(mapping.readable, mapping.writable, mapping.executable)
			file_offset: mapping.file_offset
			file_size:   mapping.file_size
			zero_fill:   mapping.size - mapping.file_size
			relro:       mapping.relro
		}
	}
	return rows
}

// Non-loaded file data is the complement of the file extents used by the
// loader. Physical extents can overlap even when virtual mappings do not.
fn (s &Session) unmapped_file_mappings() []image.Mapping {
	mut mapped := s.img.mappings.filter(it.file_size > 0)
	mapped.sort(a.file_offset < b.file_offset)
	size := u64(s.img.data.len)
	mut regions := []image.Mapping{}
	mut cursor := u64(0)
	for range in mapped {
		start := math.min(range.file_offset, size)
		if cursor < start { regions << unmapped_file_mapping(cursor, start) }
		cursor = math.max(cursor, start + math.min(range.file_size, size - start))
	}
	if cursor < size { regions << unmapped_file_mapping(cursor, size) }
	return regions
}

fn unmapped_file_mapping(start u64, end u64) image.Mapping {
	return image.Mapping{ va: start, size: end - start, file_offset: start, file_size: end - start, readable: true }
}

pub fn (s &Session) unmapped_file_ranges() []MemoryMapping {
	regions := s.unmapped_file_mappings()
	return regions.map(MemoryMapping{
		start:       '0x${it.va:x}'
		end:         '0x${it.va + it.size:x}'
		permissions: 'r--'
		file_offset: it.va
		file_size:   it.size
	})
}

pub fn (s &Session) unmapped_file_bytes(offset u64, length int) !MemoryBytes {
	if length < 1 || length > memory_read_limit {
		return error('memory read length must be between 1 and ${memory_read_limit} bytes')
	}
	for region in s.unmapped_file_mappings() {
		if offset >= region.va && offset < region.va + region.size
			&& u64(length) <= region.va + region.size - offset {
			return MemoryBytes{
				address: 'file:0x${offset:x}'
				length:  length
				hex:     s.img.data[int(offset)..int(offset) + length].hex()
			}
		}
	}
	return error('The specified bytes are outside one unmapped file range.')
}

pub fn (s &Session) unmapped_file_bytes_at(address &string, length int) !MemoryBytes {
	position := memory_search_position(address, true)!
	return s.unmapped_file_bytes(position.address, length)
}

fn memory_bound_address(text &string, fallback u64) !u64 {
	address := text.trim_space()
	if address == '' { return fallback }
	base := if address.starts_with('0x') || address.starts_with('0X') { 0 } else { 10 }
	return strconv.parse_uint(address, base, 64) or { return error('Invalid address ${address}.') }
}

fn (s &Session) read_memory(address u64, length int) ![]u8 {
	if length < 1 || length > memory_read_limit {
		return error('memory read length must be between 1 and ${memory_read_limit} bytes')
	}
	return s.img.bytes_at(address, u64(length))
}

pub fn (s &Session) memory_bytes(address u64, length int) !MemoryBytes {
	bytes := s.read_memory(address, length)!
	return MemoryBytes{ address: '0x${address:x}', length: bytes.len, hex: bytes.hex() }
}

pub fn (s &Session) memory_dump(address u64, length int) !string {
	bytes := s.read_memory(address, length)!
	mut out := strings.new_builder(bytes.len * 5)
	for start := 0; start < bytes.len; start += 16 {
		end := if start + 16 < bytes.len { start + 16 } else { bytes.len }
		out.write_string('0x${address + u64(start):016x}  ')
		for i in start .. end { out.write_string('${bytes[i]:02x} ') }
		for _ in end .. start + 16 { out.write_string('   ') }
		out.write_string(' |')
		for i in start .. end {
			byte := bytes[i]
			out.write_u8(if byte >= 0x20 && byte <= 0x7e { byte } else { `.` })
		}
		out.writeln('|')
	}
	return out.str()
}
