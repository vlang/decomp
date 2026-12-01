// SPDX-License-Identifier: MIT
// fd-discover/code.rs. Sparse word maps keep 64-bit addresses without allocating
// the holes between image mappings. No image bytes or mutable references escape.
module discover

import image
import math.bits

struct CodeBits implements IClone {
mut:
	words map[u64]u64
}

fn (b &CodeBits) get(address u64) bool {
	return b.words[address >> 6] & (u64(1) << (address & 63)) != 0
}

fn (mut b CodeBits) set(address u64) { b.words[address >> 6] |= u64(1) << (address & 63) }

fn (mut b CodeBits) clear(address u64) { b.words[address >> 6] &= ~(u64(1) << (address & 63)) }

fn low_mask(n int) u64 { return if n >= 64 { ~u64(0) } else { (u64(1) << n) - 1 } }

fn (mut b CodeBits) set_range(from u64, to u64) {
	if from >= to { return }
	first := from >> 6
	last := (to - 1) >> 6
	for word := first; word <= last; word++ {
		lo := if word == first { int(from & 63) } else { 0 }
		hi := if word == last { int((to - 1) & 63) + 1 } else { 64 }
		b.words[word] |= low_mask(hi) & ~low_mask(lo)
	}
}

fn (b &CodeBits) next(from u64, to u64, set bool) ?u64 {
	if from >= to { return none }
	first := from >> 6
	last := (to - 1) >> 6
	for word := first; word <= last; word++ {
		lo := if word == first { int(from & 63) } else { 0 }
		hi := if word == last { int((to - 1) & 63) + 1 } else { 64 }
		value := if set { b.words[word] } else { ~b.words[word] }
		hit := value & low_mask(hi) & ~low_mask(lo)
		if hit != 0 { return (word << 6) + u64(bits.trailing_zeros_64(hit)) }
	}
	return none
}

fn (b &CodeBits) any(from u64, to u64) bool {
	if _ := b.next(from, to, true) { return true }
	return false
}

fn (b &CodeBits) count() u64 {
	mut n := u64(0)
	for _, word in b.words { n += u64(bits.ones_count_64(word)) }
	return n
}

fn executable_ranges(img &image.Image) []CodeRange {
	mut ranges := []CodeRange{}
	if img.format == .macho && img.sections.len > 0 {
		for i in 0 .. img.sections.len {
			section := &img.sections[i]
			if !section.executable || !img.is_executable(section.address) { continue }
			span := img.file_span(section.address) or { continue }
			size := if section.file_size < u64(span.size) {
				section.file_size
			} else {
				u64(span.size)
			}
			ranges << CodeRange{ start: section.address, end: section.address + size }
		}
	} else {
		for m in img.mappings {
			if m.executable && m.file_size > 0 && m.file_size <= ~u64(0) - m.va {
				ranges << CodeRange{ start: m.va, end: m.va + m.file_size }
			}
		}
	}
	normalize_ranges(mut ranges)
	return ranges
}

fn checked_address(address u64, delta i64) ?u64 {
	if delta >= 0 {
		if u64(delta) > ~u64(0) - address { return none }
		return address + u64(delta)
	}
	n := u64(-(delta + 1)) + 1
	if n > address { return none }
	return address - n
}

fn exact_pointer(img &image.Image, address u64, writable bool) ?u64 {
	m := img.mapping_at(address)?
	if m.writable && !m.relro && !writable { return none }
	span := img.file_span(address)?
	if span.size < 8 { return none }
	if img.pointers.len == 0 || writable { return img.read_pointer(address) }
	for p in img.pointers {
		if p.slot == address && !p.ifunc { return p.target }
	}
	return none
}
