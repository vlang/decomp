// Masked code, data context, and ordered callee context from fd-libid/sig.rs.
module libid

import discover
import image
import x86
import arm64

pub const no_function = ~u32(0)

pub struct Signature {
pub:
	code    u64
	len     u32
	data    u64
	refs    u16
	masked  u32
	funclet bool
}

pub struct CallRange {
pub:
	start int
	len   int
}

pub struct ProgramSigs {
pub mut:
	sigs    []Signature
	calls   []CallRange
	callees []u32
}

pub fn (s &ProgramSigs) callees_of(function int) []u32 {
	span := s.call_range(function)
	return s.callees[span.start..span.start + span.len].clone()
}

fn (s &ProgramSigs) call_range(function int) CallRange {
	if function < 0 || function >= s.calls.len { return CallRange{} }
	span := s.calls[function]
	if span.start < 0 || span.len < 0 || span.start > s.callees.len || span.len > s.callees.len - span.start {
		return CallRange{}
	}
	return span
}

struct BlockRange {
	start u64
	end   u64
}

struct SignatureWork {
mut:
	code    Hasher
	data    Hasher
	refs    u16
	masked  u32
	callees []u32
}

// Empty wanted_lengths computes every function. Otherwise only listed lengths are decoded.
pub fn compute(img &image.Image, program &discover.Program, wanted_lengths &[]u32) ProgramSigs {
	mut out := ProgramSigs{}
	compute_into(img, program, wanted_lengths, mut out)
	return out
}

fn compute_into(img &image.Image, program &discover.Program, wanted_lengths &[]u32, mut out ProgramSigs) {
	mut entries := map[u64]u32{}
	for i in 0 .. program.functions.len { entries[program.functions[i].address] = u32(i) }
	mut wanted := map[u32]bool{}
	for i in 0 .. wanted_lengths.len { wanted[(*wanted_lengths)[i]] = true }
	for i in 0 .. program.functions.len {
		function := &program.functions[i]
		mut blocks := []BlockRange{cap: function.blocks.len}
		for block in function.blocks {
			if block.end_address > block.address {
				blocks << BlockRange{ start: block.address, end: block.end_address }
			}
		}
		blocks.sort(a.start < b.start)
		mut size := u64(0)
		mut prev := u64(0)
		for block in blocks {
			start := if block.start > prev { block.start } else { prev }
			if start < block.end {
				size += block.end - start
				prev = block.end
			}
		}
		if wanted.len > 0 && u32(size) !in wanted {
			out.sigs << Signature{}
			out.calls << CallRange{ start: out.callees.len }
			continue
		}
		mut work := SignatureWork{ code: new_hasher(1), data: new_hasher(2) }
		sign_blocks(img, program, &entries, &blocks, mut work)
		mut is_funclet := false
		for funclet in img.funclets {
			if funclet.address == function.address {
				is_funclet = true
				break
			}
		}
		out.sigs << Signature{ code: work.code.finish(), len: u32(work.code.len), data: work.data.finish(), refs: work.refs, masked: work.masked, funclet: is_funclet }
		out.calls << CallRange{ start: out.callees.len, len: work.callees.len }
		out.callees << work.callees.clone()
	}
}

fn sign_blocks(img &image.Image, program &discover.Program, entries &map[u64]u32, blocks &[]BlockRange, mut work SignatureWork) {
	mut previous := u64(0)
	for block in blocks {
		start := if block.start > previous { block.start } else { previous }
		if start >= block.end { continue }
		previous = block.end
		span := img.file_span(start) or { continue }
		size := if block.end - start < u64(span.size) { int(block.end - start) } else { span.size }
		mut masked := img.data[span.offset..span.offset + size].clone()
		mut addresses := arm64.AddressTracker{}
		mut pos := 0
		for pos < size {
			ip := start + u64(pos)
			remaining := &img.data[span.offset + pos..span.offset + size]
			mut length := 1
			if ins := signature_decode(img, remaining, ip) {
				length = ins.length
				mask_instruction(img, program, entries, blocks, &ins, pos, mut addresses, mut masked, mut work)
			}
			// Relocations can overlap instructions; each covered byte is masked as upstream.
			low := if ip >= 7 { ip - 7 } else { u64(0) }
			mut slot_index := pointer_lower_bound(img, low)
			for slot_index < img.pointers.len && img.pointers[slot_index].slot < ip + u64(length) {
				slot := img.pointers[slot_index].slot
				for k in 0 .. 8 {
					at := slot + u64(k)
					if at >= ip && at - ip < u64(length) && pos + int(at - ip) < masked.len {
						masked[pos + int(at - ip)] = 0
						work.masked++
					}
				}
				work.data.byte(7)
				slot_index++
			}
			pos += length
		}
		work.code.bytes(&masked)
	}
}

fn signature_decode(img &image.Image, bytes &[]u8, address u64) !x86.Instruction {
	return if img.arch == .aarch64 {
		arm64.decode(bytes, address)
	} else {
		x86.decode(bytes, address)
	}
}

// A64 immediates share bytes with opcodes and registers, so mask their bits,
// retaining the instruction identity and never removing a whole instruction.
fn mask_arm64_bits(mut bytes []u8, pos int, mask u32) u32 {
	if pos < 0 || pos > bytes.len - 4 { return 0 }
	mut count := u32(0)
	for byte in 0 .. 4 {
		part := u8(mask >> (8 * byte))
		if part != 0 {
			bytes[pos + byte] &= ~part
			count++
		}
	}
	return count
}

fn block_contains(blocks &[]BlockRange, address u64) bool {
	for block in blocks { if address >= block.start && address < block.end { return true } }
	return false
}

fn zero_field(mut bytes []u8, start int, size int) u32 {
	if start < 0 || start >= bytes.len || size <= 0 { return 0 }
	end := if size < bytes.len - start { start + size } else { bytes.len }
	for i in start .. end { bytes[i] = 0 }
	return u32(end - start)
}

fn add_ref(mut work SignatureWork, informative bool) {
	if informative && work.refs < 65535 { work.refs++ }
}

fn mask_instruction(img &image.Image, program &discover.Program, entries &map[u64]u32, blocks &[]BlockRange, ins &x86.Instruction, pos int, mut addresses arm64.AddressTracker, mut bytes []u8, mut work SignatureWork) {
	if ins.is_arm64 {
		relocation := addresses.observe(ins)
		if ins.has_target && ins.flow in [.call, .jump, .conditional_jump] && (ins.flow == .call || !block_contains(blocks, ins.target)) {
			mask := if ins.mnemonic in ['b', 'bl'] {
				u32(0x03ffffff)
			} else if ins.mnemonic in ['tbz', 'tbnz'] {
				u32(0x0007ffe0)
			} else {
				u32(0x00ffffe0)
			}
			work.masked += mask_arm64_bits(mut bytes, pos, mask)
			informative := code_reference(img, program, entries, ins.target, 6, mut work)
			add_ref(mut work, informative)
		}
		work.masked += mask_arm64_bits(mut bytes, pos, relocation.mask)
		// ADRP names only a page; the completed ADD/load/store names its
		// object. Hashing unrelated bytes at the page start is not evidence.
		if relocation.has_target && !relocation.page {
			informative := data_reference(img, program, entries, relocation.target, relocation.size, mut work)
			add_ref(mut work, informative)
		}
		return
	}

	if ins.has_target && ins.flow in [.call, .jump, .conditional_jump] && (ins.flow == .call || !block_contains(blocks, ins.target)) {
		work.masked += zero_field(mut bytes, pos + ins.immediate_offset, ins.immediate_size)
		informative := code_reference(img, program, entries, ins.target, 6, mut work)
		add_ref(mut work, informative)
	}
	for operand in ins.operands {
		if operand.kind != .memory { continue }
		if operand.mem.base in [.rip, .eip] && operand.mem.has_constant_offset {
			work.masked += zero_field(mut bytes, pos + ins.displacement_offset, ins.displacement_size)
			size := if operand.mem.address_only || ins.mnemonic == 'lea' {
				0
			} else {
				operand.width / 8
			}
			informative := data_reference(img, program, entries, operand.mem.absolute, size, mut work)
			add_ref(mut work, informative)
			break
		} else if ins.displacement_size == 4 && operand.mem.index != .none && operand.mem.base != .none {
			rva := u64(operand.mem.displacement) & 0xffffffff
			va := img.image_base + rva
			if rva != 0 && section_contains(img, va) {
				work.masked += zero_field(mut bytes, pos + ins.displacement_offset, 4)
				work.data.byte(8)
			}
			break
		}
	}
}

fn section_contains(img &image.Image, address u64) bool {
	for section in img.sections {
		if address >= section.address && address - section.address < section.size { return true }
	}
	return false
}

fn code_reference(img &image.Image, program &discover.Program, entries &map[u64]u32, target u64, tag u8, mut work SignatureWork) bool {
	if target in *entries {
		index := (*entries)[target]
		function := &program.functions[int(index)]
		if function.import_thunk {
			for import_ in img.imports {
				if import_.stub == target || import_.name == function.name {
					work.data.byte(1)
					work.data.text(&import_.name)
					return true
				}
			}
		}
		work.data.byte(tag)
		work.callees << index
	} else {
		work.data.byte(5)
		work.callees << no_function
	}
	return false
}

fn pointer_lower_bound(img &image.Image, address u64) int {
	mut lo := 0
	mut hi := img.pointers.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if img.pointers[mid].slot < address { lo = mid + 1 } else { hi = mid }
	}
	return lo
}

fn is_pointer_slot(img &image.Image, address u64) bool {
	i := pointer_lower_bound(img, address)
	return i < img.pointers.len && img.pointers[i].slot == address
}

fn data_reference(img &image.Image, program &discover.Program, entries &map[u64]u32, target u64, size int, mut work SignatureWork) bool {
	for import_ in img.imports {
		if import_.slot == target {
			work.data.byte(1)
			work.data.text(&import_.name)
			return true
		}
	}
	mapping := img.mapping_at(target) or {
		work.data.byte(if target == img.image_base { u8(8) } else { u8(9) })
		return false
	}
	if mapping.executable { return code_reference(img, program, entries, target, 5, mut work) }
	if target == img.image_base {
		work.data.byte(8)
		return false
	}
	if mapping.writable && !mapping.relro {
		work.data.byte(4)
		return false
	}
	if size == 0 && is_pointer_slot(img, target) {
		mut slots := u32(1)
		for slots < 1024 && is_pointer_slot(img, target + 8 * u64(slots)) { slots++ }
		work.data.byte(10)
		work.data.u32(slots)
		return true
	}
	span := img.file_span(target) or {
		work.data.byte(3)
		if size != 0 { work.data.u32(0) }
		return false
	}
	max_len := if span.size < 256 { span.size } else { 256 }
	bytes := &img.data[span.offset..span.offset + max_len]
	if size == 0 {
		if n := string_length(bytes) {
			work.data.byte(2)
			work.data.u32(u32(n))
			work.data.bytes(&(*bytes)[..n])
			return true
		}
		work.data.byte(3)
		return false
	}
	n := if size < bytes.len { size } else { bytes.len }
	work.data.byte(3)
	work.data.u32(u32(n))
	mut informative := false
	for k in 0 .. n {
		at := target + u64(k)
		low := if at >= 7 { at - 7 } else { u64(0) }
		i := pointer_lower_bound(img, low)
		relocated := i < img.pointers.len && img.pointers[i].slot <= at && at - img.pointers[i].slot < 8
		work.data.byte(if relocated { u8(0) } else { (*bytes)[k] })
		informative = informative || !relocated
	}
	return informative
}

fn printable(byte u8) bool { return (byte >= 0x20 && byte < 0x7f) || byte in [u8(9), 10, 13] }

pub fn string_length(bytes &[]u8) ?int {
	if bytes.len >= 4 && (*bytes)[1] == 0 && printable((*bytes)[0]) {
		mut k := 0
		for k + 1 < bytes.len {
			if (*bytes)[k] == 0 && (*bytes)[k + 1] == 0 {
				if k >= 4 { return k + 2 }
				return none
			}
			if (*bytes)[k + 1] != 0 || !printable((*bytes)[k]) { return none }
			k += 2
		}
		return none
	}
	for k in 0 .. bytes.len {
		byte := (*bytes)[k]
		if byte == 0 {
			if k >= 2 { return k + 1 }
			return none
		}
		if !printable(byte) && byte < 0x80 { return none }
	}
	return none
}
