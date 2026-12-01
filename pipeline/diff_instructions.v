// SPDX-License-Identifier: MIT
module pipeline

import discover
import image

pub struct DiffInstruction implements IClone {
pub:
	address  string
	size     int
	mnemonic string
	text     string
	hex      string
	decoded  bool
}

pub struct InstructionChange implements IClone {
pub:
	start  string
	status string
	before ?DiffInstruction @[json_null]
	after  ?DiffInstruction @[json_null]
}

pub struct InstructionDiff {
pub:
	added   int
	removed int
	changed int
	changes []InstructionChange
}

struct InstructionFact implements IClone {
	address     u64
	file_offset int
	size        int
	mnemonic    string
	text        string
	decoded     bool
}

fn collect_diff_instructions(img &image.Image, program &discover.Program, origin u64, end u64, mut sites map[u64]InstructionFact) {
	for function in program.functions {
		for ins in function.instructions {
			// Discovery decodes backed instructions from the sorted mappings.
			if ins.address < origin { continue }
			start := ins.address - origin
			if start >= end || start in sites { continue }
			span := img.file_span(ins.address) or { continue }
			if ins.length <= 0 || ins.length > span.size { continue }
			// Overlapping functions can share an instruction at the same start.
			sites[start] = InstructionFact{
				address:     ins.address
				file_offset: span.offset
				size:        ins.length
				mnemonic:    ins.mnemonic.clone()
				text:        ins.text.clone()
				decoded:     !ins.arm_unknown
			}
		}
	}
}

fn (site &InstructionFact) view(img &image.Image) ?DiffInstruction {
	if site.size == 0 { return none }
	return DiffInstruction{
		address:  diff_address(site.address)
		size:     site.size
		mnemonic: site.mnemonic.clone()
		text:     site.text.clone()
		hex:      img.data[site.file_offset..site.file_offset + site.size].hex()
		decoded:  site.decoded
	}
}

fn same_instruction(before &image.Image, after &image.Image, left &InstructionFact, right &InstructionFact) bool {
	if before.arch != after.arch || left.size != right.size || left.decoded != right.decoded {
		return false
	}
	// Rendered disassembly can contain virtual addresses. Encodings still
	// identify the same instruction when that text changes after a rebase.
	for i in 0 .. left.size {
		if before.data[left.file_offset + i] != after.data[right.file_offset + i] { return false }
	}
	return true
}

fn diff_instruction_sets(before &image.Image, after &image.Image, left &map[u64]InstructionFact, right &map[u64]InstructionFact, start u64) InstructionDiff {
	mut keys := left.keys()
	for address in right.keys() {
		if address !in *left { keys << address }
	}
	keys.sort()
	mut changes := []InstructionChange{}
	mut added := 0
	mut removed := 0
	for address in keys {
		a := (*left)[address].clone()
		b := (*right)[address].clone()
		// Keep both sides of a pair when either instruction crosses the start
		// of the window. A zero-size fact represents an absent side.
		if address < start && u64(a.size) <= start - address && u64(b.size) <= start - address {
			continue
		}
		status := if a.size == 0 {
			added++
			'added'
		} else if b.size == 0 {
			removed++
			'removed'
		} else {
			if same_instruction(before, after, &a, &b) { continue }
			'changed'
		}
		changes << InstructionChange{
			start:  diff_address(address)
			status: status
			before: a.view(before)
			after:  b.view(after)
		}
	}
	return InstructionDiff{
		added:   added
		removed: removed
		changed: changes.len - added - removed
		changes: changes
	}
}
