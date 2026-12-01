// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-pipeline/project.rs: bind presentation assertions to decoded subjects.
module pipeline

import discover
import image
import project
import x86
import arm64

pub struct FunctionAnnotations {
pub:
	name        string
	sig         string
	comment     string
	has_project bool
	can_rename  bool
}

pub fn (s &Session) function_annotations(address u64) !FunctionAnnotations {
	index := s.program.function_at(address) or {
		return error('0x${address:x} is not a discovered function entry')
	}
	facts := s.annotations['func:0x${address:x}']
	return FunctionAnnotations{
		name:        facts.name.clone()
		sig:         facts.sig.clone()
		comment:     facts.comment.clone()
		has_project: s.has_project
		can_rename:  !s.program.functions[index].import_thunk
	}
}

pub struct LineAnnotations {
pub:
	comment     string
	has_project bool
}

pub fn (s &Session) line_annotations(address u64) !LineAnnotations {
	subject := project.Subject{ kind: .line, address: address }
	_ := annotation_owner(&s.img, &s.program, &subject, false)!
	return LineAnnotations{
		comment:     s.annotations[subject.key()].comment.clone()
		has_project: s.has_project
	}
}

pub struct GlobalAnnotations {
pub:
	name         string
	typ          string @[json: 'type']
	comment      string
	display_name string
	has_project  bool
	can_rename   bool
}

pub fn (s &Session) global_annotations(address u64) !GlobalAnnotations {
	subject := project.Subject{ kind: .global, address: address }
	_ := annotation_owner(&s.img, &s.program, &subject, false)!
	facts := s.annotations[subject.key()]
	return GlobalAnnotations{
		name:         facts.name.clone()
		typ:          facts.typ.clone()
		comment:      facts.comment.clone()
		display_name: s.global_name(address)
		has_project:  s.has_project
		can_rename:   true
	}
}

fn annotation_owner(img &image.Image, program &discover.Program, subject &project.Subject, has_name bool) !int {
	if subject.kind in [.func, .param, .frame] {
		index := program.function_at(subject.address) or {
			if containing := program.find_address(subject.address) {
				return error('0x${subject.address:x} is inside the function at 0x${program.functions[containing].address:x}, not its entry')
			}
			return error('0x${subject.address:x} is not a discovered function entry')
		}
		if subject.kind == .func && has_name && program.functions[index].import_thunk {
			return error('0x${subject.address:x} is an import thunk and is named by its import')
		}
		return index
	}
	if subject.kind == .line {
		for index, function in program.functions {
			for instruction in function.instructions {
				if instruction.address == subject.address { return index }
			}
		}
		return error('0x${subject.address:x} is not the start of a discovered instruction')
	}
	if subject.kind == .global {
		_ := img.mapping_at(subject.address) or { return error('0x${subject.address:x} is not mapped by the image') }
		if program.is_code_address(img, subject.address) {
			if _ := program.function_at(subject.address) {
				return error('0x${subject.address:x} is a function entry; use a func record')
			}
		}
	}
	return -1
}

fn fingerprint_word(before u64, word u64) u64 {
	mut hash := before
	for shift in 0 .. 8 { hash = (hash ^ u64(u8(word >> (shift * 8)))) * u64(0x100000001b3) }
	return hash
}

fn address_like(value u64) bool { return value >= 0x10000 && u64(0) - value >= 0x10000 }

// The hash normalizes decoded relocation fields. AMD64 uses the pinned Zydis
// model; ARM64 also retains opcode/arrangement bits and proven low-12 partners.
pub fn function_fingerprint(function &discover.Function) (string, u64) {
	mut hash := u64(0xcbf29ce484222325)
	mut size := u64(0)
	mut order := []int{len: function.instructions.len, init: index}
	order.sort_with_compare(fn [function] (a &int, b &int) int {
		left := function.instructions[*a].address
		right := function.instructions[*b].address
		return if left < right {
			-1
		} else if left > right {
			1
		} else {
			0
		}
	})
	mut previous := u64(0)
	mut have_previous := false
	mut block_entries := map[u64]bool{}
	for block in function.blocks { block_entries[block.address] = true }
	for ins in function.instructions {
		if ins.has_target && ins.flow in [.jump, .conditional_jump] {
			block_entries[ins.target] = true
		}
	}
	mut addresses := arm64.AddressTracker{}
	for id in order {
		ins := &function.instructions[id]
		if have_previous && ins.address == previous { continue }
		previous = ins.address
		have_previous = true
		if ins.is_arm64 && ins.address in block_entries { addresses.reset() }
		relocation := if ins.is_arm64 {
			addresses.observe(ins)
		} else {
			arm64.AddressRelocation{}
		}
		size += u64(ins.length)
		for byte in ins.mnemonic.bytes() { hash = (hash ^ u64(byte)) * u64(0x100000001b3) }
		hash = fingerprint_word(hash, u64(ins.encoding))
		hash = fingerprint_word(hash, u64(ins.operand_width) | (u64(ins.address_width) << 16))
		hash = fingerprint_word(hash, u64(ins.rep) | (u64(ins.repne) << 1) | (u64(ins.locked) << 2))
		hash = fingerprint_word(hash, u64(ins.operands.len))
		if ins.is_arm64 {
			hash = fingerprint_word(hash, u64(ins.arm_condition + 1) | (u64(ins.sets_flags) << 8))
			hash = fingerprint_word(hash, u64(arm64.semantic_opcode(ins)))
		}
		for index, operand in ins.operands {
			hash = fingerprint_word(hash, u64(operand.kind) | (u64(operand.width) << 8))
			if ins.is_arm64 {
				hash = fingerprint_word(hash, u64(operand.shift_kind) | (u64(operand.shift) << 8) | (u64(operand.extend) << 16))
			}
			match operand.kind {
				.reg { hash = fingerprint_word(hash, u64(operand.reg)) }
				.imm, .pointer {
					hash = fingerprint_word(hash, if index == relocation.operand || operand.is_relative || address_like(operand.immediate) {
						u64(0)
					} else {
						operand.immediate
					})
				}
				.memory {
					mem := operand.mem
					hash = fingerprint_word(hash, u64(mem.base) | (u64(mem.index) << 16) | (u64(mem.segment) << 32))
					hash = fingerprint_word(hash, u64(mem.scale))
					if ins.is_arm64 {
						hash = fingerprint_word(hash, u64(mem.writeback) | (u64(mem.post_index) << 1) | (u64(mem.index_shift) << 8) | (u64(mem.index_extend) << 16))
					}
					masked := index == relocation.operand || mem.base in [
						x86.Register.rip,
						.eip,
						.none,
					] || address_like(u64(mem.displacement))
					hash = fingerprint_word(hash, if masked {
						u64(0)
					} else {
						u64(mem.displacement)
					})
				}
				else {}
			}
		}
	}
	return '${hash:016x}', size
}

// Retractions remain possible after code has moved.
pub fn (s &Session) bind_annotation(record &project.Annotation) !project.Annotation {
	subject := record.subject()!
	if record.delete { return record.clone() }
	index := annotation_owner(&s.img, &s.program, &subject, record.name.len > 0)!
	if index < 0 { return record.clone() }
	fingerprint, size := function_fingerprint(&s.program.functions[index])
	return record.with_fingerprint(fingerprint, size)
}

pub fn (s &Session) validate_annotation(record &project.Annotation) ! {
	_ := s.bind_annotation(record)!
}

// Invalid subjects are reported and withheld from presentation. Fingerprint
// mismatches are warnings: --force can deliberately apply records by address.
fn bind_annotations(img &image.Image, program &discover.Program, p &project.Project, mut state map[string]project.Facts) []string {
	mut findings := []string{}
	mut fingerprints := map[int]string{}
	mut sizes := map[int]u64{}
	for subject in p.subjects() {
		key := subject.key()
		facts := state[key].clone()
		if facts.name.len == 0 && facts.sig.len == 0 && facts.comment.len == 0 && facts.typ.len == 0 {
			continue
		}
		index := annotation_owner(img, program, &subject, facts.name.len > 0) or {
			findings << '${key}: ${err.msg()}'
			state.delete(key)
			continue
		}
		if index < 0 { continue }
		if index !in fingerprints {
			fingerprint, size := function_fingerprint(&program.functions[index])
			fingerprints[index] = fingerprint
			sizes[index] = size
		}
		mut seen := map[int]bool{}
		for source in [facts.name_source, facts.sig_source, facts.comment_source, facts.type_source] {
			if source.fp.len == 0 || source.line in seen { continue }
			seen[source.line] = true
			mut mismatch := source.fp != fingerprints[index]
			if size := source.size { mismatch = mismatch || size != sizes[index] }
			if mismatch {
				findings << 'annotations.jsonl:${source.line}: fingerprint mismatch at 0x${program.functions[index].address:x}: now ${fingerprints[index]}, ${sizes[index]} bytes; record ${source.fp}'
			}
		}
		if subject.kind == .param {
			owner := state['func:0x${subject.address:x}'].clone()
			if owner.sig.len > 0 {
				findings << '${key}: parameter record is shadowed by the function signature'
			}
		}
	}
	return findings
}
