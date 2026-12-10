// SPDX-License-Identifier: MIT
module pipeline

import ir

// The image is a detached initial memory image, never live process memory.
// Loader-resolved pointers are installed; unresolved imports remain inaccessible
// rather than being mistaken for concrete zero or stale file values.
pub fn (s &Session) emulator(index int, extra &[]ir.EmulationRegion) !ir.Emulator {
	f := s.lifted(index, false)!
	mut regions := []ir.EmulationRegion{}
	mut total := u64(0)
	for mapping in s.img.mappings {
		if mapping.size == 0 { continue }
		if mapping.file_size > 128 * 1024 * 1024 - total {
			return error('emulation image exceeds 128 MiB of initialized memory')
		}
		total += mapping.file_size
		if mapping.file_offset > u64(s.img.data.len) || mapping.file_size > u64(s.img.data.len) - mapping.file_offset {
			return error('emulation image mapping exceeds file bytes')
		}
		mut bytes := s.img.data[int(mapping.file_offset)..int(mapping.file_offset + mapping.file_size)].clone()
		mut undefined := []ir.EmulationRange{}
		for imported in s.img.imports {
			if imported.slot >= mapping.va && imported.slot - mapping.va < mapping.size {
				count := if mapping.size - (imported.slot - mapping.va) < 8 {
					mapping.size - (imported.slot - mapping.va)
				} else {
					u64(8)
				}
				undefined << ir.EmulationRange{ address: imported.slot, size: count }
			}
		}
		for relocation in s.img.relocations {
			if relocation.slot < mapping.va || relocation.slot - mapping.va >= mapping.size {
				continue
			}
			width := if relocation.width > 0 { relocation.width } else { u64(8) }
			count := if width < mapping.size - (relocation.slot - mapping.va) {
				width
			} else {
				mapping.size - (relocation.slot - mapping.va)
			}
			// Eight-byte resolved pointers are installed below. Other encodings
			// remain unknown until a width-correct loader application is available.
			mut installed := false
			if relocation.status == .resolved && width == 8 && relocation.slot - mapping.va <= u64(bytes.len) && u64(bytes.len) - (relocation.slot - mapping.va) >= 8 {
				if target := relocation.target {
					at := int(relocation.slot - mapping.va)
					for i in 0 .. 8 { bytes[at + i] = u8(target >> (8 * i)) }
					installed = true
				}
			}
			if !installed {
				undefined << ir.EmulationRange{ address: relocation.slot, size: count }
			}
		}
		for pointer in s.img.pointers {
			if pointer.slot < mapping.va || pointer.slot - mapping.va >= mapping.size { continue }
			if pointer.ifunc || pointer.slot - mapping.va > u64(bytes.len) || u64(bytes.len) - (pointer.slot - mapping.va) < 8 {
				count := if mapping.size - (pointer.slot - mapping.va) < 8 {
					mapping.size - (pointer.slot - mapping.va)
				} else {
					u64(8)
				}
				undefined << ir.EmulationRange{ address: pointer.slot, size: count }
				continue
			}
			at := int(pointer.slot - mapping.va)
			for i in 0 .. 8 { bytes[at + i] = u8(pointer.target >> (8 * i)) }
		}
		regions << ir.EmulationRegion{ name: 'image:0x${mapping.va:x}', address: mapping.va, size: mapping.size, data: bytes, readable: mapping.readable, writable: mapping.writable && !mapping.relro, zero_fill: true, undefined: undefined }
	}
	regions << (*extra).clone()
	mut emulator := ir.new_emulator(&f, &regions)!
	if !f.abi.is_arm64() { emulator.set_register(22, 0)! }
	return emulator
}
