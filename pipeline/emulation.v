// SPDX-License-Identifier: MIT
module pipeline

import ir
import image

pub fn (s &Session) emulation_abi() ir.Abi { return image_abi(&s.img) }

// Start from the loaded image, not a live process. Writable image bytes and BSS
// are an explicit initial snapshot; callers may add stack/heap regions and edits.
pub fn (s &Session) emulator(index int, registers &map[int]u64, extra &[]ir.EmulationRegion) !ir.Emulator {
	f := s.lifted(index, false)!
	mut regions := emulation_image_regions(&s.img)!
	regions << extra.clone()
	return ir.new_emulator(&f, registers, &regions)
}

fn emulation_image_regions(img &image.Image) ![]ir.EmulationRegion {
	// Every resolved pointer must fit mapped memory, including zero-fill tails.
	for pointer in img.pointers {
		if pointer.ifunc { continue }
		if pointer.slot > ~u64(0) - 7 { return error('emulation relocation slot overflows') }
		for byte in 0 .. 8 {
			img.mapping_at(pointer.slot + u64(byte)) or {
				return error('emulation relocation slot at 0x${pointer.slot:x} is not fully mapped')
			}
		}
	}
	mut regions := []ir.EmulationRegion{}
	mut total := u64(0)
	for mapping in img.mappings {
		total += mapping.file_size
		if total > 256 * 1024 * 1024 { return error('emulation image exceeds 256 MiB') }
		mut data := img.bytes_at(mapping.va, mapping.file_size)!
		mut patches := map[u64]u8{}
		// Apply resolved loader relocations, leaving runtime imports unresolved.
		for pointer in img.pointers {
			if pointer.ifunc { continue }
			for byte in 0 .. 8 {
				address := pointer.slot + u64(byte)
				if address < mapping.va || address - mapping.va >= mapping.size { continue }
				offset := address - mapping.va
				value := u8(pointer.target >> (8 * byte))
				if offset < u64(data.len) {
					data[int(offset)] = value
				} else {
					patches[offset] = value
				}
			}
		}
		total += u64(patches.len) * 64
		if total > 256 * 1024 * 1024 {
			return error('emulation image and relocations exceed 256 MiB')
		}
		regions << ir.EmulationRegion{ address: mapping.va, size: mapping.size, data: data, patches: patches, readable: mapping.readable, writable: mapping.writable }
	}
	return regions
}
