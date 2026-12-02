// SPDX-License-Identifier: MIT
module pipeline

import image
import ir

fn test_emulation_relocations_cover_zero_fill_and_contiguous_mapping_boundaries() {
	img := image.Image{
		data:     [u8(0xc3)]
		mappings: [
			image.Mapping{ va: 0x1000, size: 8, file_size: 1, readable: true },
			image.Mapping{ va: 0x1008, size: 8, readable: true },
		]
		pointers: [image.PointerSlot{ slot: 0x1004, target: 0x8877665544332211 }]
	}
	regions := emulation_image_regions(&img)!
	assert regions[0].data.len == 1
	assert regions[1].data.len == 0
	mut f := ir.new_function('memory', 0x1000, .sysv)
	block := f.add_block(0x1000)
	f.set_term(block, ir.Term{ kind: .ret, address: 0x1000 })
	mut emu := ir.new_emulator(&f, &map[int]u64{}, &regions)!
	assert emu.read_memory(0x1000, 4)! == [u8(0xc3), 0, 0, 0]
	assert emu.read_memory(0x1004, 8)! == [u8(0x11), 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
	assert emu.state.memory.len == 0
	emu.write_memory(0x1004, &[u8(0xff)])!
	assert emu.read_memory(0x1004, 1)! == [u8(0xff)]
	emu.restore(1)!
	assert emu.read_memory(0x1004, 1)! == [u8(0x11)]
}

fn test_emulation_rejects_partially_unmapped_resolved_pointer() {
	img := image.Image{
		mappings: [image.Mapping{ va: 0x1000, size: 8, readable: true }]
		pointers: [image.PointerSlot{ slot: 0x1004, target: 42 }]
	}
	if _ := emulation_image_regions(&img) {
		assert false
	} else {
		assert err.msg().contains('not fully mapped')
	}
}
