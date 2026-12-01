// SPDX-License-Identifier: MIT
module pipeline

import image

fn test_data_diff_compares_sized_objects_and_slots() {
	before := image.Image{
		mappings: [image.Mapping{ va: 0x1000, size: 0x40, readable: true }]
		symbols:  [
			image.Symbol{ address: 0x1004, size: 8, kind: .object, name: 'old_name' },
			image.Symbol{ address: 0x1004, size: 8, kind: .object, name: 'alias' },
			image.Symbol{ address: 0x1018, size: 4, kind: .object },
			image.Symbol{ address: 0x1020, size: 4, kind: .object },
			image.Symbol{ address: 0x1020, size: 8, kind: .object },
			image.Symbol{ address: 0x1038, size: 16, kind: .object },
		]
		pointers: [image.PointerSlot{ slot: 0x1030, target: 0x1004 }]
		imports:  [image.Import{ slot: 0x1030, name: 'imported' }]
	}
	after := image.Image{
		mappings: [image.Mapping{ va: 0x4000, size: 0x40, readable: true }]
		symbols:  [
			image.Symbol{ address: 0x4004, size: 4, kind: .object, name: 'new_name' },
			image.Symbol{ address: 0x401c, size: 4, kind: .object },
			image.Symbol{ address: 0x4020, kind: .object },
		]
		pointers: [image.PointerSlot{ slot: 0x4030, target: 0x4004 }]
	}
	report := diff_data(&before, &after, DiffOptions{ relative: true }) or { panic(err) }
	assert report.added == 1 && report.removed == 1 && report.changed == 2
	assert report.changes.map(it.start) == ['0x4', '0x18', '0x1c', '0x30']
	slot := report.changes[3]
	assert slot.before?.kind == 'import' && slot.after?.kind == 'pointer'
	window := diff_data(&before, &after, DiffOptions{ relative: true, window: true, address: 9, length: 1 }) or {
		panic(err)
	}
	assert window.changes.len == 1 && window.changes[0].start == '0x4'
	assert window.changes[0].before?.size == 8 && window.changes[0].after?.size == 4
}
