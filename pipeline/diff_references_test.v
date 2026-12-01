// SPDX-License-Identifier: MIT
module pipeline

import discover
import image

fn test_reference_diff_compares_loader_links_and_keeps_zero_targets() {
	old := image.Image{
		mappings: [image.Mapping{ va: 0x1000, size: 0x100, readable: true }]
		pointers: [
			image.PointerSlot{ slot: 0x1010, target: 0 },
			image.PointerSlot{ slot: 0x1010, target: 0 },
			image.PointerSlot{ slot: 0x1020, target: 0x1050, ifunc: true },
		]
		imports:  [image.Import{ slot: 0x1030, name: 'sample:call', library: 'demo:lib', version: 'v1', ordinal: 2, addend: -4 }]
	}
	new := image.Image{
		mappings: [image.Mapping{ va: 0x4000, size: 0x100, readable: true }]
		pointers: [
			image.PointerSlot{ slot: 0x4010, target: 0x4008 },
			image.PointerSlot{ slot: 0x4020, target: 0x4050, ifunc: true },
		]
		imports:  [image.Import{ slot: 0x4030, name: 'sample:call', library: 'demo:lib', version: 'v1', ordinal: 2, addend: 12 }]
	}
	report := diff_references(&old, &new, DiffOptions{ relative: true }) or { panic(err) }
	assert report.added == 2 && report.removed == 2
	assert report.changes.any(it.status == 'removed' && it.kind == 'pointer' && it.source == '0x10' && it.target == '-0x1000' && it.target_address == '0x0')
	assert report.changes.any(it.status == 'added' && it.kind == 'pointer' && it.target == '0x8')
	assert report.changes.any(it.status == 'removed' && it.kind == 'import' && it.source == '0x30' && it.target.len == 0 && it.addend == -4)
	assert report.changes.any(it.status == 'added' && it.kind == 'import' && it.library == 'demo:lib' && it.symbol == 'sample:call' && it.version == 'v1' && it.ordinal == 2 && it.addend == 12)
}

fn test_reference_diff_preserves_proven_case_slots() {
	img := image.Image{}
	function := discover.Function{
		tables: [
			discover.JumpTable{ jump: 0x1010, targets: [u64(0x1020), 0x1020], bound_proven: true },
			discover.JumpTable{ jump: 0x1030, targets: [u64(0x1040)] },
		]
	}
	mut scan := ReferenceScan{ origin: 0x1000 }
	scan.code_references(&img, &function)
	rows := scan.rows.values()
	assert rows.len == 2
	assert rows.all(it.kind == 'switch' && it.source == '0x10' && it.target == '0x20')
	assert rows.map(it.case_index or { -1 }).sorted() == [0, 1]
}
