// SPDX-License-Identifier: MIT
module pipeline

import image

pub struct DiffMetadataItem implements IClone {
pub:
	category  string
	namespace string
	name      string
	address   string
	details   string
}

pub struct DiffMetadataChange implements IClone {
pub:
	status string
	item   DiffMetadataItem
}

// Some metadata has no mapped address (e.g. a forwarded export). Keep
// the loader's zero sentinel and represent locations below a relative origin.
fn diff_metadata_address(address u64, origin u64) string {
	if address == 0 { return '0x0' }
	return diff_address_relative(address, origin)
}

fn diff_items(img &image.Image, origin u64) []DiffMetadataItem {
	mut rows := []DiffMetadataItem{cap: img.sections.len + img.imports.len + img.exports.len + img.symbols.len + img.libraries.len + img.entries.len}
	for section in img.sections {
		permissions := memory_permissions(section.readable, section.writable, section.executable)
		rows << DiffMetadataItem{ category: 'section', namespace: section.segment.clone(), name: section.name.clone(), address: diff_metadata_address(section.address, origin), details: 'kind=${section.kind} size=${section.size} permissions=${permissions} file_offset=0x${section.file_offset:x} file_size=${section.file_size} flags=0x${section.flags:x}' }
	}
	for imported in img.imports {
		stub := diff_metadata_address(imported.stub, origin)
		rows << DiffMetadataItem{ category: 'import', namespace: imported.library.clone(), name: imported.name.clone(), address: diff_metadata_address(imported.slot, origin), details: 'stub=${stub} ordinal=${imported.ordinal} weak=${imported.weak} delayed=${imported.delayed} addend=${imported.addend} version=${imported.version}' }
	}
	for exported in img.exports {
		rows << DiffMetadataItem{ category: 'export', name: exported.name.clone(), address: diff_metadata_address(exported.address, origin), details: 'ordinal=${exported.ordinal} forwarder=${exported.forwarder}' }
	}
	for symbol in img.symbols {
		rows << DiffMetadataItem{ category: 'symbol', name: symbol.name.clone(), address: diff_metadata_address(symbol.address, origin), details: 'kind=${symbol.kind} binding=${symbol.binding} size=${symbol.size}' }
	}
	for library in img.libraries {
		rows << DiffMetadataItem{ category: 'library', name: library.clone() }
	}
	for entry in img.entries {
		rows << DiffMetadataItem{ category: 'entry', name: entry.kind.clone(), address: diff_metadata_address(entry.address, origin) }
	}
	rows.sort_with_compare(diff_item_order)
	return rows
}

fn diff_text_order(a &string, b &string) int {
	if *a == *b { return 0 }
	return if *a < *b { -1 } else { 1 }
}

fn diff_item_order(a &DiffMetadataItem, b &DiffMetadataItem) int {
	if a.category != b.category { return diff_text_order(&a.category, &b.category) }
	if a.namespace != b.namespace { return diff_text_order(&a.namespace, &b.namespace) }
	if a.name != b.name { return diff_text_order(&a.name, &b.name) }
	if a.address != b.address { return diff_text_order(&a.address, &b.address) }
	return diff_text_order(&a.details, &b.details)
}

fn diff_metadata(before &image.Image, after &image.Image, left_origin u64, right_origin u64) []DiffMetadataChange {
	left := diff_items(before, left_origin)
	right := diff_items(after, right_origin)
	mut i := 0
	mut j := 0
	mut changes := []DiffMetadataChange{}
	// Consume equal records in pairs so duplicate symbols retain their counts.
	for i < left.len || j < right.len {
		order := if i >= left.len {
			1
		} else if j >= right.len {
			-1
		} else {
			diff_item_order(&left[i], &right[j])
		}
		if order < 0 {
			changes << DiffMetadataChange{ status: 'removed', item: left[i].clone() }
		} else if order > 0 {
			changes << DiffMetadataChange{ status: 'added', item: right[j].clone() }
		}
		if order <= 0 { i++ }
		if order >= 0 { j++ }
	}
	return changes
}
