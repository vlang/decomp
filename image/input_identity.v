// SPDX-License-Identifier: MIT
module image

import crypto.sha256

// Projects bind both the original file and its interpretation. A raw payload
// has no header that can distinguish two choices of base, entry, or ABI.
// Native legacy projects predate this key and remain compatible; firmware and
// custom images must have an explicit binding before overlays are applied.
pub fn (img &Image) requires_input_identity() bool {
	return img.format in [.raw, .ihex, .srec, .extension]
}

// input_identity is independent of command-line spelling and registration
// order. Aliases and explicit defaults yield the same key when they produce
// the same memory model. The version domain separates future schema changes.
pub fn (img &Image) input_identity() string {
	mut fields := [
		'decomp-input-v1',
		img.format.str(),
		img.loader_name.clone(),
		img.arch.str(),
		img.abi.str(),
		'little',
		img.image_base.str(),
		img.entry.str(),
		img.entry_present.str(),
	]
	mut mappings := []string{cap: img.mappings.len}
	for mapping in img.mappings {
		mappings << '${mapping.va},${mapping.size},${mapping.file_offset},${mapping.file_size},${mapping.readable},${mapping.writable},${mapping.executable},${mapping.relro}'
	}
	mappings.sort()
	fields << mappings.len.str()
	fields << mappings
	// A compiled loader can change its transformation while keeping the same
	// name and source bytes. Bind its actual decoded backing, not just the name.
	if img.format == .extension {
		fields << sha256.sum(img.data).hex()
	}
	mut framed := []string{cap: fields.len}
	for field in fields { framed << '${field.len}:${field}' }
	return sha256.sum(framed.join('').bytes()).hex()
}
