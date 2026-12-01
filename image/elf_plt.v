// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-image/elf.rs::scan_plt: actual jump targets, independent of RELA order.
module image

fn elf_import_stubs(mut img Image) {
	mut sections := []int{}
	for index, section in img.sections {
		if section.executable && section.kind == .code && section.name in ['.plt', '.plt.got',
			'.plt.sec', '.plt.bnd'] {
			sections << index
		}
	}
	for index in sections {
		elf_scan_plt(mut img, img.sections[index].address, img.sections[index].size)
	}
}

fn elf_scan_plt(mut img Image, address u64, size u64) {
	if img.arch == .aarch64 {
		arm64_scan_stubs(mut img, address, size)
		return
	}
	span := img.file_span(address) or { return }
	length := int(if size < u64(span.size) { size } else { u64(span.size) })
	mut slots := map[u64]int{}
	for index, imported in img.imports { if imported.slot != 0 { slots[imported.slot] = index } }
	for entry := 0; entry < length; entry += 8 {
		mut at := entry
		if length - at >= 4 && img.data[span.offset + at..span.offset + at + 4] == [
			u8(0xf3),
			0x0f,
			0x1e,
			0xfa,
		] {
			at += 4
		}
		if at < length && img.data[span.offset + at] == 0xf2 { at++ }
		if length - at < 6 || img.data[span.offset + at] != 0xff || img.data[span.offset + at + 1] != 0x25 {
			continue
		}
		displacement := read32(&img.data, u64(span.offset + at + 2)) or { continue }
		slot := address + u64(at + 6) + u64(i64(i32(displacement)))
		index := slots[slot] or { continue }
		stub := address + u64(entry)
		img.import_stubs[stub] = slot
		if img.imports[index].stub == 0 { img.imports[index].stub = stub }
	}
}
