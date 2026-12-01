// SPDX-License-Identifier: MIT
module discover

import arm64
import image
import x86

fn decode_at(img &image.Image, address u64) !x86.Instruction {
	if !img.is_executable(address) { return error('non-executable address 0x${address:x}') }
	return decode_instruction(img, address)
}

fn decode_instruction(img &image.Image, address u64) !x86.Instruction {
	span := img.file_span(address) or { return error('unbacked address 0x${address:x}') }
	if img.arch == .aarch64 {
		if address & 3 != 0 { return error('unaligned AArch64 instruction address') }
		end := span.offset + if span.size < 4 { span.size } else { 4 }
		return arm64.decode(&img.data[span.offset..end], address)
	}
	end := span.offset + if span.size < 15 { span.size } else { 15 }
	return x86.decode(&img.data[span.offset..end], address)
}

fn import_name(img &image.Image, target u64, slot u64) string {
	if index := img.import_index(target, slot) { return img.imports[index].name.clone() }
	if index := img.function_symbol_index(target) { return img.symbols[index].name.clone() }
	return ''
}
