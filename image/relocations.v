// SPDX-License-Identifier: MIT
module image

pub enum RelocationSource {
	elf_rela
	elf_relr
	pe_base
	macho_rebase
	macho_bind
	macho_lazy_bind
	macho_chain
}

pub enum RelocationStatus {
	unsupported
	unresolved
	resolved
	binding
	resolver
	skipped
}

// Relocations describe load-time records without changing the image bytes.
// The pointer and import tables remain the input to analysis.
pub struct Relocation implements IClone {
pub mut:
	slot    u64
	source  RelocationSource
	kind    u32
	width   u64
	status  RelocationStatus
	target  ?u64
	addend  ?i64
	symbol  string
	library string
}

fn relocation_order(a &Relocation, b &Relocation) int {
	if a.slot != b.slot { return if a.slot < b.slot { -1 } else { 1 } }
	return 0
}

fn (mut img Image) record_relr(slot u64) {
	mut entry := Relocation{ slot: slot, source: .elf_relr, width: 8, status: .unresolved }
	if target := img.read_u64(slot) {
		img.pointers << PointerSlot{ slot: slot, target: target }
		entry.status = .resolved
		entry.target = target
		entry.addend = i64(target)
	}
	img.relocations << entry
}

pub fn (source RelocationSource) label() string {
	return match source {
		.elf_rela { 'ELF RELA' }
		.elf_relr { 'ELF RELR' }
		.pe_base { 'PE base relocation' }
		.macho_rebase { 'Mach-O rebase' }
		.macho_bind { 'Mach-O bind' }
		.macho_lazy_bind { 'Mach-O lazy bind' }
		.macho_chain { 'Mach-O chained fixup' }
	}
}

pub fn (entry &Relocation) type_name(arch Arch) string {
	return match entry.source {
		.elf_rela { elf_relocation_name(arch, entry.kind) }
		.elf_relr { 'RELR' }
		.pe_base {
			match entry.kind {
				1 { 'IMAGE_REL_BASED_HIGH' }
				2 { 'IMAGE_REL_BASED_LOW' }
				3 { 'IMAGE_REL_BASED_HIGHLOW' }
				4 { 'IMAGE_REL_BASED_HIGHADJ' }
				10 { 'IMAGE_REL_BASED_DIR64' }
				else { 'Type ${entry.kind}' }
			}
		}
		.macho_chain {
			match entry.kind {
				1 { 'DYLD_CHAINED_PTR_ARM64E' }
				2 { 'DYLD_CHAINED_PTR_64' }
				6 { 'DYLD_CHAINED_PTR_64_OFFSET' }
				9 { 'DYLD_CHAINED_PTR_ARM64E_USERLAND' }
				12 { 'DYLD_CHAINED_PTR_ARM64E_USERLAND24' }
				else { 'Pointer format ${entry.kind}' }
			}
		}
		else {
			match entry.kind {
				1 { 'Pointer' }
				2 { 'Absolute 32-bit' }
				3 { 'PC-relative 32-bit' }
				else { 'Type ${entry.kind}' }
			}
		}
	}
}

fn elf_relocation_name(arch Arch, kind u32) string {
	if arch == .aarch64 {
		return match kind {
			0 { 'R_AARCH64_NONE' }
			257 { 'R_AARCH64_ABS64' }
			1024 { 'R_AARCH64_COPY' }
			1025 { 'R_AARCH64_GLOB_DAT' }
			1026 { 'R_AARCH64_JUMP_SLOT' }
			1027 { 'R_AARCH64_RELATIVE' }
			1032 { 'R_AARCH64_IRELATIVE' }
			else { 'Type ${kind}' }
		}
	}
	return match kind {
		0 { 'R_X86_64_NONE' }
		1 { 'R_X86_64_64' }
		2 { 'R_X86_64_PC32' }
		5 { 'R_X86_64_COPY' }
		6 { 'R_X86_64_GLOB_DAT' }
		7 { 'R_X86_64_JUMP_SLOT' }
		8 { 'R_X86_64_RELATIVE' }
		37 { 'R_X86_64_IRELATIVE' }
		else { 'Type ${kind}' }
	}
}
