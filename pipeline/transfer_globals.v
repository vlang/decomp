// SPDX-License-Identifier: MIT
module pipeline

import dataindex
import image
import project

struct GlobalChoice {
	address   u64
	ambiguous bool
}

fn (choice GlobalChoice) including(address u64) GlobalChoice {
	return GlobalChoice{ address: choice.address, ambiguous: choice.ambiguous || choice.address != address }
}

struct GlobalExtent {
	size     u64
	conflict bool
}

fn (extent GlobalExtent) including(size u64) GlobalExtent {
	return GlobalExtent{
		size:     if extent.size > 0 { extent.size } else { size }
		conflict: extent.conflict || (extent.size > 0 && size > 0 && extent.size != size)
	}
}

struct GlobalSymbols {
mut:
	names   map[string]GlobalChoice
	extents map[u64]GlobalExtent
}

fn global_symbols(s &Session) GlobalSymbols {
	mut result := GlobalSymbols{}
	mut slots := map[u64]bool{}
	for imported in s.img.imports {
		if imported.slot != 0 { slots[imported.slot] = true }
	}
	for symbol in s.img.symbols {
		if symbol.kind != .object || symbol.name.len == 0 || symbol.address in slots { continue }
		mapping := s.img.mapping_at(symbol.address) or { continue }
		if !mapping.readable { continue }
		if mapping.executable {
			section := dataindex.section_at(&s.img, symbol.address) or { continue }
			if section.kind !in [.readonly, .data, .bss] { continue }
			if _ := s.program.function_at(symbol.address) { continue }
		}
		// A static symbol and its dynamic export can describe the same object.
		choice := result.names[symbol.name] or { GlobalChoice{ address: symbol.address } }
		result.names[symbol.name] = choice.including(symbol.address)
		previous := result.extents[symbol.address]
		result.extents[symbol.address] = previous.including(symbol.size)
	}
	return result
}

fn known_global_extent(img &image.Image, address u64, extent GlobalExtent) u64 {
	if extent.conflict || extent.size == 0 { return 0 }
	mapping := img.mapping_at(address) or { return 0 }
	if extent.size > mapping.size - (address - mapping.va) { return 0 }
	if section := dataindex.section_at(img, address) {
		if extent.size > section.size - (address - section.address) { return 0 }
	}
	return extent.size
}

// A pair can have several aliases. Every unique shared alias must lead to
// the same object in both directions, or there is no safe automatic match.
fn transfer_global_targets(before &Session, after &Session, mut targets map[u64]TransferTarget) {
	left := global_symbols(before)
	right := global_symbols(after)
	mut forward := map[u64]GlobalChoice{}
	mut reverse := map[u64]GlobalChoice{}
	mut ambiguous := map[u64]bool{}
	for symbol in before.img.symbols {
		if symbol.kind != .object || symbol.address !in left.extents { continue }
		from := left.names[symbol.name] or { continue }
		to := right.names[symbol.name] or { continue }
		if from.ambiguous || to.ambiguous {
			ambiguous[symbol.address] = true
			continue
		}
		x := forward[from.address] or { GlobalChoice{ address: to.address } }
		y := reverse[to.address] or { GlobalChoice{ address: from.address } }
		forward[from.address] = x.including(to.address)
		reverse[to.address] = y.including(from.address)
	}
	for address, extent in left.extents {
		choice := forward[address] or {
			targets[address] = TransferTarget{
				reason: if address in ambiguous {
					'global symbol match is ambiguous'
				} else {
					'global has no matching object symbol'
				}
			}
			continue
		}
		if choice.ambiguous || reverse[choice.address].ambiguous {
			targets[address] = TransferTarget{ reason: 'global symbol match is ambiguous' }
			continue
		}
		targets[address] = TransferTarget{
			subject:     project.Subject{ kind: .global, address: choice.address }
			pair:        TransferMatch{ after: choice.address, status: 'matched', evidence: 'object_symbol' }
			source_size: known_global_extent(&before.img, address, extent)
			target_size: known_global_extent(&after.img, choice.address, right.extents[choice.address])
		}
	}
}

fn global_transfer_reason(target &TransferTarget, property &TransferProperty, typing &TransferTyping) string {
	if property.source.fp.len > 0 || (property.source.size or { target.source_size }) != target.source_size {
		return 'source global fingerprint or size cannot be verified'
	}
	if property.key != 'type' { return '' }
	if target.source_size == 0 || target.target_size == 0 { return 'global size is unknown' }
	if target.source_size != target.target_size { return 'global size changed' }
	if !typing.compatible(property) {
		return 'referenced type declarations or field layouts differ'
	}
	parsed := project.parse_type(&property.value, typing.before) or { return err.msg() }
	size, _ := parsed.types.size_align(parsed.type_id) or { return err.msg() }
	if size > target.source_size { return 'asserted type exceeds the global size' }
	return ''
}
