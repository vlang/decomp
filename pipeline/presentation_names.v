// SPDX-License-Identifier: MIT
// fd-pipeline names/cnames: stable identifiers for imported calls and data.
// Original image and project spellings remain separate from presentation.
module pipeline

import dataindex
import ir
import metadata
import strconv

struct PresentationNames implements IClone {
mut:
	imports map[u64]string
	globals map[u64]string
	issues  map[u64]string
}

struct DataName {
	address u64
	raw     string
}

fn import_display_name(name &string, ordinal u32) string {
	if name.len > 0 { return name.clone() }
	return if ordinal > 0 { 'ordinal_${ordinal}' } else { 'import_unnamed' }
}

fn fresh_c_name(wanted &string, rules &CNameRules, mut taken map[string]bool) string {
	base := rules.unreserved(wanted)
	if base !in taken {
		taken[base] = true
		return base
	}
	mut suffix := 2
	for {
		proposal := '${base}_${suffix}'
		candidate := rules.unreserved(&proposal)
		if candidate !in taken {
			taken[candidate] = true
			return candidate
		}
		suffix++
	}
	return base
}

// Build once per preparation, not once per call/load or fixed-point round.
// Existing function identifiers remain authoritative for direct calls.
fn (s &Session) presentation_names() PresentationNames {
	rules := c_name_rules_for_arch(s.img.arch)
	mut taken := map[string]bool{}
	mut function_names := map[string]string{}
	for function in s.program.functions {
		if function.c_name.len == 0 { continue }
		taken[function.c_name] = true
		canonical := metadata.canonical_name(&function.name, s.img.format)
		if canonical !in function_names { function_names[canonical] = function.c_name.clone() }
	}
	function_taken := taken.clone()
	mut raw_data := map[u64]string{}
	for symbol in s.img.symbols {
		if symbol.kind == .object && symbol.name.len > 0 && symbol.address !in raw_data {
			raw_data[symbol.address] = symbol.name.clone()
		}
	}
	for data in s.debug.data {
		if data.name.len > 0 && data.address !in raw_data {
			raw_data[data.address] = data.name.clone()
		}
	}
	mut raw_names := map[string]bool{}
	for imported in s.img.imports {
		raw_names[import_display_name(&imported.name, imported.ordinal)] = true
	}
	for _, raw in raw_data { raw_names[raw] = true }
	mut raw := raw_names.keys()
	raw.sort()
	mut parsed := []metadata.Name{cap: raw.len}
	for name in raw { parsed << metadata.demangle_for(&name, s.img.format) }
	chosen := assign_name_identifiers_for_arch(&parsed, s.img.format, s.img.arch)
	// Numeric collision repair must not take another entity's chosen spelling.
	for name in chosen { taken[name] = true }
	mut identifiers := map[string]string{}
	mut canonical_names := map[string]string{}
	for index, name in raw {
		canonical := metadata.canonical_name(&name, s.img.format)
		if canonical in canonical_names {
			existing := canonical_names[canonical].clone()
			identifiers[name] = existing.clone()
			continue
		}
		// An import thunk and its imported target are one named entity.
		if canonical in function_names {
			existing := function_names[canonical].clone()
			identifiers[name] = existing.clone()
			canonical_names[canonical] = existing.clone()
			continue
		}
		fresh := if chosen[index] in function_taken {
			fresh_c_name(&chosen[index], &rules, mut taken)
		} else {
			chosen[index].clone()
		}
		identifiers[name] = fresh.clone()
		canonical_names[canonical] = fresh.clone()
	}
	mut result := PresentationNames{}
	for imported in s.img.imports {
		name := import_display_name(&imported.name, imported.ordinal)
		chosen_name := identifiers[name].clone()
		for address in [imported.slot, imported.stub] {
			if address == 0 { continue }
			if address in result.imports {
				old := result.imports[address].clone()
				if chosen_name < old { result.imports[address] = chosen_name.clone() }
			} else {
				result.imports[address] = chosen_name.clone()
			}
		}
	}
	for stub, slot in s.img.import_stubs {
		if slot in result.imports { result.imports[stub] = result.imports[slot].clone() }
	}
	for function in s.program.functions {
		if function.address in result.imports && function.c_name.len > 0 {
			result.imports[function.address] = function.c_name.clone()
		}
	}
	mut data_names := []DataName{cap: raw_data.len}
	for address, name in raw_data { data_names << DataName{ address: address, raw: name.clone() } }
	data_names.sort(a.address < b.address)
	mut data_taken := map[string]bool{}
	for name in function_names.values() { data_taken[name] = true }
	for name in result.imports.values() { data_taken[name] = true }
	for item in data_names {
		name := identifiers[item.raw].clone()
		if name !in data_taken {
			result.globals[item.address] = name.clone()
			data_taken[name] = true
		} else {
			fresh := fresh_c_name(&name, &rules, mut taken)
			result.globals[item.address] = fresh.clone()
			data_taken[fresh] = true
		}
	}
	// Project names are displays, not ABI manglings. Keep a usable spelling
	// exactly, and diagnose the necessary C/reserved-name/collision rewrites.
	mut asserted := []DataName{}
	for subject, facts in s.annotations {
		if !subject.starts_with('global:0x') || facts.name.len == 0 { continue }
		address := strconv.parse_uint(subject[9..], 16, 64) or { continue }
		asserted << DataName{ address: address, raw: facts.name.clone() }
	}
	asserted.sort(a.address < b.address)
	for item in asserted {
		wanted := if rules.usable(&item.raw) {
			item.raw.clone()
		} else {
			metadata.identifier(&item.raw)
		}
		fresh := fresh_c_name(&wanted, &rules, mut taken)
		result.globals[item.address] = fresh.clone()
		if fresh != item.raw {
			result.issues[item.address] = 'name presentation: asserted global 0x${item.address:x} `${item.raw}` is printed as `${fresh}` to keep a valid, distinct C identifier'
		}
	}
	return result
}

fn (names &PresentationNames) call_name(target u64, slot u64) ?string {
	if name := names.imports[slot] { return name.clone() }
	if name := names.imports[target] { return name.clone() }
	return none
}

fn apply_import_c_names(mut f ir.Function, names &PresentationNames) {
	for site in 0 .. f.calls.len {
		// Identity and original target/slot remain untouched for contracts,
		// immutable-memory lookup and deterministic execution checking.
		if name := names.call_name(f.calls[site].target, f.calls[site].slot) {
			f.calls[site].name = name.clone()
		}
	}
}

fn (names &PresentationNames) global_name(address u64) string {
	return names.globals[address] or { 'data_${address:x}' }
}

fn (s &Session) data_name_diagnostics(index int, prepared &Prepared) []string {
	mut issues := []string{}
	if index < 0 || index >= prepared.data_uses.len { return issues }
	mut seen := map[u64]bool{}
	for use in prepared.data_uses[index] {
		found := dataindex.classify_use(&s.img, &prepared.data_uses[index], use)
		if found.kind != .global_ || found.global.va in seen { continue }
		seen[found.global.va] = true
		if issue := prepared.names.issues[found.global.va] { issues << issue.clone() }
	}
	return issues
}
