// SPDX-License-Identifier: MIT
module pipeline

import encoding.utf8
import metadata

struct LocationSymbolPart {
	text     string
	wildcard []rune
}

struct LocationSymbolPattern {
	parts       []LocationSymbolPart
	qualified   bool
	ignore_case bool
}

fn parse_location_symbol_pattern(query &string, ignore_case bool) !LocationSymbolPattern {
	if query.len > 1024 { return error('Symbol patterns must fit in 1024 bytes.') }
	rooted := query.starts_with('::')
	path := if rooted { (*query)[2..] } else { query.clone() }
	mut parts := []LocationSymbolPart{}
	if !rooted { parts << LocationSymbolPart{ text: '**' } }
	for component in metadata.split_qualified(&path) {
		text := if ignore_case { utf8.to_lower(component) } else { component.clone() }
		if text == '' { return error('Enter a symbol name after the namespace separator.') }
		if text.contains('**') && text != '**' {
			return error('Use ** as a complete namespace component.')
		}
		parts << LocationSymbolPart{
			text:     text
			wildcard: if text.contains_any('*?') && text != '**' { text.runes() } else { []rune{} }
		}
	}
	// A terminal ** selects symbols inside the matching namespaces.
	if parts.last().text == '**' {
		parts << LocationSymbolPart{ text: '*', wildcard: [rune(`*`)] }
	}
	return LocationSymbolPattern{ parts: parts, qualified: query.contains('::'), ignore_case: ignore_case }
}

fn (part &LocationSymbolPart) matches(name &string, ignore_case bool) bool {
	if ignore_case {
		folded := utf8.to_lower(*name)
		return part.matches_spelling(&folded)
	}
	return part.matches_spelling(name)
}

fn (part &LocationSymbolPart) matches_spelling(name &string) bool {
	if name.len == 0 { return false }
	if part.wildcard.len == 0 { return part.text == *name }
	if part.text == '*' { return true }
	chars := name.runes()
	mut i := 0
	mut j := 0
	mut retry_part := -1
	mut retry_name := 0
	for j < chars.len || i < part.wildcard.len {
		if i < part.wildcard.len {
			ch := part.wildcard[i]
			if ch == `*` {
				i++
				retry_part = i
				retry_name = j
				continue
			}
			if j < chars.len && (ch == `?` || ch == chars[j]) {
				i++
				j++
				continue
			}
		}
		if retry_part < 0 || retry_name == chars.len { return false }
		retry_name++
		i = retry_part
		j = retry_name
	}
	return true
}

fn (pattern &LocationSymbolPattern) matches(name &string) bool {
	if name.len == 0 { return false }
	path := if name.starts_with('::') { (*name)[2..] } else { name.clone() }
	components := if path.contains('::') { metadata.split_qualified(&path) } else { [path] }
	mut i := 0
	mut j := 0
	mut retry_part := -1
	mut retry_name := 0
	for j < components.len || i < pattern.parts.len {
		if i < pattern.parts.len {
			part := &pattern.parts[i]
			if part.text == '**' {
				i++
				retry_part = i
				retry_name = j
				continue
			}
			if j < components.len && part.matches(&components[j], pattern.ignore_case) {
				i++
				j++
				continue
			}
		}
		if retry_part < 0 || retry_name == components.len { return false }
		retry_name++
		i = retry_part
		j = retry_name
	}
	return true
}

fn (s &Session) locations_for_symbol_pattern(query &string, options LocationQueryOptions) !LocationMatches {
	pattern := parse_location_symbol_pattern(query, options.ignore_case)!
	mut builder := SymbolPageBuilder{ location_pattern: &pattern, limit: location_match_limit }
	// Prefer the signature-free display name when both spellings match.
	for f in s.program.functions {
		if !pattern.matches(&f.short_name) { continue }
		address := '0x${f.address:x}'
		builder.add_location_match(&SymbolBrowserRow{
			name:    f.short_name.clone()
			address: address
			mapped:  s.img.mapping_at(f.address) != none
		}, &f.short_name)
	}
	all := ''
	s.symbol_definitions(&all, mut builder)
	s.symbol_imports(mut builder)
	s.symbol_exports(mut builder)
	if options.dynamic_labels { s.add_dynamic_locations(mut builder) }
	if builder.total == 0 {
		if query.contains_any('*?') || query.contains('::') {
			return error('No mapped symbols match ${*query}.')
		}
		return error('No mapped symbol named ${*query}.')
	}
	return s.symbol_match_locations(&builder)
}
