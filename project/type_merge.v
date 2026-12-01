// SPDX-License-Identifier: MIT
module project

struct Declaration implements IClone {
	text string
	key  string
}

fn declarations(text &string) ![]Declaration {
	tokens := ctype_lex(text)!
	mut result := []Declaration{}
	mut words := []string{}
	mut start := 0
	mut depth := 0
	for token in tokens {
		words << token.text.clone()
		if token.text in ['{', '(', '['] { depth++ }
		if token.text in ['}', ')', ']'] { depth-- }
		if depth != 0 || (token.text != ';' && token.kind != .directive) { continue }
		end := token.offset + token.text.len
		result << Declaration{ text: (*text)[start..end].trim_space(), key: words.join('\x1f') }
		start = end
		words = []string{}
	}
	return result
}

// Append original declarations in source order, ignoring token-identical
// duplicates. The parser checks names, layouts, and dependencies as a group.
pub fn merge_type_headers(source &string, destination &string, abi TargetAbi) !string {
	mut existing := map[string]bool{}
	for declaration in declarations(destination)! { existing[declaration.key] = true }
	mut addition := []string{}
	for declaration in declarations(source)! {
		if declaration.key in existing { continue }
		existing[declaration.key] = true
		addition << declaration.text.clone()
	}
	if addition.len == 0 { return '' }
	merged := *destination + '\n' + addition.join('\n') + '\n'
	left := parse_types_for_target(source, abi)!
	right := parse_types_for_target(destination, abi)!
	combined := parse_types_for_target(&merged, abi)!
	if !preserves_types(&left, &combined) || !preserves_types(&right, &combined) {
		return error('merging the type headers would change a declared type')
	}
	return merged
}

pub fn has_type_declarations(text &string) !bool {
	decls := declarations(text)!
	return decls.len > 0
}
