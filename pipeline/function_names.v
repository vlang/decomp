// SPDX-License-Identifier: MIT
module pipeline

import discover
import image
import metadata

// A symbol's full display spelling is not another mangled name. Preserve its
// original bytes until format-aware demangling, including ELF symbol versions.
fn apply_function_names(mut program discover.Program, index &metadata.Index, format image.Format) {
	apply_function_names_for_arch(mut program, index, format, .x86_64)
}

fn apply_function_names_for_arch(mut program discover.Program, index &metadata.Index, format image.Format, arch image.Arch) {
	mut names := map[u64]int{}
	mut parsed_names := []metadata.Name{}
	mut functions := []int{}
	for position, name in index.names { names[name.address] = position }
	for position in 0 .. program.functions.len {
		address := program.functions[position].address
		if address in names && (program.functions[position].name.starts_with('sub_') || index.names[names[address]].status == 'symbol') {
			name := &index.names[names[address]]
			program.functions[position].name = if name.raw.len > 0 {
				name.raw.clone()
			} else {
				name.full.clone()
			}
			program.functions[position].source = name.source.clone()
		}
		parsed := metadata.demangle_for(&program.functions[position].name, format)
		program.functions[position].demangled = parsed.full.clone()
		program.functions[position].short_name = parsed.short.clone()
		program.functions[position].c_name = parsed.ident.clone()
		if program.functions[position].name == 'sub_${address:x}' && program.functions[position].source !in [
			'symbol',
			'export',
			'import',
			'pdb',
			'dwarf',
			'debug',
		] {
			continue
		}
		functions << position
		parsed_names << parsed
	}
	identifiers := assign_name_identifiers_for_arch(&parsed_names, format, arch)
	for at, function in functions { program.functions[function].c_name = identifiers[at].clone() }
}
