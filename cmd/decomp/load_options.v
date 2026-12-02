// SPDX-License-Identifier: MIT
module main

import image
import project

fn load_options(a &Args) !image.LoadOptions {
	loader := if a.has('loader') { a.option('loader') } else { 'auto' }
	if loader in ['', 'auto', 'elf', 'pe', 'macho'] {
		for flag in ['arch', 'abi', 'base', 'entry', 'permissions'] {
			if a.has(flag.clone()) { return error('--${flag} requires --loader raw, ihex or srec') }
		}
	}
	base_text := a.option('base')
	entry_text := a.option('entry')
	return image.LoadOptions{
		loader:      loader
		arch:        a.option('arch')
		abi:         a.option('abi')
		base:        if a.has('base') { project.parse_address(&base_text)! } else { 0 }
		entry:       if a.has('entry') { ?u64(project.parse_address(&entry_text)!) } else { none }
		permissions: a.option('permissions')
	}
}
