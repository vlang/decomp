// SPDX-License-Identifier: MIT
module main

import image
import project

fn input_options(a &Args) !image.LoadOptions {
	base_text := a.option('base')
	entry_text := a.option('entry')
	return image.LoadOptions{
		format:       if a.has('format') { a.option('format') } else { 'auto' }
		architecture: a.option('arch')
		abi:          a.option('abi')
		base:         if a.has('base') { project.parse_address(&base_text)! } else { u64(0) }
		has_base:     a.has('base')
		entry:        if a.has('entry') { project.parse_address(&entry_text)! } else { u64(0) }
		has_entry:    a.has('entry')
		byte_order:   if a.has('byte-order') { a.option('byte-order') } else { 'little' }
	}
}
