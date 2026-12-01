// SPDX-License-Identifier: MIT
module pipeline

import discover
import image

fn test_symbol_pages_keep_aliases_and_distinguish_forwarders_from_addresses() {
	s := Session{
		img:     image.Image{
			mappings: [image.Mapping{ va: 0x1000, size: 0x200 }]
			symbols:  [
				image.Symbol{ name: 'primary', address: 0x1000, kind: .function, binding: 'global' },
				image.Symbol{ name: 'primary', address: 0x1000, kind: .function, binding: 'global' },
				image.Symbol{ name: 'alias', address: 0x1000, kind: .function, binding: 'global' },
			]
			imports:  [
				image.Import{ name: 'imported', library: 'Example.so', slot: 0x1100, stub: 0x1008 },
			]
			exports:  [image.Export{ name: 'forwarded', ordinal: 9, forwarder: 'other.remote' }]
		}
		program: discover.Program{
			functions: [discover.Function{ name: 'primary', address: 0x1000, demangled: 'Example::Primary()' }]
		}
	}
	first := s.symbol_page(&SymbolSearch{ category: 'functions', limit: 1 }) or { panic(err) }
	assert first.total == 2 && first.symbols[0].name == 'primary'
	assert first.symbols[0].binding == 'global' && first.symbols[0].mapped
	page := s.symbol_page(&SymbolSearch{ category: 'functions', cursor: 1, limit: 1 }) or { panic(err) }
	assert page.symbols[0].name == 'alias'
	demangled := s.symbol_page(&SymbolSearch{ query: 'EXAMPLE::primary', limit: 1 }) or { panic(err) }
	assert demangled.symbols[0].name == 'primary'
	imports := s.symbol_page(&SymbolSearch{ category: 'imports', query: 'example.so', limit: 1 }) or { panic(err) }
	assert imports.total == 1 && imports.symbols[0].stub_mapped && imports.symbols[0].slot_mapped
	exports := s.symbol_page(&SymbolSearch{ category: 'exports', limit: 1 }) or { panic(err) }
	assert exports.symbols[0].forwarder == 'other.remote'
	assert exports.symbols[0].address == '' && !exports.symbols[0].mapped
}

fn test_go_to_symbol_patterns_respect_namespaces_aliases_and_unicode() {
	s := Session{
		img:     image.Image{
			mappings: [image.Mapping{ va: 0x1000, size: 0x200 }]
			symbols:  [
				image.Symbol{ name: '_ZN4core4heatEv', address: 0x1001, kind: .function },
				image.Symbol{ name: '_ZN5alpha4core4heatEv', address: 0x1002, kind: .function },
				image.Symbol{ name: 'café', address: 0x1006, kind: .object },
			]
		}
		program: discover.Program{
			functions: [
				discover.Function{ address: 0x1000, name: 'heat', short_name: 'heat' },
				discover.Function{ address: 0x1001, name: '_ZN4core4heatEv', demangled: 'core::heat()', short_name: 'core::heat' },
				discover.Function{ address: 0x1002, name: '_ZN5alpha4core4heatEv', demangled: 'alpha::core::heat()', short_name: 'alpha::core::heat' },
				discover.Function{ address: 0x1003, name: 'template', demangled: 'alpha::Box<arg::Type>::heat()', short_name: 'alpha::Box<arg::Type>::heat' },
				discover.Function{ address: 0x1004, name: 'heap', demangled: 'alpha::core::heap()', short_name: 'alpha::core::heap' },
			]
		}
	}
	for query, expected in {
		'heat':              ['0x1000']
		'::heat':            ['0x1000']
		'core::heat':        ['0x1001', '0x1002']
		'::core::heat':      ['0x1001']
		'alpha::**::heat':   ['0x1002', '0x1003']
		'alpha::core::hea?': ['0x1002', '0x1004']
		'::alpha::*::heat':  ['0x1002', '0x1003']
		'alpha::**':         ['0x1002', '0x1003', '0x1004']
		'_ZN*':              ['0x1001', '0x1002']
		'::*':               ['0x1000', '0x1006']
		'caf?':              ['0x1006']
		'0x800*2':           ['0x1000']
	} {
		result := s.resolve_location(&query) or { panic('${query}: ${err.msg()}') }
		mut addresses := result.matches.map(it.address)
		addresses.sort()
		assert addresses == expected, query
		assert result.total == expected.len, query
	}
	invalid := 'alpha::c**::heat'
	s.resolve_location(&invalid) or {
		assert err.msg().contains('complete namespace component')
		return
	}
	assert false
}
