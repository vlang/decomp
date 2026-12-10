// SPDX-License-Identifier: MIT
module pipeline

import image

pub const analyzer_api_version = 1

// Pre-discovery analyzers return explicit hints. They cannot mutate the image,
// invent arbitrary processor support, or silently replace another analyzer.
pub struct AnalyzerOutput {
pub:
	functions   []image.FunctionHint
	symbols     []image.Symbol
	diagnostics []string
}

pub type AnalyzerFunction = fn (img &image.Image) !AnalyzerOutput

pub struct AnalyzerExtension implements IClone {
pub:
	name        string
	api_version int
	analyze     AnalyzerFunction @[required]
}

// Extensions are owned by Options, so resident refresh and validated reanalysis
// use the same registrations as the original open. Hosts register trusted V
// functions explicitly; binary input cannot trigger installation or execution.
pub struct Extensions implements IClone {
pub mut:
	loaders image.LoaderRegistry
mut:
	analyzers []AnalyzerExtension
}

pub fn (mut extensions Extensions) register_analyzer(extension AnalyzerExtension) ! {
	if extension.api_version != analyzer_api_version {
		return error('analyzer `${extension.name}` uses unsupported API ${extension.api_version}')
	}
	if extension.name.len == 0 || extension.name.len > 128 {
		return error('analyzer names must contain 1..128 characters')
	}
	for byte in extension.name.bytes() {
		if !(byte >= `a` && byte <= `z`) && !(byte >= `0` && byte <= `9`) && byte !in [
			`-`,
			`_`,
		] {
			return error('analyzer names use lowercase letters, digits, hyphen, or underscore')
		}
	}
	for existing in extensions.analyzers {
		if existing.name == extension.name {
			return error('analyzer `${extension.name}` is already registered')
		}
	}
	extensions.analyzers << extension
}

pub fn (extensions &Extensions) analyzer_names() []string {
	mut names := []string{}
	for extension in extensions.analyzers { names << extension.name.clone() }
	return names
}

pub fn load_image(path &string, options &Options) !image.Image {
	mut img := options.extensions.loaders.open(path.clone(), &options.input)!
	options.extensions.analyze(mut img)!
	return img
}

fn (extensions &Extensions) analyze(mut img image.Image) ! {
	for extension in extensions.analyzers {
		output := extension.analyze(&img)!
		if output.functions.len > 100000 || output.symbols.len > 100000 || output.diagnostics.len > 100000 {
			return error('analyzer `${extension.name}` exceeded its output limit')
		}
		for hint in output.functions {
			if !img.is_executable(hint.address) || hint.size > ~u64(0) - hint.address || (img.arch == .aarch64 && hint.address & 3 != 0) {
				return error('analyzer `${extension.name}` returned an invalid function address or range')
			}
			if hint.size > 0 {
				mapping := img.mapping_at(hint.address) or { return error('analyzer function is unmapped') }
				if hint.size > mapping.size - (hint.address - mapping.va) {
					return error('analyzer `${extension.name}` function range crosses a mapping boundary')
				}
			}
			img.functions << image.FunctionHint{ ...hint, name: hint.name.clone(), source: 'extension:${extension.name}' }
		}
		for symbol in output.symbols {
			mapping := img.mapping_at(symbol.address) or { return error('analyzer `${extension.name}` returned an unmapped symbol') }
			if symbol.size > mapping.size - (symbol.address - mapping.va) || (symbol.kind == .function && !img.is_executable(symbol.address)) {
				return error('analyzer `${extension.name}` returned an invalid symbol range')
			}
			img.symbols << image.Symbol{ ...symbol, name: symbol.name.clone(), binding: 'extension:${extension.name}' }
		}
		for diagnostic in output.diagnostics {
			img.warnings << 'extension:${extension.name}: ${diagnostic}'
		}
	}
	// Image lookup uses sorted tables even when analyzers append new facts.
	img.functions.sort(a.address < b.address)
	img.symbols.sort(a.address < b.address)
}
