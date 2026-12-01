// SPDX-License-Identifier: MIT
module pipeline

import crypto.sha256
import discover
import encoding.binary
import image
import libid

pub struct ComparedFunction implements IClone {
	va u64 @[skip]
pub:
	address      string
	name         string
	source       string
	instructions int
}

pub struct FunctionComparison implements IClone {
pub:
	before     ?ComparedFunction @[json_null]
	after      ?ComparedFunction @[json_null]
	status     string
	evidence   string
	code       string
	moved      bool
	candidates int
}

pub struct ProgramComparison {
pub:
	before       string
	after        string
	architecture string
	abi          string
	functions    []FunctionComparison
}

enum ComparisonEvidence {
	none
	symbol
	exact_bytes
	masked_signature
}

struct ComparisonKey implements IClone {
	symbol string
	raw    string
	masked string
}

fn (k &ComparisonKey) at(evidence ComparisonEvidence) string {
	return match evidence {
		.none { '' }
		.symbol { k.symbol.clone() }
		.exact_bytes { k.raw.clone() }
		.masked_signature { k.masked.clone() }
	}
}

struct ComparedBlock {
	start u64
	size  u64
}

fn function_bytes(img &image.Image, function &discover.Function) ?(string, string, u64) {
	if function.invalid || function.blocks.len == 0 || function.instructions.len == 0 {
		return none
	}
	mut blocks := []ComparedBlock{cap: function.blocks.len}
	for block in function.blocks {
		if block.end_address <= block.address || block.instructions.len == 0 { return none }
		blocks << ComparedBlock{ start: block.address, size: block.end_address - block.address }
	}
	blocks.sort(a.start < b.start)
	mut body := sha256.new()
	mut layout := []u8{cap: blocks.len * 16}
	mut size := u64(0)
	mut previous := u64(0)
	for block in blocks {
		if block.start < previous { return none }
		span := img.file_span(block.start)?
		if block.size > u64(span.size) { return none }
		end := span.offset + int(block.size)
		body.write(img.data[span.offset..end]) or { return none }
		layout << binary.little_endian_get_u64(block.start - function.address)
		layout << binary.little_endian_get_u64(block.size)
		previous = block.start + block.size
		size += block.size
	}
	layout_for_digest := layout.clone()
	layout_digest := sha256.sum(layout_for_digest).hex()
	body.write(layout) or { return none }
	return body.sum([]u8{}).hex(), layout_digest, size
}

fn comparison_keys(session &Session) []ComparisonKey {
	// Entry points and unwind hints can retain a symbol name even when the
	// discovery record's source describes how the function boundary was found.
	mut symbols := map[string]bool{}
	for symbol in session.img.symbols {
		if symbol.kind == .function && symbol.name.len > 0 {
			symbols['${symbol.address:x}:${symbol.name}'] = true
		}
	}
	signatures := libid.compute(&session.img, &session.program, &[]u32{})
	mut keys := []ComparisonKey{cap: session.program.functions.len}
	for index, function in session.program.functions {
		symbol := if function.source in ['symbol', 'export', 'pdb', 'dwarf']
			|| '${function.address:x}:${function.name}' in symbols {
			function.name.clone()
		} else {
			''
		}
		raw, layout, size := function_bytes(&session.img, &function) or {
			keys << ComparisonKey{ symbol: symbol }
			continue
		}
		sig := signatures.sigs[index]
		masked := if u64(sig.len) == size && sig.masked > 0 {
			'${layout}:${sig.code:x}:${sig.data:x}:${sig.funclet}'
		} else {
			''
		}
		keys << ComparisonKey{ symbol: symbol, raw: raw, masked: masked }
	}
	return keys
}

struct ComparisonBucket {
	index int
	count int
}

struct ComparisonPair {
	other    int = -1
	evidence ComparisonEvidence
}

struct ComparisonAmbiguity {
	evidence ComparisonEvidence
	count    int
}

fn comparison_index(keys &[]ComparisonKey, used &[]bool, evidence ComparisonEvidence) map[string]ComparisonBucket {
	mut index := map[string]ComparisonBucket{}
	for i, key in *keys {
		if used[i] { continue }
		anchor := key.at(evidence)
		if anchor.len == 0 { continue }
		current := index[anchor]
		index[anchor] = ComparisonBucket{ index: i, count: current.count + 1 }
	}
	return index
}

fn comparison_matches(before &[]ComparisonKey, after &[]ComparisonKey, evidence ComparisonEvidence,
	mut pairs []ComparisonPair, mut before_used []bool, mut after_used []bool) {
	left := comparison_index(before, &before_used, evidence)
	right := comparison_index(after, &after_used, evidence)
	for i, key in *before {
		if before_used[i] { continue }
		anchor := key.at(evidence)
		if left[anchor].count != 1 { continue }
		choice := right[anchor]
		if choice.count != 1 { continue }
		pairs[i] = ComparisonPair{ other: choice.index, evidence: evidence }
		before_used[i] = true
		after_used[choice.index] = true
	}
}

fn comparison_ambiguities(keys &[]ComparisonKey, used &[]bool, other &[]ComparisonKey,
	other_used &[]bool) []ComparisonAmbiguity {
	mut ambiguity := []ComparisonAmbiguity{len: keys.len}
	for evidence in [ComparisonEvidence.symbol, .exact_bytes, .masked_signature] {
		candidates := comparison_index(other, other_used, evidence)
		for i, key in *keys {
			if used[i] || ambiguity[i].count > 0 { continue }
			count := candidates[key.at(evidence)].count
			if count > 0 { ambiguity[i] = ComparisonAmbiguity{ evidence: evidence, count: count } }
		}
	}
	return ambiguity
}

fn comparison_function(function &discover.Function) ComparedFunction {
	return ComparedFunction{
		va:           function.address
		address:      '0x${function.address:x}'
		name:         function.name.clone()
		source:       function.source.clone()
		instructions: function.instructions.len
	}
}

fn comparison_code(before &ComparisonKey, after &ComparisonKey) string {
	if before.raw.len == 0 || after.raw.len == 0 { return 'unavailable' }
	if before.raw == after.raw { return 'identical_bytes' }
	if before.masked.len > 0 && before.masked == after.masked { return 'same_masked_signature' }
	return 'different'
}

// Compare discovered functions without decompiling them. Matching is one-to-one
// and uses unique anchors among the functions remaining in each pass.
pub fn compare(before &Session, after &Session) !ProgramComparison {
	abi := image_abi(&before.img)
	if before.img.arch != after.img.arch || abi != image_abi(&after.img) {
		return error('compare requires matching architectures and calling conventions')
	}
	left := comparison_keys(before)
	right := comparison_keys(after)
	mut pairs := []ComparisonPair{len: left.len, init: ComparisonPair{}}
	mut before_used := []bool{len: left.len}
	mut after_used := []bool{len: right.len}
	for evidence in [ComparisonEvidence.symbol, .exact_bytes, .masked_signature] {
		comparison_matches(&left, &right, evidence, mut pairs, mut before_used, mut after_used)
	}
	left_ambiguity := comparison_ambiguities(&left, &before_used, &right, &after_used)
	right_ambiguity := comparison_ambiguities(&right, &after_used, &left, &before_used)
	mut rows := []FunctionComparison{cap: left.len + right.len}
	for i, function in before.program.functions {
		pair := pairs[i]
		if pair.other >= 0 {
			target := &after.program.functions[pair.other]
			rows << FunctionComparison{
				before:   comparison_function(&function)
				after:    comparison_function(target)
				status:   'matched'
				evidence: pair.evidence.str()
				code:     comparison_code(&left[i], &right[pair.other])
				moved:    target.address != function.address
			}
		} else {
			ambiguity := left_ambiguity[i]
			rows << FunctionComparison{
				before:     comparison_function(&function)
				status:     if ambiguity.count > 0 { 'ambiguous' } else { 'removed' }
				evidence:   ambiguity.evidence.str()
				candidates: ambiguity.count
			}
		}
	}
	for i, function in after.program.functions {
		if after_used[i] { continue }
		ambiguity := right_ambiguity[i]
		rows << FunctionComparison{
			after:      comparison_function(&function)
			status:     if ambiguity.count > 0 { 'ambiguous' } else { 'added' }
			evidence:   ambiguity.evidence.str()
			candidates: ambiguity.count
		}
	}
	return ProgramComparison{
		before:       before.path.clone()
		after:        after.path.clone()
		architecture: before.img.arch.str()
		abi:          abi.str()
		functions:    rows
	}
}
