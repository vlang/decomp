// SPDX-License-Identifier: MIT
module pipeline

import crypto.sha256
import discover
import encoding.binary
import image
import libid
import project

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
	analyst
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
		.analyst { '' }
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
	rejected &map[string]bool, mut pairs []ComparisonPair, mut before_used []bool, mut after_used []bool) {
	left := comparison_index(before, &before_used, evidence)
	right := comparison_index(after, &after_used, evidence)
	for i, key in *before {
		if before_used[i] { continue }
		anchor := key.at(evidence)
		if left[anchor].count != 1 { continue }
		choice := right[anchor]
		if choice.count != 1 { continue }
		if '${i}:${choice.index}' in *rejected { continue }
		pairs[i] = ComparisonPair{ other: choice.index, evidence: evidence }
		before_used[i] = true
		after_used[choice.index] = true
	}
}

fn comparison_ambiguities(keys &[]ComparisonKey, used &[]bool, other &[]ComparisonKey,
	other_used &[]bool, rejected &map[int][]int) []ComparisonAmbiguity {
	mut ambiguity := []ComparisonAmbiguity{len: keys.len}
	for evidence in [ComparisonEvidence.symbol, .exact_bytes, .masked_signature] {
		candidates := comparison_index(other, other_used, evidence)
		for i, key in *keys {
			if used[i] || ambiguity[i].count > 0 { continue }
			anchor := key.at(evidence)
			mut count := candidates[anchor].count
			for other_index in (*rejected)[i] {
				if !(*other_used)[other_index] && (*other)[other_index].at(evidence) == anchor {
					count--
				}
			}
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
	return compare_decisions(before, after, &project.MatchDecisions{})
}

pub fn comparison_identity(before &Session, after &Session) project.MatchDecisions {
	return project.MatchDecisions{
		before_sha256: sha256.sum(before.img.source_bytes()).hex()
		after_sha256:  sha256.sum(after.img.source_bytes()).hex()
		before_loader: before.img.load_spec.clone()
		after_loader:  after.img.load_spec.clone()
		architecture:  before.img.arch.str()
		abi:           image_abi(&before.img).str()
	}
}

// Explicit decisions are resolved first; rejected pairs never become automatic
// matches. The code identity still comes from bytes, never from the analyst.
pub fn compare_decisions(before &Session, after &Session, decisions &project.MatchDecisions) !ProgramComparison {
	abi := image_abi(&before.img)
	if before.img.arch != after.img.arch || abi != image_abi(&after.img) {
		return error('compare requires matching architectures and calling conventions')
	}
	left := comparison_keys(before)
	right := comparison_keys(after)
	mut pairs := []ComparisonPair{len: left.len, init: ComparisonPair{}}
	mut before_used := []bool{len: left.len}
	mut after_used := []bool{len: right.len}
	mut rejected := map[string]bool{}
	mut rejected_left := map[int][]int{}
	mut rejected_right := map[int][]int{}
	if decisions.before_sha256.len > 0 || decisions.after_sha256.len > 0 || decisions.entries.len > 0 {
		decisions.validate()!
		identity := comparison_identity(before, after)
		if identity.before_sha256 != decisions.before_sha256 || identity.after_sha256 != decisions.after_sha256
			|| identity.before_loader != decisions.before_loader || identity.after_loader != decisions.after_loader
			|| identity.architecture != decisions.architecture || identity.abi != decisions.abi {
			return error('match decisions belong to different binaries, loader configurations, architecture, or ABI')
		}
		for entry in decisions.entries {
			from := project.parse_address(&entry.before)!
			to := project.parse_address(&entry.after)!
			i := before.program.function_at(from) or { return error('match source ${entry.before} is not a function entry') }
			j := after.program.function_at(to) or { return error('match destination ${entry.after} is not a function entry') }
			if entry.decision == 'accept' {
				pairs[i] = ComparisonPair{ other: j, evidence: .analyst }
				before_used[i] = true
				after_used[j] = true
			} else {
				rejected['${i}:${j}'] = true
				mut left_rejections := rejected_left[i].clone()
				left_rejections << j
				rejected_left[i] = left_rejections
				mut right_rejections := rejected_right[j].clone()
				right_rejections << i
				rejected_right[j] = right_rejections
			}
		}
	}
	for evidence in [ComparisonEvidence.symbol, .exact_bytes, .masked_signature] {
		comparison_matches(&left, &right, evidence, &rejected, mut pairs, mut before_used, mut after_used)
	}
	left_ambiguity := comparison_ambiguities(&left, &before_used, &right, &after_used, &rejected_left)
	right_ambiguity := comparison_ambiguities(&right, &after_used, &left, &before_used, &rejected_right)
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
