// SPDX-License-Identifier: MIT
// Conservative structural candidates; similarity is never proof of equivalence.
module pipeline

import crypto.sha256
import discover
import math
import project

pub struct FunctionFeatures implements IClone {
pub:
	binary_sha256  string
	input_identity string
	binary         string
	architecture   string
	abi            string
	address        string
	name           string
	instructions   int
	blocks         int
	operations     map[string]int
	graph          map[string]int
}

pub struct SimilarityIndex implements IClone {
pub:
	format    string = 'decomp-function-index'
	version   int    = 1
	functions []FunctionFeatures
}

pub struct SimilarityCandidate implements IClone {
pub:
	before   SimilarityFunction
	after    SimilarityFunction
	score    f64
	evidence string = 'instruction_shape_and_cfg'
	status   string = 'candidate_requires_review'
}

pub struct SimilarityFunction implements IClone {
pub:
	binary_sha256  string
	input_identity string
	binary         string
	architecture   string
	abi            string
	address        string
	name           string
	instructions   int
	blocks         int
}

fn (function &FunctionFeatures) summary() SimilarityFunction {
	return SimilarityFunction{
		binary_sha256:  function.binary_sha256.clone()
		input_identity: function.input_identity.clone()
		binary:         function.binary.clone()
		architecture:   function.architecture.clone()
		abi:            function.abi.clone()
		address:        function.address.clone()
		name:           function.name.clone()
		instructions:   function.instructions
		blocks:         function.blocks
	}
}

fn comparison_features(function &discover.Function, binary_hash &string, identity &string, path &string,
	architecture &string, abi &string) ?FunctionFeatures {
	if function.invalid || function.unknown_flow || function.instructions.len < 8 { return none }
	mut operations := map[string]int{}
	mut graph := map[string]int{}
	mut previous := ''
	mut count := 0
	for instruction in function.instructions {
		if instruction.mnemonic == 'nop' { continue }
		if instruction.mnemonic == '' || instruction.arm_unknown { return none }
		mut operands := []string{}
		for operand in instruction.operands {
			if !operand.visible { continue }
			value := if operand.kind == .imm && !operand.is_relative && operand.immediate <= 1 {
				'=${operand.immediate}'
			} else {
				''
			}
			operands << '${operand.kind}:${operand.width}:${operand.read}:${operand.write}${value}'
		}
		shape := '${instruction.mnemonic}:${operands.join(',')}'
		operations['op:${shape}']++
		if previous != '' { operations['pair:${previous}|${shape}']++ }
		previous = shape
		count++
	}
	if count < 8 { return none }
	for block in function.blocks { graph['${block.end}:${block.edges.len}']++ }
	for call in function.calls {
		graph['call:${call.indirect}:${call.tail}']++
		if call.name != '' && !call.name.starts_with('sub_') { graph['callee:${call.name}']++ }
	}
	return FunctionFeatures{
		binary_sha256:  binary_hash.clone()
		input_identity: identity.clone()
		binary:         path.clone()
		architecture:   architecture.clone()
		abi:            abi.clone()
		address:        '0x${function.address:x}'
		name:           function.name.clone()
		instructions:   count
		blocks:         function.blocks.len
		operations:     operations
		graph:          graph
	}
}

pub fn similarity_index(session &Session) SimilarityIndex {
	hash := sha256.sum(session.img.source_bytes()).hex()
	identity := session.img.input_identity()
	architecture := session.img.arch.str()
	// Persist the shared project ABI spelling, not the internal IR's `sysv` alias.
	abi := image_project_abi(&session.img).str()
	mut functions := []FunctionFeatures{}
	for function in session.program.functions {
		features := comparison_features(&function, &hash, &identity, &session.path, &architecture, &abi) or { continue }
		functions << features
	}
	return SimilarityIndex{ functions: functions }
}

pub fn (index &SimilarityIndex) validate() ! {
	if index.format != 'decomp-function-index' || index.version != 1 {
		return error('unsupported function similarity index')
	}
	if index.functions.len > 100000 { return error('function index exceeds 100000 entries') }
	mut seen := map[string]bool{}
	for function in index.functions {
		address := project.parse_address(&function.address)!
		if function.binary_sha256.len != 64 || !function.binary_sha256.bytes().all(it.is_hex_digit())
			|| (function.input_identity != '' && (function.input_identity.len != 64 || !function.input_identity.bytes().all(it.is_hex_digit())))
			|| function.instructions < 8 || function.instructions > 10000000 || function.blocks < 0
			|| function.operations.len == 0 || function.operations.len > 200000 || function.graph.len > 200000
			|| function.architecture !in ['x86_64', 'aarch64']
			|| function.abi !in ['sysv_amd64', 'win64', 'aapcs64', 'darwin_arm64', 'windows_arm64']
			|| function.address != '0x${address:x}' || function.binary.len > 4096 || function.name.len > 4096 {
			return error('invalid function index entry')
		}
		identity := '${function.binary_sha256}:${function.input_identity}:${function.address}'
		if identity in seen { return error('duplicate function index entry') }
		seen[identity] = true
		for features in [&function.operations, &function.graph] {
			for key, value in *features {
				if key.len > 4096 || value < 1 || value > 20000000 {
					return error('invalid function feature')
				}
			}
		}
	}
}

pub fn merge_similarity_indexes(before &SimilarityIndex, after &SimilarityIndex) !SimilarityIndex {
	before.validate()!
	after.validate()!
	mut replaced := map[string]bool{}
	for function in after.functions {
		replaced['${function.binary_sha256}:${function.input_identity}'] = true
	}
	mut functions := []FunctionFeatures{}
	for function in before.functions {
		if '${function.binary_sha256}:${function.input_identity}' !in replaced {
			functions << function.clone()
		}
	}
	functions << after.functions.clone()
	result := SimilarityIndex{ functions: functions }
	result.validate()!
	return result
}

fn feature_overlap(left &map[string]int, right &map[string]int) f64 {
	mut intersection := i64(0)
	mut total := i64(0)
	for key, count in *left {
		other := (*right)[key]
		intersection += if count < other { count } else { other }
		total += count
	}
	for _, count in *right { total += count }
	return if total == 0 { 1.0 } else { 2.0 * f64(intersection) / f64(total) }
}

pub fn function_similarity(left &FunctionFeatures, right &FunctionFeatures) f64 {
	if left.architecture != right.architecture || left.abi != right.abi { return 0 }
	smaller := if left.instructions < right.instructions {
		left.instructions
	} else {
		right.instructions
	}
	larger := if left.instructions > right.instructions {
		left.instructions
	} else {
		right.instructions
	}
	if smaller < 8 || larger <= 0 || f64(smaller) / f64(larger) < 0.4 { return 0 }
	operations := feature_overlap(&left.operations, &right.operations)
	graph := feature_overlap(&left.graph, &right.graph)
	return 0.75 * operations + 0.20 * graph + 0.05 * f64(smaller) / f64(larger)
}

pub fn search_similarity(index &SimilarityIndex, query &FunctionFeatures, minimum f64, limit int) ![]SimilarityCandidate {
	index.validate()!
	if math.is_nan(minimum) || math.is_inf(minimum, 0) || minimum < 0.5 || minimum > 1 || limit < 1 || limit > 1000 {
		return error('similarity search needs a score in 0.5..1 and a limit in 1..1000')
	}
	mut results := []SimilarityCandidate{}
	for candidate in index.functions {
		if candidate.binary_sha256 == query.binary_sha256 && candidate.input_identity == query.input_identity && candidate.address == query.address {
			continue
		}
		score := function_similarity(query, &candidate)
		if score < minimum { continue }
		results << SimilarityCandidate{ before: query.summary(), after: candidate.summary(), score: score }
	}
	results.sort(a.score > b.score)
	if results.len > limit { results.trim(limit) }
	return results
}
