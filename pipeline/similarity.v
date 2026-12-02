// SPDX-License-Identifier: MIT
module pipeline

import crypto.sha256
import discover
import json2
import os
import project

pub struct SimilarityFunction implements IClone {
pub:
	address      string
	name         string
	instructions int
	blocks       int
	unknown_flow bool
	features     map[string]int
}

pub struct SimilarityIndex {
pub:
	format       int    = 1
	algorithm    string = 'cfg-operand-bag-v1'
	binary       string
	sha256       string
	architecture string
	abi          string
	functions    []SimilarityFunction
}

pub struct SimilarityHit {
pub:
	binary       string
	sha256       string
	address      string
	name         string
	score        f64
	instructions int
	blocks       int
	unknown_flow bool
	evidence     string = 'structural_similarity_candidate'
}

fn similarity_feature(mut features map[string]int, name string) {
	features[name] = features[name] + 1
}

// Register numbers, constants, relocation addresses and block addresses are
// deliberately omitted. CFG degree/end forms and operand shapes survive many
// register-allocation and layout changes, but remain advisory evidence.
fn similarity_function(function &discover.Function) SimilarityFunction {
	mut features := map[string]int{}
	mut blocks := map[u64]int{}
	mut incoming := map[u64]int{}
	for i, block in function.blocks { blocks[block.address] = i }
	for block in function.blocks {
		for edge in block.edges {
			if edge.target in blocks { incoming[edge.target] = incoming[edge.target] + 1 }
		}
	}
	for block in function.blocks {
		similarity_feature(mut features, 'cfg:${block.end}:${incoming[block.address]}:${block.edges.len}')
		for edge in block.edges {
			if index := blocks[edge.target] {
				similarity_feature(mut features, 'edge:${block.end}:${edge.kind}:${function.blocks[index].end}')
			} else {
				similarity_feature(mut features, 'exit:${block.end}:${edge.kind}')
			}
		}
	}
	for ins in function.instructions {
		mut operands := []string{}
		for operand in ins.operands {
			operands << '${operand.kind}:${operand.width}'
		}
		similarity_feature(mut features, 'op:${ins.mnemonic}:${operands.join(',')}')
	}
	for call in function.calls {
		similarity_feature(mut features, 'call:${call.indirect}:${call.tail}:${call.noreturn}')
	}
	return SimilarityFunction{
		address:      '0x${function.address:x}'
		name:         function.name.clone()
		instructions: function.instructions.len
		blocks:       function.blocks.len
		unknown_flow: function.unknown_flow || function.invalid
		features:     features
	}
}

pub fn (s &Session) similarity_index() SimilarityIndex {
	mut functions := []SimilarityFunction{cap: s.program.functions.len}
	for function in s.program.functions {
		if function.instructions.len == 0 { continue }
		functions << similarity_function(&function)
	}
	return SimilarityIndex{
		binary:       s.path.clone()
		sha256:       sha256.sum(s.img.source_bytes()).hex()
		architecture: s.img.arch.str()
		abi:          image_abi(&s.img).str()
		functions:    functions
	}
}

pub fn read_similarity_index(path &string) !SimilarityIndex {
	if os.file_size(*path) > 128 * 1024 * 1024 { return error('similarity index exceeds 128 MiB') }
	text := os.read_file(*path)!
	project.validate_json_keys(&text)!
	index := json2.decode[SimilarityIndex](text)!
	if index.format != 1 || index.algorithm != 'cfg-operand-bag-v1' {
		return error('unsupported similarity index format or algorithm')
	}
	if index.sha256.len != 64 || !index.sha256.bytes().all(it.is_hex_digit()) {
		return error('invalid similarity index binary identity')
	}
	mut seen := map[u64]bool{}
	for function in index.functions {
		address := project.parse_address(&function.address)!
		if address in seen { return error('duplicate function in similarity index') }
		seen[address] = true
		if function.instructions < 1 || function.blocks < 1 || function.features.len > 65536 {
			return error('invalid similarity function size')
		}
		for key, count in function.features {
			if key.len > 4096 || count < 1 || count > 10000000 {
				return error('invalid similarity feature')
			}
		}
	}
	return index
}

fn similarity_score(left &map[string]int, right &map[string]int) f64 {
	mut intersection := u64(0)
	mut combined := u64(0)
	for key, count in *left {
		other := (*right)[key]
		intersection += u64(if count < other { count } else { other })
		combined += u64(if count > other { count } else { other })
	}
	for key, count in *right { if key !in *left { combined += u64(count) } }
	return if combined == 0 { 0.0 } else { f64(intersection) / f64(combined) }
}

// Search is deterministic and bounded in output. It never establishes a match
// or authorizes transferring annotations. Cross-ISA scoring is not supported by
// this mnemonic-based feature version and fails explicitly.
pub fn (s &Session) similarity_search(address u64, index &SimilarityIndex, limit int) ![]SimilarityHit {
	if limit < 1 || limit > 1000 { return error('similarity limit must be 1..1000') }
	if index.architecture != s.img.arch.str() || index.abi != image_abi(&s.img).str() {
		return error('this similarity algorithm requires the same architecture and ABI')
	}
	function := s.program.function_at(address) or { return error('similarity query is not a function entry') }
	query := similarity_function(&s.program.functions[function])
	mut hits := []SimilarityHit{}
	for candidate in index.functions {
		score := similarity_score(&query.features, &candidate.features)
		if score <= 0 { continue }
		if hits.len == limit && score < hits.last().score { continue }
		hits << SimilarityHit{ binary: index.binary.clone(), sha256: index.sha256.clone(), address: candidate.address.clone(), name: candidate.name.clone(), score: score, instructions: candidate.instructions, blocks: candidate.blocks, unknown_flow: candidate.unknown_flow }
		hits.sort_with_compare(similarity_hit_order)
		if hits.len > limit { hits.trim(limit) }
	}
	return hits
}

fn similarity_hit_order(a &SimilarityHit, b &SimilarityHit) int {
	if a.score != b.score { return if a.score > b.score { -1 } else { 1 } }
	if a.address == b.address { return 0 }
	return if a.address < b.address { -1 } else { 1 }
}
