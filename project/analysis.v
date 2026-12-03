// SPDX-License-Identifier: MIT
// Explicit analysis assumptions are kept separate from presentation annotations.
module project

import crypto.sha256
import ir
import os
import strconv
import time

pub enum AnalysisKind {
	function
	code
	data
	noreturn
	jump
	call
	signature
	call_signature
}

pub struct AnalysisStorage implements IClone {
pub:
	register string
	stack    ?i64
	bits     int    = 64
	class    string = 'integer'
	name     string
}

pub struct AnalysisRecord implements IClone {
pub:
	kind                AnalysisKind
	address             u64
	end                 u64
	targets             []u64
	complete            bool
	table_address       u64
	table_count         int
	table_entry_size    int = 8
	table_relative      bool
	table_relative_base u64
	table_shift         int
	noreturn            ?bool
	abi                 string
	params              []AnalysisStorage
	result              ?AnalysisStorage
	clobbers            []string
	has_clobbers        bool
	variadic            bool
	delete              bool
	by                  string
	note                string
	text                string
pub mut:
	line int
}

const analysis_bytes_limit = 16 * 1024 * 1024

pub fn (record &AnalysisRecord) key() string {
	return '${record.kind}:0x${record.address:x}'
}

pub fn (record &AnalysisRecord) provenance() string {
	mut source := 'analysis.jsonl:${record.line} ${record.kind} at 0x${record.address:x}'
	if record.by.len > 0 { source += ' by ${record.by}' }
	if record.note.len > 0 { source += ': ${record.note}' }
	return source
}

fn analysis_keys(doc &ProjectJson, object int, allowed []string) ! {
	if doc.nodes[object].kind != .object { return error('analysis record must be an object') }
	mut child := doc.nodes[object].first
	for child >= 0 {
		if doc.nodes[child].key !in allowed {
			return error('unsupported analysis key ${doc.nodes[child].key}')
		}
		child = doc.nodes[child].next
	}
}

fn analysis_text(doc &ProjectJson, object int, key string, required bool) !string {
	id := doc.member(object, key) or {
		if required { return error('analysis record needs ${key}') }
		return ''
	}
	return annotation_text(&doc.nodes[id])
}

fn analysis_address(doc &ProjectJson, object int, key string, required bool) !u64 {
	if doc.member(object, key) == none && !required { return 0 }
	text := analysis_text(doc, object, key, true)!
	return parse_address(&text)
}

fn analysis_bool(doc &ProjectJson, object int, key string) !bool {
	id := doc.member(object, key) or { return false }
	if doc.nodes[id].kind != .boolean { return error('${key} must be a boolean') }
	return doc.nodes[id].text == 'true'
}

fn analysis_uint(doc &ProjectJson, object int, key string, fallback int, maximum int) !int {
	id := doc.member(object, key) or { return fallback }
	number := unsigned_json(&doc.nodes[id])!
	if number > u64(maximum) { return error('${key} exceeds ${maximum}') }
	return int(number)
}

fn analysis_strings(doc &ProjectJson, object int, key string, maximum int) ![]string {
	id := doc.member(object, key) or { return []string{} }
	if doc.nodes[id].kind != .array { return error('${key} must be an array') }
	mut result := []string{}
	mut child := doc.nodes[id].first
	for child >= 0 {
		if result.len >= maximum { return error('${key} exceeds ${maximum} entries') }
		result << annotation_text(&doc.nodes[child])!
		child = doc.nodes[child].next
	}
	return result
}

fn analysis_storage(doc &ProjectJson, id int, result bool) !AnalysisStorage {
	analysis_keys(doc, id, ['register', 'stack', 'bits', 'class', 'name'])!
	register := analysis_text(doc, id, 'register', false)!
	mut stack := ?i64(none)
	if stack_id := doc.member(id, 'stack') {
		text := integer_json(&doc.nodes[stack_id])!
		stack = strconv.parse_int(text, 10, 64)!
	}
	if register.len > 0 && stack != none {
		return error('storage selects register or stack, not both')
	}
	if result && stack != none {
		return error('result storage must be a register or null for void')
	}
	bits := analysis_uint(doc, id, 'bits', 64, 64)!
	if bits !in [8, 16, 32, 64] { return error('storage bits must be 8, 16, 32, or 64') }
	class_text := analysis_text(doc, id, 'class', false)!
	class := if class_text.len == 0 { 'integer' } else { class_text.clone() }
	if class !in ['integer', 'pointer', 'floating'] {
		return error('unknown storage class ${class}')
	}
	if class == 'floating' && bits !in [32, 64] {
		return error('floating storage must be 32 or 64 bits')
	}
	if class == 'pointer' && bits != 64 { return error('pointer storage must be 64 bits') }
	name := analysis_text(doc, id, 'name', false)!
	if name.len > 0 && !valid_identifier(&name) { return error('invalid parameter name ${name}') }
	return AnalysisStorage{ register: register, stack: stack, bits: bits, class: class, name: name }
}

// Remove whitespace outside strings without changing exact integer tokens.
fn compact_analysis_json(text &string) string {
	mut out := []u8{cap: text.len}
	mut quoted := false
	mut escaped := false
	for b in text.bytes() {
		if quoted {
			out << b
			if escaped {
				escaped = false
			} else if b == `\\` {
				escaped = true
			} else if b == `"` {
				quoted = false
			}
		} else if b == `"` {
			quoted = true
			out << b
		} else if b !in [` `, `\t`, `\r`, `\n`] {
			out << b
		}
	}
	return out.bytestr()
}

pub fn parse_analysis_record(text &string) !AnalysisRecord {
	if text.len > 256 * 1024 { return error('analysis record exceeds 256 KiB') }
	doc := project_json(text)!
	kind_text := analysis_text(&doc, 0, 'kind', true)!
	kind := match kind_text {
		'function' { AnalysisKind.function }
		'code' { AnalysisKind.code }
		'data' { AnalysisKind.data }
		'noreturn' { AnalysisKind.noreturn }
		'jump' { AnalysisKind.jump }
		'call' { AnalysisKind.call }
		'signature' { AnalysisKind.signature }
		'call_signature' { AnalysisKind.call_signature }
		else { return error('unknown analysis kind ${kind_text}') }
	}
	deleted := analysis_bool(&doc, 0, 'delete')!
	mut allowed := ['kind', 'address', 'delete', 'by', 'note']
	if !deleted {
		allowed << match kind {
			.function, .code, .data { ['end'] }
			.noreturn { ['noreturn'] }
			.jump {
				['targets', 'complete', 'table', 'count', 'entry_size', 'relative_base', 'shift']
			}
			.call { ['targets', 'complete'] }
			.signature, .call_signature {
				['abi', 'params', 'result', 'clobbers', 'variadic', 'noreturn']
			}
		}
	}
	analysis_keys(&doc, 0, allowed)!
	address := analysis_address(&doc, 0, 'address', true)!
	by := analysis_text(&doc, 0, 'by', false)!
	note := analysis_text(&doc, 0, 'note', false)!
	raw := compact_analysis_json(text)
	if deleted {
		return AnalysisRecord{ kind: kind, address: address, delete: true, by: by, note: note, text: raw }
	}
	end := analysis_address(&doc, 0, 'end', kind in [.code, .data])!
	if (kind in [.code, .data] || doc.member(0, 'end') != none) && end <= address {
		return error('end must be an exclusive address after address')
	}
	noreturn := if doc.member(0, 'noreturn') != none {
		?bool(analysis_bool(&doc, 0, 'noreturn')!)
	} else {
		?bool(none)
	}
	if kind == .noreturn && noreturn == none {
		return error('noreturn record needs a boolean noreturn')
	}
	complete := analysis_bool(&doc, 0, 'complete')!
	mut targets := []u64{}
	for target in analysis_strings(&doc, 0, 'targets', 4096)! { targets << parse_address(&target)! }
	table := analysis_address(&doc, 0, 'table', false)!
	count := analysis_uint(&doc, 0, 'count', 0, 4096)!
	entry_size := analysis_uint(&doc, 0, 'entry_size', 8, 8)!
	shift := analysis_uint(&doc, 0, 'shift', 0, 3)!
	has_table := doc.member(0, 'table') != none
	if kind in [.call, .jump] {
		if (targets.len > 0) == has_table {
			return error('supply either targets or a bounded table')
		}
		if has_table && (count < 1 || entry_size !in [1, 2, 4, 8]) {
			return error('table needs count 1..4096 and entry_size 1, 2, 4, or 8')
		}
		if !has_table && (doc.member(0, 'count') != none || doc.member(0, 'entry_size') != none || doc.member(0, 'relative_base') != none || doc.member(0, 'shift') != none) {
			return error('table settings require table')
		}
	}
	relative := doc.member(0, 'relative_base') != none
	base := analysis_address(&doc, 0, 'relative_base', false)!
	mut params := []AnalysisStorage{}
	mut result := ?AnalysisStorage(none)
	if kind in [.signature, .call_signature] {
		params_id := doc.member(0, 'params') or { return error('signature needs params') }
		if doc.nodes[params_id].kind != .array { return error('params must be an array') }
		mut child := doc.nodes[params_id].first
		for child >= 0 {
			if params.len >= 32 { return error('at most 32 parameters') }
			params << analysis_storage(&doc, child, false)!
			child = doc.nodes[child].next
		}
		result_id := doc.member(0, 'result') or { return error('signature needs result (null for void)') }
		if doc.nodes[result_id].kind != .null_ { result = analysis_storage(&doc, result_id, true)! }
	}
	abi := analysis_text(&doc, 0, 'abi', false)!
	if abi !in ['', 'sysv', 'win64', 'aapcs64', 'darwin_arm64', 'windows_arm64'] {
		return error('unknown ABI ${abi}')
	}
	variadic := analysis_bool(&doc, 0, 'variadic')!
	return AnalysisRecord{
		kind:                kind
		address:             address
		end:                 end
		targets:             targets
		complete:            complete
		table_address:       table
		table_count:         count
		table_entry_size:    entry_size
		table_relative:      relative
		table_relative_base: base
		table_shift:         shift
		noreturn:            noreturn
		abi:                 abi
		params:              params
		result:              result
		clobbers:            analysis_strings(&doc, 0, 'clobbers', ir.register_count)!
		has_clobbers:        doc.member(0, 'clobbers') != none
		variadic:            variadic
		by:                  by
		note:                note
		text:                raw
	}
}

pub fn parse_analysis_records(text &string) ![]AnalysisRecord {
	if text.len > analysis_bytes_limit { return error('analysis batch exceeds 16 MiB') }
	doc := project_json(text)!
	if doc.nodes[0].kind == .object { return [parse_analysis_record(text)!] }
	if doc.nodes[0].kind != .array { return error('analysis input must be a record or array') }
	mut result := []AnalysisRecord{}
	mut child := doc.nodes[0].first
	for child >= 0 {
		if result.len >= 1024 { return error('at most 1024 analysis overrides per batch') }
		line := text[doc.nodes[child].start..doc.nodes[child].end].clone()
		result << parse_analysis_record(&line)!
		child = doc.nodes[child].next
	}
	if result.len == 0 { return error('analysis batch is empty') }
	return result
}

fn (mut p Project) read_analysis() ! {
	path := regular_project_file(&p.path, 'analysis.jsonl')!
	p.analysis_text = read_bounded(path, analysis_bytes_limit, true)!
	if p.analysis_text.len > 0 && !p.verified {
		return error('analysis overrides require the original binary identity; --force only permits presentation assertions')
	}
	for index, line in p.analysis_text.split_into_lines() {
		if line.trim_space().len == 0 || line.trim_space().starts_with('//') { continue }
		mut record := parse_analysis_record(&line) or { return error('analysis.jsonl:${index + 1}: ${err.msg()}') }
		record.line = index + 1
		p.analysis_records << record
	}
}

pub fn (p &Project) effective_analysis() []AnalysisRecord {
	mut records := map[string]AnalysisRecord{}
	for record in p.analysis_records {
		key := record.key()
		if record.delete { records.delete(key) } else { records[key] = record.clone() }
	}
	mut keys := records.keys()
	keys.sort()
	mut result := []AnalysisRecord{cap: keys.len}
	for key in keys { result << records[key].clone() }
	return result
}

pub fn (p &Project) analysis_revision() string {
	return sha256.sum(p.analysis_text.bytes()).hex()
}

pub fn (mut p Project) apply_analysis(records &[]AnalysisRecord) ! {
	if !p.verified { return error('analysis overrides require a verified project') }
	for record in *records {
		mut parsed := parse_analysis_record(&record.text)!
		if p.analysis_text.len > 0 && !p.analysis_text.ends_with('\n') { p.analysis_text += '\n' }
		parsed.line = p.analysis_text.count('\n') + 1
		p.analysis_text += parsed.text + '\n'
		p.analysis_records << parsed
	}
	if p.analysis_text.len > analysis_bytes_limit {
		return error('analysis log would exceed 16 MiB')
	}
}

// Publish only after the caller has validated and prepared the replacement
// analysis while holding the shared project edit lock.
pub fn (p &Project) write_analysis(expected &string) ! {
	if !p.verified { return error('analysis overrides require a verified project') }
	file := regular_project_file(&p.path, 'analysis.jsonl')!
	previous := read_bounded(file.clone(), analysis_bytes_limit, true)!
	if sha256.sum(previous.bytes()).hex() != *expected {
		return error('analysis.jsonl changed on disk; reload overrides before saving')
	}
	dir := os.join_path(p.path, '.analysis-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir.clone(), mode: 0o700)!
	defer { os.rmdir_all(dir) or {} }
	staged := stage_project_file(&dir, 'analysis.jsonl', &p.analysis_text, &file)!
	replace_project_file(&staged, &file)!
}
