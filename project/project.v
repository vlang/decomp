// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// Presentation facts and a separately validated log of explicit analysis assumptions.
module project

import crypto.sha256
import json2
import os
import strconv
import toml

pub struct Annotation implements IClone {
pub:
	func   string
	line   string
	global string
	// Structured subjects preserve the legacy address constructors above.
	target  Subject
	name    string
	sig     string
	comment string
	typ     string @[json: 'type']
	delete  bool
	by      string
	note    string
	fp      string
	size    ?u64
mut:
	present  u8
	metadata u8
}

pub struct Project {
pub:
	path           string
	binary         string
	sha256         string
	quick_hash     string
	input_identity string
	size           u64
	verified       bool
pub mut:
	types            string
	records          []Annotation
	analysis_records []AnalysisRecord
	analysis_text    string
	diagnostics      []string
mut:
	record_lines []int
	next_line    int = 1
}

pub struct Provenance implements IClone {
pub:
	line     int
	by       string
	note     string
	fp       string
	size     ?u64
	metadata u8
}

pub struct Facts implements IClone {
pub mut:
	name           string
	sig            string
	comment        string
	typ            string
	name_source    Provenance
	sig_source     Provenance
	comment_source Provenance
	type_source    Provenance
}

pub fn parse_address(text &string) !u64 {
	if text.len == 0 || text.starts_with('-') { return error('invalid address ${*text}') }
	return strconv.parse_uint(*text, 0, 64)
}

fn metadata(binary &string, bytes &[]u8) string {
	hash := sha256.sum(*bytes).hex()
	base := os.file_name(*binary)
	quick := quick_hash(bytes)
	return 'format = 1\nbinary = ${json2.encode(base)}\nsize = ${bytes.len}\nsha256 = "${hash}"\nquick_hash = "${quick}"\ncreated_by = "decomp 0.1.0 (V)"\n'
}

pub fn init(binary &string, path &string, bytes &[]u8) ! {
	identity := ''
	init_with_input_identity(binary, path, bytes, &identity)!
}

// Non-default loaders bind interpretation as well as source bytes: the same raw
// firmware at a different base/entry/ABI is a different analysis environment.
pub fn init_with_input_identity(binary &string, path &string, bytes &[]u8, identity &string) ! {
	if identity.len > 0 && !valid_revision(identity) {
		return error('input identity must be a SHA-256 revision')
	}
	if os.exists(*path) { return error('project already exists: ${*path}') }
	os.mkdir_all(*path)!
	input_metadata := if identity.len > 0 { 'input_identity = "${*identity}"\n' } else { '' }
	os.write_file(os.join_path(*path, 'project.toml'), metadata(binary, bytes) + input_metadata)!
	os.write_file(os.join_path(*path, 'annotations.jsonl'), '')!
	os.write_file(os.join_path(*path, 'types.h'), '// User-declared types are presentation assertions.\n')!
	os.write_file(os.join_path(*path, 'AGENTS.md'), '# Binary analysis project\n\nUse `decomp functions BINARY`, `decomp decompile BINARY --address 0xADDRESS`, and `decomp xrefs BINARY --address 0xADDRESS`.\n\nRecord names and comments with `decomp annotate BINARY func 0xADDRESS --name NAME --comment TEXT`. Records are appended to annotations.jsonl; the last property wins. These annotations only change presentation, never the instruction semantics. Explicit analysis corrections use `decomp analysis BINARY --from corrections.json [--dry-run]` and a separate `analysis.jsonl` log. Analysis overrides require the matching binary, are validated and reanalyzed before saving, and retain provenance. Read `docs/analysis-overrides.md` in the decomp repository for their schema. A `delete` record retracts named properties, or all properties when none are named.\n\nThe project is bound to the SHA-256 of the binary. The --force option can allow unverified presentation annotations; it never enables analysis overrides on another binary.\n')!
}

pub fn load(path &string, bytes &[]u8, force bool) !Project {
	epoch := program_read_epoch(path)!
	text := read_bounded(os.join_path(*path, 'project.toml'), 1024 * 1024, false)!
	doc := toml.parse_text(text)!
	if doc.value('format').int() != 1 { return error('unsupported project format') }
	expected := metadata_hash(&doc, 'sha256', 64, false)!
	expected_quick := metadata_hash(&doc, 'quick_hash', 16, true)!
	input_identity := metadata_hash(&doc, 'input_identity', 64, true)!
	expected_size := doc.value('size').u64()
	verified := expected_size == u64(bytes.len) && expected == sha256.sum(*bytes).hex() && (expected_quick.len == 0 || expected_quick == quick_hash(bytes))
	if !verified && !force {
		return error('project belongs to another binary (use --force to apply unverified assertions)')
	}
	mut p := Project{ path: path.clone(), binary: doc.value('binary').string(), sha256: expected, quick_hash: expected_quick, input_identity: input_identity, size: expected_size, verified: verified }
	// Transfers publish declarations before any records that refer to them.
	// Reading the log first keeps readers compatible with either snapshot.
	p.read_annotations()!
	p.read_analysis()!
	p.types = read_bounded(os.join_path(*path, 'types.h'), type_header_limit, true)!
	if program_read_epoch(path)! != epoch {
		return error('program state changed while loading; retry the read')
	}
	return p
}

pub fn (p &Project) validate_input_identity(identity &string, required bool) ! {
	if !valid_revision(identity) { return error('invalid input interpretation identity') }
	if p.input_identity == '' && !required { return }
	if p.input_identity != *identity {
		return error('project input interpretation differs (loader, processor, base, entry, or ABI); use a separate project')
	}
}

pub fn (p &Project) facts(kind &string, address u64) Facts {
	return p.facts_for(&Subject{
		kind:    match *kind {
			'func' { SubjectKind.func }
			'line' { SubjectKind.line }
			'global' { SubjectKind.global }
			else { SubjectKind.none }
		}
		address: address
	})
}

pub fn append(path &string, record &Annotation) ! {
	line := encode_record(record)
	_ := parse_record(&line)!
	append_line(os.join_path(*path, 'annotations.jsonl'), &line)!
}

pub fn append_types(path &string, declaration &string) ! {
	append_types_for_abi(path, declaration, false)!
}

pub fn (p &Project) compact(force bool) ! {
	if p.diagnostics.len > 0 && !force {
		return error('project has invalid records; correct them or use --force')
	}
	text := p.compacted()!
	file := os.join_path(p.path, 'annotations.jsonl')
	tmp := '${file}.${os.getpid()}.tmp'
	os.write_file(tmp, text)!
	os.rename(tmp, file)!
}
