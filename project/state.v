module project

import json2
import os

fn read_bounded(path string, limit u64, optional bool) !string {
	if !os.exists(path) && optional { return '' }
	if os.file_size(path) > limit { return error('${path} exceeds ${limit} bytes') }
	return os.read_file(path)
}

fn (mut p Project) read_annotations() ! {
	text := read_bounded(os.join_path(p.path, 'annotations.jsonl'), annotation_bytes_limit, true)!
	p.next_line = text.count('\n') + 1
	if text.len > 0 && !text.ends_with('\n') { p.next_line++ }
	for i, line in text.split_into_lines() {
		trimmed := line.trim_space()
		if trimmed.len == 0 || trimmed.starts_with('//') { continue }
		if line.len > 1024 * 1024 {
			p.diagnostics << 'annotations.jsonl:${i + 1}: record exceeds 1 MiB'
			continue
		}
		record := parse_record(&line) or {
			p.diagnostics << 'annotations.jsonl:${i + 1}: ${err.msg()}'
			continue
		}
		p.records << record
		p.record_lines << i + 1
	}
}

fn (p &Project) record_line(index int) int {
	return if index < p.record_lines.len { p.record_lines[index] } else { index + 1 }
}

fn property_bit(key &string) u8 {
	return match *key {
		'name' { 1 }
		'sig' { 2 }
		'comment' { 4 }
		'type' { 8 }
		else { 0 }
	}
}

fn annotation_address(text &string) !u64 {
	if (!text.starts_with('0x') && !text.starts_with('0X')) || text.len < 3 || text.len > 18 {
		return error('annotation addresses must be hexadecimal strings')
	}
	for i in 2 .. text.len {
		if !(*text)[i].is_hex_digit() {
			return error('annotation addresses must be hexadecimal strings')
		}
	}
	return parse_address(text)
}

fn (r &Annotation) properties() u8 {
	mut selected := r.present
	if r.name.len > 0 { selected |= 1 }
	if r.sig.len > 0 { selected |= 2 }
	if r.comment.len > 0 { selected |= 4 }
	if r.typ.len > 0 { selected |= 8 }
	return selected
}

fn valid_identifier(text &string) bool {
	if text.len == 0 || !((*text)[0].is_letter() || (*text)[0] == `_`) { return false }
	for byte in text.bytes() { if !byte.is_alnum() && byte != `_` { return false } }
	return true
}

fn valid_annotation_name(text &string, function bool) bool {
	if text.len == 0 || text.len > 1024 { return false }
	parts := text.split('::')
	for i, part in parts {
		if valid_identifier(&part) { continue }
		if function && i == parts.len - 1 && i > 0 && part.starts_with('~') {
			name := part[1..]
			if valid_identifier(&name) { continue }
		}
		if function && i == parts.len - 1 && part.starts_with('operator') {
			operator := part[8..]
			if operator in ['+', '-', '*', '/', '%', '^', '&', '|', '~', '!', '=', '<', '>', '+=',
				'-=', '*=', '/=', '%=', '^=', '&=', '|=', '<<', '>>', '<<=', '>>=', '==', '!=',
				'<=', '>=', '<=>', '&&', '||', '++', '--', ',', '->*', '->', '()', '[]'] {
				continue
			}
		}
		return false
	}
	return true
}

fn apply_annotation(mut facts Facts, r &Annotation, line int) {
	selected := r.properties()
	all := r.delete && selected == 0
	if all || selected & 1 != 0 {
		facts.name = if r.delete { '' } else { r.name.clone() }
		facts.name_source = if r.delete {
			Provenance{}
		} else {
			Provenance{ line: line, by: r.by.clone(), note: r.note.clone(), fp: r.fp.clone(), size: r.size, metadata: r.metadata }
		}
	}
	if all || selected & 2 != 0 {
		facts.sig = if r.delete { '' } else { r.sig.clone() }
		facts.sig_source = if r.delete {
			Provenance{}
		} else {
			Provenance{ line: line, by: r.by.clone(), note: r.note.clone(), fp: r.fp.clone(), size: r.size, metadata: r.metadata }
		}
	}
	if all || selected & 4 != 0 {
		facts.comment = if r.delete { '' } else { r.comment.clone() }
		facts.comment_source = if r.delete {
			Provenance{}
		} else {
			Provenance{ line: line, by: r.by.clone(), note: r.note.clone(), fp: r.fp.clone(), size: r.size, metadata: r.metadata }
		}
	}
	if all || selected & 8 != 0 {
		facts.typ = if r.delete { '' } else { r.typ.clone() }
		facts.type_source = if r.delete {
			Provenance{}
		} else {
			Provenance{ line: line, by: r.by.clone(), note: r.note.clone(), fp: r.fp.clone(), size: r.size, metadata: r.metadata }
		}
	}
}

// Fold once for bulk validation and compaction. Keys use canonical addresses so
// differently padded spellings of one subject cannot create duplicate facts.
pub fn (p &Project) effective() map[string]Facts {
	mut result := map[string]Facts{}
	for i, r in p.records {
		subject := r.subject() or { continue }
		key := subject.key()
		mut facts := result[key].clone()
		apply_annotation(mut facts, &r, p.record_line(i))
		result[key] = facts
	}
	return result
}

fn encode_record(r &Annotation) string {
	mut fields := []string{}
	if subject := r.subject() { fields << subject_json(&subject) }
	selected := r.properties()
	if selected & 1 != 0 { fields << '"name":' + json2.encode(r.name) }
	if selected & 2 != 0 { fields << '"sig":' + json2.encode(r.sig) }
	if selected & 8 != 0 { fields << '"type":' + json2.encode(r.typ) }
	if selected & 4 != 0 { fields << '"comment":' + json2.encode(r.comment) }
	if r.delete { fields << '"delete":true' }
	if r.by.len > 0 || r.metadata & 1 != 0 { fields << '"by":' + json2.encode(r.by) }
	if r.note.len > 0 || r.metadata & 2 != 0 { fields << '"note":' + json2.encode(r.note) }
	if r.fp.len > 0 || r.metadata & 4 != 0 { fields << '"fp":' + json2.encode(r.fp) }
	if size := r.size { fields << '"size":${size}' }
	return '{' + fields.join(',') + '}'
}

fn append_line(path string, text &string) ! {
	mut needs_newline := false
	size := os.file_size(path)
	if size > 0 {
		mut previous := os.open(path)!
		defer { previous.close() }
		previous.seek(i64(size - 1), .start)!
		mut last := []u8{len: 1}
		if previous.read(mut last)! != 1 { return error('could not read final byte of ${path}') }
		needs_newline = last[0] != `\n`
	}
	mut file := os.open_append(path)!
	defer { file.close() }
	if needs_newline { file.write_string('\n')! }
	file.writeln(*text)!
}

struct CompactGroup {
mut:
	name     string
	sig      string
	comment  string
	typ      string
	by       string
	note     string
	fp       string
	size     ?u64
	metadata u8
}

fn compact_groups(facts &Facts) []CompactGroup {
	mut groups := []CompactGroup{}
	for property in ['name', 'sig', 'type', 'comment'] {
		value := match property {
			'name' { facts.name.clone() }
			'sig' { facts.sig.clone() }
			'type' { facts.typ.clone() }
			else { facts.comment.clone() }
		}
		if value.len == 0 { continue }
		source := match property {
			'name' { facts.name_source.clone() }
			'sig' { facts.sig_source.clone() }
			'type' { facts.type_source.clone() }
			else { facts.comment_source.clone() }
		}
		if groups.len == 0 || groups.last().by != source.by || groups.last().note != source.note || groups.last().fp != source.fp || groups.last().size != source.size || groups.last().metadata != source.metadata {
			groups << CompactGroup{ by: source.by.clone(), note: source.note.clone(), fp: source.fp.clone(), size: source.size, metadata: source.metadata }
		}
		index := groups.len - 1
		match property {
			'name' { groups[index].name = value.clone() }
			'sig' { groups[index].sig = value.clone() }
			'type' { groups[index].typ = value.clone() }
			else { groups[index].comment = value.clone() }
		}
	}
	return groups
}

// apply appends an already parsed record to an in-memory preview, retaining its
// physical line provenance for validation before a persistent batch append.
pub fn (mut p Project) apply(record Annotation) {
	p.records << record
	p.record_lines << p.next_line
	p.next_line++
}

pub fn append_records(path &string, records &[]Annotation) ! {
	mut lines := []string{cap: records.len}
	for record in records {
		line := encode_record(record)
		_ := parse_record(&line)!
		lines << line
	}
	if lines.len == 0 { return }
	text := lines.join('\n')
	append_line(os.join_path(*path, 'annotations.jsonl'), &text)!
}
