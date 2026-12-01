// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-project/record.rs: stable annotation identities and their property sets.
module project

import json2
import strconv

pub enum SubjectKind {
	none
	func
	line
	global
	param
	frame
	field
}

pub struct Subject implements IClone {
pub:
	kind SubjectKind
	// The function address for parameter/frame subjects, otherwise the address.
	address u64
	index   u32
	// Signed entry-SP offset for frames, nonnegative byte offset for fields.
	offset i64
	record string
}

pub fn (s &Subject) key() string {
	address := '0x${s.address:x}'
	return s.key_at(&address)
}

// relative_key uses a signed offset for addressed subjects. Structure fields
// keep their independent identity.
pub fn (s &Subject) relative_key(origin u64) string {
	address := if s.address < origin {
		'-0x${origin - s.address:x}'
	} else {
		'0x${s.address - origin:x}'
	}
	return s.key_at(&address)
}

fn (s &Subject) key_at(address &string) string {
	return match s.kind {
		.func { 'func:${*address}' }
		.line { 'line:${*address}' }
		.global { 'global:${*address}' }
		.param { 'param:${*address}:${s.index}' }
		.frame { 'frame:${*address}:${signed_hex(s.offset)}' }
		.field { 'field:${s.record}:0x${s.offset:x}' }
		.none { '' }
	}
}

pub fn (s &Subject) function() ?u64 {
	if s.kind in [.func, .param, .frame] { return s.address }
	return none
}

fn (s &Subject) properties() u8 {
	return match s.kind {
		.func { 7 }
		.line { 4 }
		.global, .field { 13 }
		.param { 9 }
		.frame { 1 }
		.none { 0 }
	}
}

pub fn signed_hex(offset i64) string {
	if offset < 0 { return '-0x${(u64(0) - u64(offset)):x}' }
	return '0x${offset:x}'
}

// parse_frame_offset accepts the persisted hexadecimal/decimal spelling.
pub fn parse_frame_offset(text &string) !i64 {
	negative := text.starts_with('-')
	digits := if negative { text[1..] } else { text.clone() }
	if digits.len == 0 { return error('frame offset is empty') }
	hex := digits.starts_with('0x') || digits.starts_with('0X')
	number := if hex { digits[2..] } else { digits.clone() }
	if number.len == 0 || (hex && number.len > 8) || (!hex && number.len > 10) {
		return error('frame offset must be smaller than 4 GiB')
	}
	for byte in number.bytes() {
		if (hex && !byte.is_hex_digit()) || (!hex && !byte.is_digit()) {
			return error('invalid frame offset ${*text}')
		}
	}
	magnitude := strconv.parse_uint(number, if hex { 16 } else { 10 }, 64)!
	if magnitude >= u64(1) << 32 { return error('frame offset must be smaller than 4 GiB') }
	return if negative { -i64(magnitude) } else { i64(magnitude) }
}

fn validate_subject(s &Subject) ! {
	if s.kind == .none { return error('annotation has no subject') }
	if s.kind == .param && (s.index < 1 || s.index > 64) {
		return error('parameter position must be 1..64')
	}
	if s.kind == .frame && (s.offset <= -i64(4294967296) || s.offset >= i64(4294967296)) {
		return error('frame offset must be smaller than 4 GiB')
	}
	if s.kind == .field {
		if s.offset < 0 || u64(s.offset) > 0xffffffff {
			return error('field offset must be below 4 GiB')
		}
		if !valid_annotation_name(&s.record, false) { return error('field needs a structure name') }
	}
}

pub fn (r &Annotation) subject() !Subject {
	count := int(r.func.len > 0) + int(r.line.len > 0) + int(r.global.len > 0) + int(r.target.kind != .none)
	if count != 1 {
		return error('record needs exactly one func, line, global, local, or field subject')
	}
	if r.target.kind != .none {
		validate_subject(&r.target)!
		return r.target.clone()
	}
	if r.func.len > 0 { return Subject{ kind: .func, address: annotation_address(&r.func)! } }
	if r.line.len > 0 { return Subject{ kind: .line, address: annotation_address(&r.line)! } }
	return Subject{ kind: .global, address: annotation_address(&r.global)! }
}

fn subject_json(s &Subject) string {
	return match s.kind {
		.func { '"func":"0x${s.address:x}"' }
		.line { '"line":"0x${s.address:x}"' }
		.global { '"global":"0x${s.address:x}"' }
		.param { '"local":{"func":"0x${s.address:x}","param":${s.index}}' }
		.frame { '"local":{"func":"0x${s.address:x}","frame":"${signed_hex(s.offset)}"}' }
		.field { '"field":{"struct":${json2.encode(s.record)},"offset":"0x${s.offset:x}"}' }
		.none { '' }
	}
}

fn subject_compare(a &Subject, b &Subject) int {
	if a.kind != b.kind { return if int(a.kind) < int(b.kind) { -1 } else { 1 } }
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	if a.index != b.index { return if a.index < b.index { -1 } else { 1 } }
	if a.record != b.record { return if a.record < b.record { -1 } else { 1 } }
	if a.offset != b.offset { return if a.offset < b.offset { -1 } else { 1 } }
	return 0
}

pub fn (p &Project) subjects() []Subject {
	mut out := []Subject{}
	mut seen := map[string]bool{}
	for r in p.records {
		subject := r.subject() or { continue }
		key := subject.key()
		if key in seen { continue }
		seen[key] = true
		out << subject
	}
	out.sort_with_compare(subject_compare)
	return out
}

pub fn (p &Project) facts_for(subject &Subject) Facts {
	mut facts := Facts{}
	key := subject.key()
	for i, r in p.records {
		current := r.subject() or { continue }
		if current.key() == key { apply_annotation(mut facts, &r, p.record_line(i)) }
	}
	return facts
}

// new_annotation retains explicitly selected empty properties for retractions.
pub fn new_annotation(subject &Subject, properties &map[string]string, delete bool, by &string, note &string) !Annotation {
	validate_subject(subject)!
	mut fields := [subject_json(subject)]
	for key in ['name', 'sig', 'type', 'comment'] {
		if key in *properties {
			fields << json2.encode(key.clone()) + ':' + json2.encode((*properties)[key])
		}
	}
	for key in properties.keys() {
		if property_bit(&key) == 0 { return error('unsupported property ${key}') }
	}
	if delete { fields << '"delete":true' }
	if by.len > 0 { fields << '"by":' + json2.encode(*by) }
	if note.len > 0 { fields << '"note":' + json2.encode(*note) }
	line := '{' + fields.join(',') + '}'
	return parse_record(&line)
}

// with_fingerprint stamps a bound record without losing selected empty
// retractions or optional provenance fields.
pub fn (r &Annotation) with_fingerprint(fp string, size u64) Annotation {
	return Annotation{
		func:     r.func.clone()
		line:     r.line.clone()
		global:   r.global.clone()
		target:   r.target.clone()
		name:     r.name.clone()
		sig:      r.sig.clone()
		comment:  r.comment.clone()
		typ:      r.typ.clone()
		delete:   r.delete
		by:       r.by.clone()
		note:     r.note.clone()
		fp:       fp
		size:     size
		present:  r.present
		metadata: r.metadata | 12
	}
}
