// SPDX-License-Identifier: MIT
module pipeline

import dataindex
import encoding.utf8

const string_preview_bytes = 256

pub struct StringSearch {
pub:
	query           string
	encoding        string
	referenced_only bool
	cursor          int
	limit           int
}

pub struct StringPage {
pub:
	strings []StringRow
	total   int
}

fn string_row(entry &dataindex.StringEntry, value string, truncated bool) StringRow {
	return StringRow{
		address:    '0x${entry.va:x}'
		length:     entry.len
		value:      value
		kind:       entry.encoding.str()
		referenced: entry.referenced
		writable:   entry.writable
		truncated:  truncated
	}
}

fn string_preview(value string) (string, bool) {
	if value.len <= string_preview_bytes { return value, false }
	mut end := string_preview_bytes
	for value[end] & 0xc0 == 0x80 { end-- }
	return value[..end].clone(), true
}

pub fn (s &Session) string_page(data &dataindex.Index, search &StringSearch) !StringPage {
	if search.cursor < 0 || search.limit < 1 || search.limit > 5000 {
		return error('invalid cursor or limit (1..5000)')
	}
	if search.encoding !in ['', 'utf8', 'utf16'] {
		return error('string encoding must be utf8 or utf16')
	}
	needle := utf8.to_lower(search.query)
	mut rows := []StringRow{cap: search.limit}
	mut total := 0
	for entry in data.strings {
		if search.referenced_only && !entry.referenced { continue }
		if search.encoding.len > 0 && entry.encoding.str() != search.encoding { continue }
		span := s.img.file_span(entry.va) or { continue }
		if entry.len > span.size { continue }
		in_page := total >= search.cursor && rows.len < search.limit
		if in_page || needle.len > 0 {
			value := dataindex.text(&s.img.data[span.offset..span.offset + entry.len], entry.encoding)
			if needle.len > 0 && !utf8.to_lower(value).contains(needle) { continue }
			if in_page {
				preview, truncated := string_preview(value)
				rows << string_row(&entry, preview, truncated)
			}
		}
		total++
	}
	if search.cursor > total { return error('string cursor is past the end of the results') }
	return StringPage{ strings: rows, total: total }
}

pub fn (s &Session) string_details(data &dataindex.Index, address u64, encoding &string) !StringRow {
	if *encoding !in ['utf8', 'utf16'] {
		return error('string encoding must be utf8 or utf16')
	}
	for entry in data.strings {
		if entry.va > address { break }
		if entry.va != address || entry.encoding.str() != *encoding { continue }
		span := s.img.file_span(entry.va) or { break }
		if entry.len > span.size { break }
		value := dataindex.text(&s.img.data[span.offset..span.offset + entry.len], entry.encoding)
		return string_row(&entry, value, false)
	}
	return error('no recovered ${*encoding} string at 0x${address:x}')
}
