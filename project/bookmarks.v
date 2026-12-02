// SPDX-License-Identifier: MIT
module project

import json2
import os
import strings
import time

const bookmark_file = 'bookmarks.jsonl'
const bookmark_bytes_limit = 16 * 1024 * 1024

pub struct Bookmark implements IClone {
pub:
	address  u64
	kind     string
	category string
	comment  string
}

pub struct BookmarkRow implements IClone {
pub:
	address  string
	kind     string @[json: 'type']
	category string
	comment  string
}

pub fn (b &Bookmark) row() BookmarkRow {
	return BookmarkRow{
		address:  '0x${b.address:x}'
		kind:     b.kind.clone()
		category: b.category.clone()
		comment:  b.comment.clone()
	}
}

fn validate_bookmark(b &Bookmark) ! {
	if b.kind.trim_space().len == 0 { return error('bookmark type cannot be empty') }
	for field in [b.kind, b.category, b.comment] {
		if field.len > 65536 { return error('bookmark fields must fit in 64 KiB') }
		if field.contains('\x00') { return error('bookmark fields cannot contain NUL') }
	}
}

fn parse_bookmark(line &string) !Bookmark {
	doc := project_json(line)!
	if doc.nodes[0].kind != .object { return error('bookmark must be a JSON object') }
	mut fields := map[string]string{}
	mut node := doc.nodes[0].first
	for node >= 0 {
		item := &doc.nodes[node]
		if item.key !in ['address', 'type', 'category', 'comment'] {
			return error('unsupported bookmark key ${item.key}')
		}
		fields[item.key.clone()] = annotation_text(item)!
		node = item.next
	}
	address := fields['address'].clone()
	result := Bookmark{
		address:  annotation_address(&address)!
		kind:     fields['type'].clone()
		category: fields['category'].clone()
		comment:  fields['comment'].clone()
	}
	validate_bookmark(&result)!
	return result
}

fn bookmark_order(a &Bookmark, b &Bookmark) int {
	if a.address != b.address { return if a.address < b.address { -1 } else { 1 } }
	if a.kind != b.kind { return if a.kind < b.kind { -1 } else { 1 } }
	if a.category == b.category { return 0 }
	return if a.category < b.category { -1 } else { 1 }
}

pub fn (p &Project) bookmarks() ![]Bookmark {
	p.ensure_current_generation()!
	path := regular_project_file(&p.path, bookmark_file)!
	text := read_bounded(path, bookmark_bytes_limit, true)!
	mut entries := []Bookmark{}
	for i, line in text.split_into_lines() {
		if line.trim_space().len == 0 { continue }
		entry := parse_bookmark(&line) or { return error('${p.path}/${bookmark_file}:${i + 1}: ${err.msg()}') }
		entries << entry
	}
	entries.sort_with_compare(bookmark_order)
	sorted := entries
	for i in 1 .. sorted.len {
		if bookmark_order(&sorted[i - 1], &sorted[i]) == 0 {
			return error('${p.path}/${bookmark_file}: duplicate bookmark at 0x${sorted[i].address:x}')
		}
	}
	p.ensure_current_generation()!
	return sorted
}

// The caller holds the project edit lock. A replacement publishes one complete
// snapshot to readers and keeps repeated sets and removals idempotent.
pub fn (p &Project) edit_bookmark(bookmark &Bookmark, remove bool) ! {
	if !p.verified { return error('editing bookmarks requires a verified project') }
	validate_bookmark(bookmark)!
	mut entries := p.bookmarks()!
	mut index := -1
	for i, entry in entries {
		if bookmark_order(&entry, bookmark) == 0 {
			index = i
			break
		}
	}
	if remove {
		if index < 0 { return }
		entries.delete(index)
	} else if index >= 0 {
		if entries[index].comment == bookmark.comment { return }
		entries[index] = bookmark.clone()
	} else {
		entries << bookmark.clone()
		entries.sort_with_compare(bookmark_order)
	}
	mut buffer := strings.new_builder(1024)
	for entry in entries {
		buffer.writeln(json2.encode(entry.row()))
		if buffer.len > bookmark_bytes_limit { return error('bookmarks exceed 16 MiB') }
	}
	text := buffer.str()
	final := regular_project_file(&p.path, bookmark_file)!
	dir := os.join_path(p.path, '.bookmarks-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(dir.clone(), mode: 0o700)!
	defer { os.rmdir_all(dir) or {} }
	staged := stage_project_file(&dir, bookmark_file, &text, &final)!
	replace_project_file(&staged, &final)!
}
