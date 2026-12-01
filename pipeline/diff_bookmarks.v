// SPDX-License-Identifier: MIT
module pipeline

import project

pub struct BookmarkChange implements IClone {
pub:
	address string
	status  string
	before  ?project.BookmarkRow @[json_null]
	after   ?project.BookmarkRow @[json_null]
}

struct DiffBookmark implements IClone {
	coordinate string
	bookmark   project.Bookmark
}

fn diff_bookmark_entries(entries &[]project.Bookmark, origin u64, window bool, start u64, end u64, mut rows map[string]DiffBookmark) {
	for entry in *entries {
		if window && (entry.address < origin || entry.address - origin < start
			|| entry.address - origin >= end) {
			continue
		}
		coordinate := diff_address_relative(entry.address, origin)
		key := '${coordinate}:${entry.kind.len}:${entry.kind}${entry.category}'
		rows[key] = DiffBookmark{ coordinate: coordinate, bookmark: entry.clone() }
	}
}

fn diff_bookmark_sets(before &map[string]DiffBookmark, after &map[string]DiffBookmark) []BookmarkChange {
	mut keys := before.keys()
	for key in after.keys() {
		if key !in *before { keys << key.clone() }
	}
	keys.sort()
	mut changes := []BookmarkChange{}
	for key in keys {
		left := (*before)[key] or {
			right := (*after)[key].clone()
			changes << BookmarkChange{ address: right.coordinate.clone(), status: 'added', after: right.bookmark.row() }
			continue
		}
		right := (*after)[key] or {
			changes << BookmarkChange{ address: left.coordinate.clone(), status: 'removed', before: left.bookmark.row() }
			continue
		}
		if left.bookmark.comment != right.bookmark.comment {
			changes << BookmarkChange{ address: left.coordinate.clone(), status: 'changed', before: left.bookmark.row(), after: right.bookmark.row() }
		}
	}
	return changes
}
