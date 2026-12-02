// SPDX-License-Identifier: MIT
module project

import crypto.sha256
import json2
import os
import os.filelock
import time

pub struct MatchDecision implements IClone {
pub:
	before   string
	after    string
	decision string
	by       string
	note     string
}

// Decisions belong to an ordered pair of immutable binaries. They do not
// confer any evidence that code, types or instruction offsets are identical.
pub struct MatchDecisions implements IClone {
pub:
	format        int = 1
	before_sha256 string
	after_sha256  string
	before_loader string
	after_loader  string
	architecture  string
	abi           string
pub mut:
	entries []MatchDecision
}

pub fn (d &MatchDecisions) revision() string {
	return sha256.sum(json2.encode(d).bytes()).hex()
}

pub fn (d &MatchDecisions) validate() ! {
	if d.format != 1 { return error('unsupported match decision format') }
	if d.before_loader.len > 65536 || d.after_loader.len > 65536 {
		return error('match loader configuration is too long')
	}
	for hash in [d.before_sha256, d.after_sha256] {
		if hash.len != 64 || !hash.bytes().all(it.is_hex_digit()) {
			return error('match decisions require binary SHA-256 identities')
		}
	}
	mut pairs := map[string]bool{}
	mut left := map[u64]bool{}
	mut right := map[u64]bool{}
	if d.entries.len > 100000 { return error('too many match decisions') }
	for entry in d.entries {
		before := annotation_address(&entry.before)!
		after := annotation_address(&entry.after)!
		if entry.before != '0x${before:x}' || entry.after != '0x${after:x}' {
			return error('match addresses must use canonical hexadecimal strings')
		}
		if entry.decision !in ['accept', 'reject'] {
			return error('match decision must be accept or reject')
		}
		key := '${before:x}:${after:x}'
		if key in pairs { return error('duplicate match decision ${key}') }
		pairs[key] = true
		if entry.by.len > 1024 || entry.note.len > 65536 {
			return error('match provenance is too long')
		}
		if entry.decision == 'accept' {
			if before in left || after in right {
				return error('accepted matches must be one-to-one')
			}
			left[before] = true
			right[after] = true
		}
	}
}

pub fn read_match_decisions(path &string) !MatchDecisions {
	text := read_bounded(*path, 32 * 1024 * 1024, false)!
	validate_json_keys(&text)!
	result := json2.decode[MatchDecisions](text)!
	result.validate()!
	return result
}

pub fn (mut d MatchDecisions) decide(entry &MatchDecision) ! {
	before := annotation_address(&entry.before)!
	after := annotation_address(&entry.after)!
	if entry.decision !in ['accept', 'reject', 'clear'] {
		return error('match decision must be accept, reject, or clear')
	}
	mut next := []MatchDecision{}
	for existing in d.entries {
		if existing.before == '0x${before:x}' && existing.after == '0x${after:x}' { continue }
		// Correcting a pair explicitly supersedes either previous accepted pair.
		if entry.decision == 'accept' && existing.decision == 'accept'
			&& (existing.before == '0x${before:x}' || existing.after == '0x${after:x}') {
			continue
		}
		next << existing.clone()
	}
	if entry.decision != 'clear' {
		next << MatchDecision{ before: '0x${before:x}', after: '0x${after:x}', decision: entry.decision.clone(), by: entry.by.clone(), note: entry.note.clone() }
	}
	next.sort_with_compare(match_decision_order)
	d.entries = next
	d.validate()!
}

fn match_decision_order(a &MatchDecision, b &MatchDecision) int {
	if a.before != b.before { return if a.before < b.before { -1 } else { 1 } }
	if a.after == b.after { return 0 }
	return if a.after < b.after { -1 } else { 1 }
}

// Standalone indexes can be shared in a filesystem or version control. The
// stable lock and required previous digest prevent silent lost updates.
pub fn (d &MatchDecisions) write(path &string, expected &string) ! {
	d.validate()!
	if os.is_link(*path) { return error('match store must be a regular file') }
	lock_path := '${*path}.lock'
	mut lock_file := os.open_append(lock_path.clone())!
	lock_file.close()
	mut guard := filelock.new_file(lock_path)
	if !guard.wait_acquire(10 * time.second) {
		return error('match store edit lock is unavailable')
	}
	defer { guard.release() }
	if os.exists(*path) {
		previous := read_match_decisions(path)!
		if expected.len == 0 || previous.revision() != *expected {
			return error('match decisions changed; reload and provide the current revision')
		}
	} else if expected.len > 0 {
		return error('match decision store disappeared')
	}
	text := json2.encode(d) + '\n'
	tmp := '${*path}.${os.getpid()}.${time.now().unix_nano()}.tmp'
	defer { os.rm(tmp) or {} }
	os.write_file(tmp, text)!
	replace_project_file(&tmp, path)!
}
