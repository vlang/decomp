// SPDX-License-Identifier: MIT
module project

import json2

pub struct MatchDecision implements IClone {
pub:
	before_sha256         string
	after_sha256          string
	before_input_identity string
	after_input_identity  string
	before                string
	after                 string
	action                string
	by                    string
	note                  string
}

pub fn (decision &MatchDecision) key() string {
	return '${decision.before_sha256}:${decision.after_sha256}:${decision.before_input_identity}:${decision.after_input_identity}:${decision.before}:${decision.after}'
}

pub fn parse_match_decision(text &string) !MatchDecision {
	_ := project_json(text)!
	decision := json2.decode[MatchDecision](*text, strict: true)!
	if !valid_revision(&decision.before_sha256) || !valid_revision(&decision.after_sha256) {
		return error('match decisions must identify both binaries by SHA-256')
	}
	for identity in [decision.before_input_identity, decision.after_input_identity] {
		if identity != '' && !valid_revision(&identity) {
			return error('invalid match input interpretation identity')
		}
	}
	before := parse_address(&decision.before)!
	after := parse_address(&decision.after)!
	if decision.action !in ['accept', 'reject', 'clear'] {
		return error('match action must be accept, reject, or clear')
	}
	if decision.by.len > 4096 || decision.note.len > 65536 {
		return error('match provenance is too long')
	}
	return MatchDecision{
		before_sha256:         decision.before_sha256.clone()
		after_sha256:          decision.after_sha256.clone()
		before_input_identity: decision.before_input_identity.clone()
		after_input_identity:  decision.after_input_identity.clone()
		before:                '0x${before:x}'
		after:                 '0x${after:x}'
		action:                decision.action.clone()
		by:                    decision.by.clone()
		note:                  decision.note.clone()
	}
}

pub fn parse_match_decisions(text string) ![]MatchDecision {
	if text.len > 16 * 1024 * 1024 { return error('match decisions exceed 16 MiB') }
	mut decisions := map[string]MatchDecision{}
	for line in text.split_into_lines() {
		if line.trim_space() == '' { continue }
		decision := parse_match_decision(&line)!
		if decision.action == 'clear' {
			decisions.delete(decision.key())
		} else {
			decisions[decision.key()] = decision
		}
	}
	mut keys := decisions.keys()
	keys.sort()
	mut result := []MatchDecision{}
	mut left := map[string]bool{}
	mut right := map[string]bool{}
	for key in keys {
		decision := decisions[key].clone()
		if decision.action == 'accept' {
			pair := '${decision.before_sha256}:${decision.after_sha256}:${decision.before_input_identity}:${decision.after_input_identity}'
			l := '${pair}:${decision.before}'
			r := '${pair}:${decision.after}'
			if l in left || r in right {
				return error('accepted function matches must be one-to-one')
			}
			left[l] = true
			right[r] = true
		}
		result << decision
	}
	return result
}

pub fn (p &Project) match_decisions() ![]MatchDecision {
	if p.path == '' { return []MatchDecision{} }
	path := regular_project_file(&p.path, 'matches.jsonl')!
	text := read_bounded(path, 16 * 1024 * 1024, true)!
	return parse_match_decisions(text)
}

// Accepting a new pair explicitly corrects any accepted match for either end.
// The superseded pairs remain rejected so automatic matching cannot reintroduce them.
pub fn (p &Project) set_match_decision(decision &MatchDecision, expected &string, abi TargetAbi) ! {
	if !p.verified || decision.after_sha256 != p.sha256 || decision.after_input_identity != p.input_identity {
		return error('match decisions require the verified destination binary')
	}
	current := p.snapshot(abi, '', '')!
	if expected.len == 0 || current.revision != *expected {
		return error('match decisions changed; supply the current --expect-state revision')
	}
	entries := p.match_decisions()!
	result := update_match_decisions(&entries, decision)!
	mut lines := []string{}
	for entry in result { lines << json2.encode(entry) }
	text := if lines.len == 0 { '' } else { lines.join('\n') + '\n' }
	_ := parse_match_decisions(text.clone())!
	replace_state_text(&p.path, 'matches.jsonl', &text)!
}

// Preview the same correction rules used by persisted decisions.
pub fn update_match_decisions(entries &[]MatchDecision, decision &MatchDecision) ![]MatchDecision {
	line := json2.encode(decision)
	validated := parse_match_decision(&line)!
	mut result := []MatchDecision{}
	for previous in *entries {
		if previous.key() == validated.key() { continue }
		if validated.action == 'accept' && previous.action == 'accept'
			&& previous.before_sha256 == validated.before_sha256
			&& previous.after_sha256 == validated.after_sha256
			&& previous.before_input_identity == validated.before_input_identity
			&& previous.after_input_identity == validated.after_input_identity
			&& (previous.before == validated.before || previous.after == validated.after) {
			result << MatchDecision{ ...previous, action: 'reject', by: validated.by.clone(), note: 'Superseded by accepted pair ${validated.before} -> ${validated.after}. ${validated.note}' }
		} else {
			result << previous.clone()
		}
	}
	if validated.action != 'clear' { result << validated }
	return result
}
