// SPDX-License-Identifier: MIT
// Reanalysis is completed before a new assumption log becomes visible.
module pipeline

import json2
import os
import project

pub struct AnalysisProvenance {
pub:
	kind    string
	address string
	line    int
	by      string
	note    string
	message string
}

// The editor must remain available when a saved, syntactically valid override
// no longer binds under the chosen discovery options. Reanalysis validates the
// proposed snapshot, not the old one, so such a record can still be retracted.
pub fn analysis_project(path &string, options &Options) !Session {
	img := load_image(path, options)!
	dir := if options.project_dir.len > 0 { options.project_dir.clone() } else { '${*path}.fdproj' }
	mut p := project.Project{}
	mut has_project := false
	if !options.no_project && os.is_dir(dir) {
		source_bytes := img.source_bytes()
		p = project.load(&dir, &source_bytes, options.force)!
		input_identity := img.input_identity()
		p.validate_input_identity(&input_identity, img.requires_input_identity())!
		has_project = true
	}
	return Session{ path: path.clone(), options: options.clone(), img: img, project: p, has_project: has_project }
}

pub fn (s &Session) analysis_json(dry_run bool, written int) string {
	mut records := []string{}
	mut provenance := []AnalysisProvenance{}
	for record in s.project.effective_analysis() {
		records << record.text.clone()
		provenance << AnalysisProvenance{ kind: record.kind.str(), address: '0x${record.address:x}', line: record.line, by: record.by.clone(), note: record.note.clone(), message: record.provenance() }
	}
	revision := if s.has_project { s.project.analysis_revision() } else { '' }
	return '{"has_project":${s.has_project},"revision":${json2.encode(revision)},"records":[${records.join(',')}],"text":${json2.encode(s.project.analysis_text)},"provenance":${json2.encode(provenance)},"dry_run":${dry_run},"written":${written}}'
}

pub struct AnalysisChange {
pub mut:
	session  Session
	prepared Prepared
}

fn (s &Session) analysis_failures(prepared &Prepared) map[u64]string {
	mut failures := map[u64]string{}
	for index, function in s.program.functions {
		if message := prepared.errors[index] {
			failures[function.address] = message.clone()
			continue
		}
		_ = s.decompile_using(index, prepared) or {
			failures[function.address] = err.msg()
			continue
		}
	}
	return failures
}

// The shared project lock serializes writers. A stale editor fails before work;
// malformed bindings or newly failing functions leave disk and resident state
// unchanged. Existing failures elsewhere in the binary do not prevent a repair.
pub fn (s &Session) change_analysis(records &[]project.AnalysisRecord, expected &string, dry_run bool) !AnalysisChange {
	if s.options.no_project { return error('analysis changes are disabled by --no-project') }
	if !s.has_project { return error('no project; run project init first') }
	if records.len == 0 { return error('analysis batch is empty') }
	path := s.project.path.clone()
	mut guard := project.lock_edits(&path, dry_run)!
	defer { guard.release() }
	source_bytes := s.img.source_bytes()
	mut pending := project.load(&path, &source_bytes, false)!
	input_identity := s.img.input_identity()
	pending.validate_input_identity(&input_identity, s.img.requires_input_identity())!
	revision := pending.analysis_revision()
	if expected.len > 0 && *expected != revision {
		return error('analysis.jsonl changed on disk; reload overrides before saving')
	}
	pending.apply_analysis(records)!
	options := Options{ ...s.options, analysis_snapshot: true, analysis_records: pending.analysis_records.clone(), analysis_log: pending.analysis_text.clone() }
	mut candidate := open(&s.path, &options)!
	all := []int{len: candidate.program.functions.len, init: index}
	prepared := candidate.prepare(&all)!
	failures := candidate.analysis_failures(&prepared)
	if failures.len > 0 {
		baseline := open(&s.path, &s.options)!
		indices := []int{len: baseline.program.functions.len, init: index}
		prior := baseline.prepare(&indices)!
		previous := baseline.analysis_failures(&prior)
		for address, message in failures {
			if address !in previous || previous[address] != message {
				return error('analysis override failed reanalysis at 0x${address:x}: ${message}')
			}
		}
	}
	if !dry_run {
		// open verified these bytes against project metadata; check once more in
		// case a binary producer replaced the input during expensive reanalysis.
		bytes := os.read_bytes(s.path)!
		current := project.load(&path, &bytes, false)!
		current.validate_input_identity(&input_identity, s.img.requires_input_identity())!
		candidate.project.write_analysis(&revision)!
	}
	return AnalysisChange{ session: candidate, prepared: prepared }
}
