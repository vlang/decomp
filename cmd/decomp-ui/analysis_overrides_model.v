module main

import json2
import strconv

struct AnalysisOverrideProvenance {
	kind    string
	address string
	line    int
	by      string
	note    string
	message string
}

struct AnalysisOverridesSnapshot {
	has_project bool
	revision    string
	records     []json2.Any
	text        string
	provenance  []AnalysisOverrideProvenance
	dry_run     bool
	written     int
}

struct AnalysisOverridesResult {
	action   string
	snapshot AnalysisOverridesSnapshot
	error    string
}

struct AnalysisOverridesView {
mut:
	current     AnalysisOverridesSnapshot
	preview     AnalysisOverridesSnapshot
	has_preview bool
	draft       string
	address     string
	end         string
	loaded      bool
	active      string
	note        string
	error       string
	show_log    bool
	results     chan AnalysisOverridesResult = chan AnalysisOverridesResult{cap: 1}
}

fn (state &AnalysisOverridesView) refreshing_project() bool {
	return state.active in ['init', 'apply', 'validate', 'refresh']
}

fn (mut state AnalysisOverridesView) edit(draft string) {
	state.draft = draft
	state.has_preview = false
	state.note = ''
	state.error = ''
}

// A validation snapshot describes proposed state. Keep the saved revision for
// the later compare-and-swap, and retain drafts on failures and disk refreshes.
fn (mut state AnalysisOverridesView) receive(result AnalysisOverridesResult) bool {
	state.active = ''
	state.note = ''
	state.error = result.error
	if result.error != '' { return false }
	if result.action == 'validate' {
		state.preview = result.snapshot
		state.has_preview = true
		state.show_log = false
		state.note = 'Validation passed. Review the proposed effective overrides, then Apply.'
		return false
	}
	changed := state.loaded && state.current.revision != result.snapshot.revision
	state.current = result.snapshot
	state.loaded = true
	state.has_preview = false
	match result.action {
		'apply' {
			state.draft = ''
			state.show_log = false
			state.note = '${result.snapshot.written} override records applied. Analysis is reloading.'
		}
		'init' { state.note = 'Project created. Add a record to change its analysis.' }
		'refresh' {
			state.note = if state.draft.trim_space() != '' {
				'Overrides refreshed. Your draft is kept; review it against the saved records before applying.'
			} else {
				'Overrides refreshed.'
			}
		}
		else {}
	}
	return result.action in ['init', 'apply'] || (result.action == 'refresh' && changed)
}

fn analysis_overrides_args(binary string, action string, file string, revision string) []string {
	mut args := ['analysis', binary, '--json']
	if action in ['apply', 'validate'] {
		args << ['--from', file, '--expect-analysis', revision]
		if action == 'validate' { args << '--dry-run' }
	}
	return args
}

fn analysis_overrides_abi(architecture string, format string) string {
	arm := architecture == 'aarch64'
	if format.to_lower().starts_with('pe') { return if arm { 'windows_arm64' } else { 'win64' } }
	if arm { return if format.to_lower().contains('mach') { 'darwin_arm64' } else { 'aapcs64' } }
	return 'sysv'
}

fn analysis_override_example(kind string, address string, end string, architecture string, format string) !string {
	start := analysis_override_address(address) or { return error('Enter an image address for the example, such as 0x401000.') }
	mut record := {
		'kind':    json2.Any(kind)
		'address': json2.Any('0x${start:x}')
		'by':      json2.Any('')
		'note':    json2.Any('')
	}
	match kind {
		'function' {
			if end.trim_space() != '' {
				last := analysis_override_address(end) or { return error('Enter an exclusive end address or leave it empty to seed a function.') }
				if last <= start {
					return error('The exclusive end must be after the function entry.')
				}
				record['end'] = json2.Any('0x${last:x}')
			}
		}
		'noreturn' { record['noreturn'] = json2.Any(true) }
		'signature' {
			abi := analysis_overrides_abi(architecture, format)
			arm := architecture == 'aarch64'
			param_reg := if arm {
				'x0'
			} else if abi == 'win64' {
				'rcx'
			} else {
				'rdi'
			}
			record['abi'] = json2.Any(abi)
			record['params'] = json2.Any([json2.Any({
				'name':     json2.Any('arg1')
				'register': json2.Any(param_reg)
				'bits':     json2.Any(64)
				'class':    json2.Any('integer')
			})])
			record['result'] = json2.Any({
				'register': json2.Any(if arm { 'x0' } else { 'rax' })
				'bits':     json2.Any(64)
				'class':    json2.Any('integer')
			})
		}
		else { return error('Unknown override example.') }
	}
	return json2.encode(record, prettify: true)
}

fn append_analysis_example(draft string, example string) !string {
	item := json2.decode[json2.Any](example)!
	mut records := []json2.Any{}
	if draft.trim_space() != '' {
		current := json2.decode[json2.Any](draft) or { return error('Fix the draft JSON before adding an example: ${err.msg()}') }
		if current is []json2.Any {
			records = current.clone()
		} else if current is map[string]json2.Any {
			records << current
		} else {
			return error('The draft must be one record object or an array of record objects.')
		}
	}
	records << item
	return json2.encode(records, prettify: true)
}

fn analysis_overrides_summary(snapshot &AnalysisOverridesSnapshot) string {
	mut sections := []string{}
	if snapshot.records.len == 0 {
		sections << 'No effective analysis overrides.'
	} else {
		sections << json2.encode(snapshot.records, prettify: true)
	}
	if snapshot.provenance.len > 0 {
		mut sources := []string{}
		for entry in snapshot.provenance {
			if entry.message != '' {
				sources << entry.message
			} else {
				mut source := 'analysis.jsonl:${entry.line} ${entry.kind} at ${entry.address}'
				if entry.by != '' { source += ' by ${entry.by}' }
				if entry.note != '' { source += ': ${entry.note}' }
				sources << source
			}
		}
		sections << 'Provenance\n' + sources.join('\n')
	}
	return sections.join('\n\n')
}

fn analysis_override_address(value string) ?u64 {
	text := value.trim_space()
	if text == '' || text.starts_with('-') { return none }
	return strconv.parse_uint(text, 0, 64) or { return none }
}
