// SPDX-License-Identifier: MIT
module main

import crypto.sha256
import image
import json2
import os
import pipeline
import project
import strconv
import time

const platform_help = 'Usage: decomp platform ACTION FILE [SECOND_FILE] [OPTIONS]
  checkpoint        Save an immutable project revision (--out FILE, --by, --note).
  history           List revision metadata (--limit 1..1000).
  merge             Preview --ancestor REVISION --incoming REVISION; --resolve JSON
                    chooses local/incoming/base/delete per conflict key.
                    --apply --expect STATE_REVISION publishes a validated merge.
  recover           Recover an interrupted transaction (--mode finish|rollback).
  types-export      Export an ABI-labelled shared type archive (--name, --out).
  types-import      Preview --from ARCHIVE; --apply --expect STATE_REVISION imports.
  compare OLD NEW   Compare with saved decisions (--store FILE).
  match OLD NEW     Save --decision accept|reject|clear --from-address VA
                    --to-address VA --store FILE [--expect STORE_REVISION].
  similarity-index  Export advisory structural features (--out FILE).
  similarity-search Search a saved index (--address VA --index FILE --limit N).
Common: --project DIR, --by AUTHOR, --note TEXT. Outputs are JSON.
Firmware: --loader raw|ihex|srec --arch x86_64|aarch64 [--abi ABI]
          [--base VA] [--entry VA] [--permissions r|rw|rx|rwx].
'

struct PlatformArgs {
mut:
	action string
	files  []string
	flags  map[string]string
}

fn (a &PlatformArgs) value(name string) string { return a.flags[name].clone() }

fn (a &PlatformArgs) required(name string) !string {
	value := a.value(name)
	if value.len == 0 { return error('--${name} is required') }
	return value
}

fn parse_platform(argv &[]string) !PlatformArgs {
	if argv.len == 0 { return PlatformArgs{ action: 'help' } }
	mut result := PlatformArgs{ action: (*argv)[0].clone() }
	values := ['project', 'out', 'by', 'note', 'expect', 'base', 'ancestor', 'incoming', 'resolve',
		'mode', 'name', 'from', 'store', 'decision', 'from-address', 'to-address', 'address', 'index',
		'limit', 'loader', 'arch', 'abi', 'entry', 'permissions']
	mut i := 1
	for i < argv.len {
		arg := (*argv)[i].clone()
		if arg == '--apply' {
			result.flags['apply'] = 'true'
		} else if arg.starts_with('--') {
			key := arg[2..].all_before('=')
			if key !in values { return error('unknown platform option --${key}') }
			if key in result.flags { return error('duplicate platform option --${key}') }
			if arg.contains('=') {
				result.flags[key] = arg.all_after('=')
			} else {
				i++
				if i >= argv.len { return error('--${key} needs a value') }
				result.flags[key] = (*argv)[i].clone()
			}
		} else {
			result.files << arg
		}
		i++
	}
	return result
}

fn (a &PlatformArgs) load_options() !image.LoadOptions {
	base := if 'base' in a.flags {
		text := a.value('base')
		project.parse_address(&text)!
	} else {
		u64(0)
	}
	entry := if 'entry' in a.flags {
		text := a.value('entry')
		?u64(project.parse_address(&text)!)
	} else {
		?u64(none)
	}
	return image.LoadOptions{
		loader:      if 'loader' in a.flags { a.value('loader') } else { 'auto' }
		arch:        a.value('arch')
		abi:         a.value('abi')
		base:        base
		entry:       entry
		permissions: a.value('permissions')
	}
}

fn (a &PlatformArgs) options(no_project bool) !pipeline.Options {
	return pipeline.Options{ no_project: no_project, project_dir: a.value('project'), load: a.load_options()!, no_string_names: true, libsig: pipeline.LibsigOptions{ off: true } }
}

fn platform_write_new(path &string, text &string) ! {
	if os.exists(*path) { return error('output already exists: ${*path}') }
	os.write_file(*path, *text + '\n')!
}

struct PlatformRevisionRow {
	id             string
	parent         string
	merged         string
	created        string
	by             string
	note           string
	state_revision string
}

fn platform_revision_row(revision &project.ProjectRevision) PlatformRevisionRow {
	return PlatformRevisionRow{ id: revision.id.clone(), parent: revision.parent.clone(), merged: revision.merged.clone(), created: revision.created.clone(), by: revision.by.clone(), note: revision.note.clone(), state_revision: revision.snapshot.revision() }
}

// Validate a proposed complete project without changing the active project.
// Every stage directory is private and removed after opening/preparing it.
fn platform_validate_snapshot(binary &string, path &string, snapshot &project.ProjectSnapshot, options &pipeline.Options) ! {
	stage := os.join_path(*path, '.merge-preview-${os.getpid()}-${time.now().unix_nano()}')
	os.mkdir(stage.clone(), mode: 0o700)!
	defer { os.rmdir_all(stage) or {} }
	metadata := os.read_file(os.join_path(*path, 'project.toml'))!
	os.write_file(os.join_path(stage, 'project.toml'), metadata)!
	os.write_file(os.join_path(stage, 'annotations.jsonl'), snapshot.annotations.clone())!
	os.write_file(os.join_path(stage, 'analysis.jsonl'), snapshot.analysis.clone())!
	os.write_file(os.join_path(stage, 'types.h'), snapshot.types.clone())!
	os.write_file(os.join_path(stage, 'bookmarks.jsonl'), snapshot.bookmarks.clone())!
	os.write_file(os.join_path(stage, 'function-tags.jsonl'), snapshot.tags.clone())!
	if snapshot.loader.len > 0 {
		os.write_file(os.join_path(stage, 'loader.json'), snapshot.loader.clone())!
	}
	next_options := pipeline.Options{ project_dir: stage.clone(), load: options.load.clone(), no_string_names: true, libsig: pipeline.LibsigOptions{ off: true } }
	next := pipeline.open(binary, &next_options)!
	for record in next.project.records { next.validate_annotation(&record)! }
	all := []int{len: next.program.functions.len, init: index}
	_ := next.prepare(&all)!
}

fn run_platform(argv &[]string) ! {
	a := parse_platform(argv)!
	if a.action in ['help', '--help', '-h'] {
		print(platform_help)
		return
	}
	valid := ['checkpoint', 'history', 'merge', 'recover', 'types-export', 'types-import', 'compare',
		'match', 'similarity-index', 'similarity-search']
	if a.action !in valid { return error('unknown platform action ${a.action}') }
	common := ['project', 'loader', 'arch', 'abi', 'base', 'entry', 'permissions']
	extra := match a.action {
		'checkpoint' { ['out', 'by', 'note'] }
		'history' { ['limit'] }
		'merge' { ['ancestor', 'incoming', 'resolve', 'expect', 'apply', 'by', 'note'] }
		'recover' { ['mode'] }
		'types-export' { ['name', 'out', 'by'] }
		'types-import' { ['from', 'expect', 'apply', 'by', 'note'] }
		'compare' { ['store'] }
		'match' { ['store', 'from-address', 'to-address', 'decision', 'expect', 'by', 'note'] }
		'similarity-index' { ['out'] }
		else { ['address', 'index', 'limit'] }
	}
	for key, _ in a.flags {
		if key !in common && key !in extra {
			return error('--${key} is not supported by ${a.action}')
		}
	}
	expected_files := if a.action in ['compare', 'match'] { 2 } else { 1 }
	if a.files.len != expected_files {
		return error('${a.action} requires ${expected_files} binary path(s)')
	}
	if a.action in ['compare', 'match'] {
		platform_matches(&a)!
		return
	}
	options := a.options(false)!
	if a.action in ['similarity-index', 'similarity-search'] {
		session := pipeline.open(&a.files[0], &options)!
		if a.action == 'similarity-index' {
			out := a.required('out')!
			index := session.similarity_index()
			text := json2.encode(index)
			platform_write_new(&out, &text)!
			println(json2.encode({
				'path': out
			}))
		} else {
			file := a.required('index')!
			index := pipeline.read_similarity_index(&file)!
			text := a.required('address')!
			address := project.parse_address(&text)!
			limit := if 'limit' in a.flags { strconv.atoi(a.value('limit'))! } else { 20 }
			hits := session.similarity_search(address, &index, limit)!
			println(json2.encode(hits))
		}
		return
	}
	path := if 'project' in a.flags { a.value('project') } else { '${a.files[0]}.fdproj' }
	if a.action == 'recover' {
		mode := a.required('mode')!
		if mode !in ['finish', 'rollback'] { return error('--mode must be finish or rollback') }
		bytes := os.read_bytes(a.files[0])!
		hash := sha256.sum(bytes).hex()
		result := project.recover_project(&path, &hash, mode == 'finish')!
		println(json2.encode({
			'revision': result
		}))
		return
	}
	// One lock covers reading, validation and publication. Read previews also
	// use the lock so their state revision identifies one coherent snapshot.
	mut guard := project.lock_edits(&path, false)!
	defer { guard.release() }
	img := image.open_with_options(a.files[0], &options.load)!
	image.verify_project_loader(path.clone(), &img)!
	bytes := img.source_bytes()
	mut p := project.load(&path, &bytes, false)!
	abi := pipeline.image_project_abi(&img)
	current := p.snapshot()!
	by := a.value('by')
	note := a.value('note')
	match a.action {
		'checkpoint' {
			if 'out' in a.flags && os.exists(a.value('out')) {
				return error('revision output already exists')
			}
			empty := ''
			revision := p.checkpoint(&by, &note, &empty, abi)!
			if 'out' in a.flags {
				out := a.value('out')
				revision.export(&out)!
			}
			println(json2.encode(platform_revision_row(&revision)))
		}
		'history' {
			limit := if 'limit' in a.flags { strconv.atoi(a.value('limit'))! } else { 100 }
			history := project.project_history(&path, limit)!
			mut rows := []PlatformRevisionRow{}
			for revision in history { rows << platform_revision_row(&revision) }
			println(json2.encode(rows))
		}
		'merge' {
			base_file := a.required('ancestor')!
			incoming_file := a.required('incoming')!
			base := project.read_project_revision(&base_file)!
			incoming := project.read_project_revision(&incoming_file)!
			mut choices := map[string]string{}
			if 'resolve' in a.flags {
				file := a.value('resolve')
				if os.file_size(file.clone()) > 1024 * 1024 {
					return error('merge resolutions exceed 1 MiB')
				}
				text := os.read_file(file)!
				project.validate_json_keys(&text)!
				choices = json2.decode[map[string]string](text)!
			}
			plan := project.merge_project_snapshots(&base.snapshot, &current, &incoming.snapshot, &choices, abi)!
			if 'apply' in a.flags {
				if plan.unresolved > 0 {
					return error('resolve all ${plan.unresolved} merge conflicts before applying')
				}
				expected := a.required('expect')!
				if current.revision() != expected {
					return error('project changed; preview again before applying')
				}
				platform_validate_snapshot(&a.files[0], &path, &plan.result, &options)!
				p.retain_revision(&incoming)!
				if current.revision() != plan.result.revision() {
					before_note := 'Before merge: ' + note
					empty := ''
					_ := p.checkpoint(&by, &before_note, &empty, abi)!
				}
				p.apply_snapshot(&plan.result, &expected, abi)!
				p = project.load(&path, &bytes, false)!
				_ := p.checkpoint(&by, &note, &incoming.id, abi) or {
					return error('merge was applied, but recording its history failed: ${err.msg()}')
				}
			}
			println(json2.encode(plan))
		}
		'types-export' {
			name := a.required('name')!
			out := a.required('out')!
			archive := p.type_archive(&name, &by, abi)!
			archive.write(&out)!
			println(json2.encode(archive))
		}
		'types-import' {
			file := a.required('from')!
			archive := project.read_type_archive(&file, abi)!
			types := p.import_type_archive(&archive, abi)!
			next := project.ProjectSnapshot{ binary_sha256: current.binary_sha256.clone(), binary_size: current.binary_size, loader: current.loader.clone(), annotations: current.annotations.clone(), analysis: current.analysis.clone(), types: types, bookmarks: current.bookmarks.clone(), tags: current.tags.clone() }
			if 'apply' in a.flags {
				expected := a.required('expect')!
				if current.revision() != expected {
					return error('project changed; preview again before applying')
				}
				platform_validate_snapshot(&a.files[0], &path, &next, &options)!
				empty := ''
				if current.revision() != next.revision() {
					before_note := 'Before importing type archive ' + archive.name
					_ := p.checkpoint(&by, &before_note, &empty, abi)!
				}
				p.apply_snapshot(&next, &expected, abi)!
				if current.revision() != next.revision() {
					p = project.load(&path, &bytes, false)!
					import_note := 'Imported type archive ' + archive.name + ': ' + note
					_ := p.checkpoint(&by, &import_note, &empty, abi) or {
						return error('types were imported, but recording their history failed: ${err.msg()}')
					}
				}
			}
			println(json2.encode({
				'revision':        current.revision()
				'result_revision': next.revision()
				'types':           next.types.clone()
			}))
		}
		else {}
	}
}

fn platform_matches(a &PlatformArgs) ! {
	options := a.options(true)!
	before := pipeline.open(&a.files[0], &options)!
	after := pipeline.open(&a.files[1], &options)!
	store := a.required('store')!
	mut decisions := if os.exists(store) {
		project.read_match_decisions(&store)!
	} else {
		pipeline.comparison_identity(&before, &after)
	}
	_ := pipeline.compare_decisions(&before, &after, &decisions)!
	if a.action == 'match' {
		from := a.required('from-address')!
		to := a.required('to-address')!
		decision := a.required('decision')!
		entry := project.MatchDecision{ before: from, after: to, decision: decision, by: a.value('by'), note: a.value('note') }
		decisions.decide(&entry)!
		_ := pipeline.compare_decisions(&before, &after, &decisions)!
		expected := a.value('expect')
		decisions.write(&store, &expected)!
		println(json2.encode({
			'revision': decisions.revision()
		}))
	} else {
		report := pipeline.compare_decisions(&before, &after, &decisions)!
		println('{"revision":${json2.encode(decisions.revision())},"decisions":${json2.encode(&decisions)},"comparison":${json2.encode(report)}}')
	}
}
