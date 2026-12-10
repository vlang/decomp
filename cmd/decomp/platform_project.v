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

struct WorkspaceArgs {
	action string
	files  []string
	flags  map[string]string
}

fn workspace_args(arguments &[]string) !WorkspaceArgs {
	if arguments.len == 0 {
		return error('expected status|snapshot|history|merge|restore|recover|types-export|types-import|compare|index|search')
	}
	action := (*arguments)[0].clone()
	if action !in ['status', 'snapshot', 'history', 'merge', 'restore', 'recover', 'types-export',
		'types-import', 'compare', 'index', 'search'] {
		return error('unknown workspace action ${action}')
	}
	input_flags := ['project', 'format', 'arch', 'abi', 'base', 'entry', 'byte-order']
	action_flags := match action {
		'snapshot' { ['out', 'by', 'note'] }
		'merge' {
			['from', 'ancestor', 'resolutions', 'expect-state', 'by', 'note', 'out', 'apply']
		}
		'restore' { ['from', 'expect-state', 'by', 'note', 'out', 'apply'] }
		'types-export' { ['out', 'name', 'by', 'note'] }
		'types-import' { ['from', 'expect-state', 'by', 'note', 'apply'] }
		'compare' { ['record', 'expect-state', 'by', 'note', 'apply'] }
		'index' { ['out', 'from'] }
		'search' { ['from', 'address', 'minimum', 'limit'] }
		else { []string{} }
	}
	mut flags := map[string]string{}
	mut files := []string{}
	mut i := 1
	mut positional := false
	for i < arguments.len {
		value := (*arguments)[i].clone()
		if value == '--' && !positional {
			positional = true
			i++
			continue
		}
		if !positional && value.starts_with('--') {
			key := value[2..].all_before('=')
			if key !in input_flags && key !in action_flags && key != 'json' {
				return error('unsupported workspace ${action} option --${key}')
			}
			if key in flags { return error('duplicate --${key}') }
			if key in ['apply', 'json'] {
				if value.contains('=') { return error('--${key} does not take a value') }
				flags[key] = 'true'
			} else if value.contains('=') {
				flags[key] = value.all_after('=')
			} else {
				i++
				if i >= arguments.len { return error('--${key} needs a value') }
				flags[key] = (*arguments)[i].clone()
			}
		} else {
			files << value
		}
		i++
	}
	count := if action == 'compare' { 2 } else { 1 }
	if files.len != count { return error('workspace ${action} requires ${count} binary path(s)') }
	if 'apply' in flags && 'expect-state' !in flags {
		return error('--apply requires the reviewed --expect-state revision')
	}
	return WorkspaceArgs{ action: action, files: files, flags: flags }
}

fn (a &WorkspaceArgs) required(key string) !string {
	value := a.flags[key].clone()
	if value == '' { return error('workspace ${a.action} requires --${key}') }
	return value
}

fn workspace_input(a &WorkspaceArgs) !image.LoadOptions {
	args := Args{ flags: a.flags.clone() }
	return input_options(&args)
}

fn workspace_output(path &string, text &string) ! {
	if os.exists(*path) || os.is_link(*path) { return error('output already exists: ${*path}') }
	os.write_file(*path, *text)!
}

fn workspace_failure_map(session &pipeline.Session) !map[u64]string {
	all := []int{len: session.program.functions.len, init: index}
	prepared := session.prepare(&all)!
	mut failures := map[u64]string{}
	for i, function in session.program.functions {
		_ = session.decompile_using(i, &prepared) or {
			failures[function.address] = err.msg()
			continue
		}
	}
	return failures
}

fn workspace_validate_snapshot(binary &string, path &string, snapshot &project.ProgramSnapshot, input &image.LoadOptions) ! {
	metadata := os.read_file(os.join_path(*path, 'project.toml'))!
	preview := os.join_path(*path, '.program-preview-${os.getpid()}-${time.now().unix_nano()}')
	snapshot.materialize(&preview, &metadata)!
	defer { os.rmdir_all(preview) or {} }
	options := pipeline.Options{ input: input.clone(), project_dir: preview.clone() }
	candidate := pipeline.open(binary, &options)!
	_ := candidate.project.bookmarks()!
	_ := candidate.project.function_tags()!
	_ := candidate.project.match_decisions()!
	failures := workspace_failure_map(&candidate)!
	if failures.len == 0 { return }
	prior := pipeline.open(binary, &pipeline.Options{ input: input.clone(), project_dir: path.clone() })!
	previous := workspace_failure_map(&prior)!
	for address, message in failures {
		if address !in previous || previous[address] != message {
			return error('program state failed reanalysis at 0x${address:x}: ${message}')
		}
	}
}

fn workspace_apply(a &WorkspaceArgs, p &project.Project, candidate &project.ProgramSnapshot, abi project.TargetAbi, input &image.LoadOptions) ! {
	if candidate.binary_sha256 != p.sha256 || candidate.binary_size != p.size || candidate.abi != abi.str()
		|| candidate.input_identity != p.input_identity {
		return error('program snapshot target does not match this binary and ABI')
	}
	workspace_validate_snapshot(&a.files[0], &p.path, candidate, input)!
	if 'apply' !in a.flags { return }
	expected := a.required('expect-state')!
	// Recheck source identity after potentially expensive analysis.
	bytes := os.read_bytes(a.files[0])!
	_ := project.load(&p.path, &bytes, false)!
	p.commit_snapshot(candidate, &expected, abi)!
}

fn workspace_read_index(path &string) !pipeline.SimilarityIndex {
	if os.file_size(*path) > 64 * 1024 * 1024 { return error('function index exceeds 64 MiB') }
	text := os.read_file(*path)!
	_ := project.json_property(&text, 'format')!
	index := json2.decode[pipeline.SimilarityIndex](text, strict: true)!
	index.validate()!
	return index
}

fn workspace_similarity(a &WorkspaceArgs, input &image.LoadOptions) ! {
	session := pipeline.open(&a.files[0], &pipeline.Options{ input: input.clone(), no_project: true, no_string_names: true, libsig: pipeline.LibsigOptions{ off: true } })!
	current := pipeline.similarity_index(&session)
	if a.action == 'index' {
		index := if 'from' in a.flags {
			path := a.required('from')!
			previous := workspace_read_index(&path)!
			pipeline.merge_similarity_indexes(&previous, &current)!
		} else {
			current.clone()
		}
		index.validate()!
		out := a.required('out')!
		text := json2.encode(&index)
		if text.len > 64 * 1024 * 1024 { return error('function index exceeds 64 MiB') }
		workspace_output(&out, &text)!
		println('{"functions":${index.functions.len},"output":${json2.encode(out)}}')
		return
	}
	address_text := a.required('address')!
	address := project.parse_address(&address_text)!
	mut selected := -1
	for i, function in current.functions {
		if function.address == '0x${address:x}' {
			selected = i
			break
		}
	}
	if selected < 0 {
		return error('selected function has no usable fingerprint (needs at least eight decoded instructions and known flow)')
	}
	path := a.required('from')!
	index := workspace_read_index(&path)!
	minimum := if 'minimum' in a.flags { strconv.atof64(a.flags['minimum'])! } else { 0.75 }
	limit := if 'limit' in a.flags { strconv.atoi(a.flags['limit'])! } else { 20 }
	results := pipeline.search_similarity(&index, &current.functions[selected], minimum, limit)!
	println(json2.encode(results))
}

struct WorkspaceMatchInput {
	before string
	after  string
	action string
}

struct WorkspaceComparison {
	revision   string
	comparison pipeline.ProgramComparison
	decisions  []project.MatchDecision
	dry_run    bool
}

fn workspace_compare(a &WorkspaceArgs, input &image.LoadOptions) ! {
	options := pipeline.Options{ input: input.clone(), no_project: true, no_string_names: true, libsig: pipeline.LibsigOptions{ off: true } }
	before := pipeline.open(&a.files[0], &options)!
	after := pipeline.open(&a.files[1], &options)!
	path := if 'project' in a.flags { a.flags['project'].clone() } else { '${a.files[1]}.fdproj' }
	mut guard := project.lock_edits(&path, false)!
	defer { guard.release() }
	bytes := after.img.source_bytes()
	p := project.load(&path, &bytes, false)!
	identity := after.img.input_identity()
	p.validate_input_identity(&identity, after.img.requires_input_identity())!
	abi := pipeline.image_project_abi(&after.img)
	current := p.snapshot(abi, '', '')!
	mut decisions := p.match_decisions()!
	if 'record' in a.flags {
		text := a.required('record')!
		_ := project.json_property(&text, 'action')!
		record := json2.decode[WorkspaceMatchInput](text, strict: true)!
		decision_text := json2.encode(project.MatchDecision{
			before_sha256:         sha256.sum(before.img.source_bytes()).hex()
			after_sha256:          p.sha256.clone()
			before_input_identity: before.img.input_identity()
			after_input_identity:  p.input_identity.clone()
			before:                record.before
			after:                 record.after
			action:                record.action
			by:                    a.flags['by'].clone()
			note:                  a.flags['note'].clone()
		})
		decision := project.parse_match_decision(&decision_text)!
		decisions = project.update_match_decisions(&decisions, &decision)!
		_ := pipeline.compare_reviewed(&before, &after, &decisions)!
		if 'apply' in a.flags {
			expected := a.required('expect-state')!
			p.set_match_decision(&decision, &expected, abi)!
		}
	} else if 'apply' in a.flags {
		return error('--apply needs --record')
	}
	comparison := pipeline.compare_reviewed(&before, &after, &decisions)!
	revision := if 'apply' in a.flags {
		p.snapshot(abi, '', '')!.revision
	} else {
		current.revision.clone()
	}
	println(json2.encode(WorkspaceComparison{ revision: revision, comparison: comparison, decisions: decisions, dry_run: 'apply' !in a.flags }))
}

fn run_workspace(arguments &[]string) ! {
	if arguments.len == 0 || (*arguments)[0] in ['--help', 'help', '-h'] {
		println('decomp workspace ACTION BINARY [--project DIR] [input options]\n\nstatus | history | recover\nsnapshot --out FILE [--by NAME --note TEXT]\nmerge --ancestor BASE --from INCOMING [--resolutions FILE]\nrestore --from SNAPSHOT\ntypes-export --out ARCHIVE [--name NAME]\ntypes-import --from ARCHIVE\ncompare OLD NEW [--record JSON]\nindex --out INDEX [--from PRIOR_INDEX]\nsearch --from INDEX --address VA [--minimum 0.75 --limit 20]\n\nEdits are previews unless --apply --expect-state REVISION is supplied.\nMerge resolutions map conflict keys to ours, theirs, base, or delete.\nInput options: --format --arch --abi --base --entry --byte-order.\nSimilarity results require analyst review; they do not prove equivalence.\nSee docs/platform-workspace.md for schemas and complete workflows.')
		return
	}
	a := workspace_args(arguments)!
	input := workspace_input(&a)!
	if a.action in ['index', 'search'] {
		workspace_similarity(&a, &input)!
		return
	}
	if a.action == 'compare' {
		workspace_compare(&a, &input)!
		return
	}
	path := if 'project' in a.flags { a.flags['project'].clone() } else { '${a.files[0]}.fdproj' }
	mut guard := project.lock_edits(&path, false)!
	defer { guard.release() }
	if a.action == 'recover' {
		recovered := project.recover_program(&path)!
		println('{"recovered":${recovered}}')
		return
	}
	bytes := os.read_bytes(a.files[0])!
	p := project.load(&path, &bytes, false)!
	img := image.parse_with_options(bytes.clone(), &input)!
	identity := img.input_identity()
	p.validate_input_identity(&identity, img.requires_input_identity())!
	abi := pipeline.image_project_abi(&img)
	current := p.snapshot(abi, a.flags['by'].clone(), a.flags['note'].clone())!
	if 'expect-state' in a.flags && a.flags['expect-state'] != current.revision {
		return error('program state changed; reload and review before applying')
	}
	match a.action {
		'status' {
			println('{"revision":${json2.encode(current.revision)},"binary_sha256":${json2.encode(current.binary_sha256)},"abi":${json2.encode(current.abi)}}')
		}
		'snapshot' {
			current.validate_contents(abi)!
			p.save_snapshot(&current)!
			if 'out' in a.flags {
				out := a.required('out')!
				current.write(&out)!
			}
			println('{"revision":${json2.encode(current.revision)},"parent":${json2.encode(current.parent)}}')
		}
		'history' { println(json2.encode(project.program_history(&path)!)) }
		'merge' {
			ancestor_path := a.required('ancestor')!
			incoming_path := a.required('from')!
			ancestor := project.read_program_snapshot(&ancestor_path)!
			incoming := project.read_program_snapshot(&incoming_path)!
			mut resolutions := map[string]string{}
			if 'resolutions' in a.flags {
				file := a.required('resolutions')!
				if os.file_size(file) > 1024 * 1024 {
					return error('merge resolutions exceed 1 MiB')
				}
				text := os.read_file(file)!
				resolutions = json2.decode[map[string]string](text, strict: true)!
			}
			plan := project.merge_program_snapshots(&ancestor, &current, &incoming, &resolutions, a.flags['by'].clone(), a.flags['note'].clone())!
			if plan.unresolved == 0 {
				workspace_apply(&a, &p, &plan.snapshot, abi, &input)!
			} else if 'apply' in a.flags {
				return error('merge has ${plan.unresolved} unresolved conflicts; supply --resolutions')
			}
			if 'out' in a.flags {
				if plan.unresolved > 0 {
					return error('resolve merge conflicts before exporting the candidate snapshot')
				}
				out := a.required('out')!
				plan.snapshot.write(&out)!
			}
			println(json2.encode(plan))
		}
		'restore' {
			file := a.required('from')!
			restored := project.read_program_snapshot(&file)!
			workspace_apply(&a, &p, &restored, abi, &input)!
			println('{"revision":${json2.encode(restored.revision)},"dry_run":${'apply' !in a.flags}}')
		}
		'types-export' {
			out := a.required('out')!
			name := if 'name' in a.flags {
				a.flags['name'].clone()
			} else {
				os.file_name(a.files[0])
			}
			archive := project.type_archive(name, &p.types, abi, a.flags['by'].clone(), a.flags['note'].clone())!
			text := json2.encode(&archive)
			if text.len > 8 * 1024 * 1024 { return error('encoded type archive exceeds 8 MiB') }
			workspace_output(&out, &text)!
			println('{"revision":${json2.encode(archive.revision)},"output":${json2.encode(out)}}')
		}
		'types-import' {
			file := a.required('from')!
			archive := project.read_type_archive(&file, abi)!
			merged := archive.merge_into(&p.types, abi)!
			mut files := current.files.clone()
			if merged != '' {
				for i, item in files {
					if item.name == 'types.h' {
						files[i] = project.ProgramStateFile{ name: 'types.h', present: true, text: merged.clone() }
					}
				}
			}
			candidate := current.with_files(files, a.flags['by'].clone(), a.flags['note'].clone())!
			workspace_apply(&a, &p, &candidate, abi, &input)!
			println('{"revision":${json2.encode(candidate.revision)},"archive_revision":${json2.encode(archive.revision)},"changed":${merged != ''},"dry_run":${'apply' !in a.flags}}')
		}
		else {}
	}
}
