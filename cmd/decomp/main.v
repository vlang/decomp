module main

import ir
import image
import json2
import os
import pipeline
import project
import strconv
import time

const version = 'decomp 0.1.0'

struct Args {
mut:
	command      string
	file         string
	positionals  []string
	flags        map[string]string
	libsig_files []string
}

fn usage() string {
	return $embed_file('../../docs/usage.txt').to_string()
}

fn parse(argv &[]string) !Args {
	if argv.len == 0 { return Args{ command: 'help' } }
	mut a := Args{ command: (*argv)[0].clone() }
	value_flags := ['function', 'address', 'name', 'out', 'grep', 'stage', 'project', 'dir', 'comment',
		'sig', 'type', 'decl', 'seeds', 'jobs', 'by', 'note', 'libsig', 'pdb', 'length',
		'source-project', 'max-ranges', 'category', 'replace-from', 'expect-types', 'expect-plan',
		'new-name', 'record', 'from', 'expect-analysis', 'loader', 'arch', 'abi', 'base', 'entry',
		'permissions', 'state']
	bool_flags := ['json', 'single-file', 'verify', 'no-project', 'force', 'no-gap-scan', 'addresses',
		'delete', 'clear-name', 'clear-sig', 'clear-type', 'clear-comment', 'help', 'no-libsig',
		'libsig-only', 'no-debug', 'no-strnames', 'read-only', 'apply', 'relative', 'projects',
		'references', 'stack-references', 'register-references', 'instructions', 'data', 'calls',
		'dry-run']
	mut i := 1
	mut positional_only := false
	for i < argv.len {
		arg := (*argv)[i].clone()
		if arg == '--' {
			positional_only = true
			i++
			continue
		}
		if !positional_only && arg.starts_with('--') {
			key := arg[2..].all_before('=')
			if key in value_flags {
				if arg.contains('=') {
					a.flags[key] = arg.all_after('=')
				} else {
					i++
					if i >= argv.len { return error('--${key} needs a value') }
					a.flags[key] = (*argv)[i].clone()
				}
				if key == 'libsig' { a.libsig_files << a.flags[key].clone() }
			} else if key in bool_flags {
				if arg.contains('=') { return error('--${key} does not take a value') }
				a.flags[key] = 'true'
			} else {
				return error('unknown option --${key}')
			}
		} else {
			a.positionals << arg
		}
		i++
	}
	if a.command == 'project' {
		if a.positionals.len < 2 && 'help' !in a.flags {
			return error('project requires init|check|status|compact|types and FILE')
		}
		if a.positionals.len >= 2 { a.file = a.positionals[1].clone() }
	} else if a.positionals.len > 0 {
		a.file = a.positionals[0].clone()
	}
	return a
}

fn (a &Args) option(key string) string { return a.flags[key].clone() }

fn (a &Args) has(key string) bool { return key in a.flags }

fn validate_options(a &Args) ! {
	if a.command in ['project', 'annotate', 'analysis'] && a.has('no-project') {
		return error('--no-project cannot be used with ${a.command}')
	}
	if a.has('no-debug') && a.has('pdb') { return error('--no-debug cannot be used with --pdb') }
	mut common := if a.command == 'compare' {
		['no-project', 'no-gap-scan', 'no-debug', 'help']
	} else if a.command == 'transfer' {
		['project', 'source-project', 'no-gap-scan', 'no-debug', 'help']
	} else if a.command in ['bookmark', 'function-tag'] {
		['project', 'help']
	} else if a.command == 'diff' {
		['help']
	} else {
		['project', 'no-project', 'force', 'no-gap-scan', 'jobs', 'help', 'libsig', 'no-libsig',
			'libsig-only', 'pdb', 'no-debug', 'no-strnames', 'loader', 'arch', 'abi', 'base', 'entry',
			'permissions']
	}
	common << ['loader', 'arch', 'abi', 'base', 'entry', 'permissions']
	extra := match a.command {
		'info', 'memory-map', 'compare' { ['json'] }
		'analysis' { ['json', 'record', 'from', 'expect-analysis', 'dry-run'] }
		'transfer' { ['apply', 'expect-plan', 'json'] }
		'diff' {
			['address', 'length', 'max-ranges', 'relative', 'projects', 'source-project', 'project',
				'references', 'stack-references', 'register-references', 'instructions', 'data',
				'json']
		}
		'bytes' { ['address', 'length', 'json'] }
		'functions', 'imports', 'classes', 'class', 'globals' { ['json', 'name'] }
		'disasm' { ['function', 'address'] }
		'ir' { ['function', 'address', 'stage', 'addresses'] }
		'decompile' { ['function', 'address', 'json', 'verify', 'seeds', 'addresses'] }
		'cfg' { ['function', 'address', 'json', 'calls'] }
		'export' { ['out', 'name', 'single-file', 'verify', 'seeds', 'addresses'] }
		'strings' { ['grep', 'json'] }
		'xrefs', 'callers', 'callees' { ['function', 'address', 'json'] }
		'vtables', 'vcalls' { ['json'] }
		'bench', 'selfcheck' { ['verify', 'seeds', 'addresses'] }
		'serve' { ['read-only'] }
		'emulate' { ['function', 'address', 'state'] }
		'project' {
			if a.positionals.len > 0 && a.positionals[0] == 'types' {
				['dir', 'json', 'replace-from', 'expect-types']
			} else {
				['dir']
			}
		}
		'bookmark' { ['dir', 'address', 'type', 'category', 'comment', 'json'] }
		'function-tag' { ['dir', 'name', 'new-name', 'address', 'comment', 'json'] }
		'annotate' {
			['dir', 'name', 'comment', 'sig', 'type', 'decl', 'delete', 'clear-name', 'clear-sig',
				'clear-type', 'clear-comment', 'by', 'note']
		}
		else { []string{} }
	}
	for flag in a.flags.keys() {
		if flag !in common && flag !in extra {
			return error('--${flag} is not supported by ${a.command}')
		}
	}
	if a.has('function') && a.has('address') {
		return error('select either --function or --address')
	}
	if a.command == 'project' && a.positionals.len != 2 {
		return error('project requires exactly ACTION FILE')
	}
	if a.command == 'bookmark' && a.positionals.len != 2 {
		return error('bookmark requires FILE list|set|remove')
	}
	if a.command == 'function-tag' && a.positionals.len != 2 {
		return error('function-tag requires FILE list|create|edit|assign|unassign|delete')
	}
	if a.command in ['compare', 'transfer', 'diff'] && a.positionals.len != 2 {
		return error('${a.command} requires exactly OLD NEW')
	}
	if a.command !in ['project', 'annotate', 'bookmark', 'function-tag', 'compare', 'transfer',
		'diff'] && a.positionals.len != 1 {
		return error('${a.command} requires exactly one FILE')
	}
}

fn main() {
	$if !ownership ? {
		$compile_error('decomp requires V ownership mode; compile with -ownership')
	}
	argv := os.args[1..].clone()
	if argv.len > 0 && argv[0] == 'platform' {
		arguments := argv[1..].clone()
		run_platform(&arguments) or {
			eprintln('decomp platform: ${err.msg()}')
			exit(2)
		}
		return
	}
	if argv.len > 0 && argv[0] == 'loaders' {
		if argv.len > 2 || (argv.len == 2 && argv[1] != '--json') {
			eprintln('usage: decomp loaders [--json]')
			exit(2)
		}
		println(json2.encode(image.loader_catalogue()))
		return
	}
	if argv.len > 0 && argv[0] == 'libsig' {
		arguments := argv[1..].clone()
		run_libsig(&arguments) or {
			eprintln('decomp libsig: ${err.msg()}')
			exit(2)
		}
		return
	}
	a := parse(&argv) or {
		eprintln('decomp: ${err.msg()}')
		exit(2)
	}
	if a.command in ['help', '--help', '-h'] || a.has('help') {
		print(usage())
		return
	}
	if a.command in ['--version', '-V', 'version'] {
		println(version)
		return
	}
	run(&a) or {
		eprintln('decomp: ${a.file}: ${err.msg()}')
		exit(2)
	}
}

fn run(a &Args) ! {
	if a.file.len == 0 { return error('missing FILE; use --help') }
	validate_options(a)!
	if a.command == 'compare' {
		run_compare(a)!
		return
	}
	if a.command == 'transfer' {
		run_transfer(a)!
		return
	}
	if a.command == 'diff' {
		run_diff(a)!
		return
	}
	if a.command == 'project' {
		run_project(a)!
		return
	}
	if a.command == 'bookmark' {
		run_bookmark(a)!
		return
	}
	if a.command == 'function-tag' {
		run_function_tag(a)!
		return
	}
	if a.command == 'annotate' {
		run_annotate(a)!
		return
	}
	if a.command == 'analysis' {
		run_analysis(a)!
		return
	}
	valid := ['info', 'functions', 'imports', 'disasm', 'ir', 'decompile', 'export', 'strings',
		'globals', 'vcalls', 'xrefs', 'callers', 'callees', 'vtables', 'classes', 'class', 'bench',
		'selfcheck', 'serve', 'mcp', 'memory-map', 'bytes', 'cfg', 'emulate']
	if a.command !in valid { return error('unknown command ${a.command}; use --help') }
	mut timer := time.new_stopwatch()
	jobs := if a.has('jobs') { strconv.atoi(a.option('jobs'))! } else { 0 }
	if a.has('jobs') && (jobs < 1 || jobs > 1024) {
		return error('--jobs must be between 1 and 1024')
	}
	if a.has('seeds') && !a.has('verify') && a.command != 'selfcheck' {
		return error('--seeds requires --verify or selfcheck')
	}
	seeds := if a.has('verify') || a.command == 'selfcheck' {
		if a.has('seeds') { strconv.atoi(a.option('seeds'))! } else { 4 }
	} else {
		0
	}
	if seeds < 0 || seeds > 1024 { return error('--seeds must be between 0 and 1024') }
	mut s := pipeline.open(&a.file, &pipeline.Options{ load: load_options(a)!, project_dir: a.option('project'), no_project: a.has('no-project'), force: a.has('force'), gap_scan: !a.has('no-gap-scan'), jobs: jobs, verify_runs: seeds, addresses: a.has('addresses'), libsig: pipeline.LibsigOptions{ off: a.has('no-libsig'), files: a.libsig_files.clone(), only_files: a.has('libsig-only') }, no_debug: a.has('no-debug'), pdb_path: a.option('pdb'), no_string_names: a.has('no-strnames') })!
	open_ms := timer.elapsed().milliseconds()
	name := a.option('function')
	address_text := a.option('address')
	address := if a.has('address') { project.parse_address(&address_text)! } else { u64(0) }
	match a.command {
		'emulate' {
			index := s.select(&name, address, a.has('address'))!
			run_emulator(&s, index, a.option('state'))!
		}
		'cfg' {
			index := s.select(&name, address, a.has('address'))!
			graph := s.control_flow_with_calls(index, a.has('calls'))!
			if a.has('json') {
				println(json2.encode(graph))
			} else {
				print(graph.dot())
			}
		}
		'info' {
			if a.has('json') {
				println(json2.encode(Info{ file: s.path.clone(), format: s.img.format.str(), architecture: s.img.arch.str(), abi: s.img.abi.str(), entry: '0x${s.img.entry:x}', image_base: '0x${s.img.image_base:x}', file_size: s.img.source_size(), functions: s.program.functions.len, sections: s.img.sections.len, imports: s.img.imports.len, warnings: s.img.warnings.clone() }))
			} else {
				print(s.info())
			}
		}
		'memory-map' {
			rows := s.memory_map()
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('start\tend\tpermissions\tfile_offset\tfile_size\tzero_fill\trelro')
				for row in rows {
					println('${row.start}\t${row.end}\t${row.permissions}\t0x${row.file_offset:x}\t${row.file_size}\t${row.zero_fill}\t${row.relro}')
				}
			}
		}
		'bytes' {
			if !a.has('address') || !a.has('length') {
				return error('bytes requires --address VA and --length N')
			}
			length := strconv.atoi(a.option('length'))!
			if a.has('json') {
				println(json2.encode(s.memory_bytes(address, length)!))
			} else {
				print(s.memory_dump(address, length)!)
			}
		}
		'functions' {
			filter := a.option('name')
			rows := s.function_rows(&filter)
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('address\tsize\tinstructions\tname\tflags\tc_name\tsource')
				for row in rows {
					println('${row.address}\t${row.size}\t${row.instructions}\t${row.name}\t${row.flags.join(',')}\t${row.c_name}\t${row.source}')
				}
			}
		}
		'imports' {
			filter := a.option('name')
			rows := s.imports(&filter)
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('name\tlibrary\tslot\tstub\tdeclaration\tstatus')
				for row in rows {
					println('${row.name}\t${row.library}\t${row.slot}\t${row.stub}\t${row.declaration}\t${row.status}')
				}
			}
		}
		'disasm', 'ir', 'decompile' {
			index := s.select(&name, address, a.has('address'))!
			if a.command == 'disasm' {
				print(s.disassemble(index)!)
			} else if a.command == 'ir' {
				stage := a.option('stage')
				if stage !in ['', 'lifted', 'opt'] {
					return error('supported IR stages: lifted, opt')
				}
				f := s.lifted(index, stage != 'lifted')!
				print(ir.dump(&f))
			} else {
				result := s.decompile(index)!
				if a.has('json') { println(result.json()) } else { print(result.text) }
			}
		}
		'export' {
			out := a.option('out')
			filter := a.option('name')
			if out.len == 0 { return error('export requires --out PATH') }
			count := s.export(&out, &filter, a.has('single-file'))!
			eprintln('exported ${count} functions to ${out}')
		}
		'strings' {
			filter := a.option('grep')
			if a.has('json') {
				println(json2.encode(s.strings(&filter)!))
			} else {
				print(s.strings_tsv(&filter)!)
			}
		}
		'xrefs', 'callers', 'callees' {
			index := if name.len > 0 { s.select(&name, 0, false)! } else { -1 }
			target := if index >= 0 { s.program.functions[index].address } else { address }
			if a.command != 'xrefs' && index < 0 && !a.has('address') {
				return error('${a.command} requires --function or --address')
			}
			rows := if a.command == 'xrefs' {
				s.xrefs(target, index >= 0 || a.has('address'))!
			} else {
				s.call_refs(target, a.command == 'callers')
			}
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('function\tname\taddress\ttarget\tkind\twidth')
				for r in rows {
					println('${r.function}\t${r.name}\t${r.address}\t${r.target}\t${r.kind}\t${r.width}')
				}
			}
		}
		'globals' {
			filter := a.option('name')
			data := s.whole_data()!
			if a.has('json') {
				println(json2.encode(s.global_rows(&data, &filter)))
			} else if filter.len == 0 {
				print(s.globals_tsv(&data))
			} else {
				println('address\tname\tsection\tsize\trelro\tkinds\twidths')
				for row in s.global_rows(&data, &filter) {
					println('${row.address}\t${row.name}\t${row.section}\t${row.size}\t${row.relro}\t${row.kinds.join('|')}\t${row.widths.map(it.str()).join(',')}')
				}
			}
		}
		'vcalls' {
			rows := s.virtual_calls()!
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('function\tsite\tclass_id\toffset\tslot\tresolved\targs')
				for row in rows {
					println('${row.function}\t0x${row.site:x}\t${row.class_id}\t${row.offset}\t${row.slot}\t0x${row.resolved:x}\t${row.args}')
				}
			}
		}
		'vtables' {
			rows := s.vtables()
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('address\tname\tmethods\tstatus')
				for r in rows { println('${r.address}\t${r.name}\t${r.methods.len}\t${r.status}') }
			}
		}
		'classes', 'class' {
			filter := a.option('name')
			rows := s.classes(&filter)
			if a.has('json') {
				println(json2.encode(rows))
			} else {
				println('name\ttype_info\tvtables\tbases\tsource\tstatus')
				for c in rows {
					println('${c.name}\t0x${c.type_info:x}\t${c.vtables.len}\t${c.bases.len}\t${c.source}\t${c.status}')
					if a.command == 'class' {
						for b in c.bases {
							println('  base ${b.name}, offset ${b.offset}, virtual=${b.is_virtual}, ${b.status}')
						}
					}
				}
			}
		}
		'bench', 'selfcheck' {
			timer.restart()
			all := []int{len: s.program.functions.len, init: index}
			mut preparation_error := ''
			prepared := s.prepare(&all) or {
				preparation_error = err.msg()
				pipeline.Prepared{}
			}
			mut failures := 0
			mut unknown := 0
			// Count the whole-program declarations once, as export does for types.h.
			// Batch output omits them to avoid allocating a copy for every function.
			mut bytes := prepared.declarations.text.len
			mut matched := 0
			mut skipped := 0
			mut reasons := []string{}
			for start := 0; start < s.program.functions.len; start += 64 {
				end := if start + 64 < s.program.functions.len {
					start + 64
				} else {
					s.program.functions.len
				}
				indices := []int{len: end - start, init: start + index}
				results := if preparation_error.len > 0 {
					[]pipeline.Outcome{len: indices.len, init: pipeline.Outcome{ index: indices[index], error: preparation_error.clone() }}
				} else {
					s.decompile_many_prepared(&indices, jobs, &prepared, false)
				}
				for outcome in results {
					if outcome.error.len > 0 {
						eprintln('0x${s.program.functions[outcome.index].address:x}: ${outcome.error}')
						failures++
						continue
					}
					unknown += outcome.result.unknown_effects
					bytes += outcome.result.text.len
					matched += outcome.result.verification.matched
					skipped += outcome.result.verification.skipped
					for reason in outcome.result.verification.skip_reasons {
						if reason !in reasons { reasons << reason }
					}
				}
			}
			println('functions: ${s.program.functions.len}\nload/discovery: ${open_ms} ms\nlift/optimize/emit: ${timer.elapsed().milliseconds()} ms\noutput: ${bytes} bytes\nunknown effects: ${unknown}\nverification failures: ${failures}')
			if seeds > 0 {
				println('IR execution samples matched: ${matched}\nIR execution samples skipped: ${skipped}')
				for reason in reasons { println('  skipped: ${reason}') }
			}
			if failures > 0 { exit(1) }
		}
		'serve' { serve(s, false, a.has('read-only'))! }
		'mcp' { serve(s, true, false)! }
		else {}
	}
}

struct Info {
	file         string
	format       string
	architecture string
	abi          string
	entry        string
	image_base   string
	file_size    int
	functions    int
	sections     int
	imports      int
	warnings     []string
}

fn project_path(a &Args) string {
	if a.has('dir') { return a.option('dir') }
	if a.has('project') { return a.option('project') }
	return '${a.file}.fdproj'
}

fn run_project(a &Args) ! {
	action := a.positionals[0].clone()
	path := project_path(a)
	if action == 'types' {
		run_project_types(a, &path)!
		return
	}
	bytes := os.read_bytes(a.file)!
	loader_options := load_options(a)!
	img := image.parse_with_options(bytes.clone(), &loader_options)!
	if action == 'init' {
		project.init(&a.file, &path, &bytes)!
		image.save_project_loader(path.clone(), &img)!
		println('created ${path}')
		return
	}
	mut guard := project.lock_edits(&path, action != 'compact')!
	defer { guard.release() }
	p := project.load(&path, &bytes, a.has('force'))!
	image.verify_project_loader(path.clone(), &img)!
	match action {
		'check', 'status' {
			p.validate_for_target(pipeline.image_project_abi(&img))!
			bookmarks := p.bookmarks()!
			tags := p.function_tags()!
			session := pipeline.open(&a.file, &pipeline.Options{ load: load_options(a)!, project_dir: path.clone(), force: a.has('force'), gap_scan: !a.has('no-gap-scan'), no_debug: a.has('no-debug'), pdb_path: a.option('pdb'), no_string_names: a.has('no-strnames'), libsig: pipeline.LibsigOptions{ off: a.has('no-libsig'), files: a.libsig_files.clone(), only_files: a.has('libsig-only') } })!
			println('project: ${path}\nverified: ${p.verified}\nrecords: ${p.records.len}\ndiagnostics: ${p.diagnostics.len + session.program.diagnostics.len}')
			println('bookmarks: ${bookmarks.len}')
			println('function tags: ${tags.len}')
			for d in p.diagnostics { eprintln(d) }
			for d in session.program.diagnostics { eprintln(d) }
		}
		'compact' {
			if !a.has('force') { p.validate_for_target(pipeline.image_project_abi(&img))! }
			p.compact(a.has('force'))!
			println('compacted ${path}')
		}
		else { return error('unknown project action ${action}') }
	}
}

fn run_annotate(a &Args) ! {
	if a.positionals.len < 2 { return error('annotate requires a subject') }
	path := project_path(a)
	bytes := os.read_bytes(a.file)!
	mut guard := project.lock_edits(&path, false)!
	defer { guard.release() }
	mut pending := project.load(&path, &bytes, a.has('force'))!
	loader_options := load_options(a)!
	img := image.parse_with_options(bytes.clone(), &loader_options)!
	image.verify_project_loader(path.clone(), &img)!
	kind := a.positionals[1].clone()
	if kind == 'types' {
		if a.positionals.len != 2 { return error('annotate types accepts no address') }
		for flag in ['name', 'comment', 'sig', 'type', 'delete', 'clear-name', 'clear-sig', 'clear-type',
			'clear-comment', 'by', 'note'] {
			if a.has(flag.clone()) { return error('--${flag} does not apply to type declarations') }
		}
		declaration := a.option('decl')
		if declaration.len == 0 { return error('types requires --decl') }
		project.append_types_for_target(&path, &declaration, pipeline.image_project_abi(&img))!
		return
	}
	if a.has('decl') { return error('--decl applies only to annotate types') }
	subject := annotate_subject(a)!
	mut props := map[string]string{}
	for key in ['name', 'sig', 'type', 'comment'] {
		if a.has(key.clone()) { props[key.clone()] = a.option(key.clone()) }
	}
	by := a.option('by')
	note := a.option('note')
	mut clear := map[string]string{}
	for key in ['name', 'sig', 'type', 'comment'] {
		flag := 'clear-${key}'
		if a.has(flag) {
			if key in props || a.has('delete') {
				return error('--${flag} conflicts with --${key} or --delete')
			}
			clear[key.clone()] = ''
		}
	}
	// Bind against current discovery overrides, while presentation validation
	// uses the pending snapshot so an invalid old display signature is repairable.
	session := pipeline.open(&a.file, &pipeline.Options{ load: load_options(a)!, project_dir: path.clone(), annotation_binding: true, force: a.has('force'), gap_scan: !a.has('no-gap-scan'), no_debug: a.has('no-debug'), pdb_path: a.option('pdb'), no_string_names: a.has('no-strnames'), libsig: pipeline.LibsigOptions{ off: a.has('no-libsig'), files: a.libsig_files.clone(), only_files: a.has('libsig-only') } })!
	abi := pipeline.image_project_abi(&img)
	if clear.len == 0 {
		record := project.new_annotation(&subject, &props, a.has('delete'), &by, &note)!
		bound := session.bind_annotation(&record)!
		project.append_checked_for_target(&path, &bound, abi)!
		return
	}
	retraction := project.new_annotation(&subject, &clear, true, &by, &note)!
	if props.len == 0 {
		project.append_checked_for_target(&path, &retraction, abi)!
		return
	}
	record := project.new_annotation(&subject, &props, false, &by, &note)!
	bound := session.bind_annotation(&record)!
	empty_types := ''
	pending.append_transferred(&[retraction, bound], &empty_types, abi)!
}

fn annotate_subject(a &Args) !project.Subject {
	kind := a.positionals[1].clone()
	if kind in ['func', 'function', 'line', 'global'] {
		if a.positionals.len != 3 { return error('annotate ${kind} requires one address') }
		address := project.parse_address(&a.positionals[2])!
		return project.Subject{
			kind:    if kind in ['func', 'function'] {
				project.SubjectKind.func
			} else if kind == 'line' {
				project.SubjectKind.line
			} else {
				project.SubjectKind.global
			}
			address: address
		}
	}
	if kind == 'field' {
		if a.positionals.len != 4 { return error('annotate field requires STRUCT OFFSET') }
		offset := project.parse_address(&a.positionals[3])!
		if offset > 0xffffffff { return error('field offset must be below 4 GiB') }
		return project.Subject{ kind: .field, record: a.positionals[2].clone(), offset: i64(offset) }
	}
	if kind in ['param', 'frame', 'local'] {
		if a.positionals.len != 4 {
			return error('annotate ${kind} requires FUNCTION and PARAMETER or OFFSET')
		}
		function := project.parse_address(&a.positionals[2])!
		text := &a.positionals[3]
		if kind == 'param' {
			index := annotation_parameter(text)!
			return project.Subject{ kind: .param, address: function, index: index }
		}
		offset := annotation_frame(text)!
		return project.Subject{ kind: .frame, address: function, offset: offset }
	}
	return error('supported subjects: func, line, global, param, frame, field, types')
}

fn annotation_parameter(text &string) !u32 {
	mut number := text.clone()
	if number.starts_with('a') { number = number[1..].clone() }
	index := strconv.parse_uint(number, 10, 32)!
	if index < 1 || index > 64 { return error('parameter position must be 1..64 (or a1..a64)') }
	return u32(index)
}

fn annotation_frame(text &string) !i64 {
	if text.starts_with('local_') {
		canonical := '-0x' + (*text)[6..]
		return project.parse_frame_offset(&canonical)
	}
	return project.parse_frame_offset(text)
}
