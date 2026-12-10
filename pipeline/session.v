// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
module pipeline

import discover
import dataindex
import debuginfo
import analysis
import image
import ir
import libdata
import lift
import metadata
import os
import project
import strings

pub struct Options implements IClone {
pub:
	input           image.LoadOptions
	extensions      Extensions
	project_dir     string
	no_project      bool
	force           bool
	gap_scan        bool = true
	extra_entries   []u64
	jobs            int
	verify_runs     int
	addresses       bool
	libsig          LibsigOptions
	no_debug        bool
	pdb_path        string
	no_string_names bool
	// A proposed project snapshot is analyzed before its log is published.
	analysis_snapshot bool
	analysis_records  []project.AnalysisRecord
	analysis_log      string
	// Bind edits against current analysis while allowing an invalid old display
	// signature to be repaired by the caller's separately validated snapshot.
	annotation_binding bool
}

pub struct Session {
pub:
	options                Options
	path                   string
	img                    image.Image
	metadata               metadata.Index
	summaries              []analysis.Summary
	jobs                   int
	verify_runs            int
	addresses              bool
	types                  project.TypeLibrary
	name_replacements      map[u64]NameReplacement
	library                libdata.Catalogue
	contract_targets       map[u64]int
	fp_environment_writers map[u64]string
	recognition            Recognition
	has_recognition        bool
	debug                  debuginfo.Info
	source_names           metadata.StringNames
	data_statics           dataindex.Statics
pub mut:
	annotations map[string]project.Facts
	program     discover.Program
	project     project.Project
	has_project bool
}

pub struct FunctionRow {
pub:
	address      string
	size         u64
	instructions int
	blocks       int
	name         string
	c_name       string
	source       string
	demangled    string
	short        string
	flags        []string
}

pub struct Result {
pub:
	address            string
	name               string
	text               string
	unknown_effects    int
	diagnostics        []string
	structurally_valid bool
	verification       Verification
	facts              analysis.Facts
	description        DecompileDescription
}

pub fn open(path &string, options &Options) !Session {
	mut img := load_image(path, options)!
	debug := if options.no_debug {
		debuginfo.Info{}
	} else {
		debuginfo.load(&img, path, &options.pdb_path)!
	}
	for function in debug.functions {
		if img.is_executable(function.address) {
			img.functions << image.FunctionHint{ address: function.address, size: function.size, name: function.name.clone(), source: debug.source.str() }
		}
	}
	project_dir := if options.project_dir.len > 0 {
		options.project_dir.clone()
	} else {
		'${*path}.fdproj'
	}
	mut p := project.Project{}
	mut has_project := false
	if !options.no_project && os.is_dir(project_dir) {
		source_bytes := img.source_bytes()
		p = project.load(&project_dir, &source_bytes, options.force)!
		input_identity := img.input_identity()
		p.validate_input_identity(&input_identity, img.requires_input_identity())!
		has_project = true
	}
	if options.analysis_snapshot {
		if !has_project || !p.verified {
			return error('analysis overrides require a verified project')
		}
		p.analysis_records = options.analysis_records.clone()
		p.analysis_text = options.analysis_log.clone()
	}
	analysis_rules := p.effective_analysis()
	discovery_rules := analysis_discovery_overrides(&analysis_rules)!
	library := if img.format == .macho && img.arch == .x86_64 {
		libdata.Catalogue{ abi: .sysv_amd64 }
	} else {
		libdata.builtin(image_library_abi(&img))!
	}
	runtime := runtime_evidence(&img, &library)
	mut program := discover.discover(&img, &discover.Options{ gap_scan: options.gap_scan, extra_entries: options.extra_entries.clone(), noreturn_addresses: runtime.noreturn.clone(), overrides: discovery_rules })!
	validate_analysis_bindings(&img, &program, &analysis_rules)!
	mut recognition := Recognition{}
	mut has_recognition := false
	mut recognition_messages := []string{}
	for i in 0 .. program.functions.len {
		if named := debug.function_at(program.functions[i].address) {
			if program.functions[i].name.len == 0 || program.functions[i].name.starts_with('sub_') {
				program.functions[i].name = named.name.clone()
				program.functions[i].source = debug.source.str()
			}
		}
	}
	program.diagnostics << debug.notes.clone()
	signature_project := if options.no_project { '' } else { project_dir.clone() }
	if found := recognize(&img, &program, &options.libsig, &signature_project, mut recognition_messages, false) {
		for i in 0 .. program.functions.len {
			if program.functions[i].name.len > 0 && !program.functions[i].name.starts_with('sub_') {
				continue
			}
			if named := found.name(i) {
				program.functions[i].name = named.name.clone()
				program.functions[i].source = 'libsig:${named.library}'
			}
		}
		recognition = found
		has_recognition = true
	}
	program.diagnostics << recognition_messages
	metadata_index := metadata.analyze_program(&img, &program, &metadata.ClassOptions{})
	source_names := if options.no_string_names {
		metadata.StringNames{}
	} else {
		metadata.string_names(&img, &program, if img.toolchain.compiler == .msvc {
			u32(2)
		} else {
			u32(1)
		})
	}
	for i in 0 .. program.functions.len {
		if program.functions[i].name.len == 0 || program.functions[i].name.starts_with('sub_') {
			if chosen := source_names.choice(i, program.functions[i].address) {
				program.functions[i].name = chosen.name.clone()
				program.functions[i].source = '${chosen.source} (likely)'
			}
		}
	}
	apply_function_names_for_arch(mut program, &metadata_index, img.format, img.arch)
	mut annotations := map[string]project.Facts{}
	mut name_replacements := map[u64]NameReplacement{}
	if has_project && !options.annotation_binding {
		annotations = p.effective()
		program.diagnostics << bind_annotations(&img, &program, &p, mut annotations)
		name_rules := c_name_rules_for_arch(img.arch)
		for i in 0 .. program.functions.len {
			facts := annotations['func:0x${program.functions[i].address:x}'].clone()
			if facts.name.len > 0 {
				old_source := described_source(&program.functions[i].source) or { 'unknown' }
				if old_source != 'unknown' || program.functions[i].name != 'sub_${program.functions[i].address:x}' {
					name_replacements[program.functions[i].address] = NameReplacement{ name: program.functions[i].name.clone(), source: old_source.clone() }
				}
				program.functions[i].name = facts.name.clone()
				program.functions[i].source = 'user'
				program.functions[i].demangled = facts.name.clone()
				program.functions[i].short_name = facts.name.clone()
				wanted := metadata.identifier(&facts.name)
				chosen := name_rules.unreserved(&wanted)
				program.functions[i].c_name = chosen.clone()
				if chosen != wanted {
					program.functions[i].diagnostics << 'name presentation: asserted function 0x${program.functions[i].address:x} `${facts.name}` is printed as `${chosen}` because the decompiled text reserves `${wanted}`'
				}
			}
		}
	}
	types := if options.annotation_binding {
		project.TypeLibrary{}
	} else {
		p.bound_types_for_target(image_project_abi(&img))!
	}
	if has_project && !options.annotation_binding { p.validate_with_types(&types)! }
	mut used := map[string]bool{}
	for i in 0 .. program.functions.len {
		base := program.functions[i].c_name.clone()
		mut candidate := base.clone()
		mut suffix := 2
		for (candidate in used) {
			candidate = '${base}_${suffix}'
			suffix++
		}
		used[candidate] = true
		if candidate != base && program.functions[i].source == 'user' {
			program.functions[i].diagnostics << 'name presentation: asserted function 0x${program.functions[i].address:x} `${program.functions[i].name}` is printed as `${candidate}` to keep a distinct C identifier'
		}
		program.functions[i].c_name = candidate
	}
	summaries := analysis.summarize(&program, image_abi(&img))
	data_statics := dataindex.statics(&img)
	retained_options := Options{ ...options, analysis_snapshot: false, analysis_records: [], analysis_log: '' }
	return Session{ data_statics: data_statics, options: retained_options, path: path.clone(), img: img, metadata: metadata_index, summaries: summaries, jobs: options.jobs, verify_runs: options.verify_runs, addresses: options.addresses, types: types, annotations: annotations, name_replacements: name_replacements, library: library, contract_targets: runtime.contracts.clone(), fp_environment_writers: runtime.fp_writers.clone(), recognition: recognition, has_recognition: has_recognition, debug: debug, source_names: source_names, program: program, project: p, has_project: has_project }
}

pub fn (s &Session) select(name &string, address u64, has_address bool) !int {
	if has_address {
		return s.program.find_address(address) or { return error('no function contains 0x${address:x}') }
	}
	if name.len == 0 { return error('select a function with --function NAME or --address VA') }
	return s.program.find_name(name)
}

pub fn (s &Session) function_rows(filter &string) []FunctionRow {
	mut rows := []FunctionRow{}
	for i in 0 .. s.program.functions.len {
		f := &s.program.functions[i]
		if filter.len > 0 && !f.name.to_lower().contains(filter.to_lower()) && !f.demangled.to_lower().contains(filter.to_lower()) && !f.c_name.to_lower().contains(filter.to_lower()) {
			continue
		}
		mut flags := []string{}
		if f.noreturn { flags << 'noreturn' }
		if f.import_thunk { flags << 'import-thunk' }
		if f.diagnostics.len > 0 { flags << 'diagnostics' }
		for bi in 0 .. f.blocks.len {
			b := &f.blocks[bi]
			if b.end == .indirect_jump && 'unresolved-jump' !in flags { flags << 'unresolved-jump' }
			if b.end == .invalid && 'invalid-code' !in flags { flags << 'invalid-code' }
		}
		rows << FunctionRow{ address: '0x${f.address:x}', size: f.size, instructions: f.instructions.len, blocks: f.blocks.len, name: f.name.clone(), c_name: f.c_name.clone(), demangled: f.demangled.clone(), short: f.short_name.clone(), source: f.source.clone(), flags: flags }
	}
	return rows
}

pub fn (s &Session) info() string {
	mut out := strings.new_builder(1024)
	out.writeln('format       ${s.img.format}, ${s.img.arch}, ABI ${s.img.abi}')
	out.writeln('image base   0x${s.img.image_base:x}')
	out.writeln('file size    ${s.img.source_size()} bytes')
	out.writeln('entry        0x${s.img.entry:x}')
	out.writeln('sections     ${s.img.sections.len}')
	for sec in s.img.sections {
		out.writeln('  0x${sec.address:x}  ${sec.size:10}  ${if sec.readable { 'r' } else { '-' }}${if sec.writable {
			'w'
		} else {
			'-'
		}}${if sec.executable { 'x' } else { '-' }}  ${sec.name}')
	}
	out.writeln('imports      ${s.img.imports.len}')
	out.writeln('exports      ${s.img.exports.len}')
	out.writeln('symbols      ${s.img.symbols.len}')
	out.writeln('hints        ${s.img.functions.len}')
	out.writeln('functions    ${s.program.functions.len}')
	if s.debug.source != .none_ {
		out.writeln('debug        ${s.debug.source}: ${s.debug.functions.len} functions, ${s.debug.data.len} globals (${s.debug.file})')
	}
	if s.source_names.stats.path_strings > 0 || s.source_names.registrations.len > 0 {
		out.writeln('source names ${s.source_names.stats.functions_named} selected, ${s.source_names.stats.functions_with_candidates} with candidates, ${s.source_names.registrations.len} registrations (likely)')
	}
	if s.has_project {
		out.writeln('project      ${s.project.path} (${if s.project.verified {
			'verified'
		} else {
			'unverified'
		}})')
	}
	for warning in s.img.warnings { out.writeln('warning      ${warning}') }
	for note in s.program.diagnostics { out.writeln('diagnostic   ${note}') }
	return out.str()
}

pub fn (s &Session) disassemble(index int) !string {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	f := &s.program.functions[index]
	mut out := strings.new_builder(f.instructions.len * 64)
	out.writeln('; ${f.name} @ 0x${f.address:x}')
	for b in f.blocks {
		out.writeln('\nblock 0x${b.address:x} .. 0x${b.end_address:x}:')
		for id in b.instructions {
			ins := &f.instructions[id]
			bytes := s.img.bytes_at(ins.address, u64(ins.length))!
			out.writeln('  0x${ins.address:x}  ${bytes.hex():-30} ${ins.text}')
			if s.has_project {
				comment := s.annotations['line:0x${ins.address:x}'].comment.clone()
				if comment != '' {
					for line in comment.split('\n') { out.writeln('    ; ${line}') }
				}
			}
		}
		out.writeln('  end: ${b.end}')
		for edge in b.edges { out.writeln('  -> 0x${edge.target:x} (${edge.kind})') }
	}
	return out.str()
}

pub fn (s &Session) lifted(index int, optimize bool) !ir.Function {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	if optimize {
		prepared := s.prepare(&[index])!
		analyzed := s.analyze_function(index, &prepared, true, false)!
		return analyzed.function.clone()
	}
	inputs := s.analysis_inputs()!
	options := s.analysis_lift_options(s.program.functions[index].address, &inputs, false)
	mut f := lift.function_with(&s.img, &s.program, &s.program.functions[index], &options)!
	mut targets := map[u64]u64{}
	mut site_abis := map[u64]ir.Abi{}
	mut site_returns := map[u64]bool{}
	for inst in f.insts {
		if inst.op == .call {
			site := &f.calls[int(inst.imm)]
			site_abis[inst.address] = site.effective_abi(f.abi)
			if site.return_asserted { site_returns[inst.address] = site.no_return }
		}
	}
	for block in f.blocks {
		if block.term.kind == .tail_call && block.term.site >= 0 {
			site_abis[block.term.address] = f.calls[block.term.site].effective_abi(f.abi)
			if f.calls[block.term.site].return_asserted {
				site_returns[block.term.address] = f.calls[block.term.site].no_return
			}
		}
	}
	for call in s.program.functions[index].calls {
		if inputs.prototypes[call.target].asserted {
			targets[call.address] = call.target
		} else if call.slot != 0 && call.slot in inputs.prototypes {
			targets[call.address] = call.slot
		}
	}
	ctx := analysis.InterfaceContext{ prototypes: inputs.prototypes.clone(), site_prototypes: inputs.site_prototypes.clone(), site_targets: targets, site_abis: site_abis, site_returns: site_returns }
	analysis.apply_asserted_calls(mut f, &ctx)!
	call_names := s.presentation_names()
	apply_import_c_names(mut f, &call_names)
	s.annotate_fp_environment(mut f)
	ir.verify(&f)!
	return f
}

pub fn (s &Session) decompile(index int) !Result {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	all := []int{len: s.program.functions.len, init: index}
	prepared := s.prepare(&all)!
	return s.decompile_prepared(index, &prepared, true)
}

// Resident sessions retain the immutable whole-program analysis between reads.
pub fn (s &Session) decompile_using(index int, prepared &Prepared) !Result {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	return s.decompile_prepared(index, prepared, true)
}

fn (s &Session) decompile_prepared(index int, prepared &Prepared, headers bool) !Result {
	if index < 0 || index >= s.program.functions.len { return error('function index out of range') }
	if index >= prepared.schedule.unit_of.len || prepared.schedule.unit_of[index] < 0 {
		return error('function is not included in prepared analysis')
	}
	analyzed := s.analyze_function(index, prepared, true, s.verify_runs > 0)!
	f := &analyzed.function
	verification := analyzed.verification.clone()
	graph := &s.program.functions[index]
	mut diagnostics := graph.diagnostics.clone()
	diagnostics << environment_diagnostics(f)
	diagnostics << s.data_name_diagnostics(index, prepared)
	mut names := map[int]string{}
	mut out := strings.new_builder(4096)
	out.writeln('/* ${graph.name.replace('*/', '* /')} @ 0x${graph.address:x}')
	out.writeln(' * ${graph.size} bytes, ${graph.blocks.len} blocks, ${graph.instructions.len} instructions; source: ${graph.source}')
	out.writeln(' * ABI conformance, static code and the default FP environment are assumed.')
	if s.project.effective_analysis().len > 0 {
		out.writeln(' * Analysis also assumes the explicit analyst overrides in analysis.jsonl; verification is conditional on these assumptions.')
	}
	out.writeln(' * frame: ${analyzed.facts.frame.frame_size} bytes; ${analyzed.facts.frame.slots.len} slots; ${if analyzed.facts.frame.balanced {
		'balanced'
	} else {
		'balance unresolved'
	}}')
	out.writeln(' * interface: ${analyzed.facts.interface.params_evidence}; ${analyzed.facts.interface.params.len} parameters; result ${analyzed.facts.interface.result.shape.kind} (${analyzed.facts.interface.result.shape.evidence})')
	for note in analyzed.facts.frame.diagnostics {
		out.writeln(' * frame diagnostic: ${note.replace('*/', '* /')}')
	}
	for note in analyzed.facts.interface.notes {
		out.writeln(' * interface diagnostic: ${note.replace('*/', '* /')}')
	}
	if analyzed.facts.interface.check.len > 0 {
		out.writeln(' * contract diagnostic: ${analyzed.facts.interface.check.replace('*/', '* /')}')
	}
	s.debug_presentation(graph.address, f.abi, mut names, mut out)
	s.name_evidence(index, mut out)
	s.data_header(index, prepared, mut out)
	out.write_string(s.class_header_lines(graph.address))
	if s.has_project {
		facts := s.annotations['func:0x${graph.address:x}'].clone()
		if facts.sig.len > 0 {
			prototype := facts.sig.replace('*/', '* /').replace('\n', '\n *   ')
			out.writeln(' * asserted signature: ${prototype}')
			signature := project.validate_signature(&facts.sig, &s.types)!
			placed := place_signature(&signature.types, &signature, f.abi)
			for name in placed.unplaced {
				out.writeln(' * signature parameter not representable: ${name.replace('*/', '* /')}')
			}
		}
		if facts.comment.len > 0 { out.writeln(' * ${facts.comment.replace('*/', '* /')}') }
		for ins in graph.instructions {
			key := 'line:0x${ins.address:x}'
			if key !in s.annotations { continue }
			line := s.annotations[key].clone()
			if line.comment.len > 0 {
				comment := line.comment.replace('*/', '* /').replace('\n', '\n *   ')
				out.writeln(' * 0x${ins.address:x}: ${comment}')
			}
		}
		mut shown := map[u64]bool{}
		for reference in graph.references {
			if reference.target in shown { continue }
			shown[reference.target] = true
			key := 'global:0x${reference.target:x}'
			if key !in s.annotations { continue }
			global := s.annotations[key].clone()
			if global.name.len > 0 || global.typ.len > 0 || global.comment.len > 0 {
				out.writeln(' * asserted global 0x${reference.target:x}: ${global.typ.replace('*/', '* /')} ${global.name.replace('*/', '* /')} ${global.comment.replace('*/', '* /')}')
			}
		}
	}
	for d in diagnostics { out.writeln(' * diagnostic: ${d.replace('*/', '* /')}') }
	out.writeln(' */')
	if headers { out.write_string(prepared.declarations.text) }
	ast := ir.lower_ast(f) or {
		out.writeln('/* structured lowering failed: ${err.msg().replace('*/', '* /')}; using checked flat control flow. */')
		ir.lower_ast_with(f, &ir.RegionOptions{ max_blocks: 0 })!
	}
	ir.check_ast(&ast)!
	presentation := s.presentation(index, &analyzed, prepared, &names)!
	shown := ir.effective_presentation(&ast.function, &presentation)
	out.write_string(ir.emit_ast(&ast, &presentation))
	description := s.describe(index, &analyzed, prepared, &presentation, &shown, &diagnostics)
	return Result{ address: '0x${graph.address:x}', name: graph.name.clone(), text: out.str(), unknown_effects: f.effects.len, diagnostics: diagnostics, structurally_valid: true, verification: verification, facts: analyzed.facts.clone(), description: description }
}

fn export_filename(graph &discover.Function) string {
	name := if graph.c_name.len > 120 { graph.c_name[..120].clone() } else { graph.c_name.clone() }
	return '${graph.address:x}_${name}.c'
}

pub fn (s &Session) export(path &string, filter &string, single_file bool) !int {
	mut count := 0
	mut index := strings.new_builder(1024)
	index.writeln('address\tsize\tinstructions\tname\tfile\tunknown_effects')
	input_path := os.real_path(s.path)
	output_path := os.real_path(*path)
	if output_path == input_path { return error('output path is the input executable') }
	mut selected := []int{}
	for i in 0 .. s.program.functions.len {
		f := &s.program.functions[i]
		if filter.len > 0 && !f.name.to_lower().contains(filter.to_lower()) && !f.demangled.to_lower().contains(filter.to_lower()) {
			continue
		}
		selected << i
	}
	prelude_path := os.join_path(if single_file { os.dir(*path) } else { path.clone() }, 'fd_prelude.h')
	types_path := os.join_path(if single_file { os.dir(*path) } else { path.clone() }, 'types.h')
	if os.real_path(types_path) == input_path || (single_file && os.real_path(types_path) == output_path) {
		return error('types output collides with input or combined output')
	}
	if os.real_path(prelude_path) == input_path || (single_file && os.real_path(prelude_path) == output_path) {
		return error('prelude output collides with input or combined output')
	}
	if !single_file {
		for name in ['index.tsv', 'strings.tsv', 'globals.tsv', 'xrefs.tsv', 'vcalls.tsv', 'classes.tsv',
			'methods.tsv', 'types.h'] {
			if os.real_path(os.join_path(*path, name)) == input_path {
				return error('${name} output collides with input')
			}
		}
		for i in selected {
			if os.real_path(os.join_path(*path, 'functions', export_filename(&s.program.functions[i]))) == input_path {
				return error('function output collides with input')
			}
		}
		os.mkdir_all(os.join_path(*path, 'functions'))!
	}
	mut combined := if single_file { os.create(*path)! } else { os.File{} }
	defer { if single_file { combined.close() } }
	if single_file { combined.writeln('#include "fd_prelude.h"\n#include "types.h"\n')! }
	prepared := s.prepare(&selected)!
	for start := 0; start < selected.len; start += 64 {
		end := if start + 64 < selected.len { start + 64 } else { selected.len }
		batch := selected[start..end].clone()
		results := s.decompile_many_prepared(&batch, s.jobs, &prepared, false)
		for outcome in results {
			if outcome.error.len > 0 {
				return error('0x${s.program.functions[outcome.index].address:x}: ${outcome.error}')
			}
			f := &s.program.functions[outcome.index]
			file := export_filename(f)
			if single_file {
				combined.writeln(outcome.result.text)!
			} else {
				os.write_file(os.join_path(*path, 'functions', file), '#include "../fd_prelude.h"\n#include "../types.h"\n' + outcome.result.text)!
			}
			index.writeln('0x${f.address:x}\t${f.size}\t${f.instructions.len}\t${f.name}\tfunctions/${file}\t${outcome.result.unknown_effects}')
			count++
		}
	}
	os.write_file(types_path, prepared.declarations.text)!
	if single_file {
		os.write_file(prelude_path, ir.prelude())!
	} else {
		os.write_file(os.join_path(*path, 'index.tsv'), index.str())!
		os.write_file(prelude_path, ir.prelude())!
		empty := ''
		os.write_file(os.join_path(*path, 'strings.tsv'), s.string_rows_tsv(&prepared.data, &empty))!
		os.write_file(os.join_path(*path, 'globals.tsv'), s.globals_tsv(&prepared.data))!
		os.write_file(os.join_path(*path, 'xrefs.tsv'), s.data_xrefs_tsv(&prepared.data))!
		os.write_file(os.join_path(*path, 'vcalls.tsv'), s.vcalls_tsv(&prepared.virtuals))!
		os.write_file(os.join_path(*path, 'classes.tsv'), s.classes_tsv())!
		os.write_file(os.join_path(*path, 'methods.tsv'), s.methods_tsv())!
	}
	return count
}
