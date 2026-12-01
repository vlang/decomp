// Library recognition and signature construction, ported from fd-pipeline/libsig.rs.
module pipeline

import discover
import image
import libid
import os
import time

pub struct LibsigOptions implements IClone {
pub:
	off        bool
	files      []string
	only_files bool
}

pub struct SignatureFiles {
pub mut:
	origins []string
	files   []libid.SigFile
}

pub struct Recognition {
pub mut:
	origins      []string
	files        []libid.SigFile
	report       libid.MatchReport
	milliseconds f64
}

pub struct LibraryName {
pub:
	name     string
	library  string
	toolsets []string
	builds   []string
	family   string
	evidence libid.Evidence
	round    u8
}

pub fn (r &Recognition) name(function int) ?LibraryName {
	named := r.report.matches.named_function(function) or { return none }
	if named.file < 0 || named.file >= r.files.len { return none }
	file := &r.files[named.file]
	entry := file.entry(named.entry) or { return none }
	return LibraryName{ name: file.name(entry.name), library: file.library(entry.library), toolsets: file.meta.toolsets.clone(), builds: file.meta.builds.clone(), family: file.meta.family.clone(), evidence: named.evidence, round: named.round }
}

pub fn (r &Recognition) candidates(function int) ?libid.CandidateList {
	index := r.report.matches.candidate_list_index(function) or { return none }
	return r.report.matches.lists[index].clone()
}

pub fn (r &Recognition) shown_candidates(function int) []string {
	list := r.candidates(function) or { return []string{} }
	if list.own || list.names.len > 4 { return []string{} }
	mut names := []string{cap: list.names.len}
	for candidate in list.names { names << candidate.text.clone() }
	return names
}

pub fn signature_user_dirs() []string {
	search := os.getenv('FD_LIBSIG_PATH')
	if search.len > 0 {
		$if windows {
			return search.split(';').filter(it.len > 0)
		} $else {
			return search.split(':').filter(it.len > 0)
		}
	}
	xdg := os.getenv('XDG_DATA_HOME')
	if xdg.len > 0 && os.is_abs_path(xdg) { return [os.join_path(xdg, 'fast-decomp', 'libsig')] }
	home_dir := os.home_dir()
	return if home_dir.len > 0 {
		[os.join_path(home_dir, '.local', 'share', 'fast-decomp', 'libsig')]
	} else {
		[]string{}
	}
}

fn signature_directory_files(path &string) []string {
	entries := os.ls(*path) or { return []string{} }
	mut files := []string{}
	for entry in entries {
		if entry.ends_with('.libsig') {
			candidate := os.join_path(*path, entry)
			if os.is_file(candidate) { files << candidate }
		}
	}
	files.sort()
	return files
}

pub fn find_signature_files(options &LibsigOptions, project_dir &string, family &string, mut messages []string) SignatureFiles {
	mut out := SignatureFiles{}
	find_signature_files_into(options, project_dir, family, mut messages, mut out)
	return out
}

fn find_signature_files_into(options &LibsigOptions, project_dir &string, family &string, mut messages []string, mut out SignatureFiles) {
	mut paths := options.files.clone()
	if !options.only_files {
		if project_dir.len > 0 {
			directory := os.join_path(*project_dir, 'libsig')
			paths << signature_directory_files(&directory)
		}
		directories := signature_user_dirs()
		for directory in directories { paths << signature_directory_files(&directory) }
	}
	mut seen := map[string]bool{}
	for path in paths {
		canonical := os.real_path(path)
		if canonical in seen { continue }
		seen[canonical.clone()] = true
		file := libid.read(&path) or {
			messages << '${path}: ${err.msg()}: not used'
			continue
		}
		out.origins << path.clone()
		out.files << file
	}
	if !options.only_files {
		shipped := libid.shipped_info()
		for i, info in shipped {
			if info.family != *family { continue }
			file := libid.shipped_file(i) or {
				messages << 'shipped:${info.name}: ${err.msg()}'
				continue
			}
			out.origins << 'shipped:${info.name}'
			out.files << file
		}
	}
}

pub fn recognize(img &image.Image, program &discover.Program, options &LibsigOptions, project_dir &string, mut messages []string, keep bool) ?Recognition {
	if options.off { return none }
	mut out := Recognition{}
	recognize_into(img, program, options, project_dir, mut messages, keep, mut out)
	if out.report.selection.files.len == 0 { return none }
	return out
}

fn recognize_into(img &image.Image, program &discover.Program, options &LibsigOptions, project_dir &string, mut messages []string, keep bool, mut out Recognition) {
	start := time.sys_mono_now()
	toolset := libid.identify_toolset(img)
	found := find_signature_files(options, project_dir, &toolset.family, mut messages)
	out.origins = found.origins.clone()
	out.files = found.files.clone()
	mut known := []string{cap: program.functions.len}
	for function in program.functions {
		known << if function.name.len > 0 && !function.name.starts_with('sub_') {
			function.name.clone()
		} else {
			''
		}
	}
	out.report = libid.identify(img, program, &out.files, &known, libid.Rules{})
	if !keep { out.report.signatures = libid.ProgramSigs{} }
	out.milliseconds = f64(time.sys_mono_now() - start) / 1000000.0
}

pub fn recognize_with(session &Session, options &LibsigOptions, mut messages []string) ?Recognition {
	empty := ''
	return recognize(&session.img, &session.program, options, &empty, mut messages, true)
}

pub fn signatures(session &Session) libid.ProgramSigs {
	wanted := []u32{}
	return libid.compute(&session.img, &session.program, &wanted)
}

pub struct SignatureBuildStats {
pub:
	library_functions int
	own_entries       int
}

fn signature_build_stats(builder &libid.Builder) SignatureBuildStats {
	mut own_count := 0
	for entry in builder.entries { if entry.flags & libid.own != 0 { own_count++ } }
	return SignatureBuildStats{ library_functions: builder.entries.len - own_count, own_entries: own_count }
}

pub fn build_signatures_from_symbols(session &Session, archive_paths &[]string, all_symbols bool, library &string, origin &string) !(libid.Builder, SignatureBuildStats) {
	if library.len == 0 { return error('the library name must not be empty') }
	if !all_symbols && archive_paths.len == 0 {
		return error('archives or all-symbols are required')
	}
	mut builder := libid.Builder{}
	build_symbols_into(session, archive_paths, all_symbols, library, origin, mut builder)!
	stats := signature_build_stats(&builder)
	return builder, stats
}

fn build_symbols_into(session &Session, archive_paths &[]string, all_symbols bool, library &string, origin &string, mut builder libid.Builder) ! {
	mut archives := []libid.ArchiveLibrary{}
	for path in archive_paths {
		bytes := os.read_bytes(*path)!
		archives << libid.ArchiveLibrary{ name: library.clone(), symbols: libid.archive_symbols(&bytes)! }
	}
	whole := if all_symbols { library.clone() } else { '' }
	labels := libid.symbol_labels(&session.img, &session.program, &archives, &whole)
	sigs := signatures(session)
	toolset := libid.identify_toolset(&session.img)
	builder.meta = libid.Meta{ family: toolset.family.clone(), libraries: [libid.LibraryBuild{ name: library.clone() }], origin: [origin.clone()] }
	builder.meta.derive()
	builder.add_program(&session.program, &sigs, &labels)!
}

pub fn build_signatures_from_pdb(session &Session, path &string, whole &string, own_std bool, origin &string) !(libid.Builder, SignatureBuildStats) {
	mut builder := libid.Builder{}
	build_pdb_into(session, path, whole, own_std, origin, mut builder)!
	stats := signature_build_stats(&builder)
	return builder, stats
}

fn build_pdb_into(session &Session, path &string, whole &string, own_std bool, origin &string, mut builder libid.Builder) ! {
	facts := libid.read_image_pdb(&session.img, path)!
	names := libid.names_by_address(&facts.functions)
	mut labels := libid.pdb_labels(&session.program, &names, &facts.modules, whole)
	if own_std {
		for i in 0 .. session.program.functions.len {
			module_index := facts.modules.module_at(session.program.functions[i].address) or { continue }
			if libid.module_class(&facts.modules.modules[module_index]) == .own_code && labels.library[i].len == 0 && labels.names[i].len > 0 {
				name := labels.names[i][0].clone()
				if libid.is_std_name(&name) { labels.library[i] = 'std' }
			}
		}
	}
	sigs := signatures(session)
	builder.meta = libid.Meta{
		family:    if session.img.arch == .aarch64 {
			'msvc-arm64'
		} else {
			'msvc'
		}
		libraries: libid.runtime_builds(&facts.modules, whole)
		origin:    [origin.clone()]
	}
	builder.meta.derive()
	builder.meta.linked = builder.meta.toolsets.clone()
	builder.add_program(&session.program, &sigs, &labels)!
}

pub fn signature_truth(session &Session, path &string) !libid.Truth {
	facts := libid.read_image_pdb(&session.img, path)!
	names := libid.names_by_address(&facts.functions)
	return libid.new_truth(&session.program, &names, &facts.modules)
}

pub fn signature_evidence_text(evidence libid.Evidence, round u8) string {
	return match evidence {
		.code { 'code' }
		.calls { 'code and calls, round ${round}' }
		.unchecked { 'code; its calls not checked' }
	}
}
