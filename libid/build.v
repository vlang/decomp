// Signature construction and archive/PDB provenance rules from fd-libid/build.rs.
module libid

import discover
import image
import encoding.utf8

pub enum ModuleClass {
	crt
	cxx
	import_module
	linker
	other_library
	own_code
}

pub fn (c ModuleClass) name() string {
	return match c {
		.crt { 'crt' }
		.cxx { 'cxx' }
		.import_module { 'import' }
		.linker { 'linker' }
		.other_library { 'third-party' }
		.own_code { 'own' }
	}
}

pub fn (c ModuleClass) is_runtime() bool { return c in [.crt, .cxx] }

// These are format-independent facts read from PDB module and contribution streams.
pub struct DebugModule implements IClone {
pub:
	name         string
	object       string
	compiler     [4]u16
	has_compiler bool
}

pub struct Contribution {
pub:
	address      u64
	size         u64
	module_index int
}

pub struct DebugModules implements IClone {
pub:
	modules       []DebugModule
	contributions []Contribution
}

pub fn (m &DebugModules) module_at(address u64) ?int {
	for contribution in m.contributions {
		if address >= contribution.address && address - contribution.address < contribution.size && contribution.module_index >= 0 && contribution.module_index < m.modules.len {
			return contribution.module_index
		}
	}
	return none
}

pub struct DebugName implements IClone {
pub mut:
	address                   u64
	size                      u64
	name                      string
	params                    []DebugParam
	locals                    []DebugVariable
	frame_base                []DebugLocation
	params_known              bool
	return_type               string
	result_type               DebugType
	normal_calling_convention bool
	variadic                  bool
}

pub enum ParamClass {
	integer
	floating
	other
}

pub struct DebugParam implements IClone {
pub mut:
	name      string
	typ       string
	class     ParamClass
	scalar    DebugType
	callable  DebugFunctionType
	locations []DebugLocation
}

// A nonrecursive prototype for a pointer to a scalar/void function. Unknown
// aggregates, nested callables, and missing metadata never become a prototype.
pub struct DebugFunctionType implements IClone {
pub:
	params                    []DebugType
	result_type               DebugType
	result_void               bool
	known                     bool
	normal_calling_convention bool
	variadic                  bool
}

// Locations are image-PC intervals with an exclusive end. A zero/zero range
// applies throughout the containing scope. Register names use the image's
// machine convention (rax/rbp/xmm0 or x0/sp/v0), not host register numbers.
pub enum DebugStorageKind {
	unknown
	register
	register_offset
	frame_offset
	cfa_offset
	address
	constant
}

pub struct DebugPiece implements IClone {
pub:
	kind       DebugStorageKind
	register   string
	offset     i64
	value      u64
	bits       int
	bit_offset int
}

pub struct DebugLocation implements IClone {
pub:
	start     u64
	end       u64
	pieces    []DebugPiece
	supported bool
	// Preserve unsupported expressions for inspection; never invent storage.
	expression []u8
}

pub struct DebugVariable implements IClone {
pub mut:
	name      string
	typ       string
	scalar    DebugType
	locations []DebugLocation
}

pub enum DebugTypeKind {
	unknown
	integer
	boolean
	floating
	pointer
}

pub struct DebugType implements IClone {
pub:
	kind     DebugTypeKind
	bits     int
	signed   bool
	spelling string
	forward  string
}

pub struct NameSet implements IClone {
pub:
	address u64
	names   []string
}

pub fn library_base(object &string) ?string {
	low := object.to_lower().replace('/', '\\')
	file := low.all_after_last('\\')
	if !file.ends_with('.lib') { return none }
	return file[..file.len - 4].clone()
}

pub fn module_class(module_ &DebugModule) ModuleClass {
	if module_.name == '* Linker *' { return .linker }
	if module_.name.starts_with('Import:') || module_.name.starts_with('* CIL *') {
		return .import_module
	}
	low := module_.object.to_lower().replace('/', '\\')
	return module_class_path(module_, &low)
}

fn module_class_path(module_ &DebugModule, low &string) ModuleClass {
	if !low.ends_with('.lib') || module_.object == module_.name { return .own_code }
	base := library_base(&module_.object) or { '' }
	name := module_.name.to_lower()
	return module_class_library(low, &base, &name)
}

fn module_class_library(low &string, base &string, name &string) ModuleClass {
	if name.ends_with('.dll') || name.ends_with('.exe') || name.ends_with('.drv') {
		return .import_module
	}
	if *base in ['comsuppw', 'concrt', 'libconcrt', 'libconcrtd', 'libcpmt', 'libcpmt1', 'libcpmtd',
		'msvcprt', 'msvcprtd', 'msvcurt'] {
		return .cxx
	}
	if *base in ['chkstk', 'legacy_stdio_definitions', 'legacy_stdio_wide_specifiers', 'libcmt',
		'libcmtd', 'libucrt', 'libucrtd', 'libvcruntime', 'libvcruntimed', 'msvcrt', 'msvcrtd',
		'oldnames', 'ucrt', 'ucrtd', 'vcruntime', 'vcruntimed'] {
		return .crt
	}
	if low.contains('\\windows kits\\') && low.contains('\\um\\') { return .import_module }
	if low.contains('\\vc\\tools\\msvc\\') || low.contains('\\windows kits\\') { return .crt }
	return .other_library
}

pub fn names_by_address(functions &[]DebugName) []NameSet {
	mut out := []NameSet{}
	names_into(functions, mut out)
	return out
}

fn names_into(functions &[]DebugName, mut out []NameSet) {
	mut addresses := map[u64][]string{}
	for function in functions {
		if function.name.len > 0 { addresses[function.address] << function.name.clone() }
	}
	mut keys := addresses.keys()
	keys.sort()
	for address in keys {
		values := addresses[address].clone()
		out << NameSet{ address: address, names: sorted_unique(&values) }
	}
}

pub const own_max = u32(256)

pub struct Labels {
pub mut:
	names [][]string
	// Empty means program-owned code. A library label without names creates no entry.
	library []string
}

pub fn calls_hash(sigs &ProgramSigs, function int, labels &Labels) ?u64 {
	span := sigs.call_range(function)
	mut h := new_hasher(4)
	for i in span.start .. span.start + span.len {
		callee := sigs.callees[i]
		if callee == no_function || u64(callee) >= u64(labels.names.len) || labels.names[int(callee)].len == 0 {
			return none
		}
		h.u64(name_hash(&labels.names[int(callee)][0]))
	}
	return h.finish()
}

pub fn is_funclet_name(name &string) bool {
	for pattern in ['$fin$', '$filt$', '::dtor$', '::catch$', '::fin$', '::filt$'] {
		if name.contains(pattern) { return true }
	}
	return false
}

pub fn (mut out Builder) add_program(program &discover.Program, sigs &ProgramSigs, labels &Labels) ! {
	for id in 0 .. program.functions.len {
		function := &program.functions[id]
		if function.import_thunk || is_funclet_name(&function.name) || id >= sigs.sigs.len || sigs.sigs[id].len == 0 || sigs.sigs[id].funclet {
			continue
		}
		sig := sigs.sigs[id]
		mut call_context := u64(0)
		mut flags := u16(0)
		if hash := calls_hash(sigs, id, labels) {
			call_context = hash
			flags |= calls
		}
		base := Entry{ code: sig.code, data: sig.data, calls: call_context, len: sig.len, name: no_name, flags: flags }
		library := if id < labels.library.len { labels.library[id].clone() } else { '' }
		if library.len > 0 {
			if id >= labels.names.len || labels.names[id].len == 0 { continue }
			mut funclet := false
			for name in labels.names[id] {
				if is_funclet_name(&name) {
					funclet = true
					break
				}
			}
			if funclet { continue }
			lib_id := out.intern_library(&library)!
			for name in labels.names[id] {
				name_id := out.intern_name(&name)
				out.entries << Entry{ ...base, name: name_id, library: lib_id }
			}
		} else if sig.len <= own_max {
			empty := ''
			lib_id := out.intern_library(&empty)!
			out.entries << Entry{ ...base, library: lib_id, flags: flags | own }
		}
	}
}

pub fn pdb_labels(program &discover.Program, names &[]NameSet, modules &DebugModules, whole &string) Labels {
	mut out := Labels{}
	pdb_labels_into(program, names, modules, whole, mut out)
	return out
}

fn pdb_labels_into(program &discover.Program, names &[]NameSet, modules &DebugModules, whole &string, mut out Labels) {
	mut by_address := map[u64]int{}
	for i in 0 .. names.len { by_address[(*names)[i].address] = i }
	for function in program.functions {
		if function.address in by_address {
			out.names << (*names)[by_address[function.address]].names.clone()
		} else {
			out.names << []string{}
		}
		mut library := ''
		if index := modules.module_at(function.address) {
			module_ := &modules.modules[index]
			class := module_class(module_)
			if whole.len > 0 && class !in [.import_module, .linker] {
				library = whole.clone()
			} else if whole.len == 0 && class.is_runtime() {
				library = library_base(&module_.object) or { '' }
			}
		} else if whole.len > 0 {
			library = whole.clone()
		}
		out.library << library
	}
}

pub fn runtime_builds(modules &DebugModules, whole &string) []LibraryBuild {
	mut out := []LibraryBuild{}
	runtime_builds_into(modules, whole, mut out)
	return out
}

fn runtime_builds_into(modules &DebugModules, whole &string, mut out []LibraryBuild) {
	for module_ in modules.modules {
		class := module_class(&module_)
		if !module_.has_compiler || module_.compiler[0] < 19 { continue }
		library := if whole.len > 0 && class !in [.import_module, .linker] {
			whole.clone()
		} else if whole.len == 0 && class.is_runtime() {
			library_base(&module_.object) or { continue }
		} else {
			continue
		}
		build := '${module_.compiler[0]}.${module_.compiler[1]}.${module_.compiler[2]}'
		mut found := -1
		for i in 0 .. out.len {
			if out[i].name == library {
				found = i
				break
			}
		}
		if found < 0 {
			out << LibraryBuild{ name: library, builds: [build] }
		} else {
			out[found].builds << build
		}
	}
}

pub struct ArchiveLibrary implements IClone {
pub:
	name    string
	symbols []string
}

// Symbol labels are restricted to archive-defined names unless whole names a known library image.
pub fn symbol_labels(img &image.Image, program &discover.Program, archives &[]ArchiveLibrary, whole &string) Labels {
	mut out := Labels{}
	symbol_labels_into(img, program, archives, whole, mut out)
	return out
}

fn symbol_labels_into(img &image.Image, program &discover.Program, archives &[]ArchiveLibrary, whole &string, mut out Labels) {
	mut symbols := map[u64][]string{}
	for symbol in img.symbols {
		if symbol.address != 0 && symbol.kind == .function && symbol.name.len > 0 {
			symbols[symbol.address] << symbol.name.clone()
		}
	}
	for export_ in img.exports {
		if export_.address != 0 && export_.name.len > 0 {
			symbols[export_.address] << export_.name.clone()
		}
	}
	mut membership := map[string]string{}
	for archive in archives {
		for name in archive.symbols {
			if name !in membership { membership[name.clone()] = archive.name.clone() }
		}
	}
	for function in program.functions {
		values := symbols[function.address].clone()
		names := sorted_unique(&values)
		mut library := whole.clone()
		if library.len == 0 {
			for name in names {
				if name in membership {
					library = membership[name].clone()
					break
				}
			}
		}
		out.names << names
		out.library << library
	}
}

// The first SysV/GNU or Microsoft archive linker member uses big-endian offsets.
pub fn archive_symbols(data &[]u8) ![]string {
	mut out := []string{}
	archive_symbols_into(data, mut out)!
	return sorted_unique(&out)
}

fn archive_symbols_into(data &[]u8, mut out []string) ! {
	if data.len < 8 || (*data)[..8] != '!<arch>\n'.bytes() { return error('not an ar archive') }
	if data.len < 68 { return error('truncated archive') }
	name_bytes := (*data)[8..24].clone()
	name := checked_text(&name_bytes, 'archive member name')!.trim_space()
	if name != '/' { return error('the archive has no symbol table (run ranlib)') }
	size_bytes := (*data)[56..66].clone()
	size_text := size_bytes.bytestr().trim_space()
	if !decimal(&size_text) { return error('bad archive member size') }
	size := size_text.u64()
	if size < 4 || size > u64(data.len - 68) { return error('truncated archive symbol table') }
	count := (u32((*data)[68]) << 24) | (u32((*data)[69]) << 16) | (u32((*data)[70]) << 8) | u32((*data)[71])
	if u64(count) > (size - 4) / 4 { return error('truncated archive symbol offsets') }
	mut at := 72 + int(count) * 4
	end := 68 + int(size)
	for _ in u32(0) .. count {
		start := at
		for at < end && (*data)[at] != 0 { at++ }
		if at == end { return error('truncated archive symbol name') }
		bytes := (*data)[start..at].clone()
		text := bytes.bytestr()
		if text.len > 0 && utf8.validate_str(text) { out << text.clone() }
		at++
	}
}
