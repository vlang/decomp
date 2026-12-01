// Native V translation of fd-libdata. Interface facts are conditional on the
// imported library's identity; they do not authenticate that library.
module libdata

pub enum Abi {
	sysv_amd64
	win64
	darwin_arm64
	aapcs64
	windows_arm64
}

pub fn (abi Abi) name() string {
	return match abi {
		.sysv_amd64 { 'sysv-amd64' }
		.win64 { 'win64' }
		.darwin_arm64 { 'darwin-arm64' }
		.aapcs64 { 'aapcs64' }
		.windows_arm64 { 'windows-arm64' }
	}
}

fn (abi Abi) is_windows() bool {
	return abi in [.win64, .windows_arm64]
}

// Share declarations with the same scalar data model. Record layouts and
// constant values must match the selected ABI exactly in read_line.
fn (abi Abi) uses_declarations(declared Abi) bool {
	return declared == abi || (abi == .aapcs64 && declared == .sysv_amd64)
		|| (abi == .windows_arm64 && declared == .win64)
}

pub enum TypeKind {
	void_type
	integer
	floating
	pointer
	array
	record
}

// Typedefs and enums retain their spelling while scalar lanes are resolved.
// Records and arrays deliberately have no inferred scalar lane.
pub struct DataType implements IClone {
pub mut:
	kind             TypeKind
	bits             int
	signed           bool
	spelling         string
	size             u64
	alignment        u64
	count            i64 = -1
	function_pointer bool
	const_pointee    bool
	pointee_kind     TypeKind
	pointee_bits     int
	pointee_signed   bool
	// A pointer/array keeps its element; a callback keeps result then parameters.
	children            []DataType
	record_name         string
	enum_name           string
	function_variadic   bool
	function_prototyped bool
mut:
	pattern string
}

pub fn (typ &DataType) declaration(name &string) string {
	return typ.pattern.replace('$', *name).trim_space()
}

pub struct Parameter implements IClone {
pub:
	name string
	typ  DataType
}

pub enum ArgRuleKind {
	none
	printf_format
	scanf_format
	open_flags
}

pub struct ArgRule {
pub:
	kind  ArgRuleKind
	param int
}

pub struct Prototype implements IClone {
pub:
	name        string
	family      string
	header      string
	provenance  string
	return_type DataType
	params      []Parameter
	variadic    bool
	swift       bool
	arg_rule    ArgRule
	alloc_size  []int
pub mut:
	noreturn bool
}

pub fn (prototype &Prototype) declaration() string {
	mut parameters := []string{}
	for param in prototype.params { parameters << param.typ.declaration(&param.name) }
	if prototype.variadic { parameters << '...' }
	if parameters.len == 0 { parameters << 'void' }
	name := prototype.name + '(' + parameters.join(', ') + ')'
	return prototype.return_type.declaration(&name)
}

pub struct Variable implements IClone {
pub:
	name       string
	family     string
	header     string
	provenance string
	typ        DataType
	is_const   bool
}

pub struct Source implements IClone {
pub:
	name string
	text string
}

enum Rule {
	libc
	cxx
	objc
	corefoundation
	swift_core
	swift_concurrency
	dll
}

struct Family implements IClone {
	name string
	rule Rule
}

pub struct Catalogue {
pub:
	abi Abi
pub mut:
	prototypes    []Prototype
	variables     []Variable
	warnings      []string
	records       []Record
	constants     []NamedConstant
	constant_sets []ConstantSet
mut:
	families            []Family
	family_ids          map[string]int
	prototype_keys      map[string]int
	variable_keys       map[string]int
	names               map[string][]int
	variable_names      map[string][]int
	noreturn_names      map[string][]int
	system_dlls         map[string]bool
	noreturn_symbols    map[string]bool
	noreturn_rust_paths []string
	fp_env_writers      map[string]bool
	record_names        map[string]int
	record_aliases      []RecordAlias
	constant_names      map[string]int
	constant_set_names  map[string]int
	constant_arguments  map[string][]ConstantArgument
}

// lookup_index lets a caller borrow &catalogue.prototypes[index] without copying
// a parameter array. An empty library means that the container gave no identity.
pub fn (cat &Catalogue) lookup_index(name &string, library &string) ?int {
	plain, version := normalize_name(cat.abi, name)
	class := cat.identify(library, &version)
	if index := cat.select(&plain, &class, false, false) { return index }
	if alias := c_alias(cat.abi, &plain) { return cat.select(&alias, &class, true, false) }
	return none
}

pub fn (cat &Catalogue) lookup(name &string, library &string) ?Prototype {
	index := cat.lookup_index(name, library)?
	return cat.prototypes[index].clone()
}

pub fn (cat &Catalogue) variable(name &string, library &string) ?Variable {
	plain, version := normalize_name(cat.abi, name)
	class := cat.identify(library, &version)
	if index := cat.select(&plain, &class, false, true) { return cat.variables[index].clone() }
	if alias := c_alias(cat.abi, &plain) {
		index := cat.select(&alias, &class, true, true)?
		return cat.variables[index].clone()
	}
	return none
}

pub fn (cat &Catalogue) is_noreturn(name &string, library &string) bool {
	plain, version := normalize_name(cat.abi, name)
	class := cat.identify(library, &version)
	if cat.select_noreturn(&plain, &class, false) { return true }
	if alias := c_alias(cat.abi, &plain) { return cat.select_noreturn(&alias, &class, true) }
	return false
}

pub fn (cat &Catalogue) is_fp_env_writer(name &string) bool {
	plain, _ := normalize_name(cat.abi, name)
	return plain in cat.fp_env_writers
}

// Non-imported runtime names are only name evidence, independent of identity.
pub fn (cat &Catalogue) is_noreturn_symbol(name &string) bool {
	plain, _ := normalize_name(cat.abi, name)
	if *name in cat.noreturn_symbols || plain in cat.noreturn_names { return true }
	if name.starts_with('_R') || name.starts_with('_ZN') || name.starts_with('__R') || name.starts_with('__ZN') {
		for known in cat.noreturn_rust_paths {
			if rust_symbol_is(name, &known) { return true }
		}
	}
	return false
}
