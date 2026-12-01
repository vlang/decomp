module libdata

enum IdentityKind {
	any
	rule
	windows_system
	unknown
}

struct Identity {
	kind IdentityKind
	rule Rule
	stem string
	crt  bool
}

fn normalize_name(abi Abi, native &string) (string, string) {
	match abi {
		.win64, .windows_arm64 {
			return if native.starts_with('__imp_') { native[6..].clone() } else { native.clone() }, ''
		}
		.sysv_amd64, .aapcs64 {
			if at := native.index('@') {
				if at > 0 { return native[..at].clone(), native[at + 1..].trim_left('@') }
			}
			return native.clone(), ''
		}
		.darwin_arm64 {
			mut name := if native.starts_with('_') { native[1..].clone() } else { native.clone() }
			if at := name.index('$') {
				if at > 0 { name = name[..at].clone() }
			}
			return name, ''
		}
	}
}

fn c_alias(abi Abi, name &string) ?string {
	match abi {
		.win64, .windows_arm64 {
			if name.starts_with('__') { return none }
			return if name.starts_with('_') { name[1..].clone() } else { '_' + *name }
		}
		.sysv_amd64, .aapcs64 {
			if name.starts_with('__isoc99_') || name.starts_with('__isoc23_') {
				return name[9..].clone()
			}
			if name.ends_with('64') && name.len > 2 { return name[..name.len - 2].clone() }
			return none
		}
		.darwin_arm64 { return none }
	}
}

fn all_digits(text &string) bool {
	if text.len == 0 { return false }
	for byte in text.bytes() { if !byte.is_digit() { return false } }
	return true
}

fn windows_crt(stem &string) bool {
	if stem.starts_with('api-ms-win-crt-') { return true }
	release := if stem.ends_with('d') { stem[..stem.len - 1].clone() } else { stem.clone() }
	for candidate in [stem.clone(), release] {
		if candidate in ['ucrtbase', 'msvcrt'] { return true }
		if candidate.starts_with('msvcr') {
			digits := candidate[5..]
			if all_digits(&digits) { return true }
		}
		if candidate.starts_with('vcruntime') {
			parts := candidate[9..].split('_')
			if parts.len in [1, 2] {
				mut valid := true
				for part in parts { if !all_digits(&part) { valid = false } }
				if valid { return true }
			}
		}
	}
	return false
}

fn (cat &Catalogue) identify(library &string, version &string) Identity {
	if library.len == 0 {
		if version.len == 0 { return Identity{ kind: .any } }
		if version.starts_with('GLIBC_') { return Identity{ kind: .rule, rule: .libc } }
		if version.starts_with('GLIBCXX_') || version.starts_with('CXXABI_') || version.starts_with('GCC_') {
			return Identity{ kind: .rule, rule: .cxx }
		}
		return Identity{ kind: .unknown }
	}
	match cat.abi {
		.win64, .windows_arm64 {
			normalized := library.replace('\\', '/').to_lower()
			base := normalized.all_after_last('/')
			stem := if base.ends_with('.dll') || base.ends_with('.drv') {
				base[..base.len - 4].clone()
			} else {
				base.clone()
			}
			if windows_crt(&stem) {
				return Identity{ kind: .windows_system, stem: stem, crt: true }
			}
			if stem in ['libstdc++-6', 'libc++', 'libc++abi', 'libgcc_s_seh-1', 'libunwind'] {
				return Identity{ kind: .rule, rule: .cxx }
			}
			known_family := if id := cat.family_ids[stem] {
				cat.families[id].rule == .dll
			} else {
				false
			}
			if stem in cat.system_dlls || known_family || stem in ['kernelbase', 'ntdll'] || stem.starts_with('api-ms-win-') || stem.starts_with('ext-ms-win-') {
				return Identity{ kind: .windows_system, stem: stem }
			}
		}
		.sysv_amd64, .aapcs64 {
			base := library.all_after_last('/')
			if base in ['ld-linux-x86-64.so.2', 'ld-linux-aarch64.so.1'] {
				return Identity{ kind: .rule, rule: .libc }
			}
			if at := base.index('.so.') {
				stem := base[..at]
				version_text := base[at + 4..]
				if stem in ['libc', 'libm', 'libpthread', 'libdl', 'librt', 'libutil'] && all_digits(&version_text) {
					return Identity{ kind: .rule, rule: .libc }
				}
			}
			if base in ['libstdc++.so.6', 'libc++abi.so.1', 'libc++.so.1', 'libgcc_s.so.1'] {
				return Identity{ kind: .rule, rule: .cxx }
			}
		}
		.darwin_arm64 { return identify_darwin(library) }
	}
	return Identity{ kind: .unknown }
}

fn dylib_versions(rest &string, allow_a bool) bool {
	if !rest.ends_with('.dylib') { return false }
	versions := rest[..rest.len - 6]
	if versions.len == 0 { return true }
	if !versions.starts_with('.') { return false }
	for part in versions[1..].split('.') {
		if allow_a && part == 'A' { continue }
		if !all_digits(&part) { return false }
	}
	return true
}

fn identify_darwin(path &string) Identity {
	if path.starts_with('/usr/lib/') {
		rest := path[9..]
		if rest in ['libSystem.dylib', 'libSystem.B.dylib'] {
			return Identity{ kind: .rule, rule: .libc }
		}
		if rest.starts_with('system/lib') && rest.ends_with('.dylib') {
			name := rest[10..rest.len - 6]
			mut valid := name.len > 0
			for byte in name.bytes() { if !byte.is_alnum() && byte != `_` { valid = false } }
			if valid { return Identity{ kind: .rule, rule: .libc } }
		}
		if rest.starts_with('libc++') {
			suffix := if rest.starts_with('libc++abi') {
				rest[9..].clone()
			} else {
				rest[6..].clone()
			}
			if dylib_versions(&suffix, false) { return Identity{ kind: .rule, rule: .cxx } }
		}
		if rest.starts_with('libobjc') {
			suffix := rest[7..]
			if dylib_versions(&suffix, true) { return Identity{ kind: .rule, rule: .objc } }
		}
		if rest == 'swift/libswiftCore.dylib' { return Identity{ kind: .rule, rule: .swift_core } }
		if rest == 'swift/libswift_Concurrency.dylib' {
			return Identity{ kind: .rule, rule: .swift_concurrency }
		}
	}
	prefix := '/System/Library/Frameworks/CoreFoundation.framework/'
	if path.starts_with(prefix) {
		rest := path[prefix.len..]
		if rest == 'CoreFoundation' { return Identity{ kind: .rule, rule: .corefoundation } }
		if rest.starts_with('Versions/') {
			versioned := rest[9..]
			if versioned.len > 2 && versioned[0] >= `A` && versioned[0] <= `Z` && versioned[1..] == '/CoreFoundation' {
				return Identity{ kind: .rule, rule: .corefoundation }
			}
		}
	}
	return Identity{ kind: .unknown }
}

fn (cat &Catalogue) score(identity &Identity, family &Family, name &string, libc_only bool) int {
	if libc_only && family.rule != .libc { return -1 }
	match identity.kind {
		.unknown { return -1 }
		.any { return 0 }
		.rule {
			if family.rule == identity.rule { return 0 }
			if cat.abi == .darwin_arm64 && identity.rule == .libc && family.rule == .cxx && name.starts_with('_Unwind_') {
				return 0
			}
			return -1
		}
		.windows_system {
			if (identity.crt && family.rule == .libc) || (!identity.crt && family.rule == .dll && family.name == identity.stem) {
				return 0
			}
			return if family.rule in [.libc, .dll] { 1 } else { -1 }
		}
	}
}

fn (cat &Catalogue) select(name &string, identity &Identity, libc_only bool, variable bool) ?int {
	mut best := -1
	mut best_score := 2
	if variable {
		for index in cat.variable_names[*name] {
			family_id := cat.family_ids[cat.variables[index].family]
			score := cat.score(identity, &cat.families[family_id], name, libc_only)
			if score >= 0 && score < best_score {
				best = index
				best_score = score
			}
			if best_score == 0 { break }
		}
	} else {
		for index in cat.names[*name] {
			family_id := cat.family_ids[cat.prototypes[index].family]
			score := cat.score(identity, &cat.families[family_id], name, libc_only)
			if score >= 0 && score < best_score {
				best = index
				best_score = score
			}
			if best_score == 0 { break }
		}
	}
	if best < 0 { return none }
	return best
}

fn (cat &Catalogue) select_noreturn(name &string, identity &Identity, libc_only bool) bool {
	for family_id in cat.noreturn_names[*name] {
		if cat.score(identity, &cat.families[family_id], name, libc_only) >= 0 { return true }
	}
	return false
}
