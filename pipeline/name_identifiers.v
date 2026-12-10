// SPDX-License-Identifier: MIT
// fd-pipeline/names.rs identifier assignment and cnames.rs reserved names.
module pipeline

import image
import ir
import metadata
import x86

struct CNameRules {
	exact map[string]bool
}

fn c_name_rules() CNameRules {
	return c_name_rules_for_arch(.x86_64)
}

fn c_name_rules_for_arch(arch image.Arch) CNameRules {
	mut exact := map[string]bool{}
	for word in ['auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double',
		'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long', 'register',
		'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef',
		'union', 'unsigned', 'void', 'volatile', 'while', 'bool', 'true', 'false', 'NULL', 'int8_t',
		'int16_t', 'int32_t', 'int64_t', 'int128_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
		'uint80_t', 'uint128_t', 'uint512_t', 'v128_t', 'v256_t', 'v512_t', 'fn_t', 'INT8_MIN',
		'INT16_MIN', 'INT32_MIN', 'INT64_MIN', 'INT8_MAX', 'INT16_MAX', 'INT32_MAX', 'INT64_MAX',
		'UINT8_MAX', 'UINT16_MAX', 'UINT32_MAX', 'UINT64_MAX', 'ret_addr', 'sext', 'u128', 'insert128',
		'store_w', 'as_f32', 'as_f64', 'as_u32', 'as_u64', '__unknown', '__indirect_jump', '__trap',
		'__unreachable', '__regs', '__regs_t', '__tailcall', 'VCALL', 'VTCALL', 'this', '__add_carry',
		'__add_overflow', '__ashr', '__bswap', '__clz', '__ctz', '__fconvert', '__feq', '__ffma',
		'__fle', '__flt', '__fptosi_round', '__fptosi_trunc', '__fround', '__fsqrt', '__funordered',
		'__insert', '__intrinsic', '__intrinsic_result', '__invalid_instruction', '__invalid_value',
		'__lshr', '__mul_hi_s', '__mul_hi_u', '__noarg', '__parity8', '__popcount', '__rol', '__ror',
		'__sdiv', '__sdiv_wide', '__shl', '__sign_extend', '__sitofp', '__smax', '__smin', '__srem',
		'__srem_wide', '__sub_borrow', '__sub_overflow', '__udiv', '__udiv_wide', '__umax', '__umin',
		'__unknown_target', '__unset_stack', '__urem', '__urem_wide', '__width_mask'] {
		exact[word] = true
	}
	first := if arch == .aarch64 { x86.arm_x0 } else { 0 }
	last := if arch == .aarch64 { x86.arm_fpsr + 1 } else { x86.arm_x0 }
	for reg in first .. last { exact[ir.register_name(reg)] = true }
	if arch == .x86_64 {
		for reg in x86.root_zmm0_upper .. x86.num_roots { exact[ir.register_name(reg)] = true }
	}
	for stem in ['__entry_register', '__unknown_register', '__clobbered_register', '__call_result'] {
		exact[stem] = true
		for bits in [80, 128, 512] { exact['${stem}${bits}'] = true }
	}
	for bits in [8, 16, 32, 64] {
		exact['__load${bits}'] = true
		exact['__store${bits}'] = true
	}
	for stem in ['__fadd', '__fsub', '__fmul', '__fdiv'] { exact[stem] = true }
	return CNameRules{ exact: exact }
}

fn name_numbered(name &string, prefix &string, hexadecimal bool) bool {
	if !name.starts_with(*prefix) || name.len == prefix.len { return false }
	for pos in prefix.len .. name.len {
		byte := (*name)[pos]
		if !(if hexadecimal { byte.is_hex_digit() } else { byte.is_digit() }) { return false }
	}
	return true
}

fn (rules &CNameRules) reserved(name &string) bool {
	if *name in rules.exact { return true }
	for prefix in ['local_', 'stack_arg_', 'shadow_', '__undef', '__clobbered_', '__fd_', 'vtable_',
		'fd_', 'FD_', 'v_', 'f32_', 'f64_'] {
		if name.starts_with(prefix) { return true }
	}
	for prefix in ['v', 'a'] { if name_numbered(name, &prefix, false) { return true } }
	for prefix in ['sub_', 'g_', 'data_'] { if name_numbered(name, &prefix, true) { return true } }
	if name.len == 0 || (!(*name)[name.len - 1].is_digit() && !name.ends_with('_w')) {
		return false
	}
	for stem in ['shl', 'lshr', 'ashr', 'rol', 'ror', 'umin', 'umax', 'smin', 'smax', 'addsat_u',
		'subsat_u', 'addsat_s', 'subsat_s', 'truncsat_u', 'truncsat_s', 'truncsat_su', 'clz', 'ctz',
		'popcnt', 'bswap', 'parity', 'mulhi_u', 'mulhi_s', 'add_carry_u', 'adc_carry_u', 'sub_borrow_u',
		'sbb_borrow_u', 'add_overflow_s', 'adc_overflow_s', 'sub_overflow_s', 'sbb_overflow_s'] {
		if name_numbered(name, &stem, false) || *name == stem + '_w' { return true }
	}
	return false
}

fn (rules &CNameRules) usable(name &string) bool {
	if name.len == 0 || !((*name)[0] == `_` || (*name)[0].is_letter()) { return false }
	for byte in name.bytes() {
		if byte != `_` && !byte.is_letter() && !byte.is_digit() { return false }
	}
	return !rules.reserved(name)
}

fn (rules &CNameRules) unreserved(name &string) string {
	mut chosen := name.clone()
	if rules.reserved(&chosen) { chosen += '_' }
	if rules.reserved(&chosen) { chosen = 'x_' + chosen }
	return chosen
}

fn identifier_hash(text &string) u32 {
	mut value := u32(0x811c9dc5)
	for byte in text.bytes() { value = (value ^ u32(byte)) * 0x01000193 }
	return value
}

fn name_disambiguator(params &string, raw &string) string {
	if params.starts_with('(') {
		inner := (*params)[1..]
		close := inner.last_index(')') or { inner.len }
		list := inner[..close].trim_space()
		quals := if close < inner.len { inner[close + 1..].trim_space() } else { '' }
		mut out := if list.len == 0 || list == 'void' {
			'void'
		} else {
			metadata.sanitize_name(&list)
		}
		if quals.len > 0 { out += '_' + metadata.sanitize_name(&quals) }
		if out.len <= 64 { return out }
	}
	if params.len == 17 && (*params)[0] == `h` { return (*params)[..9].clone() }
	return 'h${identifier_hash(raw):08x}'
}

struct NameMember {
	index     int
	canonical string
	fixed     bool
}

fn identifier_groups(chosen &[]string) [][]int {
	mut members := map[string][]int{}
	for index, name in *chosen { members[name] << index }
	mut keys := members.keys()
	keys.sort()
	mut result := [][]int{}
	for key in keys { if members[key].len > 1 { result << members[key].clone() } }
	return result
}

// Independent of addresses and input order. ELF versions of the same raw name
// share an entity; genuine overloads get parameter suffixes before numeric ones.
fn assign_name_identifiers(names &[]metadata.Name, format image.Format) []string {
	return assign_name_identifiers_for_arch(names, format, .x86_64)
}

fn assign_name_identifiers_for_arch(names &[]metadata.Name, format image.Format, arch image.Arch) []string {
	rules := c_name_rules_for_arch(arch)
	mut canonical := []string{cap: names.len}
	mut fixed := []bool{cap: names.len}
	mut chosen := []string{cap: names.len}
	for name in *names {
		canon := metadata.canonical_name(&name.raw, format)
		plain := name.scheme == 'plain' && rules.usable(&canon)
		fixed << plain
		chosen << if plain { canon.clone() } else { rules.unreserved(&name.ident) }
		canonical << canon
	}
	for group in identifier_groups(&chosen) {
		mut entities := map[string]bool{}
		for member in group { entities[canonical[member]] = true }
		if entities.len < 2 { continue }
		for member in group {
			if fixed[member] { continue }
			canon := canonical[member].clone()
			suffix := name_disambiguator(&(*names)[member].params, &canon)
			text := chosen[member] + '_' + suffix
			chosen[member] = rules.unreserved(&text)
		}
	}
	mut taken := map[string]bool{}
	for name in chosen { taken[name] = true }
	for group in identifier_groups(&chosen) {
		mut members := []NameMember{cap: group.len}
		for member in group {
			members << NameMember{ index: member, canonical: canonical[member].clone(), fixed: fixed[member] }
		}
		members.sort_with_compare(fn (a &NameMember, b &NameMember) int {
			if a.fixed != b.fixed { return if a.fixed { -1 } else { 1 } }
			if a.canonical != b.canonical { return if a.canonical < b.canonical { -1 } else { 1 } }
			return a.index - b.index
		})
		base := chosen[members[0].index].clone()
		mut previous := members[0].canonical.clone()
		mut current := base.clone()
		mut suffix := 2
		for member in members[1..] {
			if member.canonical != previous {
				previous = member.canonical.clone()
				for {
					candidate := '${base}_${suffix}'
					suffix++
					fresh := rules.unreserved(&candidate)
					if fresh !in taken {
						taken[fresh] = true
						current = fresh.clone()
						break
					}
				}
			}
			chosen[member.index] = current.clone()
		}
	}
	return chosen
}
