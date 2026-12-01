// SPDX-License-Identifier: MIT
module pipeline

enum DynamicLabelKind {
	data
	branch
	function
}

fn (kind DynamicLabelKind) prefix() string {
	return match kind {
		.data { 'DAT_' }
		.branch { 'LAB_' }
		.function { 'FUN_' }
	}
}

fn is_dynamic_location_name(name &string, ignore_case bool) bool {
	if name.len < 12 || name.len > 20 { return false }
	prefix := (*name)[..4]
	prefixes := if ignore_case { ['fun_', 'dat_', 'lab_'] } else { ['FUN_', 'DAT_', 'LAB_'] }
	return prefix in prefixes && (*name)[4..].bytes().all(it.is_hex_digit())
}

fn record_dynamic_target(mut targets map[u64]DynamicLabelKind, address u64, kind DynamicLabelKind) {
	if int(kind) >= int(targets[address]) { targets[address] = kind }
}

fn (s &Session) dynamic_targets() map[u64]DynamicLabelKind {
	mut targets := map[u64]DynamicLabelKind{}
	for f in s.program.functions {
		if f.name == 'sub_${f.address:x}' && f.instructions.len != 0 {
			record_dynamic_target(mut targets, f.address, .function)
		}
		for reference in f.references {
			record_dynamic_target(mut targets, reference.target, .data)
		}
		for call in f.calls {
			if call.slot != 0 { record_dynamic_target(mut targets, call.slot, .data) }
		}
		for block in f.blocks {
			if block.instructions.len == 0 || block.end == .tail_call { continue }
			ins := &f.instructions[block.instructions.last()]
			if ins.has_target && ins.flow in [.conditional_jump, .jump] {
				record_dynamic_target(mut targets, ins.target, .branch)
			} else if ins.flow == .indirect_jump && block.end == .jump && block.table < 0 {
				for edge in block.edges { record_dynamic_target(mut targets, edge.target, .branch) }
			}
		}
		for table in f.tables {
			if table.bound_proven {
				for target in table.targets { record_dynamic_target(mut targets, target, .branch) }
			}
		}
	}
	for pointer in s.img.pointers { record_dynamic_target(mut targets, pointer.target, .data) }
	return targets
}

fn (s &Session) add_dynamic_locations(mut builder SymbolPageBuilder) {
	// Existing names take precedence even if they do not match the query.
	mut targets := s.dynamic_targets()
	for f in s.program.functions {
		if f.name != 'sub_${f.address:x}' || f.source == 'user' { targets.delete(f.address) }
	}
	for symbol in s.img.symbols {
		if symbol.name != '' { targets.delete(symbol.address) }
	}
	for imported in s.img.imports {
		if imported.name == '' { continue }
		if imported.slot != 0 { targets.delete(imported.slot) }
		if imported.stub != 0 { targets.delete(imported.stub) }
	}
	for exported in s.img.exports {
		if exported.name != '' && exported.forwarder == '' { targets.delete(exported.address) }
	}
	if s.has_project {
		for subject in s.project.subjects() {
			if subject.kind == .global && s.annotations[subject.key()].name != '' {
				targets.delete(subject.address)
			}
		}
	}
	mut addresses := targets.keys()
	addresses.sort()
	for address in addresses {
		if s.img.mapping_at(address) == none { continue }
		name := '${targets[address].prefix()}${address:08x}'
		va := '0x${address:x}'
		builder.add(&SymbolBrowserRow{ name: name, address: va, mapped: true }, &va)
	}
}
