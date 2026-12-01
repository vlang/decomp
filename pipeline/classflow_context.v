// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
module pipeline

fn (s &Session) class_flow_context(prepared &Prepared) ClassFlowContext {
	n := s.metadata.classes.len
	mut bases := []int{len: n, init: -1}
	mut sizes := []u32{len: n}
	mut slots := []int{len: n}
	mut polymorphic := []bool{len: n}
	mut by_info := map[u64]int{}
	mut by_function := map[u64]int{}
	mut known := prepared.demands.complete.clone()
	mut candidates := known.clone()
	mut methods := []FlowMethod{}
	mut globals := map[u64]u64{}
	for i, function in s.program.functions { by_function[function.address] = i }
	for i, class in s.metadata.classes {
		if class.type_info != 0 { by_info[class.type_info] = i }
		sizes[i] = u32(if class.size <= 0xffffffff { class.size } else { u64(0) })
		polymorphic[i] = class.vtables.len > 0
	}
	for i, class in s.metadata.classes {
		mut parents := []int{}
		for base in class.bases {
			if !base.offset_known || base.offset != 0 || base.is_virtual { continue }
			p := if base.class >= 0 { base.class } else { by_info[base.type_info] or { -1 } }
			if p >= 0 && p != i && p !in parents { parents << p }
		}
		if parents.len == 1 { bases[i] = parents[0] }
	}
	if s.metadata.class_tables.len > 0 {
		methods.clear()
		for table in s.metadata.class_tables {
			if table.class < 0 || table.class >= n { continue }
			if table.offset == 0 && table.len > slots[table.class] {
				slots[table.class] = table.len
			}
			polymorphic[table.class] = true
			for slot in 0 .. table.len {
				at := table.first_slot + slot
				if at < 0 || at >= s.metadata.slots.len { continue }
				if f := by_function[s.metadata.slots[at].function] {
					if f < known.len {
						known[f] = true
						candidates[f] = false
					}
					methods << FlowMethod{table.class, table.offset, slot, f}
				}
			}
		}
	}
	for role in s.metadata.roles {
		if f := by_function[role.function] {
			if f < candidates.len { candidates[f] = false }
		}
	}
	for table in s.metadata.vtables {
		if s.metadata.class_tables.len > 0 { break }
		class_id := by_info[table.type_info] or { continue }
		if table.offset == 0 && table.methods.len > slots[class_id] {
			slots[class_id] = table.methods.len
		}
		for slot, address in table.methods {
			if function := by_function[address] {
				if function < known.len {
					known[function] = true
					candidates[function] = false
				}
				methods << FlowMethod{class_id, table.offset, slot, function}
			}
		}
	}
	for types in prepared.type_facts {
		for fact in types.flow {
			if fact.kind !in [.global_load, .global_store, .global_store_other, .global_store_constant,
				.code_result, .argument_global] {
				continue
			}
			mapping := s.img.mapping_at(fact.address) or { continue }
			if mapping.writable {
				globals[fact.address] = s.img.read_pointer(fact.address) or { u64(0) }
			}
		}
	}
	return ClassFlowContext{
		primary_bases:     bases
		sizes:             sizes
		slots:             slots
		polymorphic:       polymorphic
		methods:           methods
		functions:         by_function
		globals:           globals
		known_callers:     known
		method_candidates: candidates
		itanium:           s.img.abi in [
			.sysv,
			.darwin,
			.aapcs64,
			.darwin_arm64,
		]
	}
}

fn (s &Session) virtual_slot_families(prepared &Prepared) []SlotFamily {
	ctx := s.class_flow_context(prepared)
	mut result := []SlotFamily{}
	mut seen := map[string]bool{}
	for method in ctx.methods {
		mut root := method.class_id
		for _ in 0 .. 64 {
			if root < 0 || root >= ctx.primary_bases.len { break }
			parent := ctx.primary_bases[root]
			if parent < 0 || parent >= ctx.slots.len || (method.offset == 0 && ctx.slots[parent] <= method.slot) {
				break
			}
			root = parent
		}
		key := '${root}:${method.offset}:${method.slot}'
		if key in seen { continue }
		seen[key] = true
		members := flow_implementations(&ctx, root + 2, method.slot, method.offset)
		mut uses := []SlotUse{}
		for caller, record in prepared.records {
			for use in record.virtual_uses {
				if use.offset == method.offset && int(use.slot) == method.slot && flow_derives(&ctx, use.class_id, root) {
					uses << SlotUse{ caller: caller, uses: use.uses }
				}
			}
		}
		result << SlotFamily{ members: members, uses: uses }
	}
	return result
}
