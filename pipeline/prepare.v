// Copyright (c) 2026 fast-decomp contributors and V decomp contributors. MIT license.
// fd-pipeline schedule/fixpoint/run: immutable published contracts, owned local IR.
module pipeline

import analysis
import dataindex
import ir
import lift

pub struct FixpointStats {
pub mut:
	cycles      int
	members     int
	rounds      int
	max_rounds  int
	passes      int
	unconverged int
}

pub struct Prepared implements IClone {
pub mut:
	schedule     Schedule
	contracts    []analysis.FunctionContract
	records      []DemandRecord
	demands      Demands
	fixpoints    FixpointStats
	type_table   analysis.TypeTable
	class_flow   ClassFlow
	declarations TypeDeclarations
	data         dataindex.Index
	virtuals     dataindex.VirtualIndex
	errors       map[int]string
	notes        []string
mut:
	inputs           AnalysisInputs
	names            PresentationNames
	tail_assumptions map[u64]analysis.FunctionContract
	prints           []bool
	proven_void      []bool
	type_facts       []analysis.TypeFacts
	data_uses        [][]dataindex.Use
	virtual_sites    [][]dataindex.VirtualSite
}

struct Analyzed implements IClone {
mut:
	function              ir.Function
	facts                 analysis.Facts
	verification          Verification
	debug_register_writes []DebugRegisterAssignment
}

fn same_sound_sets(a analysis.FunctionContract, b analysis.FunctionContract) bool {
	return a.known == b.known && a.reads == b.reads && a.writes == b.writes && a.clobbers == b.clobbers && a.noreturn == b.noreturn && a.read_widths == b.read_widths && a.storage_widths == b.storage_widths && a.asserted == b.asserted && a.has_abi == b.has_abi && (!a.has_abi || a.abi == b.abi)
}

// prepare analyzes the selected functions' callee closure in dependencies-first
// units. Ordinary recursion uses the ABI premise; tail cycles converge explicitly.
pub fn (s &Session) prepare(indices &[]int) !Prepared {
	for index in *indices {
		if index < 0 || index >= s.program.functions.len {
			return error('function index out of range')
		}
	}
	mut prepared := Prepared{}
	prepared.names = s.presentation_names()
	prepared.inputs = s.analysis_inputs()!
	prepared.schedule = schedule_closure(&s.program, indices)
	n := s.program.functions.len
	prepared.contracts = []analysis.FunctionContract{len: n}
	prepared.records = []DemandRecord{len: n}
	prepared.prints = []bool{len: n}
	prepared.proven_void = []bool{len: n}
	prepared.type_facts = []analysis.TypeFacts{len: n}
	prepared.data_uses = [][]dataindex.Use{len: n}
	prepared.virtual_sites = [][]dataindex.VirtualSite{len: n}
	prepared.demands.results = []analysis.ResultDemands{len: n}
	prepared.demands.extra = []u16{len: n}
	prepared.demands.kinds = []KindDemand{len: n}
	s.fill_prepared(mut prepared)
	prepared.declarations = s.type_declarations(&prepared)!
	return prepared
}

fn (s &Session) fill_prepared(mut prepared Prepared) {
	batches := prepared.schedule.batches()
	for batch in batches {
		for unit in batch {
			if prepared.schedule.tail_cycle[unit] { s.tail_fixpoint(unit, mut prepared) }
			for index in prepared.schedule.units[unit] {
				analyzed := s.analyze_function(index, &prepared, false, false) or {
					prepared.errors[index] = err.msg()
					continue
				}
				prepared.contracts[index] = analyzed.facts.contract
				prepared.records[index] = demand_record(&prepared.inputs.function_indices, &analyzed.facts.interface, analyzed.function.abi)
				record_kind_uses(&prepared.inputs.function_indices, &analyzed.facts.types, mut prepared.records[index])
				prepared.type_facts[index] = analyzed.facts.types.clone()
				record_virtual_uses(&analyzed.facts.types, &analyzed.facts.interface, mut prepared.records[index])
				// Demand masks encode slots in one image ABI. Explicit interfaces
				// may use another ABI or arbitrary roots: never reinterpret their
				// slots as machine evidence for neighboring functions.
				if prepared.inputs.own[analyzed.function.address].asserted || analyzed.facts.interface.calls.any(it.asserted) {
					prepared.records[index] = DemandRecord{}
				}
				proof := dataindex.evidence(&s.img, &s.program.functions[index].instructions)
				prepared.data_uses[index] = dataindex.scan_function(&s.img, &analyzed.function, &proof)
				prepared.virtual_sites[index] = function_virtual_sites(index, &analyzed.facts.types, &analyzed.facts.interface, analyzed.function.abi)
				shape := analyzed.facts.interface.result
				prepared.prints[index] = shape.shape.kind == .value && !shape.has_candidate && shape.shape.evidence != .asserted && (shape.shape.evidence == .proven || s.img.toolchain.compiler == .msvc)
				prepared.proven_void[index] = shape.shape.kind == .void_ && shape.shape.evidence == .proven && !shape.has_candidate
			}
		}
	}
	s.recognised_types(mut prepared)
	families := s.virtual_slot_families(&prepared)
	mut demands := result_demands(&s.program, &s.img, &prepared.records, &prepared.prints, &prepared.proven_void, false, &families)
	demands.extra = []u16{len: prepared.contracts.len}
	abi := image_abi(&s.img)
	for index in 0 .. demands.kinds.len {
		demands.kinds[index] = new_kind_demands(abi, prepared.contracts[index], demands.kinds[index])
	}
	for _ in 0 .. 16 {
		previous := demands.extra.clone()
		passed_on_params(abi, &prepared.contracts, &prepared.records, s.img.toolchain.compiler == .msvc, mut demands.extra)
		forwarded_params(abi, &prepared.schedule, &prepared.contracts, &prepared.records, mut demands.extra)
		if demands.extra == previous { break }
	}
	demands.present_again = presented_reruns(abi, &prepared.schedule, &prepared.contracts, &prepared.records, &demands.extra)
	prepared.demands = demands
	flow_context := s.class_flow_context(&prepared)
	prepared.class_flow = solve_class_flow(&prepared.type_facts, &flow_context)
	// Caller demand and the shared class fixed point are presentation inputs.
	// Record the resulting views before unifying layouts and indexing data;
	// first-pass views do not yet contain these interprocedural facts.
	for batch in batches {
		for unit in batch {
			for index in prepared.schedule.units[unit] {
				if index in prepared.errors { continue }
				analyzed := s.analyze_function(index, &prepared, true, false) or {
					prepared.errors[index] = err.msg()
					continue
				}
				prepared.type_facts[index] = analyzed.facts.types.clone()
				prepared.contracts[index].types = analyzed.facts.contract.types
				proof := dataindex.evidence(&s.img, &s.program.functions[index].instructions)
				prepared.data_uses[index] = dataindex.scan_function(&s.img, &analyzed.function, &proof)
				prepared.virtual_sites[index] = function_virtual_sites(index, &analyzed.facts.types, &analyzed.facts.interface, analyzed.function.abi)
			}
		}
	}
	mut type_records := []analysis.TypeRecord{}
	mut shapes := map[u64]analysis.TypeShape{}
	for index, facts in prepared.type_facts {
		if recorded := analysis.type_record(&facts) { type_records << recorded.clone() }
		if prepared.contracts[index].known {
			shapes[s.program.functions[index].address] = prepared.contracts[index].types
		}
	}
	s.project_type_anchors(mut type_records)
	prepared.type_table = analysis.unify_types_classes(&type_records, &shapes, &prepared.inputs.class_sizes)
	prepared.data = dataindex.build(&s.img, &s.data_statics, &prepared.data_uses)
	prepared.virtuals = dataindex.virtual_index(&prepared.virtual_sites)
}

fn (s &Session) tail_fixpoint(unit int, mut prepared Prepared) {
	members := prepared.schedule.units[unit].clone()
	prepared.fixpoints.cycles++
	prepared.fixpoints.members += members.len
	mut previous := map[u64]analysis.FunctionContract{}
	mut dirty := []bool{len: members.len, init: true}
	for index in members {
		previous[s.program.functions[index].address] = analysis.bottom_contract(s.program.functions[index].noreturn)
	}
	mut stable := false
	mut rounds := 0
	for round in 1 .. 33 {
		rounds = round
		for address, contract in previous { prepared.tail_assumptions[address] = contract }
		mut next := previous.clone()
		mut changed := map[int]bool{}
		for position, index in members {
			if !dirty[position] { continue }
			prepared.fixpoints.passes++
			address := s.program.functions[index].address
			analyzed := s.analyze_function(index, &prepared, false, false) or {
				next[address] = analysis.opaque_contract(image_abi(&s.img))
				changed[index] = true
				continue
			}
			next[address] = analyzed.facts.contract
			if !same_sound_sets(next[address], previous[address]) { changed[index] = true }
		}
		stable = changed.len == 0
		previous = next.clone()
		if stable { break }
		for position, index in members {
			dirty[position] = false
			for edge in prepared.schedule.edges[index] {
				if edge.tail && prepared.schedule.unit_of[edge.target] == unit && edge.target in changed {
					dirty[position] = true
				}
			}
		}
	}
	prepared.fixpoints.rounds += rounds
	if rounds > prepared.fixpoints.max_rounds { prepared.fixpoints.max_rounds = rounds }
	if stable {
		for address, contract in previous { prepared.tail_assumptions[address] = contract }
	} else {
		prepared.fixpoints.unconverged++
		for index in members {
			prepared.tail_assumptions[s.program.functions[index].address] = analysis.opaque_contract(image_abi(&s.img))
		}
		prepared.notes << 'tail cycle ${unit} did not converge within 32 rounds; using opaque ABI contracts'
	}
}

fn (s &Session) function_context(index int, prepared &Prepared, f &ir.Function, presentation bool) analysis.Context {
	address := s.program.functions[index].address
	component := prepared.schedule.component_of[index]
	unit := prepared.schedule.unit_of[index]
	mut contracts := map[u64]analysis.FunctionContract{}
	mut presented := map[u64]analysis.FunctionContract{}
	mut types := map[u64]analysis.TypeShape{}
	mut opaque := map[u64]bool{}
	for callee, contract in prepared.contracts {
		if !contract.known { continue }
		target := s.program.functions[callee].address
		if target in prepared.inputs.helper_targets { continue }
		if prepared.schedule.component_of[callee] != component { contracts[target] = contract }
		if presentation || prepared.schedule.component_of[callee] != component {
			presented[target] = contract
			types[target] = contract.types
		}
	}
	for callee in prepared.schedule.units[unit] {
		target := s.program.functions[callee].address
		if target in prepared.inputs.helper_targets { continue }
		if assumed := prepared.tail_assumptions[target] {
			contracts[target] = assumed
			// Inconclusive results retain their broad sound sets and are never
			// exposed as a precise source-level parameter list.
			if assumed.params.present == 0 && assumed.reads == analysis.opaque_contract(f.abi).reads {
				opaque[target] = true
			}
		}
	}
	mut targets := map[u64]u64{}
	mut site_abis := map[u64]ir.Abi{}
	mut site_returns := map[u64]bool{}
	for inst in f.insts {
		if inst.op == .call {
			site := &f.calls[int(inst.imm)]
			site_abis[inst.address] = site.effective_abi(f.abi)
			if site.return_asserted { site_returns[inst.address] = site.no_return }
			if prepared.inputs.prototypes[site.target].asserted {
				targets[inst.address] = site.target
			} else if site.slot != 0 && site.slot in prepared.inputs.prototypes {
				targets[inst.address] = site.slot
			}
		}
	}
	for block in f.blocks {
		t := block.term
		if t.kind == .tail_call && t.site >= 0 && t.site < f.calls.len {
			site := &f.calls[t.site]
			site_abis[t.address] = site.effective_abi(f.abi)
			if site.return_asserted { site_returns[t.address] = site.no_return }
			if prepared.inputs.prototypes[site.target].asserted {
				targets[t.address] = site.target
			} else if site.slot != 0 && site.slot in prepared.inputs.prototypes {
				targets[t.address] = site.slot
			}
		}
	}
	own := prepared.inputs.own[address].clone()
	own_types := prepared.inputs.own_types[address].clone()
	demand := if presentation && index < prepared.demands.results.len {
		prepared.demands.results[index]
	} else {
		analysis.ResultDemands{}
	}
	kinds := if presentation && index < prepared.demands.kinds.len {
		prepared.demands.kinds[index]
	} else {
		KindDemand{}
	}
	flow := if presentation { prepared.class_flow.of(index) } else { map[int]int{} }
	return analysis.Context{
		stack:     prepared.inputs.stack.clone()
		interface: analysis.InterfaceContext{
			contracts:        contracts
			presented:        presented
			prototypes:       prepared.inputs.prototypes.clone()
			site_prototypes:  prepared.inputs.site_prototypes.clone()
			site_targets:     targets
			site_abis:        site_abis
			site_returns:     site_returns
			opaque:           opaque
			strings:          prepared.inputs.strings.clone()
			own:              own
			has_own:          address in prepared.inputs.own
			noreturn:         s.program.functions[index].noreturn
			written:          analysis.written_registers(f)
			has_written:      true
			result_demand:    demand
			weak_unread_void: s.img.toolchain.compiler != .msvc
			extra_params:     if presentation && index < prepared.demands.extra.len {
				prepared.demands.extra[index]
			} else {
				u16(0)
			}
		}
		types:     analysis.TypeContext{
			flow:                 flow.clone()
			this_class:           prepared.inputs.this_classes[address] or { flow[-2] or { -1 } }
			prototype_types:      prepared.inputs.prototype_types.clone()
			site_prototype_types: prepared.inputs.site_prototype_types.clone()
			param_types:          types
			records:              prepared.inputs.records.clone()
			own:                  own_types
			has_own:              address in prepared.inputs.own_types
			image_addresses:      prepared.inputs.image_addresses.clone()
			demand:               analysis.KindDemand{ result_ptr: kinds.result_pointer, param_ptr: kinds.parameter_pointers }
			vtable_classes:       prepared.inputs.vtable_classes.clone()
			rtti_classes:         prepared.inputs.rtti_classes.clone()
			class_sizes:          prepared.inputs.class_sizes.clone()
			class_bases:          prepared.inputs.class_bases.clone()
			allocators:           prepared.inputs.allocators.clone()
			constructors:         prepared.inputs.constructors.clone()
		}
	}
}

fn (s &Session) declared_return_parts(address u64) []int {
	if signature := s.project_signature_at(address) {
		placed := place_signature(&signature.types, &signature, image_abi(&s.img))
		if placed.result_regs.len > 0 { return placed.result_regs.clone() }
		if signature.calling_convention != none && !placed.hidden_result {
			if result := placed.result { return [result.reg] }
		}
		return []int{}
	}
	return s.debug_result_registers(address)
}

fn (s &Session) analyze_function(index int, prepared &Prepared, presentation bool, verify bool) !Analyzed {
	graph := &s.program.functions[index]
	options := s.analysis_lift_options(graph.address, &prepared.inputs, true)
	mut f := lift.function_with(&s.img, &s.program, graph, &options)!
	if options.result_parts.len > 0 { f.observed_returns = options.result_parts.clone() }
	apply_import_c_names(mut f, &prepared.names)
	s.annotate_fp_environment(mut f)
	ir.verify(&f)!
	ctx := s.function_context(index, prepared, &f, presentation)
	apply_call_contracts(mut f, &ctx.interface)
	analysis.apply_asserted_calls(mut f, &ctx.interface)!
	mut debug_register_writes := []DebugRegisterAssignment{}
	if presentation && s.debug.source != .none_ {
		if debug := s.debug.function_at(graph.address) {
			debug_register_writes = debug_register_assignments(&f, &debug, s.debug.source)
		}
	}
	before := if verify { f.clone() } else { ir.Function{} }
	mut entry_values := map[int]u64{}
	if !f.abi.is_arm64() { entry_values[22] = 0 } // x86 ABIs require DF clear at entry.
	ir.optimize_with_entry_values(mut f, &s.img, &entry_values)!
	mut verification := if verify {
		check_equivalence_with_memory(&before, &f, s.verify_runs, &s.img)!
	} else {
		Verification{}
	}
	verification.assumptions = s.analysis_assumptions()
	pre_stack := if verify { f.clone() } else { ir.Function{} }
	mut frame := analysis.analyze_stack(mut f, &ctx.stack)!
	ir.optimize_with(mut f, &s.img)!
	analysis.refresh_frame(&f, mut frame)!
	if verify {
		checked := analysis.check_frame(&pre_stack, &f, &frame, &analysis.FrameCheckOptions{ runs: s.verify_runs, canary_sources: ctx.stack.canary_sources.clone(), canary_checks: ctx.stack.canary_checks.clone(), escape_rule: ctx.stack.escape_rule })!
		verification.frame_matched = checked.runs - checked.step_limited
		verification.frame_limited = checked.step_limited
		verification.frame_skipped = checked.unsupported_runs + checked.uninit_runs
		verification.frame_events = checked.events
		if checked.diagnostic.len > 0 && checked.diagnostic !in verification.skip_reasons {
			verification.skip_reasons << checked.diagnostic.clone()
		}
	}
	iface := analysis.analyze_interface(mut f, &frame, &ctx.interface)!
	if iface.interface.check.len > 0 {
		return error('interface contract at 0x${f.address:x}: ${iface.interface.check}')
	}
	mut contract := iface.contract
	types := analysis.analyze_types(&f, &frame, &iface.interface, &ctx.interface, &ctx.types, mut contract)!
	verification.contract_valid = iface.interface.check.len == 0
	mut params := []int{}
	for param in iface.interface.params {
		if param.loc.kind == .register { params << param.loc.reg }
	}
	f.params = params
	if iface.interface.result.shape.kind == .value && iface.interface.result.shape.bits > 0 {
		f.result_bits = iface.interface.result.shape.bits
	}
	if presentation {
		before_structure := if verify { f.clone() } else { ir.Function{} }
		ir.prepare_structure(mut f)!
		if verify {
			checked := check_equivalence_with_memory(&before_structure, &f, s.verify_runs, &s.img)!
			verification.ast_matched = checked.ast_matched
			verification.ast_trace_matched = checked.ast_trace_matched
			verification.ast_trace_limited = checked.ast_trace_limited
			verification.ast_trace_events = checked.ast_trace_events
		}
	}
	ir.verify(&f)!
	return Analyzed{ function: f, facts: analysis.Facts{ frame: frame, contract: contract, interface: iface.interface.clone(), types: types, interface_stats: iface.stats }, verification: verification, debug_register_writes: debug_register_writes }
}
