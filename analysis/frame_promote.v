// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/stack/promote.rs. Slot definitions are renamed
// along the dominator tree; phi placement uses the pruned iterated frontier.
module analysis

import ir

enum SlotDefKind {
	initial
	store
	phi
}

struct SlotDef {
mut:
	kind  SlotDefKind
	value int = -1
	slot  int
	store int = -1
}

struct PlacedSlot {
	slot int
	def  int
}

struct DefinitionEdge {
	phi      int
	incoming int
}

struct UndoSlot {
	slot     int
	previous int
}

struct DomVisit {
	block int
	mark  int = -1
}

struct SlotPromoter {
mut:
	index_of []int
	promoted []int
	defs     []SlotDef
	current  []int
	placed   [][]PlacedSlot
	incoming []DefinitionEdge
	observed []bool
	undo     []UndoSlot
	entry_sp int = -1
}

fn dominance_frontiers(cfg &ir.Cfg) [][]int {
	mut frontiers := [][]int{len: cfg.idom.len}
	for block in cfg.order {
		if cfg.predecessors[block].len < 2 { continue }
		for pred in cfg.predecessors[block] {
			if cfg.rank[pred] < 0 { continue }
			mut runner := pred
			for runner >= 0 && runner != cfg.idom[block] {
				if block !in frontiers[runner] { frontiers[runner] << block }
				parent := cfg.idom[runner]
				if parent == runner { break }
				runner = parent
			}
		}
	}
	return frontiers
}

fn (mut promoter SlotPromoter) current_value(mut f ir.Function, scan &FrameScan, def int, mut frame FrameInfo) int {
	if promoter.defs[def].value >= 0 { return promoter.defs[def].value }
	slot := scan.slots[promoter.promoted[promoter.defs[def].slot]]
	bits := int(slot.hi - slot.lo) * 8
	mut value := -1
	if slot.lo >= ir.return_address_size(f.abi) {
		if promoter.entry_sp < 0 {
			for id in f.blocks[f.entry].instructions {
				if f.insts[id].op == .entry_reg && f.insts[id].reg == ir.stack_register(f.abi) {
					promoter.entry_sp = id
					break
				}
			}
			if promoter.entry_sp < 0 {
				promoter.entry_sp = f.prepend(f.entry, ir.Inst{ op: .entry_reg, reg: ir.stack_register(f.abi), bits: 64 })
			}
		}
		offset := f.insert_after(promoter.entry_sp, ir.Inst{ op: .constant, bits: 64, imm: u64(slot.lo) })
		address := f.insert_after(offset, ir.Inst{ op: .add, bits: 64, a: promoter.entry_sp, b: offset })
		value = f.insert_after(address, ir.Inst{ op: .load, bits: bits, a: address })
		frame.inputs << StackInput{ offset: slot.lo, size: bits / 8, area: frame_area(slot.lo, f.abi), load: value }
	} else {
		value = f.prepend(f.entry, ir.Inst{ op: .undef, bits: bits, undef_kind: .uninitialized })
	}
	promoter.defs[def].value = value
	return value
}

fn (mut promoter SlotPromoter) set_current(slot int, def int) {
	promoter.undo << UndoSlot{slot, promoter.current[slot]}
	promoter.current[slot] = def
}

fn (mut promoter SlotPromoter) observe(scan &FrameScan, site FrameSite, area i64, abi ir.Abi) {
	lo, hi, saved_too := observed_slots(site, area, shadow_bytes(abi), ir.return_address_size(abi))
	if lo >= hi { return }
	for index, slot_id in promoter.promoted {
		slot := scan.slots[slot_id]
		if slot.hi <= lo || slot.lo >= hi || (!saved_too && slot.kind == .saved) { continue }
		def := promoter.current[index]
		for promoter.observed.len <= def { promoter.observed << false }
		promoter.observed[def] = true
	}
}

fn promote_frame(mut f ir.Function, cfg &ir.Cfg, scan &FrameScan, live &SlotLiveness, keep_saved bool, mut frame FrameInfo) {
	mut p := SlotPromoter{ index_of: []int{len: scan.slots.len, init: -1}, placed: [][]PlacedSlot{len: f.blocks.len} }
	for index, slot in scan.slots {
		if slot.kind !in [.promoted, .saved] { continue }
		p.index_of[index] = p.promoted.len
		p.defs << SlotDef{ slot: p.promoted.len }
		p.current << p.promoted.len
		p.promoted << index
	}
	if p.promoted.len == 0 { return }
	frontiers := dominance_frontiers(cfg)
	for promoted, slot_id in p.promoted {
		slot := scan.slots[slot_id]
		mut pending := [f.entry]
		mut queued := []bool{len: f.blocks.len}
		for index in slot.first .. slot.first + slot.len {
			access := scan.accesses[scan.order[index]]
			if access.store && !queued[access.block] {
				pending << access.block
				queued[access.block] = true
			}
		}
		mut visited := []bool{len: f.blocks.len}
		for pending.len > 0 {
			block := pending.pop()
			for join in frontiers[block] {
				if visited[join] || cfg.rank[join] < 0 { continue }
				visited[join] = true
				if live.at_entry(join, slot_id) {
					value := f.add_phi(join, int(slot.hi - slot.lo) * 8)
					p.placed[join] << PlacedSlot{promoted, p.defs.len}
					p.defs << SlotDef{ kind: .phi, value: value, slot: promoted }
					frame.stats.params_added++
				}
				pending << join
			}
		}
	}
	mut children := [][]int{len: f.blocks.len}
	for block in cfg.order {
		if block != f.entry && cfg.idom[block] >= 0 { children[cfg.idom[block]] << block }
	}
	mut site_of := []int{len: f.insts.len, init: -1}
	mut term_site := []int{len: f.blocks.len, init: -1}
	for index, site in scan.sites {
		if site.inst >= 0 { site_of[site.inst] = index } else { term_site[site.block] = index }
	}
	mut walk := [DomVisit{ block: f.entry }]
	for walk.len > 0 {
		visit := walk.pop()
		if visit.mark >= 0 {
			for p.undo.len > visit.mark {
				undo := p.undo.pop()
				p.current[undo.slot] = undo.previous
			}
			continue
		}
		block := visit.block
		walk << DomVisit{block, p.undo.len}
		for placed in p.placed[block] { p.set_current(placed.slot, placed.def) }
		instructions := f.blocks[block].instructions.clone()
		for id in instructions {
			i := f.insts[id]
			access_id := if id < scan.access_of.len { scan.access_of[id] } else { -1 }
			if access_id >= 0 {
				access := scan.accesses[access_id]
				promoted := p.index_of[access.slot]
				if promoted < 0 { continue }
				if access.store {
					def := p.defs.len
					p.defs << SlotDef{ kind: .store, value: i.b, slot: promoted, store: id }
					p.set_current(promoted, def)
				} else {
					slot := scan.slots[access.slot]
					def := p.current[promoted]
					value := p.current_value(mut f, scan, def, mut frame)
					shift := (access.lo - slot.lo) * 8
					op := if access.size == slot.hi - slot.lo {
						ir.Op.copy
					} else if shift == 0 {
						ir.Op.trunc
					} else {
						ir.Op.extract
					}
					f.insts[id] = ir.Inst{ ...i, op: op, a: value, b: -1, c: -1, imm: u64(shift) }
					frame.stats.loads_replaced++
				}
			} else if id < site_of.len && site_of[id] >= 0 {
				index := site_of[id]
				p.observe(scan, scan.sites[index], live.area_end[index], f.abi)
			}
		}
		if term_site[block] >= 0 {
			index := term_site[block]
			p.observe(scan, scan.sites[index], live.area_end[index], f.abi)
		}
		for successor in cfg.successors[block] {
			for placed in p.placed[successor] {
				def := p.current[placed.slot]
				value := p.current_value(mut f, scan, def, mut frame)
				phi := p.defs[placed.def].value
				f.phis[int(f.insts[phi].imm)].inputs << ir.PhiInput{block, value}
				p.incoming << DefinitionEdge{placed.def, def}
			}
		}
		for index := children[block].len - 1; index >= 0; index-- {
			walk << DomVisit{ block: children[block][index] }
		}
	}
	// Unreachable predecessors still need well-typed incoming values until CFG
	// cleanup removes them. They cannot affect the reachable execution.
	for block in 0 .. f.blocks.len {
		for pred in cfg.predecessors[block] {
			if cfg.rank[pred] >= 0 { continue }
			for placed in p.placed[block] {
				phi := p.defs[placed.def].value
				value := f.append(pred, ir.Inst{ op: .undef, bits: f.insts[phi].bits })
				f.phis[int(f.insts[phi].imm)].inputs << ir.PhiInput{pred, value}
			}
		}
	}
	for p.observed.len < p.defs.len { p.observed << false }
	mut dependencies := [][]int{len: p.defs.len}
	for edge in p.incoming { dependencies[edge.phi] << edge.incoming }
	mut pending := []int{}
	for index, observed in p.observed { if observed { pending << index } }
	for pending.len > 0 {
		def := pending.pop()
		for incoming in dependencies[def] {
			if !p.observed[incoming] {
				p.observed[incoming] = true
				pending << incoming
			}
		}
	}
	for index, def in p.defs {
		if def.kind != .store { continue }
		slot := scan.slots[p.promoted[def.slot]]
		if p.observed[index] || (slot.kind == .saved && keep_saved) {
			frame.stats.stores_kept++
		} else {
			f.insts[def.store].op = .nop
			frame.stats.stores_removed++
		}
	}
	frame.stats.changed = frame.stats.changed || frame.stats.loads_replaced + frame.stats.stores_removed + frame.stats.params_added > 0
}
