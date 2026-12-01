// Copyright (c) 2026 Dimitri Fourny and contributors.
// SPDX-License-Identifier: MIT
// Translation of fd-analysis/src/stack/classify.rs.
module analysis

import ir

const max_frame_offset = i64(1 << 24)

fn meet_frame(a FrameValue, b FrameValue) FrameValue {
	if a.kind == .top { return b }
	if b.kind == .top || a == b { return a }
	return FrameValue{ kind: .derived }
}

fn frame_shift(value FrameValue, delta i64) FrameValue {
	if delta < -max_frame_offset || delta > max_frame_offset { return FrameValue{ kind: .derived } }
	offset := value.offset + delta
	if offset < -max_frame_offset || offset > max_frame_offset {
		return FrameValue{ kind: .derived }
	}
	return FrameValue{ ...value, offset: offset }
}

fn resolved(f &ir.Function, value int) int {
	if value < 0 || value >= f.insts.len { return -1 }
	return f.resolve_value(value)
}

fn constant(f &ir.Function, value int) ?u64 {
	id := resolved(f, value)
	if id >= 0 && f.insts[id].op == .constant {
		return f.insts[id].imm & ir.width_mask(f.insts[id].bits)
	}
	return none
}

fn nonnegative_value(f &ir.Function, value int) bool {
	id := resolved(f, value)
	if id < 0 { return false }
	i := f.insts[id]
	match i.op {
		.zext { return true }
		.band {
			for v in [i.a, i.b] {
				if c := constant(f, v) {
					if c >> (i.bits - 1) == 0 { return true }
				}
			}
		}
		.lshr {
			if c := constant(f, i.b) { return c >= 1 }
		}
		.shl {
			a := resolved(f, i.a)
			if a >= 0 && f.insts[a].op == .zext {
				if c := constant(f, i.b) {
					return u64(f.insts[f.insts[a].a].bits) + c < u64(i.bits)
				}
			}
		}
		else {}
	}
	return false
}

fn frame_class(values &[]FrameValue, id int) FrameValue {
	return if id >= 0 && id < values.len { (*values)[id] } else { FrameValue{} }
}

fn classify_frame(f &ir.Function, cfg &ir.Cfg, mut aligned []AlignedBase) []FrameValue {
	mut values := []FrameValue{len: f.insts.len, init: FrameValue{ kind: .top }}
	mut changed := true
	for changed {
		changed = false
		for block in cfg.order {
			for id in f.blocks[block].instructions {
				i := f.insts[id]
				mut value := FrameValue{}
				if i.op == .entry_reg && i.reg == ir.stack_register(f.abi) {
					value = FrameValue{ kind: .frame }
				} else if i.op == .get_reg && i.reg == ir.stack_register(f.abi) {
					value = FrameValue{ kind: .derived }
				} else if i.op == .phi {
					value = FrameValue{ kind: .top }
					for input in f.phis[int(i.imm)].inputs {
						if input.pred >= 0 && input.pred < cfg.rank.len && cfg.rank[input.pred] >= 0 {
							value = meet_frame(value, frame_class(&values, input.value))
						}
					}
				} else if i.op == .copy {
					value = frame_class(&values, i.a)
				} else if f.instruction_is_pure(id) && i.bits == 64 {
					a := frame_class(&values, i.a)
					b := frame_class(&values, i.b)
					mut stack := a.is_stack() || b.is_stack() || frame_class(&values, i.c).is_stack()
					if i.op == .intrinsic {
						for operand in f.value_operands(id) {
							stack = stack || frame_class(&values, operand).is_stack()
						}
					}
					if stack {
						value = FrameValue{ kind: .derived }
						if i.op == .add && a.kind == .none_ && b.kind == .frame {
							if c := constant(f, i.a) {
								value = frame_shift(b, i64(c))
							} else {
								value = FrameValue{ kind: .indexed, base: b.base, offset: b.offset, nonnegative: nonnegative_value(f, i.a) }
							}
						} else if i.op == .add && a.kind == .frame && b.kind == .none_ {
							if c := constant(f, i.b) {
								value = frame_shift(a, i64(c))
							} else {
								value = FrameValue{ kind: .indexed, base: a.base, offset: a.offset, nonnegative: nonnegative_value(f, i.b) }
							}
						} else if i.op in [.add, .sub] && a.kind == .indexed && b.kind == .none_ {
							if c := constant(f, i.b) {
								value = frame_shift(a, if i.op == .sub {
									i64(u64(0) - c)
								} else {
									i64(c)
								})
							}
						} else if i.op == .sub && a.kind == .frame && b.kind == .none_ {
							if c := constant(f, i.b) {
								value = frame_shift(a, i64(u64(0) - c))
							} else {
								value = FrameValue{ kind: .below, base: a.base, offset: a.offset }
							}
						} else if i.op == .band && a.kind == .frame && a.base == 0 && b.kind == .none_ {
							if c := constant(f, i.b) {
								alignment := u64(0) - c
								if alignment >= 2 && alignment <= (u64(1) << 16) && alignment & (alignment - 1) == 0 {
									mut found := -1
									for k, base in aligned {
										if base.inst == id {
											found = k
											break
										}
									}
									if found < 0 && aligned.len < 8 {
										found = aligned.len
										aligned << AlignedBase{id, a.offset - i64(alignment) + 1, a.offset}
									}
									if found >= 0 {
										value = FrameValue{ kind: .frame, base: found + 1 }
									}
								}
							}
						} else if a.kind == .below && b.kind == .none_ {
							if i.op == .sub {
								value = a
							} else if i.op == .add {
								if c := constant(f, i.b) { value = frame_shift(a, i64(c)) }
							} else if i.op == .band {
								if c := constant(f, i.b) {
									if i64(c) < 0 { value = a }
								}
							}
						}
					}
				}
				if values[id] != value {
					values[id] = value
					changed = true
				}
			}
		}
	}
	for id in 0 .. values.len { if values[id].kind == .top { values[id] = FrameValue{} } }
	return values
}

fn frame_range(value FrameValue, aligned &[]AlignedBase) (i64, i64) {
	if value.base > 0 && value.base <= aligned.len {
		base := (*aligned)[value.base - 1]
		return base.lo + value.offset, base.hi + value.offset
	}
	return value.offset, value.offset
}
