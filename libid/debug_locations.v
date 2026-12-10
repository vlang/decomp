// SPDX-License-Identifier: MIT
module libid

pub enum DebugStorage {
	unavailable
	register
	register_relative
	frame_relative
	cfa_relative
	address
}

pub struct DebugPiece {
pub:
	kind       DebugStorage
	register   int
	offset     i64
	address    u64
	bits       u64
	bit_offset u64
}

// A zero end represents a default location rather than a bounded PC range.
pub struct DebugLocation implements IClone {
pub:
	start  u64
	end    u64
	pieces []DebugPiece
}

pub struct DebugLocal implements IClone {
pub mut:
	name      string
	typ       string
	scalar    DebugType
	locations []DebugLocation
}
