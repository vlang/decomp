// SPDX-License-Identifier: MIT
module analysis

import ir

pub struct StackReference {
pub:
	address u64
	offset  i64
	size    int
	store   bool
	area    FrameArea
}

// Read exact entry-SP-relative accesses before promotion can erase them.
pub fn entry_stack_references(mut f ir.Function) ![]StackReference {
	ir.build_ssa(mut f)!
	cfg := ir.control_flow(&f)
	mut aligned := []AlignedBase{}
	values := classify_frame(&f, &cfg, mut aligned)
	scan := scan_frame(&f, &cfg, &values, &aligned)
	mut references := []StackReference{}
	for access in scan.accesses {
		if access.base != 0 || access.size <= 0 { continue }
		return_size := ir.return_address_size(f.abi)
		if return_size > 0 && access.lo < return_size && access.hi > 0 { continue }
		references << StackReference{
			address: f.insts[access.inst].address
			offset:  access.offset
			size:    access.size
			store:   access.store
			area:    frame_area(access.offset, f.abi)
		}
	}
	return references
}
