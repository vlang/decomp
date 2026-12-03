// vtest vflags: -ownership
module analysis

import ir

fn test_register_sets_cover_every_architectural_root() {
	mut all := RegisterSet{}
	mut even := RegisterSet{}
	for reg in 0 .. ir.register_count {
		mut single := RegisterSet{}
		single.insert(reg)
		assert single.registers() == [reg]
		assert !single.empty()
		all = all.union(single)
		if reg % 2 == 0 { even.insert(reg) }
	}
	assert all.registers().len == ir.register_count
	odd := all.difference(even)
	assert odd.intersection(even).empty()
	assert odd.union(even) == all
	for reg in 0 .. ir.register_count {
		assert all.contains(reg)
		assert odd.contains(reg) == (reg % 2 != 0)
		all.remove(reg)
		assert !all.contains(reg)
	}
	assert all.empty()
	all.insert(-1)
	all.insert(ir.register_count)
	assert all.empty()
}
