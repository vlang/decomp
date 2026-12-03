// SPDX-License-Identifier: MIT
module main

fn allocated_sum(seed int) int {
	mut values := []int{cap: 4096}
	for i in 0 .. 4096 {
		values << seed + i
	}
	gc_collect()
	return values[0] + values[4095]
}

fn main() {
	worker := spawn allocated_sum(7)
	mut values := map[int]string{}
	for i in 0 .. 1024 {
		values[i] = i.str()
	}
	gc_collect()
	assert worker.wait() == 4109
	for i in 0 .. 1024 {
		assert values[i] == i.str()
	}
}
