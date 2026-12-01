module main

import encoding.utf8

const memory_search_sort_prefix = 'memory-search-sort:'

enum MemorySearchColumn {
	search_order
	address
	bytes
	value
	label
	unit
}

fn MemorySearchColumn.from(name string) ?MemorySearchColumn {
	return match name {
		'address' { .address }
		'bytes' { .bytes }
		'value' { .value }
		'label' { .label }
		'unit' { .unit }
		else { none }
	}
}

fn (mut app Workbench) sort_memory_matches(column MemorySearchColumn) {
	mut table := &app.memory_search.table
	if table.column != column {
		table.column = column
		table.descending = false
	} else if !table.descending {
		table.descending = true
	} else {
		table.column = .search_order
		table.descending = false
	}
	app.update_memory_match_table()
}

fn compare_memory_match_addresses(a string, b string) int {
	file_a := a.starts_with('file:')
	file_b := b.starts_with('file:')
	if file_a != file_b { return if file_a { 1 } else { -1 } }
	// The service emits canonical hexadecimal addresses without leading zeros.
	if a.len != b.len { return a.len - b.len }
	return compare_strings(a, b)
}

fn (hit &ServiceMemoryBytes) sort_text(column MemorySearchColumn) string {
	return match column {
		.bytes { hit.hex }
		.value { utf8.to_lower(hit.value) }
		.label { utf8.to_lower(hit.context.label) }
		.unit { hit.context.unit }
		else { '' }
	}
}

fn ordered_memory_matches(rows []ServiceMemoryBytes, column MemorySearchColumn, descending bool) []ServiceMemoryBytes {
	if column == .search_order || rows.len < 2 { return rows }
	keys := if column == .address { []string{} } else { rows.map(it.sort_text(column)) }
	mut order := []int{len: rows.len, init: index}
	order.sort_with_compare(fn [rows, keys, descending] (a &int, b &int) int {
		mut comparison := if keys.len == 0 { 0 } else { compare_strings(keys[*a], keys[*b]) }
		if comparison == 0 {
			comparison = compare_memory_match_addresses(rows[*a].address, rows[*b].address)
		}
		return if descending { -comparison } else { comparison }
	})
	return order.map(rows[it])
}
