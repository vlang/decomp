module project

import ir

fn test_analysis_clobbers_cover_the_complete_register_bank_and_remain_bounded() {
	mut names := []string{}
	mut quoted := []string{}
	for reg in 0 .. ir.register_count {
		if !ir.valid_effect_register(reg, false) { continue }
		name := ir.register_name(reg)
		assert ir.effect_register(name.clone(), .sysv)! == reg
		names << name.clone()
		quoted << '"${name}"'
	}
	// A complete x86 declaration exceeds the old 236-root parser limit.
	assert names.len > 236
	text := '{"kind":"signature","address":"0x1000","abi":"sysv","params":[],"result":null,"clobbers":[' + quoted.join(',') + ']}'
	record := parse_analysis_record(&text)!
	assert record.has_clobbers
	assert record.clobbers == names
	too_many := []string{len: ir.register_count + 1, init: '"rax"'}
	oversized := '{"kind":"signature","address":"0x1000","params":[],"result":null,"clobbers":[' + too_many.join(',') + ']}'
	if _ := parse_analysis_record(&oversized) {
		assert false, 'unbounded clobber list was accepted'
	} else {
		assert err.msg().contains('clobbers exceeds ${ir.register_count} entries')
	}
}

fn test_analysis_records_preserve_addresses_and_explicit_retractions() {
	text := '[{"kind":"function","address":"0xffffffffffffff00","end":"0xffffffffffffff80","by":"reviewer"},{"kind":"noreturn","address":"0x1000","noreturn":false}]'
	records := parse_analysis_records(&text) or { panic(err) }
	assert records[0].address == 0xffffffffffffff00
	assert records[0].end == 0xffffffffffffff80
	assert records[1].noreturn != none
	assert !(records[1].noreturn or { true })
	mut p := Project{ verified: true }
	p.apply_analysis(&records) or { panic(err) }
	assert p.effective_analysis().len == 2
	delete_text := '{"kind":"function","address":"0xffffffffffffff00","delete":true,"note":"bad boundary"}'
	deletion := parse_analysis_records(&delete_text) or { panic(err) }
	p.apply_analysis(&deletion) or { panic(err) }
	assert p.effective_analysis().len == 1
	assert p.analysis_records.len == 3
	assert p.analysis_records[2].line == 3
}

fn test_analysis_storage_keeps_exact_stack_tokens_and_rejects_ambiguous_storage() {
	text := '{"kind":"signature","address":"0x1000","params":[{"stack":9007199254740993,"bits":32}],"result":{"register":"rax","bits":32},"clobbers":[]}'
	record := parse_analysis_record(&text) or { panic(err) }
	assert record.params[0].stack or { i64(0) } == 9007199254740993
	assert record.has_clobbers
	assert record.clobbers.len == 0
	for bad in [
		'{"kind":"data","address":"0x20","end":"0x20"}',
		'{"kind":"function","address":"0x20","end":"0x0"}',
		'{"kind":"function","address":"0x20","end":""}',
		'{"kind":"jump","address":"0x20","table":"0x40","count":1,"relative_base":""}',
		'{"kind":"noreturn","address":"0x20"}',
		'{"kind":"noreturn","address":"0x20","noreturn":"false"}',
		'{"kind":"function","address":9007199254740993}',
		'{"kind":"function","address":"0x10","address":"0x20"}',
		'{"kind":"call","address":"0x20","targets":[]}',
		'{"kind":"jump","address":"0x20","table":"0x40","count":0}',
		'{"kind":"call_signature","address":"0x20","params":[{"register":"rax","stack":8}],"result":null}',
		'{"kind":"signature","address":"0x20","params":[],"result":{"stack":8}}',
		'{"kind":"signature","address":"0x20","params":[],"result":{"class":"floating","bits":16}}',
		'{"kind":"signature","address":"0x20","params":[]}',
		'{"kind":"data","address":"0x20","end":"0x30","delete":true}',
	] {
		if parsed := parse_analysis_record(&bad) { panic('accepted ${parsed.text}') }
	}
}

fn test_analysis_log_compacts_multiline_json_without_altering_strings() {
	text := '{\n "kind": "function", "address": "0x1000", "note": "text with spaces and \\"quote\\""\n}'
	if record := parse_analysis_record(&text) {
		assert !record.text.contains('\n')
		assert record.note.contains('text with spaces')
	} else {
		panic(err)
	}
}
