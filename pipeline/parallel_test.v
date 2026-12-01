// vtest vflags: -ownership
module pipeline

import discover
import image

fn prepared_batch_session(include_invalid bool) !Session {
	mut data := []u8{len: 70 * 16, init: 0xcc}
	mut functions := []image.FunctionHint{}
	for index in 0 .. 70 {
		offset := index * 16
		data[offset] = 0xb8 // mov eax, immediate; ret
		for byte in 0 .. 4 { data[offset + 1 + byte] = u8(u32(index) >> (byte * 8)) }
		data[offset + 5] = 0xc3
		functions << image.FunctionHint{ address: u64(0x1000 + offset), size: 6, name: 'batch_${index}', source: 'test' }
	}
	img := image.Image{
		arch:      .x86_64
		format:    .elf
		abi:       .sysv
		entry:     0x1000
		data:      data
		functions: functions
		mappings:  [image.Mapping{ va: 0x1000, size: 70 * 16, file_size: 70 * 16, readable: true, executable: true }]
	}
	mut program := discover.discover(&img, &discover.Options{ gap_scan: false, pointer_scan: false })!
	assert program.functions.len == 70
	if include_invalid {
		// A malformed discovered function must fail its own result without
		// discarding successful siblings in the same output batch.
		program.functions << discover.Function{ address: 0x2000, name: 'invalid_entry' }
	}
	return Session{ img: img, program: program, verify_runs: 2 }
}

fn test_prepared_output_batches_match_serial_and_preserve_all_facts() {
	s := prepared_batch_session(false)!
	indices := []int{len: s.program.functions.len, init: index}
	prepared := s.prepare(&indices)!
	before := prepared.clone()
	expected := s.decompile_many_using(&indices, 1, &prepared)
	assert expected.len == indices.len
	for start := 0; start < indices.len; start += 64 {
		end := if start + 64 < indices.len { start + 64 } else { indices.len }
		batch := indices[start..end].clone()
		serial := s.decompile_many_using(&batch, 1, &prepared)
		parallel := s.decompile_many_using(&batch, 4, &prepared)
		assert serial == parallel
		for offset, outcome in parallel {
			assert outcome == expected[start + offset]
			assert outcome.error == ''
			assert outcome.result.structurally_valid
			assert outcome.result.verification.runs == 2
		}
	}
	assert prepared == before, 'rendering must not mutate retained analysis facts'
	empty := []int{}
	assert s.decompile_many_using(&empty, 4, &prepared).len == 0
}

fn test_prepared_output_batches_keep_per_function_errors() {
	s := prepared_batch_session(true)!
	all := []int{len: s.program.functions.len, init: index}
	prepared := s.prepare(&all)!
	before := prepared.clone()
	selected := [-1, 0, 70, 71, 64]
	results := s.decompile_many_using(&selected, 4, &prepared)
	assert results.len == selected.len
	for index, outcome in results {
		assert outcome.index == selected[index]
	}
	assert results[0].error == 'function index out of range'
	assert results[1].error == ''
	assert results[2].error == 'IR function has no valid entry block'
	assert results[3].error == 'function index out of range'
	assert results[4].error == ''
	assert prepared == before
	subset := s.prepare(&[0])!
	outside := s.decompile_many_using(&[64, 0], 2, &subset)
	assert outside[0].error == 'function is not included in prepared analysis'
	assert outside[1].error == ''
}

fn test_prepared_output_batches_share_declarations_and_preserve_results() {
	s := prepared_batch_session(true)!
	all := []int{len: s.program.functions.len, init: index}
	prepared := s.prepare(&all)!
	before := prepared.clone()
	assert prepared.declarations.text.len > 0
	selected := [-1, 0, 70, 71, 64]
	standalone := s.decompile_many_using(&selected, 1, &prepared)
	serial := s.decompile_many_prepared(&selected, 1, &prepared, false)
	without_headers := s.decompile_many_prepared(&selected, 4, &prepared, false)
	assert serial == without_headers
	assert without_headers.len == selected.len
	for position, body in without_headers {
		full := standalone[position]
		assert body.index == full.index
		assert body.error == full.error
		if body.error.len > 0 {
			assert body == full
			continue
		}
		assert full.result.text.count(prepared.declarations.text) == 1
		assert !body.result.text.contains(prepared.declarations.text)
		assert full.result.text.replace_once(prepared.declarations.text, '') == body.result.text
		assert body.result.address == full.result.address
		assert body.result.name == full.result.name
		assert body.result.unknown_effects == full.result.unknown_effects
		assert body.result.diagnostics == full.result.diagnostics
		assert body.result.structurally_valid == full.result.structurally_valid
		assert body.result.verification == full.result.verification
		assert body.result.facts == full.result.facts
		assert body.result.description == full.result.description
	}
	assert prepared == before, 'sharing declarations must not mutate retained analysis facts'
}
