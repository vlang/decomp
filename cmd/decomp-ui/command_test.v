module main

import strings

fn test_command_output_budget_counts_bytes_and_rejects_before_appending() {
	mut output := strings.new_builder(4)
	append_command_output(mut output, 'π', 4) or { panic(err) }
	append_command_output(mut output, 'ab', 4) or { panic(err) }
	append_command_output(mut output, '', 4) or { panic(err) }
	if _ := append_command_output(mut output, 'x', 4) {
		assert false, 'Accepted an output byte beyond the limit'
	} else {
		assert err.msg() == 'Result exceeds the workbench display limit.'
	}
	assert output.str() == 'πab'
}

fn test_command_reader_obeys_custom_budget_and_preserves_errors() {
	$if !windows {
		args := ['-c', 'printf 12345678']
		assert run_parity_command_with_limit('/bin/sh', args, 8) or { panic(err) } == '12345678'
		if _ := run_parity_command_with_limit('/bin/sh', args, 7) {
			assert false, 'Child output exceeded its requested budget'
		} else {
			assert err.msg() == 'Result exceeds the workbench display limit.'
		}
		assert run_parity_command_with_limit('/bin/sh', args, 16) or { panic(err) } == '12345678'
		assert run_parity_command('/bin/sh', args) or { panic(err) } == '12345678'
		assert run_parity_command_with_limit('/bin/sh', ['-c', ':'], 0) or { panic(err) } == ''
		if _ := run_parity_command_with_limit('/bin/sh', ['-c', 'printf failure >&2; exit 7'], 8) {
			assert false, 'Discarded a child process failure'
		} else {
			assert err.msg() == 'failure'
		}
	}
}

fn test_command_reader_keeps_cancellation_and_rejects_invalid_budget() {
	if _ := run_parity_command_with_limit('/nonexistent/decomp', [], -1) {
		assert false, 'Accepted a negative output budget'
	} else {
		assert err.msg().contains('must not be negative')
	}
	$if !windows {
		cancel := chan bool{}
		cancel.close()
		if _ := run_parity_command_with_cancel('/bin/sh', ['-c', 'printf unused'], cancel) {
			assert false, 'Ignored cancellation'
		} else {
			assert err.msg() == 'Analysis cancelled'
		}
	}
}
