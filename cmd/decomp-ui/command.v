module main

import os
import strings
import time

const workbench_command_output_limit = 64 * 1024 * 1024

fn cancelled(cancel chan bool) bool {
	mut unused := false
	return cancel.try_pop(mut unused) == .closed
}

fn run_parity_command(cli string, args []string) !string {
	return run_parity_command_with_limit(cli, args, workbench_command_output_limit)
}

fn run_parity_command_with_limit(cli string, args []string, output_limit int) !string {
	return run_parity_command_with_cancel_and_limit(cli, args, none, output_limit)
}

fn run_parity_command_with_cancel(cli string, args []string, cancel ?chan bool) !string {
	return run_parity_command_with_cancel_and_limit(cli, args, cancel, workbench_command_output_limit)
}

fn append_command_output(mut output strings.Builder, chunk string, output_limit int) ! {
	if chunk.len > output_limit - output.len {
		return error('Result exceeds the workbench display limit.')
	}
	output.write_string(chunk)
}

// Read both pipes as the child runs so large reports cannot fill a pipe. Apply
// the same byte budget to normal reads and the final drain after process exit.
fn run_parity_command_with_cancel_and_limit(cli string, args []string, cancel ?chan bool, output_limit int) !string {
	if output_limit < 0 { return error('The workbench output limit must not be negative.') }
	mut process := os.new_process(cli)
	process.set_args(args)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	defer {
		if process.is_alive() {
			process.signal_kill()
		}
		process.wait()
		process.close()
	}
	mut output := strings.new_builder(4096)
	mut diagnostic := strings.new_builder(256)
	for {
		if stop := cancel {
			if cancelled(stop) { return error('Analysis cancelled') }
		}
		out := process.stdout_read()
		err := process.stderr_read()
		append_command_output(mut output, out, output_limit)!
		if diagnostic.len < 4096 {
			diagnostic.write_string(err)
		}
		if out == '' && err == '' {
			if !process.is_alive() {
				// The process can close after a read missed its last write.
				last_out := process.stdout_read()
				last_err := process.stderr_read()
				if last_out == '' && last_err == '' { break }
				append_command_output(mut output, last_out, output_limit)!
				diagnostic.write_string(last_err)
			} else {
				time.sleep(10 * time.millisecond)
			}
		}
	}
	if process.code != 0 {
		message := diagnostic.str().trim_space()
		return error(if message == '' { 'decomp exited (status ${process.code})' } else { message })
	}
	return output.str()
}
