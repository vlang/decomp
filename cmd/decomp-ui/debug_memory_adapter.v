module main

import debugger
import ui

fn debug_memory_worker(options debugger.StartOptions, commands chan debugger.Command, updates chan debugger.Update, cancel chan bool) {
	debugger.run(options, commands, updates, cancel, fn () { ui.request_refresh() })
}
