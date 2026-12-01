module main

import macos

fn memory_search_native_double_click() bool {
	app := macos.msg_id(macos.get_class('NSApplication'), 'sharedApplication')
	event := macos.msg_id(app, 'currentEvent')
	// NSEventTypeLeftMouseDown and NSEventTypeLeftMouseUp.
	return event != unsafe { nil } && macos.msg_u64(event, 'type') in [u64(1), 2]
		&& macos.msg_i64(event, 'clickCount') == 2
}
