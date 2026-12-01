module main

import ui2

#include <dispatch/dispatch.h>

fn C.dispatch_get_main_queue() voidptr
fn C.dispatch_async_f(queue voidptr, context voidptr, callback fn (voidptr))

fn queue_function_list_refresh() {
	// AppKit can notify us while it is laying out the scroll view. Reconcile
	// after that work returns, using the latest offset from the scroll handler.
	C.dispatch_async_f(C.dispatch_get_main_queue(), unsafe { nil }, refresh_function_list)
}

fn refresh_function_list(_ voidptr) {
	mut app := unsafe { workbench }
	app.list_refresh_queued = false
	if app.function_list_needs_refresh() {
		ui2.refresh_element(functions_id, app.function_list())
	}
}
