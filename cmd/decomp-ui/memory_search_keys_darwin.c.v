module main

$if !ui_custom_rendering ? {
	import ui

	#include "@VMODROOT/cmd/decomp-ui/memory_search_keys_darwin.h"

	fn C.decomp_install_memory_search_keys(callback fn (int, int) int)

	fn install_memory_search_keys(_ voidptr) {
		C.decomp_install_memory_search_keys(dispatch_appkit_memory_search_key)
	}

	fn dispatch_appkit_memory_search_key(key int, repeating int) int {
		code := match key {
			1 { ui.KeyCode.s }
			36 { ui.KeyCode.enter }
			49 { ui.KeyCode.space }
			76 { ui.KeyCode.kp_enter }
			115 { ui.KeyCode.home }
			116 { ui.KeyCode.page_up }
			119 { ui.KeyCode.end }
			121 { ui.KeyCode.page_down }
			125 { ui.KeyCode.down }
			126 { ui.KeyCode.up }
			else { return 0 }
		}
		mut app := unsafe { workbench }
		return int(app.handle_memory_search_key(ui.KeyEvent{ code: code, repeat: repeating != 0 }))
	}
}
