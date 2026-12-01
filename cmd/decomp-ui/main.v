module main

import os
import time
import ui2

const functions_id = 'function-list'
const filter_id = 'function-filter'
const row_height = 44.0

@[heap]
struct Workbench {
mut:
	cli                  string
	path                 string
	startup_address      string
	format               string
	architecture         string
	functions            []Function
	filter               string
	matches              []int
	selected             int = -1
	restore_function     string
	requested            string
	listing_site         string
	reveal_listing_site  bool
	listing_result       Update
	listing              CodeDocument
	pseudocode           CodeDocument
	displayed_signature  string
	displayed_parameters []ServiceParameter
	frame_slots          []ServiceFrameSlot
	listing_note         string
	code_note            string
	status               string = 'Open or drop an executable to begin.'
	scroll               f64
	function_rows        ui2.VirtualListRange
	function_list_frame  ui2.Rect
	list_refresh_queued  bool
	generation           int
	requests             chan ServiceRequest = chan ServiceRequest{cap: 8}
	updates              chan Update         = chan Update{cap: 4}
	cancel               chan bool           = chan bool{}
	accounts             []TranslationAccount
	account_id           string
	account_picker       ui2.SelectState
	preference_dir       string
	model_ids            map[TranslationProvider]string
	model_picker         ui2.SelectState
	translation          TranslationView
	page                 WorkbenchPage
	program_diff         ProgramDiffView
	function_comparison  FunctionComparisonView
	transfer             TransferView
	bookmarks            BookmarksView
	references           ReferencesView
	flow                 ControlFlowView
	instruction_info     InstructionInfoView
	defined_data         DefinedDataView
	relocations          RelocationsView
	call_tree            CallTreeView
	memory               MemoryView
	debug_memory         DebugMemoryView
	sections             SectionsView
	checksums            ChecksumsView
	memory_search        MemorySearchView
	program_text         ProgramTextView
	scalars              ScalarSearchView
	string_browser       StringBrowser
	symbol_browser       SymbolBrowser
	annotations          AnnotationView
	comments             CommentsView
	function_tags        FunctionTagView
	project_types        ProjectTypesView
	analysis_overrides   AnalysisOverridesView
	history              NavigationHistory
	go_to                GoToView
	go_to_recent         []GoToQuery
}

const workbench = &Workbench{}

struct TranslationView {
mut:
	showing  bool
	running  bool
	thinking bool
	account  string
	note     string
	started  time.StopWatch
	timer    ui2.TimerId
	document CodeDocument
	cancel   chan bool
	updates  chan TranslationResult
	worker   thread
}

fn (mut app Workbench) open(path string) {
	if !os.is_file(path) {
		app.status = 'Choose a file to analyze.'
		return
	}
	app.clear_translation()
	app.debug_memory.close()
	app.debug_memory = DebugMemoryView{}
	app.cancel.close()
	app.requests.close()
	app.requests = chan ServiceRequest{cap: 8}
	app.updates = chan Update{cap: 4}
	app.cancel = chan bool{}
	app.path = os.abs_path(path)
	app.startup_address = ''
	app.reset_parity_views()
	app.references = ReferencesView{}
	app.flow = ControlFlowView{}
	app.instruction_info = InstructionInfoView{}
	app.defined_data = DefinedDataView{}
	app.relocations = RelocationsView{}
	app.call_tree = CallTreeView{}
	app.memory = MemoryView{}
	app.sections = SectionsView{}
	app.checksums = ChecksumsView{}
	app.memory_search = MemorySearchView{
		show_highlights: app.memory_search.show_highlights
		auto_selection:  app.memory_search.auto_selection
		seed_from_range: app.memory_search.seed_from_range
		match_limit:     app.memory_search.match_limit
		columns:         app.memory_search.columns
		navigation:      MemorySearchNavigation{ double_click: app.memory_search.navigation.double_click }
	}
	app.program_text = ProgramTextView{}
	app.scalars = ScalarSearchView{}
	app.string_browser = StringBrowser{}
	app.symbol_browser = SymbolBrowser{}
	app.annotations = AnnotationView{}
	app.comments = CommentsView{}
	app.function_tags = FunctionTagView{}
	app.project_types = ProjectTypesView{}
	app.analysis_overrides = AnalysisOverridesView{}
	app.history = NavigationHistory{}
	app.go_to = GoToView{}
	app.go_to_recent = []
	app.generation++
	app.format = ''
	app.architecture = ''
	app.functions = []
	app.filter = ''
	app.matches = []
	app.selected = -1
	app.restore_function = ''
	app.requested = ''
	app.listing_site = ''
	app.reveal_listing_site = false
	app.listing_result = Update{}
	app.listing = CodeDocument{}
	app.pseudocode = CodeDocument{}
	app.displayed_signature = ''
	app.displayed_parameters = []
	app.frame_slots = []
	app.listing_note = 'Discovering functions…'
	app.code_note = app.listing_note
	app.scroll = 0
	app.status = 'Opening ${os.file_name(app.path)}…'
	spawn analyze_file(app.cli, app.path, app.requests, app.updates, app.cancel)
}

fn (mut app Workbench) filter_functions(query string) {
	app.filter = query
	needle := query.trim_space().to_lower()
	app.matches = []int{cap: app.functions.len}
	for index, function in app.functions {
		if needle == '' || function.name.to_lower().contains(needle)
			|| function.demangled.to_lower().contains(needle)
			|| function.c_name.to_lower().contains(needle) || function.address.contains(needle) {
			app.matches << index
		}
	}
	app.scroll = 0
}

fn (mut app Workbench) select_function(index int) {
	if index == app.selected {
		return
	}
	app.clear_translation()
	if app.selected >= 0 {
		app.annotations.instruction = ''
		app.annotations.parameter = ParameterEditor{}
		app.annotations.frame = FrameEditor{}
		app.listing_site = ''
	}
	app.selected = index
	app.reveal_listing_site = app.listing_site != ''
	app.listing = CodeDocument{}
	app.pseudocode = CodeDocument{}
	app.displayed_signature = ''
	app.displayed_parameters = []
	app.frame_slots = []
	app.listing_note = 'Loading disassembly…'
	app.code_note = 'Decompiling function…'
	app.status = 'Analyzing ${app.functions[index].name}…'
	if app.page == .control_flow {
		app.request_control_flow()
	}
	if app.page == .call_tree {
		app.ensure_call_tree()
	}
	app.request_annotations()
	app.request_selection()
}

fn (mut app Workbench) request_selection() {
	if app.requested == '' && app.selected >= 0 {
		app.requested = app.functions[app.selected].address
		app.listing_result = Update{}
		app.requests <- ServiceRequest{ address: app.requested }
	}
}

fn (app &Workbench) unsupported_architecture() bool {
	return app.architecture != '' && app.architecture !in ['x86_64', 'aarch64']
}

fn (mut app Workbench) collect_updates() {
	mut update := Update{}
	for app.updates.try_pop(mut update) == .success {
		match update.kind {
			.opened {
				app.format = update.format
				app.architecture = update.architecture
				app.functions = update.functions
				app.filter_functions(app.filter)
				if app.page == .comments {
					app.show_comments()
				}
				if app.page == .function_comparison {
					app.start_function_matching()
				}
				if app.page == .function_tags {
					app.load_function_tags()
				}
				if app.page == .types {
					app.ensure_project_types()
				}
				if app.page == .analysis_overrides {
					app.ensure_analysis_overrides()
				}
				if app.page == .defined_data {
					app.show_defined_data()
				}
				if app.page == .relocations {
					app.show_relocations()
				}
				if app.page == .sections {
					app.show_sections()
				}
				if app.startup_address != '' {
					app.open_memory_at(app.startup_address)
					app.startup_address = ''
				} else if app.page == .memory {
					app.request_memory_map()
				}
				if app.page == .strings {
					app.request_strings_page(0)
				}
				if app.page == .symbols {
					app.request_symbols_page(0)
				}
				if app.functions.len == 0 {
					app.request_annotations()
					if app.unsupported_architecture() {
						app.status = 'Open an x86-64 or ARM64 binary to analyze functions.'
						app.listing_note = 'Disassembly requires an x86-64 or ARM64 binary.'
						app.code_note = 'Decompilation requires an x86-64 or ARM64 binary.'
					} else {
						app.status = 'No functions discovered for ${app.architecture}.'
						app.listing_note = app.status
						app.code_note = app.status
					}
					continue
				}
				mut initial := app.function_index(app.restore_function)
				app.restore_function = ''
				if initial == -1 {
					app.annotations.instruction = ''
					app.listing_site = ''
					initial = 0
					for index, function in app.functions {
						if function.name in ['main', '_main'] {
							initial = index
							break
						}
					}
				}
				app.select_function(initial)
				if app.page == .references {
					app.show_references()
				}
			}
			.open_failed {
				app.status = 'Could not open ${os.file_name(app.path)}.'
				app.listing_note = update.err
				app.code_note = 'Open an executable to see pseudocode.'
				if app.page == .types {
					app.ensure_project_types()
				}
				if app.page == .analysis_overrides {
					app.ensure_analysis_overrides()
				}
			}
			.disassembly {
				app.listing_result = update
				if app.functions[app.selected].address == update.address {
					app.listing = update.document
					app.listing_note = update.err
				}
			}
			.pseudocode {
				app.requested = ''
				function := app.functions[app.selected]
				if function.address == update.address {
					app.listing = app.listing_result.document
					app.listing_note = app.listing_result.err
					app.pseudocode = update.document
					app.displayed_signature = update.signature
					app.update_parameter_rows(update.parameters)
					app.update_frame_rows(update.frame_slots)
					app.code_note = update.err
					app.status = '${function.name}  ·  ${function.address}'
				} else {
					app.request_selection()
				}
			}
			.reference_sites {
				app.receive_reference_sites(update)
			}
			.control_flow {
				app.receive_control_flow(update)
			}
			.instruction_info {
				app.receive_instruction_info(update)
			}
			.defined_data {
				app.receive_defined_data(update)
			}
			.relocations_page {
				app.receive_relocations(update)
			}
			.data_details {
				app.receive_defined_data_details(update)
			}
			.call_tree {
				app.receive_call_tree(update)
			}
			.memory_map {
				app.receive_memory_map(update)
			}
			.memory_bytes {
				app.receive_memory_bytes(update)
			}
			.memory_seed_bytes {
				app.receive_memory_search_seed(update)
			}
			.sections_page {
				app.receive_sections(update)
			}
			.section_details {
				app.receive_section_details(update)
			}
			.checksums {
				app.receive_checksums(update)
			}
			.memory_search {
				app.receive_memory_search(update)
			}
			.memory_refresh {
				app.receive_memory_refresh(update)
			}
			.memory_pattern {
				app.memory_search.receive_pattern_preview(update)
			}
			.comments_page {
				app.receive_comments(update)
			}
			.comment_details {
				app.receive_comment_details(update)
			}
			.program_text {
				app.receive_program_text(update)
			}
			.scalar_search {
				app.receive_scalars(update)
			}
			.strings_page {
				app.receive_strings_page(update)
			}
			.string_details {
				app.receive_string_details(update)
			}
			.symbols_page {
				app.receive_symbols_page(update)
			}
			.annotations {
				app.receive_annotations(update)
			}
			.go_to {
				app.receive_go_to(update)
			}
		}
	}
}

fn open_picker() {
	mut app := unsafe { workbench }
	if !ui2.file_dialog_supported() {
		app.status = 'Drop an executable onto the window or pass its path on the command line.'
		ui2.refresh()
		return
	}
	paths := ui2.open_file_dialog(title: 'Open executable')
	if paths.len > 0 {
		app.open(paths[0])
		ui2.refresh()
	}
}

fn on_event(event string) {
	mut app := unsafe { workbench }
	if event == 'open' && !app.go_to.open && !app.function_tags.deleting {
		open_picker()
		return
	}
	if app.handle_workbench_event(event) { ui2.refresh() }
}

fn (mut app Workbench) handle_workbench_event(event string) bool {
	if app.function_tags.deleting {
		return app.handle_function_tag_event(event)
	}
	if !app.go_to.open && event in ['navigation-back', 'navigation-forward'] {
		app.navigate_history(event == 'navigation-forward')
		return true
	}
	generation := app.generation
	loaded := app.format != ''
	before := app.navigation_point()
	if !app.dispatch_event(event) { return false }
	if loaded && generation == app.generation && event !in [reference_address_id, 'bookmark-new'] {
		app.history.record(before, app.navigation_point())
	}
	return true
}

fn (mut app Workbench) dispatch_event(event string) bool {
	if app.handle_go_to_event(event) { return true }
	if event == ui2.select_toggle_action(translation_account_id) && !app.account_picker.open {
		app.refresh_accounts()
	}
	if app.account_picker.open || event == ui2.select_toggle_action(translation_account_id) {
		if step := ui2.select_update(app.translation_account_picker(ui2.bounds()), event) {
			app.apply_account_step(step)
			return true
		}
	}
	if app.model_picker.open || event == ui2.select_toggle_action(translation_model_id) {
		if step := ui2.select_update(app.translation_model_picker(ui2.bounds()), event) {
			app.apply_model_step(step)
			return true
		}
	}
	if app.handle_parity_event(event) || app.handle_transfer_event(event)
		|| app.handle_function_comparison_event(event)
		|| app.handle_function_tag_event(event)
		|| app.handle_reference_event(event) || app.handle_control_flow_event(event)
		|| app.handle_call_tree_event(event)
		|| app.handle_instruction_info_event(event)
		|| app.handle_memory_event(event) || app.handle_debug_memory_event(event) || app.handle_memory_search_event(event)
		|| app.handle_checksum_event(event) || app.handle_section_event(event)
		|| app.handle_defined_data_event(event) || app.handle_relocations_event(event)
		|| app.handle_program_text_event(event) || app.handle_scalar_event(event)
		|| app.handle_comments_event(event)
		|| app.handle_string_event(event) || app.handle_symbol_event(event)
		|| app.handle_annotation_event(event) || app.handle_project_types_event(event)
		|| app.handle_analysis_overrides_event(event) {
		return true
	}
	match event {
		filter_id {
			app.filter_functions(ui2.text(filter_id))
			ui2.scroll_to_offset(functions_id, 0)
		}
		'select-first-match' {
			if app.matches.len > 0 {
				app.select_function(app.matches[0])
			}
		}
		'translate' {
			app.translation_action()
		}
		else {
			if !event.starts_with('function:') {
				return false
			}
			index := event.all_after(':').int()
			if index < 0 || index >= app.functions.len {
				return false
			}
			app.select_function(index)
		}
	}
	return true
}

fn on_key(event ui2.KeyEvent) {
	mut app := unsafe { workbench }
	if app.function_tags.deleting {
		ui2.consume_key()
		if choice := ui2.alert_dialog_key_choice(app.tag_delete_alert(ui2.bounds()), event) {
			app.finish_tag_deletion(choice == .confirm)
			ui2.refresh()
		}
		return
	}
	if event.code == .g && (event.cmd || event.ctrl) && !event.alt {
		ui2.consume_key()
		app.handle_workbench_event(if event.shift { 'go-to-units-open' } else { 'go-to-open' })
		ui2.refresh()
		return
	}
	if app.go_to.open {
		if app.handle_go_to_key(event) {
			ui2.consume_key()
			ui2.refresh()
		}
		return
	}
	if event.code == .escape && app.page == .memory_search && app.memory_search.show_recent {
		ui2.consume_key()
		app.memory_search.show_recent = false
		ui2.refresh()
		return
	}
	if app.page == .code && app.selected >= 0 && event.code == .i && (event.cmd || event.ctrl)
		&& !event.shift && !event.alt {
		ui2.consume_key()
		app.handle_workbench_event('instruction-info-open')
		ui2.refresh()
		return
	}
	if event.code == .f && (event.cmd || event.ctrl) && event.shift && !event.alt {
		ui2.consume_key()
		app.handle_workbench_event('workspace-program-text')
		ui2.refresh()
		return
	}
	if app.account_picker.open {
		if step := ui2.select_key(app.translation_account_picker(ui2.bounds()), event) {
			app.apply_account_step(step)
			ui2.refresh()
			if !step.propagate {
				ui2.consume_key()
				return
			}
		}
	}
	if app.model_picker.open {
		if step := ui2.select_key(app.translation_model_picker(ui2.bounds()), event) {
			app.apply_model_step(step)
			ui2.refresh()
			if !step.propagate {
				ui2.consume_key()
				return
			}
		}
	}
	if app.handle_function_comparison_key(event) {
		ui2.consume_key()
		ui2.refresh()
		return
	}
	handled_memory_search := $if macos && !ui2_custom_rendering ? {
		// AppKit sends Command shortcuts through the window's key-equivalent path.
		event.code in [.a, .c] && app.handle_memory_search_key(event)
	} $else {
		app.handle_memory_search_key(event)
	}
	if handled_memory_search {
		ui2.consume_key()
		return
	}
	if event.code == .f3 && !event.cmd && !event.ctrl && !event.alt
		&& !app.account_picker.open && !app.model_picker.open && app.request_memory_repeat(event.shift) {
		ui2.consume_key()
		ui2.refresh()
		return
	}
	if event.code == .o && (event.cmd || event.ctrl) {
		ui2.consume_key()
		open_picker()
	} else if event.code in [.left_bracket, .right_bracket] && (event.cmd || event.ctrl)
		&& !event.alt && !event.shift {
		ui2.consume_key()
		app.navigate_history(event.code == .right_bracket)
		ui2.refresh()
	}
}

fn on_drop(event ui2.DropEvent) {
	if event.paths.len > 0 {
		mut app := unsafe { workbench }
		if app.page in [.program_diff, .transfer, .function_comparison] && app.path != '' {
			app.set_diff_target(event.paths[0])
		} else {
			app.open(event.paths[0])
		}
		ui2.refresh()
	}
}

fn on_scroll(id string) {
	mut app := unsafe { workbench }
	if id in [tag_catalog_id, tag_members_id] {
		app.scroll_tag_list(id)
		return
	}
	if id == function_pair_list_id {
		app.scroll_comparison_list()
		return
	}
	if id == ui2.diff_body_id(function_comparison_diff_id) {
		offset := ui2.scroll_offset(id)
		if offset != app.function_comparison.diff_scroll {
			app.function_comparison.diff_scroll = offset
			ui2.request_refresh()
		}
		return
	}
	if id == transfer_list_id {
		app.scroll_transfer_rows()
		return
	}
	for side in 0 .. 2 {
		if id == call_tree_list_id(side) {
			app.scroll_call_tree(side)
			return
		}
	}
	if id == frame_list_id {
		app.scroll_frame_slots()
		return
	}
	if id == comments_list_id {
		app.scroll_comments()
		return
	}
	if id == relocations_list_id {
		app.scroll_relocations()
		return
	}
	if id == defined_data_list_id {
		app.scroll_defined_data()
		return
	}
	if id == symbol_list_id {
		app.scroll_symbols()
		return
	}
	if id == recovered_strings_list_id {
		app.scroll_recovered_strings()
		return
	}
	if id == section_list_id {
		app.scroll_sections()
		return
	}
	if id == memory_ranges_id {
		app.scroll_memory_ranges()
		return
	}
	if id in [memory_search_list_id, memory_compare_list_id] {
		ui2.request_refresh()
		return
	}
	if id == flow_scroll_id {
		app.scroll_control_flow()
		return
	}
	if id == reference_list_id {
		app.scroll_reference_sites()
		return
	}
	if id == bookmark_list_id {
		app.scroll_bookmarks()
		return
	}
	if id == functions_id {
		app.scroll_functions()
	}
}

fn stop_workbench_on_exit() {
	mut app := unsafe { workbench }
	app.clear_translation()
	app.debug_memory.close()
}

fn main() {
	usage := 'Usage: decomp-ui [EXECUTABLE [--address ADDRESS]]'
	if os.args.len !in [1, 2, 4] || (os.args.len == 4 && (os.args[2] != '--address'
		|| parse_memory_location(os.args[3]) == none)) {
		eprintln(usage)
		exit(2)
	}
	if os.args.len == 2 && os.args[1] in ['--help', '-h'] {
		println(usage)
		return
	}
	$if !windows {
		os.signal_ignore(.pipe)
	}
	mut app := unsafe { workbench }
	backend := $if windows { 'decomp.exe' } $else { 'decomp' }
	app.cli = os.join_path(os.dir(os.executable()), backend)
	if !os.is_file(app.cli) || !os.is_executable(app.cli) {
		eprintln('decomp-ui: build both executables with make ui and keep them in the same directory.')
		exit(2)
	}
	app.preference_dir = os.join_path(os.home_dir(), '.decomp')
	app.load_translation_preferences()
	app.load_memory_search_columns()
	app.load_memory_search_navigation()
	app.load_memory_search_auto_selection()
	app.load_memory_search_selection_seed()
	app.load_memory_match_limit()
	app.refresh_accounts()
	if os.args.len >= 2 {
		app.open(os.args[1])
		if os.args.len == 4 && app.path != '' { app.startup_address = os.args[3] }
	}
	ui2.on_key_event(on_key)
	$if macos && !ui2_custom_rendering ? {
		ui2.on_window_ready(install_memory_search_keys)
	}
	ui2.on_drop(on_drop)
	ui2.on_scroll(on_scroll)
	// AppKit may terminate the process directly when the window closes.
	at_exit(stop_workbench_on_exit) or {}
	ui2.run_window('decomp', 1320, 810, build, on_event)
	app.clear_translation()
	app.debug_memory.close()
	app.cancel.close()
	app.requests.close()
}
