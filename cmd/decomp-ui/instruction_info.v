module main

struct InstructionOperandDetails {
	kind           string
	width          int
	access         string
	value          string
	visible        bool
	memory_address string
}

struct InstructionDetails {
	address             string
	function_address    string
	name                string
	text                string
	hex                 string
	length              int
	file_offset         string
	encoding            string
	condition           string
	flow                string
	target              string
	target_location     JumpLocation
	fallthrough         string
	previous            string
	next                string
	operands            []InstructionOperandDetails
	reads               []string
	writes              []string
	flags_undefined     u32
	reads_memory        bool
	writes_memory       bool
	address_width       int
	operand_width       int
	prefixes            []string
	immediate_offset    int
	immediate_size      int
	displacement_offset int
	displacement_size   int
	unsupported         bool
}

struct InstructionInfoView {
mut:
	address          string
	function_address string
	details          InstructionDetails
	pending          bool
	note             string
}

fn (mut app Workbench) show_instruction_info(address string, function_address string) {
	if address == '' || function_address == '' { return }
	app.page = .instruction_info
	if app.instruction_info.address != address || app.instruction_info.function_address != function_address {
		app.instruction_info.address = address
		app.instruction_info.function_address = function_address
		app.instruction_info.details = InstructionDetails{}
		app.instruction_info.note = ''
	}
	app.request_instruction_info()
}

fn (mut app Workbench) request_instruction_info() {
	view := &app.instruction_info
	if view.pending || view.address == '' || view.details.address != '' || view.note != '' {
		return
	}
	app.instruction_info.pending = true
	app.requests <- ServiceRequest{
		op:               'instruction_info'
		address:          view.address
		function_address: view.function_address
	}
}

fn (mut app Workbench) receive_instruction_info(update Update) {
	app.instruction_info.pending = false
	if app.instruction_info.address == update.address && app.instruction_info.function_address == update.scope {
		app.instruction_info.details = update.instruction_info
		app.instruction_info.note = update.err
	} else if app.page == .instruction_info {
		app.request_instruction_info()
	}
}

fn (details &InstructionDetails) memory_target() string {
	for operand in details.operands {
		if operand.memory_address != '' { return operand.memory_address }
	}
	return ''
}

fn (mut app Workbench) handle_instruction_info_event(event string) bool {
	if event == 'instruction-info-open' && app.page == .code {
		function := app.selected_function_address()
		address := app.caret_instruction() or {
			if app.listing_site == '' { function } else { app.listing_site }
		}
		app.show_instruction_info(address, function)
		return true
	}
	if app.page != .instruction_info || !event.starts_with('instruction-info-') { return false }
	view := &app.instruction_info
	details := &view.details
	match event {
		'instruction-info-previous' {
			app.show_instruction_info(details.previous, view.function_address)
		}
		'instruction-info-next' { app.show_instruction_info(details.next, view.function_address) }
		'instruction-info-code' {
			app.open_reference_location(app.function_index(view.function_address), view.address)
		}
		'instruction-info-bytes' { app.open_memory_at(details.address) }
		'instruction-info-data' { app.open_memory_at(details.memory_target()) }
		'instruction-info-target' {
			target := details.target_location
			if target.address != '' {
				if target.function_address != '' {
					app.open_reference_location(app.function_index(target.function_address), target.address)
				} else {
					app.open_memory_at(target.address)
				}
			}
		}
		'instruction-info-retry' {
			app.instruction_info.note = ''
			app.request_instruction_info()
		}
		else { return false }
	}
	return true
}
