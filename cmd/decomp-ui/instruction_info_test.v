module main

fn test_instruction_inspector_ignores_old_replies_and_restores_history() {
	mut app := Workbench{
		format:    'elf'
		functions: [Function{ address: '0x1000', name: 'main' }]
		selected:  0
	}
	app.show_instruction_info('0x1000', '0x1000')
	mut request := ServiceRequest{}
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x1000'
	app.show_instruction_info('0x1001', '0x1000')
	app.receive_instruction_info(Update{ address: '0x1000', scope: '0x1000', err: 'late error' })
	assert app.instruction_info.note == ''
	assert app.requests.try_pop(mut request) == .success
	assert request.address == '0x1001' && request.function_address == '0x1000'
	app.receive_instruction_info(Update{
		address:          '0x1001'
		scope:            '0x1000'
		instruction_info: InstructionDetails{ address: '0x1001', function_address: '0x1000', previous: '0x1000' }
	})
	assert app.handle_workbench_event('instruction-info-previous')
	assert app.instruction_info.address == '0x1000'
	app.navigate_history(false)
	assert app.page == .instruction_info && app.instruction_info.address == '0x1001'
}
