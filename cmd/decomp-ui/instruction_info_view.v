module main

import ui2

struct InstructionAction {
	id      string
	title   string
	width   f64
	enabled bool
}

fn (details &InstructionDetails) operand_text() string {
	mut sections := []string{}
	for index, operand in details.operands {
		kind := match operand.kind {
			'reg' { 'Register' }
			'imm' { 'Immediate' }
			else { operand.kind.capitalize() }
		}
		mut fields := [kind]
		if operand.width > 0 { fields << '${operand.width} bits' }
		if operand.access != '' { fields << operand.access }
		if !operand.visible { fields << 'Implicit' }
		mut text := '${index + 1}  ${fields.join('  ·  ')}'
		if operand.value != '' { text += '\n   ${operand.value}' }
		sections << text
	}
	return sections.join('\n\n')
}

fn (details &InstructionDetails) effect_text() string {
	mut lines := [
		'Flow                 ${details.flow.replace('_', ' ')}',
	]
	if details.target != '' { lines << 'Direct target        ${details.target}' }
	if details.fallthrough != '' { lines << 'Default fallthrough  ${details.fallthrough}' }
	if details.condition != '' { lines << 'Condition            ${details.condition}' }
	if !details.unsupported {
		lines << ''
		lines << 'Read                 ${if details.reads.len == 0 {
			'—'
		} else {
			details.reads.join(', ')
		}}'
		lines << 'Written or clobbered ${if details.writes.len == 0 {
			'—'
		} else {
			details.writes.join(', ')
		}}'
		memory := if details.reads_memory && details.writes_memory {
			'Read / Write'
		} else if details.reads_memory {
			'Read'
		} else if details.writes_memory {
			'Write'
		} else {
			'—'
		}
		lines << 'Memory access        ${memory}'
		if details.flags_undefined != 0 {
			lines << 'Undefined flags mask 0x${details.flags_undefined:x}'
		}
	}
	lines << ['', 'Encoding             ${details.encoding}']
	if details.file_offset != '' { lines << 'File offset          ${details.file_offset}' }
	if details.address_width > 0 { lines << 'Address width        ${details.address_width} bits' }
	if details.operand_width > 0 { lines << 'Operand width        ${details.operand_width} bits' }
	if details.prefixes.len > 0 { lines << 'Prefixes             ${details.prefixes.join(', ')}' }
	if details.immediate_size > 0 {
		lines << 'Immediate field      ${details.immediate_size} bytes at +${details.immediate_offset}'
	}
	if details.displacement_size > 0 {
		lines << 'Displacement field   ${details.displacement_size} bytes at +${details.displacement_offset}'
	}
	return lines.join('\n')
}

fn (app &Workbench) instruction_info_panel(frame ui2.Rect) ui2.Element {
	wide := frame.width >= 780
	minimum := if wide { 350.0 } else { 590.0 }
	if frame.height < minimum {
		return ui2.scroll_with_mode('instruction-info-scroll', frame, workspace_bg, .vertical_only, [
			app.instruction_info_contents(ui2.rect(0, 0, frame.width, minimum), wide),
		])
	}
	return app.instruction_info_contents(frame, wide)
}

fn (app &Workbench) instruction_info_contents(frame ui2.Rect, wide bool) ui2.Element {
	view := &app.instruction_info
	data := &view.details
	loaded := data.address != ''
	title := if loaded { '${view.address}  ·  ${data.name}' } else { view.address }
	mut children := [
		label('Instruction Info', 12, 6, frame.width - 24, 28, 16, text_fg, true),
		label(title, 12, 37, frame.width - 24, 22, 12, muted, false),
	]
	if !loaded {
		note := if view.note == '' { 'Reading instruction…' } else { view.note }
		children << label(note, 12, 66, frame.width - 24, 27, 13, muted, false)
		children << workspace_button('instruction-info-code', 'Open Code', ui2.rect(12, 100, 91, 28),
			false, view.address != '')
		if view.note != '' {
			children << workspace_button('instruction-info-retry', 'Retry', ui2.rect(109, 100, 64, 28), false, true)
		}
		return panel(frame, children)
	}
	children << memory_mono(data.text, ui2.rect(12, 64, frame.width - 24, 24), text_fg, .left, true)
	unit := if data.length == 1 { 'byte' } else { 'bytes' }
	children << memory_mono('${memory_search_preview(data.hex)}  ·  ${data.length} ${unit}',
		ui2.rect(12, 91, frame.width - 24, 23), accent, .left, false)
	actions := [
		InstructionAction{ id: 'previous', title: 'Previous', width: 77, enabled: data.previous != '' },
		InstructionAction{ id: 'next', title: 'Next', width: 60, enabled: data.next != '' },
		InstructionAction{ id: 'code', title: 'Open Code', width: 91, enabled: true },
		InstructionAction{ id: 'bytes', title: 'Open Bytes', width: 96, enabled: true },
		InstructionAction{ id: 'target', title: 'Open Target', width: 104, enabled: data.target_location.address != '' },
		InstructionAction{ id: 'data', title: 'Open Data', width: 92, enabled: data.memory_target() != '' },
	]
	mut x := 12.0
	mut y := 122.0
	for action in actions {
		if x + action.width > frame.width - 12 {
			x = 12
			y += 33
		}
		children << workspace_button('instruction-info-${action.id}', action.title,
			ui2.rect(x, y, action.width, 28), false, action.enabled)
		x += action.width + 6
	}
	y += 37
	if data.unsupported {
		children << label('This instruction encoding is unsupported by the decoder.', 12, y,
			frame.width - 24, 26, 12, muted, false)
		y += 30
	}
	width := if wide { (frame.width - 33) * 0.5 } else { frame.width - 24 }
	height := frame.height - y - 12
	operands_height := if wide { height } else { (height - 9) * 0.48 }
	effects := if wide {
		ui2.rect(width + 21, y, frame.width - width - 33, height)
	} else {
		ui2.rect(12, y + operands_height + 9, width, height - operands_height - 9)
	}
	id := 'instruction-${app.generation}-${data.address}'
	children << code_panel('${id}-operands', 'Operands', ui2.rect(12, y, width, operands_height),
		CodeDocument{ text: data.operand_text() }, if data.operands.len == 0 {
			'No decoded operands.'
		} else {
			''
		}, false)
	children << code_panel('${id}-effects', 'Effects and Encoding', effects,
		CodeDocument{ text: data.effect_text() }, '', false)
	return panel(frame, children)
}
