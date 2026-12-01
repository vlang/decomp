module main

import math
import ui2

fn (mut app Workbench) annotation_panel(frame ui2.Rect) ui2.Element {
	min_height := if frame.width < 222 {
		550.0
	} else if frame.width < 410 {
		505.0
	} else if app.annotation_target().instruction {
		355.0
	} else {
		470.0
	}
	if app.annotation_target().address != '' && frame.height < min_height {
		content := app.annotation_contents(ui2.rect(0, 0, frame.width, min_height))
		return ui2.scroll('annotation-controls-scroll', frame, panel_bg, [content])
	}
	return app.annotation_contents(frame)
}

struct AnnotationButton {
	id     string
	title  string
	width  f64
	active bool
}

fn (mut app Workbench) annotation_contents(frame ui2.Rect) ui2.Element {
	width := frame.width - 28
	target := app.annotation_target()
	comments := workspace_button('workspace-comments', 'Comments…',
		ui2.rect(frame.width - 110, 9, 96, 28), false, app.format != '' && !app.annotations.busy)
	if target.address == '' {
		return panel(frame, [comments, label('Select a function to edit its annotations.', 14,
			43, width, 28, 14, muted, false), workspace_button('workspace-analysis-overrides', 'Analysis Overrides…', ui2.rect(14, 82, 152, 31),
			false, app.path != '' && !app.annotations.busy)])
	}
	state := &app.annotations
	name := if target.data {
		if state.target == target && state.current.display_name != '' {
			state.current.display_name
		} else {
			'Data'
		}
	} else {
		app.functions[app.selected].name
	}
	address := if target.data { target.address } else { app.functions[app.selected].address }
	mut children := [
		label('${name}  ·  ${address}', 14, 9, width - 102, 28, 16, text_fg, true),
		comments,
	]
	mut x := 14.0
	mut y := 43.0
	buttons := if target.data {
		[
			AnnotationButton{ id: 'annotation-open-data', title: 'Open Memory', width: 105 },
			AnnotationButton{ id: 'annotation-data-references', title: 'Find References', width: 115 },
			AnnotationButton{ id: 'workspace-analysis-overrides', title: 'Analysis Overrides…', width: 152 },
		]
	} else {
		[
			AnnotationButton{ id: 'annotation-function', title: 'Function', width: 76, active: !target.instruction && !state.parameter_mode && !state.frame_mode },
			AnnotationButton{ id: 'annotation-instruction', title: 'Instruction', width: 87, active: target.instruction },
			AnnotationButton{ id: 'annotation-parameters', title: 'Parameters', width: 96, active: state.parameter_mode },
			AnnotationButton{ id: 'annotation-frame', title: 'Stack Frame', width: 99, active: state.frame_mode },
			AnnotationButton{ id: 'workspace-function-tags', title: 'Function Tags', width: 112 },
			AnnotationButton{ id: 'workspace-analysis-overrides', title: 'Analysis Overrides…', width: 152 },
		]
	}
	for button in buttons {
		if x > 14 && x + button.width + 14 > frame.width {
			x = 14
			y += 35
		}
		children << workspace_button(button.id, button.title, ui2.rect(x, y, button.width, 30),
			button.active, !state.busy && (button.id != 'annotation-data-references' || !app.references.busy))
		x += button.width + 6
	}
	y += 41
	if target.instruction {
		children << label('Instruction at ${target.address}', 14, y, width, 24, 13, text_fg, true)
		y += 27
	}
	if state.target != target {
		children << label('Loading annotations…', 14, y, width, 24, 13, muted, false)
		return panel(frame, children)
	}
	message := if state.error == '' { state.note } else { state.error }
	if !state.loaded || !state.current.has_project {
		if state.loaded {
			children << code_panel_note('annotation-project', 'Create a project to store annotations for this binary.',
				ui2.rect(14, y, width, 46), 13)
			y += 50
			children << workspace_button('annotation-init', 'Create Project',
				ui2.rect(14, y, 125, 32), true, !state.busy && !app.project_types.refreshing_project()
					&& !app.analysis_overrides.refreshing_project())
			y += 39
		}
		if message != '' {
			children << code_panel_note('annotation-project-result', message, ui2.rect(14,
				y, width, 68), 13)
		}
		return panel(frame, children)
	}
	if state.parameter_mode {
		children << app.parameter_controls(frame, y)
		return panel(frame, children)
	}
	if state.frame_mode {
		children << app.frame_controls(frame, y)
		return panel(frame, children)
	}
	ready := app.annotation_ready()
	if !target.instruction {
		can_rename := state.current.can_rename
		name_label := if target.data {
			'Data name override'
		} else if can_rename {
			'Function name override'
		} else {
			'Function name (from import)'
		}
		children << label(name_label, 14, y, width, 22, 13, text_fg, true)
		children << ui2.Element{
			...ui2.text_field_with_change(annotation_name_id, 'Use recovered name',
				if can_rename { state.name } else { name }, ui2.rect(14, y + 25, width, 32),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 14 },
				ui2.keyboard_default)
			accessibility_label: name_label
			enabled:             ready && can_rename
			autocorrect:         false
		}
		y += 66
		field_label := if target.data { 'Data C type override' } else { 'C signature override' }
		field_id := if target.data { annotation_type_id } else { annotation_signature_id }
		field_value := if target.data { state.typ } else { state.sig }
		wide := width >= 255 && !target.data
		children << label(field_label, 14, y, if wide { width - 122 } else { width },
			26, 13, text_fg, true)
		if !target.data {
			if !wide { y += 28 }
			children << workspace_button('annotation-use-displayed-signature', 'Copy from Code',
				ui2.rect(if wide { width - 98 } else { 14 }, y, 112, 26), false,
				ready && app.displayed_signature != '' && app.displayed_signature != state.sig)
		}
		y += 31
		children << ui2.Element{
			...ui2.text_area(field_id, field_value, ui2.rect(14, y, width, 60),
				ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{
					color:       text_fg
					size:        13
					font_family: ui2.code_editor_font_family()
				})
			accessibility_label: field_label
			enabled:             ready
			autocorrect:         false
		}
		y += 71
	}
	comment_label := if target.data {
		'Data comment'
	} else if target.instruction {
		'Instruction comment'
	} else {
		'Function comment'
	}
	children << label(comment_label, 14, y, width, 22, 13, text_fg, true)
	y += 25
	stack_actions := target.instruction && width < 238
	action_height := if stack_actions { 132.0 } else { 94.0 }
	height := math.max(40, math.min(320, frame.height - y - action_height))
	children << ui2.Element{
		...ui2.text_area(annotation_comment_id, state.comment, ui2.rect(14, y, width, height),
			ui2.BoxStyle{ bg: header_bg, radius: 5 }, ui2.TextStyle{ color: text_fg, size: 14 })
		accessibility_label: comment_label
		enabled:             ready
		autocorrect:         false
	}
	y += height + 12
	changed := if target.data {
		data_annotation_changes(state.current, state.name, state.typ, state.comment).len > 0
	} else {
		annotation_changes(state.current, state.name, state.sig, state.comment).len > 0
	}
	children << workspace_button('annotation-save', 'Save Changes', ui2.rect(14, y, 125,
		32), true, ready && changed)
	if target.instruction {
		code_x := if stack_actions { 14.0 } else { 147.0 }
		if stack_actions {
			y += 38
		}
		children << workspace_button('annotation-open-code', 'Show in Code', ui2.rect(code_x, y, 100,
			32), false, !state.busy)
		if width >= 441 {
			children << label('An empty comment clears it.', 258, y, width - 244, 32, 12, muted, false)
		}
	} else if width >= 382 {
		children << label('Empty fields clear saved overrides.', 150, y, width - 136, 32, 12, muted, false)
	}
	if message != '' {
		children << code_panel_note('annotation-save-result', message, ui2.rect(14, y + 38,
			width, math.max(24, frame.height - y - 43)), 13)
	}
	return panel(frame, children)
}
