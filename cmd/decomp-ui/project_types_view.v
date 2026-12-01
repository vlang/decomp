module main

import math
import ui2

fn (app &Workbench) project_types_panel(frame ui2.Rect) ui2.Element {
	if frame.height < 215 {
		content := app.project_types_contents(ui2.rect(0, 0, frame.width, 215))
		return ui2.scroll('project-types-scroll', frame, panel_bg, [content])
	}
	return app.project_types_contents(frame)
}

fn (app &Workbench) project_types_contents(frame ui2.Rect) ui2.Element {
	width := frame.width - 28
	state := &app.project_types
	editable := state.active == ''
	available := editable && !app.annotations.busy && !app.analysis_overrides.refreshing_project()
	if app.path == '' {
		return panel(frame, [label('Open a binary to edit its project types.', 14, 12, width,
			26, 14, muted, false)])
	}
	mut children := [label('Project types.h', 14, 9, width, 28, 16, text_fg, true)]
	mut message := if state.error == '' { state.note } else { state.error }
	if !state.current.has_project {
		if state.loaded && state.error == '' {
			children << label('Create a project to store C type declarations.', 14, 45, width,
				26, 13, muted, false)
			children << workspace_button('project-types-init', 'Create Project',
				ui2.rect(14, 82, 125, 32), true, available)
			if message != '' {
				children << code_panel_note('project-types-message', message, ui2.rect(14, 122, width, 64), 13)
			}
		} else {
			if message == '' { message = 'Loading declarations…' }
			children << code_panel_note('project-types-message', message, ui2.rect(14, 48, width, 64), 13)
			if state.error != '' {
				children << workspace_button('project-types-reload', 'Reload from Disk', ui2.rect(14, 114,
					140, 32), false, available)
			}
		}
		return panel(frame, children)
	}
	dirty := state.draft != state.current.text
	children << workspace_button('project-types-save', 'Save Types', ui2.rect(14, 46, 106,
		32), true, dirty && available)
	children << workspace_button('project-types-reload', if dirty {
		'Discard & Reload'
	} else {
		'Reload from Disk'
	},
		ui2.rect(128, 46, 140, 32), false, available)
	if message != '' {
		children << code_panel_note('project-types-message', message, ui2.rect(14,
			frame.height - 69, width, 55), 13)
	}
	reserve := if message == '' { 14.0 } else { 78.0 }
	children << ui2.Element{
		...ui2.text_area(project_types_id, state.draft, ui2.rect(14, 90, width,
			math.max(24, frame.height - 90 - reserve)), ui2.BoxStyle{ bg: header_bg, radius: 5 },
			ui2.TextStyle{ color: text_fg, size: 14, font_family: ui2.code_editor_font_family() })
		accessibility_label: 'C type declarations'
		enabled:             editable
		autocorrect:         false
	}
	return panel(frame, children)
}
