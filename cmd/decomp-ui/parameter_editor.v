module main

import ui2

const parameter_name_id = 'parameter-name'
const parameter_type_id = 'parameter-type'

struct ParameterEditor {
mut:
	index  int
	name   string
	typ    string
	edited bool
}

fn (app &Workbench) selected_parameter() ?ServiceParameter {
	index := app.annotations.parameter.index
	if index < 0 || index >= app.displayed_parameters.len {
		return none
	}
	return app.displayed_parameters[index]
}

fn (mut app Workbench) select_parameter(index int) {
	if index < 0 || index >= app.displayed_parameters.len {
		app.annotations.parameter = ParameterEditor{}
		return
	}
	param := app.displayed_parameters[index]
	app.annotations.parameter = ParameterEditor{ index: index, name: param.name_override, typ: param.type_override }
}

fn (mut app Workbench) update_parameter_rows(rows []ServiceParameter) {
	app.displayed_parameters = rows
	index := app.annotations.parameter.index
	if index >= rows.len {
		app.select_parameter(0)
	} else if !app.annotations.parameter.edited {
		app.select_parameter(index)
	}
}

fn (app &Workbench) parameter_ready(param ServiceParameter) bool {
	return app.annotation_ready() && app.annotations.parameter_mode && app.annotations.current.sig == ''
		&& param.position >= 1 && param.position <= 64
}

fn parameter_changes(param ServiceParameter, name string, typ string) []string {
	mut args := annotation_field_args('name', param.name_override, name.trim_space())
	args << annotation_field_args('type', param.type_override.trim_space(), typ.trim_space())
	return args
}

fn (mut app Workbench) handle_parameter_event(event string) bool {
	if event.starts_with('annotation-parameter-row:') {
		index := event.all_after(':').int()
		if !app.annotations.busy && index >= 0 && index < app.displayed_parameters.len
			&& index != app.annotations.parameter.index {
			app.select_parameter(index)
			app.annotations.error = ''
			app.annotations.note = ''
		}
		return true
	}
	match event {
		parameter_name_id, parameter_type_id, 'annotation-parameter-save' {
			param := app.selected_parameter() or { return true }
			if !app.parameter_ready(param) { return true }
			name := ui2.text(parameter_name_id)
			typ := ui2.text(parameter_type_id)
			changes := parameter_changes(param, name, typ)
			app.annotations.parameter.name = name
			app.annotations.parameter.typ = typ
			app.annotations.parameter.edited = changes.len > 0
			app.annotations.error = ''
			app.annotations.note = ''
			if event == 'annotation-parameter-save' && changes.len > 0 {
				mut args := ['annotate', app.path, 'param', app.annotations.target.address,
					param.position.str()]
				args << changes
				app.write_annotations(args, 'Parameter overrides saved.')
			}
		}
		else { return false }
	}
	return true
}
