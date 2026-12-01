module main

import math
import os
import time
import ui2

const translation_account_id = 'translation-account'
const translation_model_id = 'translation-model'
const compact_toolbar_width = 800.0
const narrow_toolbar_width = 450.0
const translation_model_width = 116.0
const translation_picker_gap = 8.0
const translation_picker_theme = ui2.ComponentTheme{
	background:       panel_bg
	foreground:       text_fg
	muted:            header_bg
	muted_foreground: muted
	border:           border
	primary:          selected_bg
}

fn (app &Workbench) read_translation_preference(name string) string {
	return (os.read_file(os.join_path(app.preference_dir, name)) or { '' }).trim_space()
}

fn (app &Workbench) save_translation_preference(name string, value string) {
	os.mkdir_all(app.preference_dir, mode: 0o700) or { return }
	os.write_file(os.join_path(app.preference_dir, name), value) or {}
}

fn (provider TranslationProvider) model_preference_name() string {
	return '${translation_model_id}-${provider}'
}

fn (mut app Workbench) load_translation_preferences() {
	app.account_id = app.read_translation_preference(translation_account_id)
	for provider in [TranslationProvider.codex, .claude] {
		app.model_ids[provider] = app.read_translation_preference(provider.model_preference_name())
	}
}

fn (app &Workbench) selected_translation_model(provider TranslationProvider) TranslationModel {
	models := provider.translation_models()
	for model in models {
		if model.id == app.model_ids[provider] {
			return model
		}
	}
	return models[0]
}

fn (app &Workbench) selected_account() ?TranslationAccount {
	for account in app.accounts {
		if account.id() == app.account_id {
			return account
		}
	}
	return none
}

fn (mut app Workbench) refresh_accounts() {
	app.accounts = discover_translation_accounts(os.home_dir())
	if app.selected_account() == none {
		app.clear_translation()
	}
}

fn translation_account_frame(bounds ui2.Rect) ui2.Rect {
	width := math.max(bounds.width, 310)
	if width < compact_toolbar_width {
		account_width := math.min(182.0, width - 28 - translation_model_width - translation_picker_gap)
		return ui2.rect(14, if width < narrow_toolbar_width { 108 } else { 62 }, account_width, 33)
	}
	return ui2.rect(width - 196 - translation_model_width - translation_picker_gap, 17, 182, 33)
}

fn (app &Workbench) translation_account_picker(bounds ui2.Rect) ui2.SelectConfig {
	return ui2.SelectConfig{
		id:                  translation_account_id
		frame:               translation_account_frame(bounds)
		window:              bounds
		options:             app.accounts.map(ui2.picker_option(it.id(), it.label()))
		selected:            if app.selected_account() == none {
			[]string{}
		} else {
			[app.account_id]
		}
		state:               app.account_picker
		placeholder:         'Account…'
		menu_width:          236
		accessibility_label: 'Translation account'
		theme:               translation_picker_theme
	}
}

fn (app &Workbench) translation_model_picker(bounds ui2.Rect) ui2.SelectConfig {
	frame := translation_account_frame(bounds)
	account := app.selected_account()
	mut options := []ui2.PickerOption{}
	mut selected := []string{}
	if current := account {
		options = current.provider.translation_models().map(ui2.picker_option(it.id, it.label))
		selected = [app.selected_translation_model(current.provider).id]
	}
	return ui2.SelectConfig{
		id:                  translation_model_id
		frame:               ui2.rect(frame.x + frame.width + translation_picker_gap, frame.y,
			translation_model_width, frame.height)
		window:              bounds
		options:             options
		selected:            selected
		state:               app.model_picker
		placeholder:         'Model…'
		enabled:             account != none
		accessibility_label: 'Translation model'
		theme:               translation_picker_theme
	}
}

fn (mut app Workbench) apply_account_step(step ui2.SelectStep) {
	app.account_picker = step.state
	if step.state.open {
		app.model_picker = ui2.SelectState{}
	}
	if step.changed && step.selected.len > 0 {
		app.clear_translation()
		app.account_id = step.selected[0]
		app.save_translation_preference(translation_account_id, app.account_id)
	}
}

fn (mut app Workbench) apply_model_step(step ui2.SelectStep) {
	app.model_picker = step.state
	if step.state.open {
		app.account_picker = ui2.SelectState{}
	}
	if step.changed && step.selected.len > 0 {
		account := app.selected_account() or { return }
		app.clear_translation()
		app.model_ids[account.provider] = step.selected[0]
		app.save_translation_preference(account.provider.model_preference_name(), step.selected[0])
	}
}

fn (mut app Workbench) clear_translation() {
	ui2.cancel_timer(app.translation.timer)
	if app.translation.running {
		app.translation.cancel.close()
		app.translation.worker.wait()
	}
	app.translation = TranslationView{}
}

fn (mut app Workbench) translation_action() {
	if app.translation.running {
		app.clear_translation()
		return
	}
	if app.translation.showing || app.translation.document.text != '' {
		app.translation.showing = !app.translation.showing
		return
	}
	if app.pseudocode.text == '' {
		return
	}
	account := app.selected_account() or {
		app.refresh_accounts()
		if step := ui2.select_update(app.translation_account_picker(ui2.bounds()),
			ui2.select_toggle_action(translation_account_id)) {
			app.apply_account_step(step)
		}
		return
	}
	model := app.selected_translation_model(account.provider)
	cancel := chan bool{}
	updates := chan TranslationResult{cap: 1}
	worker := spawn translate_function(account, model.id, app.pseudocode.text, updates, cancel)
	app.translation = TranslationView{
		showing: true
		running: true
		account: '${account.label()} · ${model.label}'
		started: time.new_stopwatch()
		cancel:  cancel
		updates: updates
		worker:  worker
	}
}

fn (mut app Workbench) collect_translation() {
	if !app.translation.running {
		return
	}
	mut result := TranslationResult{}
	if app.translation.updates.try_pop(mut result) == .success {
		if result.done {
			app.translation.worker.wait()
			app.translation.running = false
			ui2.cancel_timer(app.translation.timer)
		}
		app.translation.document = result.document
		app.translation.thinking = result.thinking
		app.translation.note = result.note
	}
}

fn (mut app Workbench) schedule_translation_clock() {
	if app.translation.running && app.translation.document.text == ''
		&& !ui2.timer_pending(app.translation.timer) {
		// The timer requests a new frame so elapsed time stays live while the CLI is quiet.
		app.translation.timer = ui2.after(1, fn () {})
	}
}

fn (app &Workbench) decompiler_panel(id string, frame ui2.Rect) ui2.Element {
	caption := if app.translation.running {
		'Cancel'
	} else if app.translation.showing {
		'Original'
	} else if app.translation.document.text != '' {
		'Translation'
	} else {
		'Translate'
	}
	enabled := app.pseudocode.text != ''
	action := ui2.Element{
		...ui2.button('translate', caption, ui2.rect(frame.width - 85, 4, 78, 25), ui2.BoxStyle{
			bg:     if enabled { selected_bg } else { header_bg }
			radius: 4
		}, ui2.TextStyle{ color: if enabled { text_fg } else { muted }, size: 12, align: .center })
		enabled: enabled
	}
	if app.translation.showing {
		title := if !app.translation.running {
			'Translation'
		} else if app.translation.document.text != '' {
			'Translating…'
		} else if app.translation.thinking {
			'Thinking…'
		} else {
			'Starting translation…'
		}
		mut note := app.translation.note
		if app.translation.running && app.translation.document.text == '' {
			elapsed := int(app.translation.started.elapsed() / time.second)
			status := '${app.translation.account} · ${elapsed}s elapsed'
			note = if note == '' { status } else { '${status}\n\n${note}' }
		}
		return code_panel('translation-${id}', title, frame, app.translation.document,
			note, true, action)
	}
	note := if app.pseudocode.text != '' {
		''
	} else if app.code_note != '' {
		app.code_note
	} else {
		'Select a function to view its pseudocode.'
	}
	return code_panel('code-${id}', 'Decompiler', frame, app.pseudocode, note, true, action)
}
