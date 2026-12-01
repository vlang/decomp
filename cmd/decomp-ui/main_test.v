module main

import os
import rand
import ui2

fn test_workbench_reports_unsupported_architecture() {
	mut app := Workbench{}
	app.updates <- Update{ kind: .opened, format: 'elf', architecture: 'unknown' }
	app.collect_updates()
	assert app.format == 'elf'
	assert app.architecture == 'unknown'
	assert app.status == 'Open an x86-64 or ARM64 binary to analyze functions.'
	assert app.listing_note == 'Disassembly requires an x86-64 or ARM64 binary.'
	assert app.code_note == 'Decompilation requires an x86-64 or ARM64 binary.'
	assert app.selected == -1
	assert app.requested == ''
	panel := app.function_panel(ui2.rect(0, 0, 270, 300))
	assert panel.children.any(it.text == 'Unsupported architecture')
}

fn test_supported_binary_can_have_an_empty_function_list() {
	for architecture in ['x86_64', 'aarch64'] {
		mut app := Workbench{}
		app.updates <- Update{ kind: .opened, format: 'macho', architecture: architecture }
		app.collect_updates()
		assert app.status == 'No functions discovered for ${architecture}.'
		panel := app.function_panel(ui2.rect(0, 0, 270, 300))
		assert panel.children.any(it.text == 'No functions')
	}
}

fn test_model_picker_uses_provider_defaults() {
	bounds := ui2.rect(0, 0, 310, 450)
	mut app := Workbench{
		accounts: [TranslationAccount{ provider: .codex }, TranslationAccount{ provider: .claude }]
	}
	assert !app.translation_model_picker(bounds).enabled

	app.account_id = 'codex:'
	codex := app.translation_model_picker(bounds)
	assert codex.enabled
	assert codex.selected == ['gpt-6.1-terra']
	assert ui2.select_titles(codex) == ['Terra']
	assert codex.options.map(it.value) == ['gpt-6.1-terra', 'gpt-6.2-sol', 'gpt-6-luna', 'gpt-6.2-astra']
	accounts := app.translation_account_picker(bounds)
	assert accounts.frame.x + accounts.frame.width < codex.frame.x
	assert codex.frame.x + codex.frame.width <= bounds.width

	app.account_id = 'claude:'
	app.model_ids[.claude] = 'unknown-model'
	claude := app.translation_model_picker(bounds)
	assert claude.selected == ['sonnet']
	assert ui2.select_titles(claude) == ['Sonnet']
	assert claude.options.map(it.value) == ['sonnet', 'opus', 'haiku', 'fable']
}

fn test_model_picker_persists_each_provider_choice() {
	preference_dir := os.join_path(os.temp_dir(), 'decomp-preferences-test-${rand.uuid_v4()}')
	defer {
		os.rmdir_all(preference_dir) or {}
	}
	bounds := ui2.rect(0, 0, 800, 450)
	accounts := [TranslationAccount{ provider: .codex }, TranslationAccount{ provider: .claude }]
	mut app := Workbench{ accounts: accounts, preference_dir: preference_dir }
	for index, model in ['gpt-6-luna', 'opus'] {
		app.account_id = accounts[index].id()
		app.apply_model_step(ui2.select_update(app.translation_model_picker(bounds),
			ui2.select_toggle_action(translation_model_id)) or { panic('Model picker did not open') })
		app.apply_model_step(ui2.select_update(app.translation_model_picker(bounds),
			ui2.select_option_action(translation_model_id, model)) or { panic('Model was not selected') })
		assert app.translation_model_picker(bounds).selected == [model]
	}
	mut reopened := Workbench{ accounts: accounts, preference_dir: preference_dir }
	reopened.load_translation_preferences()
	reopened.account_id = 'claude:'
	assert reopened.translation_model_picker(bounds).selected == ['opus']
	reopened.account_id = 'codex:'
	assert reopened.translation_model_picker(bounds).selected == ['gpt-6-luna']
}
