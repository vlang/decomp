module main

import os

enum TranslationProvider {
	codex
	claude
}

fn (provider TranslationProvider) label() string {
	return if provider == .codex { 'Codex' } else { 'Claude' }
}

fn (provider TranslationProvider) config_variable() string {
	return if provider == .codex { 'CODEX_HOME' } else { 'CLAUDE_CONFIG_DIR' }
}

struct TranslationAccount {
	provider   TranslationProvider
	slot       string
	config_dir string
}

fn (account TranslationAccount) id() string {
	return '${account.provider}:${account.slot}'
}

fn (account TranslationAccount) label() string {
	name := if account.config_dir == '' { 'Default' } else { 'Account ${account.slot}' }
	return '${account.provider.label()} · ${name}'
}

fn discover_translation_accounts(home string) []TranslationAccount {
	mut accounts := []TranslationAccount{}
	for provider in [TranslationProvider.codex, .claude] {
		accounts << TranslationAccount{ provider: provider }
		root := os.join_path(home, '.fusecode', '${provider}-accounts')
		mut slots := os.ls(root) or { continue }
		slots.sort()
		for slot in slots {
			config_dir := os.join_path(root, slot)
			if !os.is_dir(config_dir) {
				continue
			}
			// Codex profiles are file-backed in FuseCode. Claude can store a
			// profile's credentials in the OS keychain.
			if provider == .codex && !os.is_file(os.join_path(config_dir, 'auth.json'))
				&& !os.is_file(os.join_path(config_dir, 'api-key')) {
				continue
			}
			accounts << TranslationAccount{
				provider:   provider
				slot:       slot
				config_dir: config_dir
			}
		}
	}
	return accounts
}

fn translation_environment(account TranslationAccount, inherited map[string]string) map[string]string {
	mut env := inherited.clone()
	variable := account.provider.config_variable()
	if account.provider == .claude {
		env.delete('CLAUDECODE')
	}
	if account.config_dir == '' {
		if env[variable] != '' {
			env[variable] = os.abs_path(env[variable])
		}
		if account.provider == .codex && env['CODEX_API_KEY'] != '' {
			env['OPENAI_API_KEY'] = env['CODEX_API_KEY']
		}
		return env
	}
	env[variable] = account.config_dir
	key := (os.read_file(os.join_path(account.config_dir, 'api-key')) or { '' }).trim_space()
	if account.provider == .codex {
		env.delete('CODEX_ACCESS_TOKEN')
		env.delete('CODEX_API_KEY')
		env.delete('OPENAI_API_KEY')
		if key != '' {
			env['CODEX_API_KEY'] = key
			env['OPENAI_API_KEY'] = key
		}
	} else {
		for name in ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN',
			'CLAUDE_CODE_OAUTH_REFRESH_TOKEN', 'CLAUDE_CODE_OAUTH_SCOPES', 'CLAUDE_CODE_USE_BEDROCK',
			'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY'] {
			env.delete(name)
		}
		if key != '' {
			env['ANTHROPIC_API_KEY'] = key
		}
	}
	return env
}

fn find_translation_cli(provider TranslationProvider, mut env map[string]string) !string {
	name := provider.str()
	if executable := os.find_abs_path_of_executable(name) {
		return executable
	}
	home := os.home_dir()
	mut dirs := [os.join_path(home, '.local', 'bin'), os.join_path(home, 'bin'),
		os.join_path(home, '.npm-global', 'bin')]
	$if macos {
		dirs << ['/opt/homebrew/bin', '/usr/local/bin']
	}
	$if windows {
		dirs << [os.join_path(os.getenv('APPDATA'), 'npm'),
			os.join_path(os.getenv('LOCALAPPDATA'), 'Microsoft', 'WinGet', 'Links')]
	}
	for dir in dirs {
		candidate := os.find_abs_path_of_executable(os.join_path(dir, name)) or { continue }
		if !os.is_file(candidate) || !os.is_executable(candidate) {
			continue
		}
		env['PATH'] = env['PATH'] + os.path_delimiter + dirs.join(os.path_delimiter)
		return candidate
	}
	return error('Could not find ${name}. Install the CLI and make it available on PATH.')
}
