module main

import os
import rand
import time
import ui2

fn test_discovers_fusecode_accounts_and_uses_the_selected_credentials() {
	home := os.join_path(os.temp_dir(), 'decomp-accounts-test-${rand.uuid_v4()}')
	defer {
		os.rmdir_all(home) or {}
	}
	codex := os.join_path(home, '.fusecode', 'codex-accounts')
	claude := os.join_path(home, '.fusecode', 'claude-accounts')
	for folder in [os.join_path(codex, '1'), os.join_path(codex, 'work'),
		os.join_path(codex, 'unused'), os.join_path(claude, 'team')] {
		os.mkdir_all(folder) or { panic(err) }
	}
	os.write_file(os.join_path(codex, '1', 'auth.json'), '{}') or { panic(err) }
	os.write_file(os.join_path(codex, 'work', 'api-key'), 'test-work-key\n') or { panic(err) }
	os.write_file(os.join_path(claude, 'team', 'api-key'), 'test-team-key\n') or { panic(err) }
	accounts := discover_translation_accounts(home)
	assert accounts.map(it.id()) == ['codex:', 'codex:1', 'codex:work', 'claude:', 'claude:team']
	inherited := {
		'CODEX_HOME':              'default-codex'
		'CODEX_API_KEY':           'default-codex-key'
		'CLAUDE_CONFIG_DIR':       'default-claude'
		'ANTHROPIC_API_KEY':       'default-claude-key'
		'CLAUDE_CODE_OAUTH_TOKEN': 'default-claude-token'
	}
	default_codex := translation_environment(accounts[0], inherited)
	assert default_codex['CODEX_HOME'] == os.abs_path('default-codex')
	assert default_codex['OPENAI_API_KEY'] == 'default-codex-key'
	login_codex := translation_environment(accounts[1], inherited)
	assert login_codex['CODEX_HOME'] == os.join_path(codex, '1')
	assert 'CODEX_API_KEY' !in login_codex
	work_codex := translation_environment(accounts[2], inherited)
	assert work_codex['CODEX_HOME'] == os.join_path(codex, 'work')
	assert work_codex['OPENAI_API_KEY'] == 'test-work-key'
	team_claude := translation_environment(accounts[4], inherited)
	assert team_claude['CLAUDE_CONFIG_DIR'] == os.join_path(claude, 'team')
	assert team_claude['ANTHROPIC_API_KEY'] == 'test-team-key'
	assert 'CLAUDE_CODE_OAUTH_TOKEN' !in team_claude
	assert inherited['CODEX_API_KEY'] == 'default-codex-key'
}

fn test_translation_reads_provider_output_and_reports_errors() {
	$if !windows {
		bin := os.join_path(os.temp_dir(), 'decomp-provider-test-${rand.uuid_v4()}')
		inherited := os.environ()
		os.mkdir(bin, mode: 0o700) or { panic(err) }
		defer {
			os.setenv('PATH', inherited['PATH'], true)
			if prior := inherited['DECOMP_TRANSLATION_PROXY'] {
				os.setenv('DECOMP_TRANSLATION_PROXY', prior, true)
			} else {
				os.unsetenv('DECOMP_TRANSLATION_PROXY')
			}
			os.rmdir_all(bin) or {}
		}
		os.setenv('PATH', bin + os.path_delimiter + inherited['PATH'], true)
		os.setenv('DECOMP_TRANSLATION_PROXY', 'http://proxy.example:8080', true)
		codex := os.join_path(bin, 'codex')
		claude := os.join_path(bin, 'claude')
		fixture := r'#!/bin/sh
check_model() {
  expected="$1"
  shift
  while [ "$#" -gt 1 ]; do
    if [ "$1" = "--model" ]; then
      [ "$2" = "$expected" ]
      return
    fi
    shift
  done
  return 1
}
[ "$HTTPS_PROXY" = "http://proxy.example:8080" ] && [ "$https_proxy" = "$HTTPS_PROXY" ] &&
  [ "$ALL_PROXY" = "$HTTPS_PROXY" ] && [ "$NO_PROXY" = "$no_proxy" ] || exit 4
case ",$NO_PROXY," in
  *,localhost,127.0.0.1,::1,*) ;;
  *) exit 5 ;;
esac
wait_for() {
  while [ ! -f "$1" ]; do sleep 0.02; done
}
'
		os.write_file(codex, fixture + r'[ "$1" = "app-server" ] || exit 6
read -r request
case "$request" in *"initialize"*) ;; *) exit 7 ;; esac
echo "{\"id\":1,\"result\":{}}"
read -r request
case "$request" in *"initialized"*) ;; *) exit 7 ;; esac
read -r request
case "$request" in *"config/read"*) ;; *) exit 7 ;; esac
cat <<\EVENTS
{"id":2,"result":{"config":{"mcp_servers":{"user-mcp":{"enabled":true,"command":"false"}}}}}
EVENTS
read -r request
case "$request" in
  *"thread/start"*"gpt-6.2-sol"*"read-only"*"user-mcp"*"false"*) ;;
  *) exit 7 ;;
esac
cat <<\EVENTS
{"id":3,"result":{"thread":{"id":"test-thread"}}}
EVENTS
read -r request
case "$request" in *"turn/start"*"test-thread"*"detailed"*"return 73;"*) ;; *) exit 7 ;; esac
cat <<\EVENTS
{"method":"turn/started","params":{"threadId":"test-thread"}}
EVENTS
wait_for "$0.start"
cat <<\EVENTS
{"method":"item/started","params":{"threadId":"test-thread","item":{"type":"agentMessage","id":"commentary","phase":"commentary","text":""}}}
{"method":"item/agentMessage/delta","params":{"threadId":"test-thread","itemId":"commentary","delta":"I will preserve the return value."}}
{"method":"item/completed","params":{"threadId":"test-thread","item":{"type":"agentMessage","id":"commentary","phase":"commentary","text":"I will preserve the return value."}}}
{"method":"item/reasoning/textDelta","params":{"threadId":"test-thread","itemId":"summary","delta":"Not a summary"}}
{"method":"item/reasoning/summaryTextDelta","params":{"threadId":"test-thread","itemId":"summary","delta":"Checking integer widths."}}
EVENTS
wait_for "$0.code"
cat <<\EVENTS
{"method":"item/agentMessage/delta","params":{"threadId":"test-thread","itemId":"code","delta":"int answer(void) {"}}
EVENTS
wait_for "$0.continue"
cat <<\EVENTS
{"method":"item/agentMessage/delta","params":{"threadId":"test-thread","itemId":"code","delta":" return 73; }"}}
EVENTS
wait_for "$0.finish"
cat <<\EVENTS
{"method":"item/completed","params":{"threadId":"test-thread","item":{"type":"agentMessage","id":"code","text":"int answer(void) { return 73; }"}}}
{"method":"turn/completed","params":{"threadId":"test-thread","turn":{"status":"completed","error":null,"items":[{"type":"agentMessage","id":"commentary","phase":"commentary","text":"I will preserve the return value."}]}}}
EVENTS
exec sleep 30
') or { panic(err) }
		os.write_file(claude, fixture + r'check_model opus "$@" || exit 6
case " $* " in *" --output-format stream-json --verbose --include-partial-messages "*) ;; *) exit 7 ;; esac
case "$(cat)" in *"return 73;"*) ;; *) exit 2 ;; esac
cat <<\EVENTS
{"type":"system","subtype":"init"}
EVENTS
wait_for "$0.start"
cat <<\EVENTS
{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"thinking","thinking":""}}}
{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Checking integer widths."}}}
EVENTS
wait_for "$0.code"
cat <<\EVENTS
{"type":"stream_event","parent_tool_use_id":null,"event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"```c\nint answer(void) {"}}}
EVENTS
wait_for "$0.continue"
cat <<\EVENTS
{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":" return 73; }"}}}
EVENTS
wait_for "$0.finish"
printf "%s" "$(cat <<\EVENTS
{"type":"result","result":"```c\nint answer(void) { return 73; }\n```","is_error":false}
EVENTS
)"
') or { panic(err) }
		for executable in [codex, claude] {
			os.chmod(executable, 0o700) or { panic(err) }
		}
		for provider in [TranslationProvider.codex, .claude] {
			account := TranslationAccount{ provider: provider }
			model := if provider == .codex { 'gpt-6.2-sol' } else { 'opus' }
			mut app := Workbench{
				pseudocode: CodeDocument{ text: 'int FUN(void) { return 73; }' }
				accounts:   [account]
				account_id: account.id()
				model_ids:  {
					provider: model
				}
			}
			app.translation_action()
			path := os.join_path(bin, provider.str())
			bounds := ui2.rect(0, 0, 500, 500)
			wait_for_translation_preview(mut app, '', '')
			thinking_panel := app.decompiler_panel('test', bounds)
			assert thinking_panel.children[0].children[0].text == 'Thinking…'
			assert thinking_panel.children[1].text.contains('s elapsed')
			os.write_file(path + '.start', '') or { panic(err) }
			note := if provider == .codex {
				'I will preserve the return value.\n\nChecking integer widths.'
			} else {
				'Checking integer widths.'
			}
			wait_for_translation_preview(mut app, '', note)
			summary_view := app.decompiler_panel('test', bounds).children[1]
			assert summary_view.kind == .text_area
			assert summary_view.text.ends_with(note)
			os.write_file(path + '.code', '') or { panic(err) }
			wait_for_translation_preview(mut app, 'int answer(void) {', note)
			assert app.decompiler_panel('test', bounds).children[1].text == note
			os.write_file(path + '.continue', '') or { panic(err) }
			wait_for_translation_preview(mut app, 'int answer(void) { return 73; }', '')
			os.write_file(path + '.finish', '') or { panic(err) }
			mut watchdog := time.new_stopwatch()
			for app.translation.running && watchdog.elapsed() < 5 * time.second {
				app.collect_translation()
				time.sleep(10 * time.millisecond)
			}
			assert !app.translation.running
			assert app.translation.note == ''
			assert app.translation.document.text == 'int answer(void) { return 73; }'
			assert app.translation.document.runs.len > 0
		}
		os.write_file(claude, '#!/bin/sh\nexec sleep 30\n') or { panic(err) }
		cancel := chan bool{}
		worker := spawn fn [cancel] () {
			time.sleep(150 * time.millisecond)
			cancel.close()
		}()
		updates := chan TranslationResult{cap: 1}
		if _ := run_translation(TranslationAccount{ provider: .claude }, 'sonnet', 'return 73;', updates, cancel) {
			panic('Expected cancellation')
		} else {
			assert err.msg() == 'Translation cancelled.'
		}
		worker.wait()
	}
	mut stream := TranslationStream{ provider: .claude }
	stream.feed('{"type":"result","result":"Sign in required",') or { panic(err) }
	stream.feed('"is_error":true}\n') or { panic(err) }
	if _ := stream.final_code(1, '') {
		panic('Expected an authentication error')
	} else {
		assert err.msg() == 'Sign in required'
	}
}

fn wait_for_translation_preview(mut app Workbench, text string, note string) {
	mut watchdog := time.new_stopwatch()
	for app.translation.running && watchdog.elapsed() < 5 * time.second {
		app.collect_translation()
		if app.translation.thinking && app.translation.document.text == text
			&& (note == '' || app.translation.note == note) {
			assert app.translation.running
			return
		}
		time.sleep(10 * time.millisecond)
	}
	panic('Expected preview ${text} ${note}, received ${app.translation.document.text} ${app.translation.note}')
}
