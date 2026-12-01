module main

import db.sqlite
import json2
import net.urllib
import os

struct FuseCodeDataLocation {
	directory string
}

fn fusecode_proxy_database(home string, env map[string]string) !string {
	if env['FUSECODE_DB_PATH'] != '' {
		return env['FUSECODE_DB_PATH']
	}
	mut directory := env['FUSECODE_DATA_DIR']
	if directory == '' {
		location_path := os.join_path(home, '.fusecode-data-location.json')
		if os.is_file(location_path) {
			location := json2.decode[FuseCodeDataLocation](os.read_file(location_path)!)!
			directory = location.directory
		}
	}
	if directory != '' && (!os.is_abs_path(directory) || !os.is_dir(directory)) {
		return error('The FuseCode data directory is unavailable.')
	}
	return os.join_path(if directory == '' { home } else { directory }, '.fusecode.sqlite3')
}

fn translation_proxy_url(home string, env map[string]string) !string {
	if override := env['DECOMP_TRANSLATION_PROXY'] {
		return override.trim_space()
	}
	path := fusecode_proxy_database(home, env) or {
		return error('Could not locate the FuseCode proxy settings. ${err.msg()}')
	}
	if !os.exists(path) {
		return ''
	}
	mut db := sqlite.connect_full(path, [.readonly], '') or {
		return error('Could not open the FuseCode proxy settings. ${err.msg()}')
	}
	defer {
		db.close() or {}
	}
	db.busy_timeout(250)
	settings := db.exec("select 1 from sqlite_master where type = 'table' and name = 'app_settings'") or {
		return error('Could not read the FuseCode proxy settings. ${err.msg()}')
	}
	if settings.len == 0 {
		return ''
	}
	rows := db.exec("select key, value from app_settings where key in ('socks_proxy', 'socks_proxy_enabled')") or {
		return error('Could not read the FuseCode proxy settings. ${err.msg()}')
	}
	mut url := ''
	for row in rows {
		if row.vals[0] == 'socks_proxy_enabled' && row.vals[1] == '0' {
			return ''
		}
		if row.vals[0] == 'socks_proxy' {
			url = row.vals[1].trim_space()
		}
	}
	return url
}

fn configure_translation_proxy(mut env map[string]string, home string) !&TranslationProxyBridge {
	url := translation_proxy_url(home, env)!
	if url == '' {
		return unsafe { nil }
	}
	parsed := urllib.parse(url) or { return error('Invalid translation proxy URL.') }
	port := parsed.port()
	if parsed.scheme !in ['http', 'https', 'socks5', 'socks5h'] || parsed.hostname() == ''
		|| (port != '' && (port.len > 5 || port.int() < 1 || port.int() > 65535)) {
		return error('Use an HTTP, HTTPS, SOCKS5, or SOCKS5H URL for the translation proxy.')
	}
	bridge := if parsed.scheme in ['socks5', 'socks5h'] {
		start_translation_proxy_bridge(parsed)!
	} else {
		unsafe { &TranslationProxyBridge(nil) }
	}
	http_proxy := if bridge == unsafe { nil } { url } else { bridge.url }
	for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'] {
		env[key] = http_proxy
	}
	for key in ['ALL_PROXY', 'all_proxy'] {
		env[key] = url
	}
	mut bypass := ['localhost', '127.0.0.1', '::1']
	for key in ['NO_PROXY', 'no_proxy'] {
		for item in env[key].split(',') {
			entry := item.trim_space()
			if entry != '' && entry !in bypass {
				bypass << entry
			}
		}
	}
	env['NO_PROXY'] = bypass.join(',')
	env['no_proxy'] = env['NO_PROXY']
	return bridge
}
