module main

import db.sqlite
import net
import os
import rand
import time

fn test_translation_proxy_reuses_fusecode_settings_and_honors_overrides() {
	home := os.join_path(os.temp_dir(), 'decomp-proxy-test-${rand.uuid_v4()}')
	directory := os.join_path(home, 'relocated')
	os.mkdir_all(directory, mode: 0o700) or { panic(err) }
	defer { os.rmdir_all(home) or {} }
	mut env := {
		'HTTPS_PROXY': 'http://shell.example:8080'
		'NO_PROXY':    ' internal.example , localhost'
		'no_proxy':    '.test.example,::1'
	}
	assert configure_translation_proxy(mut env, home) or { panic(err) } == unsafe { nil }
	assert env['HTTPS_PROXY'] == 'http://shell.example:8080'
	path := os.join_path(directory, '.fusecode.sqlite3')
	mut db := sqlite.connect(path) or { panic(err) }
	defer { db.close() or {} }
	db.exec('create table app_settings (key text primary key, value text not null)') or { panic(err) }
	db.exec("insert into app_settings values ('socks_proxy', ' https://saved.example:8443 ')") or {
		panic(err)
	}
	os.write_file(os.join_path(home, '.fusecode-data-location.json'), '{"directory":"${directory}"}') or {
		panic(err)
	}
	assert configure_translation_proxy(mut env, home) or { panic(err) } == unsafe { nil }
	for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'] {
		assert env[key] == 'https://saved.example:8443'
	}
	assert env['NO_PROXY'] == 'localhost,127.0.0.1,::1,internal.example,.test.example'
	assert env['NO_PROXY'] == env['no_proxy']
	db.exec("insert into app_settings values ('socks_proxy_enabled', '0')") or { panic(err) }
	assert translation_proxy_url(home, env) or { panic(err) } == ''
	db.exec("update app_settings set value = '1' where key = 'socks_proxy_enabled'") or { panic(err) }
	env['DECOMP_TRANSLATION_PROXY'] = ''
	assert translation_proxy_url(home, env) or { panic(err) } == ''
	env['DECOMP_TRANSLATION_PROXY'] = 'http://override.example:8080'
	assert translation_proxy_url(home, env) or { panic(err) } == 'http://override.example:8080'
	env.delete('DECOMP_TRANSLATION_PROXY')
	env['FUSECODE_DB_PATH'] = path
	assert translation_proxy_url(os.join_path(home, 'other'), env) or { panic(err) } == 'https://saved.example:8443'
}

fn test_socks5_bridge_relays_http_connect_and_closes_with_translation() {
	mut server := net.listen_tcp(.ip, '127.0.0.1:0') or { panic(err) }
	defer { server.close() or {} }
	address := server.addr() or { panic(err) }
	port := address.port() or { panic(err) }
	server.set_accept_timeout(3 * time.second)
	worker := spawn simulate_translation_socks5(mut server)
	socks := 'socks5h://test:p%40ss@127.0.0.1:${port}'
	mut env := {
		'DECOMP_TRANSLATION_PROXY': socks
	}
	mut bridge := configure_translation_proxy(mut env, '') or { panic(err) }
	assert bridge != unsafe { nil }
	assert env['HTTPS_PROXY'] == bridge.url
	assert env['http_proxy'] == bridge.url
	assert env['ALL_PROXY'] == socks
	endpoint := bridge.url.all_after('http://')
	mut client := net.dial_tcp(endpoint) or { panic(err) }
	defer { client.close() or {} }
	client.set_read_timeout(3 * time.second)
	client.write_string('CONNECT provider.example:443 HTTP/1.1\r\nHost: provider.example:443\r\n\r\nhello') or {
		panic(err)
	}
	response := 'HTTP/1.1 200 Connection Established\r\n\r\nhello back'
	mut data := []u8{len: response.len}
	proxy_read_exact(client, mut data) or { panic(err) }
	assert data.bytestr() == response
	bridge.stop()
	worker.wait()
	if mut closed := net.dial_tcp(endpoint) {
		closed.close() or {}
		panic('The bridge listener survived translation cleanup.')
	}
}

fn simulate_translation_socks5(mut server net.TcpListener) {
	mut client := server.accept() or { panic(err) }
	defer { client.close() or {} }
	client.set_read_timeout(3 * time.second)
	assert_socks_bytes(client, [u8(5), 1, 2])
	client.write([u8(5)]) or { panic(err) }
	time.sleep(5 * time.millisecond)
	client.write([u8(2)]) or { panic(err) }
	mut auth := [u8(1), 4]
	auth << 'test'.bytes()
	auth << u8(4)
	auth << 'p@ss'.bytes()
	assert_socks_bytes(client, auth)
	client.write([u8(1), 0]) or { panic(err) }
	mut request := [u8(5), 1, 0, 3, 16]
	request << 'provider.example'.bytes()
	request << [u8(1), 187]
	assert_socks_bytes(client, request)
	client.write([u8(5), 0, 0, 3, 3, `b`, `n`, `d`, 0, 1]) or { panic(err) }
	assert_socks_bytes(client, 'hello'.bytes())
	client.write_string('hello back') or { panic(err) }
	mut tail := []u8{len: 1}
	if _ := client.read(mut tail) {
		panic('Unexpected bytes after the bridge stopped.')
	} else {
		assert err.code() != net.err_timed_out_code
	}
}

fn assert_socks_bytes(client &net.TcpConn, expected []u8) {
	mut bytes := []u8{len: expected.len}
	proxy_read_exact(client, mut bytes) or { panic(err) }
	assert bytes == expected
}
