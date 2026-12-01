module main

import io
import net
import net.urllib
import sync
import time

fn C.inet_pton(family i32, address &char, bytes voidptr) i32

@[heap]
struct TranslationProxyBridge {
	url      string
	upstream string
	username string
	password string
	stopping chan bool
mut:
	listener    thread
	workers     &sync.WaitGroup
	lock        sync.Mutex
	connections map[int]bool
}

const proxy_handshake_timeout = 10 * time.second

fn start_translation_proxy_bridge(proxy &urllib.URL) !&TranslationProxyBridge {
	port := if proxy.port() == '' { '1080' } else { proxy.port() }
	credentials := proxy.user or { urllib.Userinfo{} }
	if credentials.username.len > 255 || credentials.password.len > 255 {
		return error('SOCKS5 proxy credentials must each fit in 255 bytes.')
	}
	mut listener := net.listen_tcp(.ip, '127.0.0.1:0') or {
		return error('Could not start the local SOCKS5 proxy bridge. ${err.msg()}')
	}
	address := listener.addr() or {
		listener.close() or {}
		return error('Could not read the local SOCKS5 proxy bridge address.')
	}
	bound_port := address.port() or {
		listener.close() or {}
		return error('Could not read the local SOCKS5 proxy bridge port.')
	}
	listener.set_accept_timeout(50 * time.millisecond)
	mut bridge := &TranslationProxyBridge{
		url:      'http://127.0.0.1:${bound_port}'
		upstream: urllib.join_host_port(proxy.hostname(), port)
		username: credentials.username
		password: credentials.password
		stopping: chan bool{}
		workers:  sync.new_waitgroup()
	}
	bridge.listener = spawn bridge.accept_connections(mut listener)
	return bridge
}

fn (mut bridge TranslationProxyBridge) stop() {
	bridge.stopping.close()
	// Wake the workers while their sockets are still registered and owned by them.
	bridge.lock.lock()
	for handle, _ in bridge.connections {
		net.shutdown(handle)
	}
	bridge.lock.unlock()
	bridge.listener.wait()
}

fn (mut bridge TranslationProxyBridge) track(handle int) bool {
	bridge.lock.lock()
	defer { bridge.lock.unlock() }
	if cancelled(bridge.stopping) {
		return false
	}
	bridge.connections[handle] = true
	return true
}

fn (mut bridge TranslationProxyBridge) untrack(handle int) {
	bridge.lock.lock()
	bridge.connections.delete(handle)
	bridge.lock.unlock()
}

fn (mut bridge TranslationProxyBridge) accept_connections(mut listener net.TcpListener) {
	defer { listener.close() or {} }
	for !cancelled(bridge.stopping) {
		mut client := listener.accept_only() or {
			if err.code() != net.err_timed_out_code {
				time.sleep(50 * time.millisecond)
			}
			continue
		}
		bridge.workers.go(fn [mut bridge, mut client] () {
			bridge.connect_tunnel(mut client) or {}
		})
	}
}

fn (mut bridge TranslationProxyBridge) connect_tunnel(mut client net.TcpConn) ! {
	client.set_sock() or {
		client.sock = net.tcp_socket_from_handle_raw(client.handle)
		client.close() or {}
		return err
	}
	defer { client.close() or {} }
	if !bridge.track(client.sock.handle) {
		return
	}
	defer { bridge.untrack(client.sock.handle) }
	client.set_read_deadline(time.now().add(proxy_handshake_timeout))
	mut header := []u8{len: 8192}
	mut used := 0
	for used < header.len {
		used += client.read(mut header[used..])!
		text := header[..used].bytestr()
		if end := text.index('\r\n\r\n') {
			parts := text.all_before('\r\n').split(' ')
			if parts.len != 3 || parts[0] != 'CONNECT' {
				client.write_string('HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n')!
				return
			}
			bridge.relay_tunnel(mut client, parts[1], header[end + 4..used])!
			return
		}
	}
}

fn (mut bridge TranslationProxyBridge) relay_tunnel(mut client net.TcpConn, target string, early_data []u8) ! {
	mut upstream := bridge.dial_socks5(target) or {
		client.write_string('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n')!
		return
	}
	defer {
		bridge.untrack(upstream.sock.handle)
		upstream.close() or {}
	}
	client.write_string('HTTP/1.1 200 Connection Established\r\n\r\n')!
	upstream.write(early_data)!
	client.set_read_deadline(time.Time{})
	client.set_read_timeout(net.infinite_timeout)
	upstream.set_read_deadline(time.Time{})
	upstream.set_read_timeout(net.infinite_timeout)
	worker := spawn relay_proxy_bytes(client, *upstream)
	relay_proxy_bytes(upstream, *client)
	worker.wait()
}

fn relay_proxy_bytes(src &net.TcpConn, destination net.TcpConn) {
	// TcpConn.write mutates its receiver. Keep that state separate from the
	// other pump's reader and leave socket ownership with the tunnel handler.
	mut dst := destination
	mut buffer := []u8{len: 16 * 1024}
	for {
		count := src.read(mut buffer) or {
			if err is io.Eof {
				net.shutdown(dst.sock.handle, how: .write)
				return
			}
			break
		}
		dst.write(buffer[..count]) or { break }
	}
	net.shutdown(src.sock.handle)
	net.shutdown(dst.sock.handle)
}

fn (mut bridge TranslationProxyBridge) dial_socks5(target string) !&net.TcpConn {
	request := socks5_connect_request(target)!
	mut conn := net.dial_tcp(bridge.upstream)!
	if !bridge.track(conn.sock.handle) {
		conn.close() or {}
		return error('The translation proxy bridge stopped.')
	}
	conn.set_read_deadline(time.now().add(proxy_handshake_timeout))
	socks5_handshake(mut conn, bridge.username, bridge.password, request) or {
		bridge.untrack(conn.sock.handle)
		conn.close() or {}
		return err
	}
	return conn
}

fn socks5_connect_request(target string) ![]u8 {
	host, port_text := urllib.split_host_port(target)
	port := port_text.int()
	if host == '' || port_text.len > 5 || port < 1 || port > 65535 {
		return error('Invalid SOCKS5 destination.')
	}
	mut address := [16]u8{}
	mut request := [u8(5), 1, 0]
	if C.inet_pton(i32(net.AddrFamily.ip), host.str, &address[0]) == 1 {
		request << u8(1)
		request << address[..4]
	} else if C.inet_pton(i32(net.AddrFamily.ip6), host.str, &address[0]) == 1 {
		request << u8(4)
		request << address[..]
	} else {
		if host.len > 255 || host.contains_any(':[]/@?#') || host.bytes().any(it <= 32) {
			return error('Invalid SOCKS5 destination hostname.')
		}
		request << [u8(3), u8(host.len)]
		request << host.bytes()
	}
	request << [u8(port >> 8), u8(port)]
	return request
}

// Read exactly each SOCKS frame, including a variable-length bound address. A
// TCP read may return a fragment of a frame or bytes from the TLS tunnel as well.
fn socks5_handshake(mut conn net.TcpConn, username string, password string, request []u8) ! {
	method := if username == '' { u8(0) } else { u8(2) }
	conn.write([u8(5), 1, method])!
	mut reply := []u8{len: 257}
	proxy_read_exact(conn, mut reply[..2])!
	if reply[0] != 5 || reply[1] != method {
		return error('SOCKS5 proxy rejected the authentication method.')
	}
	if method == 2 {
		mut auth := [u8(1), u8(username.len)]
		auth << username.bytes()
		auth << u8(password.len)
		auth << password.bytes()
		conn.write(auth)!
		proxy_read_exact(conn, mut reply[..2])!
		if reply[0] != 1 || reply[1] != 0 {
			return error('SOCKS5 authentication failed.')
		}
	}
	conn.write(request)!
	proxy_read_exact(conn, mut reply[..4])!
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return error('SOCKS5 proxy rejected the connection.')
	}
	address_len := match reply[3] {
		1 { 4 }
		4 { 16 }
		3 {
			proxy_read_exact(conn, mut reply[..1])!
			int(reply[0])
		}
		else { return error('Invalid SOCKS5 bound address type.') }
	}
	proxy_read_exact(conn, mut reply[..address_len + 2])!
}

fn proxy_read_exact(conn &net.TcpConn, mut buffer []u8) ! {
	mut offset := 0
	for offset < buffer.len {
		offset += conn.read(mut buffer[offset..])!
	}
}
