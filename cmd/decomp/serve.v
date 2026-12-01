module main

import ir
import json2
import os
import pipeline
import project

struct Request {
	jsonrpc   string
	id        json2.Any = json2.Null{}
	op        string
	function  string
	address   string
	name      string
	grep      string
	limit     int = 100
	cursor    int
	max_bytes int = 60000
	offset    int
	stage     string
	method    string
	params    McpParams
	record    json2.Any = json2.Null{}
	records   []json2.Any
	types     string
	dry_run   bool
	token     u64
}

struct McpParams {
	name             string
	arguments        ToolArgs
	protocol_version string @[json: 'protocolVersion']
}

struct ToolArgs {
	function string
	address  string
	name     string
	grep     string
}

struct ServerState {
mut:
	session  pipeline.Session
	prepared pipeline.Prepared
	texts    map[u64]ResidentText
	token    u64
}

struct InputLine {
	text     string
	eof      bool
	too_long bool
}

// fread(size=large_buffer) waits for a full buffer on pipes. The line reader
// below stops at newline, bounds memory, and drains an oversized request.
fn request_line(input &os.File) !InputLine {
	mut buffer := []u8{len: 4096}
	mut line := []u8{cap: 4096}
	mut too_long := false
	for {
		count := input.read_bytes_with_newline(mut buffer)!
		if count == 0 {
			eof := line.len == 0 && !too_long
			return InputLine{ text: line.bytestr(), eof: eof, too_long: too_long }
		}
		if !too_long {
			if line.len + count > 16 * 1024 * 1024 {
				too_long = true
			} else {
				line << buffer[..count]
			}
		}
		if buffer[count - 1] == `\n` { break }
	}
	return InputLine{ text: line.bytestr(), too_long: too_long }
}

struct ResidentText {
	hash    u64
	failed  bool
	changed u64
}

// fd-pipeline/resident.rs: retain whole-program facts and only text hashes. Every
// update confirms all texts, a conservative fallback to dependency invalidation;
// reads never rerun whole-program preparation and byte-identical edits disappear.
fn resident_text_hash(text &string) u64 {
	mut hash := u64(0xcbf29ce484222325)
	for byte in text.bytes() { hash = (hash ^ u64(byte)) * u64(0x100000001b3) }
	return hash
}

fn resident_hash(s &pipeline.Session, prepared &pipeline.Prepared, index int) ResidentText {
	result := s.decompile_using(index, prepared) or {
		message := err.msg()
		return ResidentText{ hash: resident_text_hash(&message), failed: true }
	}
	return ResidentText{ hash: resident_text_hash(&result.text) }
}

fn (mut state ServerState) prepare() ! {
	all := []int{len: state.session.program.functions.len, init: index}
	state.prepared = state.session.prepare(&all)!
	for index in 0 .. state.session.program.functions.len {
		address := state.session.program.functions[index].address
		state.texts[address] = resident_hash(&state.session, &state.prepared, index)
	}
}

fn (mut state ServerState) refresh() ! {
	path := state.session.path.clone()
	options := state.session.options.clone()
	session := pipeline.open(&path, &options)!
	mut next := ServerState{ session: session, token: state.token + 1 }
	next.prepare()!
	for address, current in next.texts {
		mut changed := next.token
		if previous := state.texts[address] {
			if previous.hash == current.hash && previous.failed == current.failed {
				changed = previous.changed
			}
		}
		next.texts[address] = ResidentText{ ...current, changed: changed }
	}
	// Publish the fully prepared replacement only after every fallible open step.
	state.session = next.session
	state.prepared = next.prepared
	state.texts = next.texts
	state.token = next.token
}

fn serve(session pipeline.Session, mcp bool) ! {
	mut state := ServerState{ session: session }
	state.prepare()!
	input := os.stdin()
	for {
		os.flush()
		read := request_line(&input)!
		if read.eof { break }
		if read.too_long {
			if mcp {
				println('{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request exceeds 16 MiB"}}')
			} else {
				println('{"id":null,"ok":false,"error":{"code":"bad-request","message":"request exceeds 16 MiB"}}')
			}
			continue
		}
		line := read.text.clone()
		if line.trim_space().len == 0 { continue }
		project.validate_json_keys(&line) or {
			if mcp {
				println('{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":${json2.encode(err.msg())}}}')
			} else {
				println('{"id":null,"ok":false,"error":{"code":"bad-request","message":${json2.encode(err.msg())}}}')
			}
			continue
		}
		response_id := project.json_property(&line, 'id') or { 'null' }
		req := json2.decode[Request](line.clone()) or {
			if mcp {
				println('{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":${json2.encode(err.msg())}}}')
			} else {
				println('{"id":null,"ok":false,"error":{"code":"bad-request","message":${json2.encode(err.msg())}}}')
			}
			continue
		}
		if mcp {
			if req.jsonrpc != '2.0' {
				println('{"jsonrpc":"2.0","id":${response_id},"error":{"code":-32600,"message":"jsonrpc must be 2.0"}}')
				continue
			}
			if req.method.starts_with('notifications/') { continue }
			response := mcp_request(&state, &req) or {
				code := if req.method in ['initialize', 'ping', 'tools/list', 'tools/call'] {
					-32602
				} else {
					-32601
				}
				println('{"jsonrpc":"2.0","id":${response_id},"error":{"code":${code},"message":${json2.encode(err.msg())}}}')
				continue
			}
			println('{"jsonrpc":"2.0","id":${response_id},"result":${response}}')
		} else {
			response := dispatch_request(mut state, &req, &line) or {
				println('{"id":${response_id},"ok":false,"token":${state.token},"error":{"code":"bad-request","message":${json2.encode(err.msg())},"exit":2}}')
				continue
			}
			println('{"id":${response_id},"ok":true,"token":${state.token},"result":${response}}')
		}
	}
}

fn dispatch_request(mut state ServerState, req &Request, raw &string) !string {
	if req.op in ['annotate', 'project_init', 'reload'] {
		return mutate_request(mut state, req, raw)
	}
	if req.op == 'changes_since' { return changes_request(&state, req) }
	return session_request(&state.session, &state.prepared, req)
}

fn session_request(s &pipeline.Session, prepared &pipeline.Prepared, req &Request) !string {
	match req.op {
		'help' {
			return '{"operations":["info","functions","imports","decompile","disasm","ir","strings","globals","vcalls","xrefs","callers","callees","vtables","classes","class","annotate","project_init","project_check","project_status","reload","changes_since","help"]}'
		}
		'info' {
			return '{"file":${json2.encode(s.path)},"format":${json2.encode(s.img.format.str())},"architecture":${json2.encode(s.img.arch.str())},"functions":${s.program.functions.len},"text":${json2.encode(s.info())}}'
		}
		'functions' {
			rows := s.function_rows(&req.name)
			if req.cursor < 0 || req.cursor > rows.len || req.limit < 1 || req.limit > 5000 {
				return error('invalid cursor or limit (1..5000)')
			}
			end := if req.cursor + req.limit < rows.len { req.cursor + req.limit } else { rows.len }
			return '{"functions":${json2.encode(rows[req.cursor..end])},"total":${rows.len},"next":${if end < rows.len {
				end.str()
			} else {
				'null'
			}}}'
		}
		'decompile', 'disasm', 'ir' {
			if req.op == 'ir' && req.stage !in ['', 'lifted', 'opt'] {
				return error('supported IR stages: lifted, opt')
			}
			address := if req.address.len > 0 {
				project.parse_address(&req.address)!
			} else {
				u64(0)
			}
			index := s.select(&req.function, address, req.address.len > 0)!
			if req.op == 'decompile' {
				result := s.decompile_using(index, prepared)!
				return result.page_json(req.offset, req.max_bytes)
			}
			text := if req.op == 'disasm' {
				s.disassemble(index)!
			} else {
				f := s.lifted(index, req.stage != 'lifted')!
				ir.dump(&f)
			}
			if req.offset < 0 || req.offset > text.len || req.max_bytes < 1 || req.max_bytes > 2000000 {
				return error('invalid text offset or max_bytes')
			}
			if req.offset < text.len && text[req.offset] & 0xc0 == 0x80 {
				return error('offset splits a UTF-8 character')
			}
			mut end := if req.offset + req.max_bytes < text.len {
				req.offset + req.max_bytes
			} else {
				text.len
			}
			for end > req.offset && end < text.len && text[end] & 0xc0 == 0x80 { end-- }
			if end == req.offset && end < text.len {
				return error('max_bytes cannot fit the next UTF-8 character')
			}
			return '{"address":"0x${s.program.functions[index].address:x}","name":${json2.encode(s.program.functions[index].name)},"text":${json2.encode(text[req.offset..end])},"truncated":${end < text.len},"next_offset":${if end < text.len {
				end.str()
			} else {
				'null'
			}}}'
		}
		'strings' { return '{"strings":${json2.encode(s.string_rows(&prepared.data, &req.grep))}}' }
		'globals' { return '{"globals":${json2.encode(s.global_rows(&prepared.data, &req.name))}}' }
		'vcalls' { return '{"vcalls":${json2.encode(prepared.virtuals.sites)}}' }
		'imports' { return '{"imports":${json2.encode(s.imports(&req.name))}}' }
		'xrefs', 'callers', 'callees' {
			address := if req.address.len > 0 {
				project.parse_address(&req.address)!
			} else if req.function.len > 0 {
				index := s.select(&req.function, 0, false)!
				s.program.functions[index].address
			} else {
				u64(0)
			}
			if req.op != 'xrefs' && req.address.len == 0 && req.function.len == 0 {
				return error('${req.op} requires function or address')
			}
			rows := if req.op == 'xrefs' {
				s.data_xrefs(&prepared.data, address, req.address.len > 0 || req.function.len > 0)
			} else {
				s.call_refs(address, req.op == 'callers')
			}
			return '{"xrefs":${json2.encode(rows)}}'
		}
		'vtables' { return '{"vtables":${json2.encode(s.vtables())}}' }
		'classes', 'class' { return '{"classes":${json2.encode(s.classes(&req.name))}}' }
		'project_check', 'project_status' {
			if !s.has_project { return error('no project; project_init creates it') }
			s.project.validate_with_types(&s.types)!
			return '{"path":${json2.encode(s.project.path)},"verified":${s.project.verified},"records":${s.project.records.len},"diagnostics":${json2.encode(s.project.diagnostics)},"binding_diagnostics":${json2.encode(s.program.diagnostics)}}'
		}
		else { return error('unknown operation ${req.op}') }
	}
}

fn mutate_request(mut state ServerState, req &Request, raw &string) !string {
	if state.session.options.no_project {
		return error('project changes are disabled by --no-project')
	}
	if req.op == 'reload' {
		state.refresh()!
		return '{"reloaded":true}'
	}
	if req.op == 'project_init' {
		path := if state.session.options.project_dir.len > 0 {
			state.session.options.project_dir.clone()
		} else {
			'${state.session.path}.fdproj'
		}
		project.init(&state.session.path, &path, &state.session.img.data)!
		state.refresh()!
		return '{"created":${json2.encode(path)}}'
	}
	if !state.session.has_project { return error('no project; project_init creates it') }
	path := state.session.project.path.clone()
	target_abi := pipeline.image_project_abi(&state.session.img)
	has_record := req.record !is json2.Null
	count := int(has_record) + int(req.records.len > 0) + int(req.types.len > 0)
	if count != 1 { return error('give exactly one of record, records, or types') }
	if req.types.len > 0 {
		if req.types.len > 65536 { return error('declaration exceeds 64 KiB') }
		project.check_types_for_target(&path, &req.types, target_abi)!
		if !req.dry_run {
			project.append_types_for_target(&path, &req.types, target_abi)!
			state.refresh()!
		}
		return '{"dry_run":${req.dry_run},"written":${!req.dry_run}}'
	}
	mut parsed_records := []project.Annotation{}
	if has_record {
		line := project.json_property(raw, 'record')!
		parsed_records << project.parse_record(&line)!
	} else {
		batch := project.json_property(raw, 'records')!
		parsed_records = project.parse_records(&batch)!
	}
	mut pending := project.load(&path, &state.session.img.data, state.session.options.force)!
	mut records := []project.Annotation{}
	for record in parsed_records {
		bound := state.session.bind_annotation(&record)!
		pending.apply(bound.clone())
		records << bound
	}

	pending.validate_for_target(target_abi)!
	if !req.dry_run {
		// The complete batch is validated before any record is appended.
		project.append_records(&path, &records)!
		state.refresh()!
	}
	return '{"dry_run":${req.dry_run},"records":${records.len},"written":${if req.dry_run {
		0
	} else {
		records.len
	}}}'
}

fn changes_request(state &ServerState, req &Request) !string {
	if req.token > state.token { return error('token is later than this session') }
	if req.token == state.token { return '{"functions":[],"since":${req.token},"next":null}' }
	empty := ''
	mut rows := []pipeline.FunctionRow{}
	for row in state.session.function_rows(&empty) {
		address := project.parse_address(&row.address)!
		if current := state.texts[address] {
			if current.changed > req.token { rows << row }
		}
	}
	if req.cursor < 0 || req.cursor > rows.len || req.limit < 1 || req.limit > 5000 {
		return error('invalid cursor or limit')
	}
	end := if req.cursor + req.limit < rows.len { req.cursor + req.limit } else { rows.len }
	return '{"functions":${json2.encode(rows[req.cursor..end])},"since":${req.token},"confirmed":true,"next":${if end < rows.len {
		end.str()
	} else {
		'null'
	}}}'
}

fn mcp_request(state &ServerState, req &Request) !string {
	match req.method {
		'initialize' {
			return '{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"decomp","version":"0.1.0"}}'
		}
		'ping' { return '{}' }
		'tools/list' {
			return '{"tools":[{"name":"info","description":"Describe the loaded binary","inputSchema":{"type":"object","properties":{}}},{"name":"functions","description":"List functions by name","inputSchema":{"type":"object","properties":{"name":{"type":"string"}}}},{"name":"decompile","description":"Read C-like pseudocode","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"disasm","description":"Read disassembly","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"strings","description":"Search static strings","inputSchema":{"type":"object","properties":{"grep":{"type":"string"}}}},{"name":"xrefs","description":"List references","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"globals","description":"Inspect referenced global objects","inputSchema":{"type":"object","properties":{"name":{"type":"string"}}}},{"name":"vcalls","description":"Inspect virtual call sites","inputSchema":{"type":"object","properties":{}}},{"name":"vtables","description":"Inspect possible virtual method tables","inputSchema":{"type":"object","properties":{}}}]}'
		}
		'tools/call' {
			args := &req.params.arguments
			operation := Request{ op: req.params.name.clone(), function: args.function.clone(), address: args.address.clone(), name: args.name.clone(), grep: args.grep.clone() }
			result := session_request(&state.session, &state.prepared, &operation) or { return '{"content":[{"type":"text","text":${json2.encode(err.msg())}}],"isError":true}' }
			return '{"content":[{"type":"text","text":${json2.encode(result)}}],"isError":false}'
		}
		else { return error('unknown MCP method ${req.method}') }
	}
}
