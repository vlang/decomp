module main

import ir
import json2
import os
import pipeline
import project

struct Request {
	jsonrpc          string
	id               json2.Any = json2.Null{}
	op               string
	function         string
	function_address string
	address          string
	name             string
	grep             string
	encoding         string
	pattern          string
	end              string
	resume           string
	origin           string
	referenced_only  bool
	match_case       bool
	ignore_case      bool
	escape_sequences bool
	code_types       []string
	selection_ranges []pipeline.MemorySearchRange
	regions          []string
	refresh_matches  []pipeline.MemoryRefreshMatch
	refresh_target   string
	include_context  bool
	dynamic_labels   bool
	minimum          string
	maximum          string
	signed           bool
	width            int
	unsigned         bool
	byte_order       string
	alignment        int = 1
	limit            int = 100
	stop_at_limit    bool
	length           int
	cursor           int
	index            int = -1
	max_bytes        int = 60000
	offset           int
	stage            string
	scope            string
	complement       string
	category         string
	calls            bool
	method           string
	params           McpParams
	record           json2.Any = json2.Null{}
	records          []json2.Any
	types            string
	dry_run          bool
	expect_analysis  string
	expect_project   string
	token            u64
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
	length   int
}

struct ServerState {
	read_only bool
mut:
	session              pipeline.Session
	prepared             pipeline.Prepared
	prepared_ready       bool
	texts                map[u64]ResidentText
	removed              map[u64]u64
	token                u64
	memory_refresh       pipeline.MemoryRefreshState
	emulator             ir.Emulator
	emulation_ready      bool
	last_refresh         string = 'full'
	recomputed_functions int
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

// Retain prepared whole-program facts and text hashes. Metadata edits use an
// explicit function dependency set; all semantic edits keep the full fallback.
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

fn (mut state ServerState) prepare_facts() ! {
	all := []int{len: state.session.program.functions.len, init: index}
	state.prepared = state.session.prepare(&all)!
	state.prepared_ready = true
}

fn (mut state ServerState) prepare() ! {
	state.prepare_facts()!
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
	state.publish(mut next)
}

fn (mut state ServerState) publish(mut next ServerState) {
	next.removed = state.removed.clone()
	for address, _ in state.texts {
		if address !in next.texts { next.removed[address] = next.token }
	}
	for address, current in next.texts {
		next.removed.delete(address)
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
	state.removed = next.removed
	state.prepared_ready = next.prepared_ready
	state.token = next.token
	state.memory_refresh = pipeline.MemoryRefreshState{}
	state.emulation_ready = false
	state.last_refresh = 'full'
	state.recomputed_functions = state.session.program.functions.len
}

fn serve(session pipeline.Session, mcp bool, read_only bool) ! {
	mut state := ServerState{ session: session, read_only: read_only }
	if !read_only { state.prepare()! }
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
	// Reopen under the same edit lock used by workspace snapshots and annotation writers.
	// The revision must describe the exact project from which the analyzer reads.
	if req.op == 'project_revision' {
		if state.read_only { return error('project_revision requires a writable resident session') }
		if !state.session.has_project { return error('no project; project_init creates it') }
		path := state.session.project.path.clone()
		mut guard := project.lock_edits(&path, false)!
		defer { guard.release() }
		state.refresh()!
		if !state.session.has_project { return error('project disappeared; reload before editing') }
		current_bytes := os.read_bytes(state.session.path)!
		source_bytes := state.session.img.source_bytes()
		if current_bytes != source_bytes { return error('binary changed on disk; reload before editing') }
		abi := pipeline.image_project_abi(&state.session.img)
		snapshot := state.session.project.snapshot(abi, '', '')!
		return '{"revision":${json2.encode(snapshot.revision)},"binary_sha256":${json2.encode(snapshot.binary_sha256)}}'
	}
	if req.expect_project != '' && req.op != 'annotate' {
		return error('expect_project is only supported by annotate')
	}
	if req.op.starts_with('emulation_') { return emulation_dispatch(mut state, req, raw) }
	if req.op == 'resident_stats' {
		return '{"refresh":${json2.encode(state.last_refresh)},"recomputed_functions":${state.recomputed_functions},"functions":${state.session.program.functions.len}}'
	}
	if state.read_only {
		match req.op {
			'annotate', 'analysis_override', 'project_init', 'reload', 'changes_since' {
				return error('${req.op} requires a writable resident session')
			}
			'help' {
				return '{"operations":["info","memory_map","sections_page","section_details","bytes","checksums","search_memory","find_memory","refresh_memory","preview_memory_pattern","search_text","search_scalars","comments_page","functions","function_annotations","line_annotations","global_annotations","go_to","navigate_unit","imports","symbols_page","data_page","data_details","relocations_page","decompile","disasm","instruction_info","cfg","ir","strings","strings_page","string_details","globals","vcalls","xrefs","references","call_tree","callers","callees","vtables","classes","class","analysis_overrides","project_check","project_status","resident_stats","emulation_start","emulation_status","emulation_step","emulation_run","emulation_rewind","emulation_register","emulation_memory","emulation_write","emulation_initialize","emulation_model","emulation_breakpoint","help"]}'
			}
			'decompile', 'strings', 'strings_page', 'string_details', 'globals', 'vcalls', 'xrefs' {
				if !state.prepared_ready { state.prepare_facts()! }
			}
			else {}
		}
	}
	if req.op in ['annotate', 'project_init', 'reload'] {
		return mutate_request(mut state, req, raw)
	}
	if req.op == 'analysis_override' { return mutate_analysis_request(mut state, req, raw) }
	if req.op == 'changes_since' { return changes_request(&state, req) }
	if req.op == 'refresh_memory' {
		match req.stage {
			'begin' { state.memory_refresh.begin(&state.session, &req.refresh_target)! }
			'read' {
				return json2.encode(state.memory_refresh.read(&state.session, &req.refresh_matches)!)
			}
			'finish' { state.memory_refresh.finish()! }
			else { return error('Memory refresh stage must be begin, read, or finish.') }
		}
		return '[]'
	}
	return session_request(&state.session, &state.prepared, req)
}

fn session_request(s &pipeline.Session, prepared &pipeline.Prepared, req &Request) !string {
	match req.op {
		'analysis_overrides' { return s.analysis_json(false, 0) }
		'help' {
			return '{"operations":["info","memory_map","sections_page","section_details","bytes","checksums","search_memory","find_memory","refresh_memory","preview_memory_pattern","search_text","search_scalars","comments_page","functions","function_annotations","line_annotations","global_annotations","go_to","navigate_unit","imports","symbols_page","data_page","data_details","relocations_page","decompile","disasm","instruction_info","cfg","ir","strings","strings_page","string_details","globals","vcalls","xrefs","references","call_tree","callers","callees","vtables","classes","class","analysis_overrides","analysis_override","annotate","project_revision","project_init","project_check","project_status","reload","changes_since","resident_stats","emulation_start","emulation_status","emulation_step","emulation_run","emulation_rewind","emulation_register","emulation_memory","emulation_write","emulation_initialize","emulation_model","emulation_breakpoint","help"]}'
		}
		'function_annotations' {
			address := project.parse_address(&req.address)!
			return json2.encode(s.function_annotations(address)!)
		}
		'line_annotations' {
			address := project.parse_address(&req.address)!
			return json2.encode(s.line_annotations(address)!)
		}
		'global_annotations' {
			address := project.parse_address(&req.address)!
			return json2.encode(s.global_annotations(address)!)
		}
		'go_to' {
			origin := if req.address == '' {
				?u64(none)
			} else {
				?u64(project.parse_address(&req.address)!)
			}
			return json2.encode(s.resolve_location_with_options(&req.name, origin, pipeline.LocationQueryOptions{
				ignore_case:    req.ignore_case
				dynamic_labels: req.dynamic_labels
			})!)
		}
		'navigate_unit' {
			return json2.encode(s.navigate_unit(&req.address, &req.category, &req.scope)!)
		}
		'instruction_info' {
			address := project.parse_address(&req.address)!
			entry := if req.function_address == '' {
				?u64(none)
			} else {
				project.parse_address(&req.function_address)!
			}
			return json2.encode(s.instruction_info(address, entry)!)
		}
		'relocations_page' {
			return json2.encode(s.relocations_page(&pipeline.RelocationQuery{
				query:    req.grep.clone()
				category: req.category.clone()
				cursor:   req.cursor
				limit:    req.limit
			})!)
		}
		'data_page' {
			return json2.encode(s.defined_data_page(&pipeline.DefinedDataQuery{
				query:    req.grep.clone()
				category: req.category.clone()
				cursor:   req.cursor
				limit:    req.limit
			})!)
		}
		'data_details' {
			address := project.parse_address(&req.address)!
			return json2.encode(s.defined_data_details(address)!)
		}
		'comments_page' {
			return json2.encode(s.comments_page(&pipeline.CommentQuery{
				query:    req.grep.clone()
				category: req.category.clone()
				cursor:   req.cursor
				limit:    req.limit
			})!)
		}
		'search_text' {
			entry := if req.address == '' {
				?u64(none)
			} else {
				project.parse_address(&req.address)!
			}
			return json2.encode(s.search_program_text(&pipeline.ProgramTextSearch{
				query:            req.grep.clone()
				category:         req.category.clone()
				function_address: entry
				match_case:       req.match_case
				cursor:           req.cursor
				limit:            req.limit
			})!)
		}
		'search_scalars' {
			entry := if req.function_address == '' {
				?u64(none)
			} else {
				project.parse_address(&req.function_address)!
			}
			return json2.encode(s.search_scalars(&pipeline.ScalarSearch{
				minimum:          req.minimum.clone()
				maximum:          req.maximum.clone()
				signed:           req.signed
				width:            req.width
				category:         req.category.clone()
				function_address: entry
				cursor:           req.cursor
				limit:            req.limit
			})!)
		}
		'info' {
			return '{"file":${json2.encode(s.path)},"format":${json2.encode(s.img.format.str())},"architecture":${json2.encode(s.img.arch.str())},"functions":${s.program.functions.len},"text":${json2.encode(s.info())}}'
		}
		'sections_page' {
			return json2.encode(s.sections_page(&pipeline.SectionQuery{
				query:    req.grep.clone()
				category: req.category.clone()
				cursor:   req.cursor
				limit:    req.limit
			})!)
		}
		'section_details' { return json2.encode(s.section_details(req.index)!) }
		'memory_map' {
			return '{"mappings":${json2.encode(s.memory_map())},"file_ranges":${json2.encode(s.unmapped_file_ranges())}}'
		}
		'bytes' {
			if req.address.len == 0 { return error('bytes requires an image address') }
			if req.address.starts_with('file:') {
				return json2.encode(s.unmapped_file_bytes_at(&req.address, req.length)!)
			}
			address := project.parse_address(&req.address)!
			return json2.encode(s.memory_bytes(address, req.length)!)
		}
		'checksums' {
			return json2.encode(s.memory_checksums(&pipeline.MemoryChecksumQuery{
				start:      req.address.clone()
				end:        req.end.clone()
				mode:       req.scope.clone()
				complement: req.complement.clone()
			})!)
		}
		'search_memory', 'preview_memory_pattern', 'find_memory' {
			query := pipeline.MemorySearch{
				pattern:          req.pattern.clone()
				encoding:         req.encoding.clone()
				start:            req.address.clone()
				end:              req.end.clone()
				resume:           req.resume.clone()
				limit:            req.limit
				stop_at_limit:    req.op == 'search_memory' && req.stop_at_limit
				alignment:        req.alignment
				width:            req.width
				unsigned:         req.unsigned
				byte_order:       req.byte_order.clone()
				ignore_case:      req.ignore_case
				escape_sequences: req.escape_sequences
				code_types:       req.code_types.clone()
				selection_ranges: req.selection_ranges.clone()
				regions:          req.regions.clone()
				include_context:  req.include_context
			}
			if req.op == 'preview_memory_pattern' {
				return json2.encode(pipeline.preview_memory_pattern(&query)!)
			}
			if req.op == 'find_memory' {
				if req.scope !in ['forward', 'backward'] {
					return error('Memory find scope must be forward or backward.')
				}
				return json2.encode(s.find_memory_at(&query, req.origin.clone(), req.scope == 'backward')!)
			}
			return json2.encode(s.search_memory(&query)!)
		}
		'cfg' {
			if req.address.len > 0 && req.function.len > 0 {
				return error('select either function or address')
			}
			address := if req.address.len > 0 {
				project.parse_address(&req.address)!
			} else {
				u64(0)
			}
			index := s.select(&req.function, address, req.address.len > 0)!
			return json2.encode(s.control_flow_with_calls(index, req.calls)!)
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
		'strings_page' {
			search := pipeline.StringSearch{
				query:           req.grep.clone()
				encoding:        req.encoding.clone()
				referenced_only: req.referenced_only
				cursor:          req.cursor
				limit:           req.limit
			}
			return json2.encode(s.string_page(&prepared.data, &search)!)
		}
		'string_details' {
			address := project.parse_address(&req.address)!
			return json2.encode(s.string_details(&prepared.data, address, &req.encoding)!)
		}
		'globals' { return '{"globals":${json2.encode(s.global_rows(&prepared.data, &req.name))}}' }
		'vcalls' { return '{"vcalls":${json2.encode(prepared.virtuals.sites)}}' }
		'imports' { return '{"imports":${json2.encode(s.imports(&req.name))}}' }
		'symbols_page' {
			search := pipeline.SymbolSearch{ query: req.name.clone(), category: req.category.clone(), cursor: req.cursor, limit: req.limit }
			return json2.encode(s.symbol_page(&search)!)
		}
		'references' {
			if req.address.len == 0 { return error('references requires an image address') }
			address := project.parse_address(&req.address)!
			scope := match req.scope {
				'to' { pipeline.ReferenceScope.to }
				'from' { pipeline.ReferenceScope.from }
				'function' { pipeline.ReferenceScope.function }
				else { return error('references requires scope to, from, or function') }
			}
			return json2.encode(s.site_references(scope, address, req.cursor, req.limit)!)
		}
		'call_tree' {
			address := project.parse_address(&req.address)!
			incoming := match req.scope {
				'incoming' { true }
				'outgoing' { false }
				else { return error('call_tree requires scope incoming or outgoing') }
			}
			return json2.encode(s.call_tree_page(address, incoming, req.cursor, req.limit)!)
		}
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
		source_bytes := state.session.img.source_bytes()
		identity := state.session.img.input_identity()
		project.init_with_input_identity(&state.session.path, &path, &source_bytes, &identity)!
		state.refresh()!
		return '{"created":${json2.encode(path)}}'
	}
	if !state.session.has_project { return error('no project; project_init creates it') }
	path := state.session.project.path.clone()
	target_abi := pipeline.image_project_abi(&state.session.img)
	has_record := req.record !is json2.Null
	count := int(has_record) + int(req.records.len > 0) + int(req.types.len > 0)
	if count != 1 { return error('give exactly one of record, records, or types') }
	// Guarded previews also need a consistent snapshot, not an unlocked read.
	mut guard := project.lock_edits(&path, req.dry_run && req.expect_project == '')!
	defer { guard.release() }
	source_bytes := state.session.img.source_bytes()
	mut pending := project.load(&path, &source_bytes, state.session.options.force)!
	identity := state.session.img.input_identity()
	pending.validate_input_identity(&identity, state.session.img.requires_input_identity())!
	if req.expect_project != '' {
		current_bytes := os.read_bytes(state.session.path)!
		if current_bytes != source_bytes { return error('binary changed on disk; reload before editing') }
		snapshot := pending.snapshot(target_abi, '', '')!
		if snapshot.revision != req.expect_project {
			return error('project changed since the preview; reload before applying')
		}
	}
	if req.types.len > 0 {
		if req.types.len > 65536 { return error('declaration exceeds 64 KiB') }
		project.check_types_for_target(&path, &req.types, target_abi)!
		if !req.dry_run {
			if req.expect_project != '' {
				current_bytes := os.read_bytes(state.session.path)!
				if current_bytes != source_bytes { return error('binary changed on disk; reload before editing') }
			}
			project.append_types_for_target(&path, &req.types, target_abi)!
			guard.release()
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
	mut records := []project.Annotation{}
	for record in parsed_records {
		bound := state.session.bind_annotation(&record)!
		pending.apply(bound.clone())
		records << bound
	}

	pending.validate_for_target(target_abi)!
	plan := state.session.metadata_edit_plan(&pending)
	if !req.dry_run {
		if plan.safe || req.expect_project != '' {
			current_bytes := os.read_bytes(state.session.path)!
			if current_bytes != source_bytes {
				return error('binary changed on disk; reload before editing')
			}
		}
		// The complete batch is validated before any record is appended.
		project.append_records(&path, &records)!
		guard.release()
		if plan.safe {
			state.session.publish_metadata(pending, &plan)!
			state.token++
			state.last_refresh = 'metadata'
			state.recomputed_functions = plan.indices.len
			for index in plan.indices {
				address := state.session.program.functions[index].address
				current := resident_hash(&state.session, &state.prepared, index)
				previous := state.texts[address]
				state.texts[address] = ResidentText{
					...current
					changed: if current.hash == previous.hash && current.failed == previous.failed {
						previous.changed
					} else {
						state.token
					}
				}
			}
		} else {
			state.refresh()!
		}
	}
	return '{"dry_run":${req.dry_run},"records":${records.len},"written":${if req.dry_run {
		0
	} else {
		records.len
	}}}'
}

fn mutate_analysis_request(mut state ServerState, req &Request, raw &string) !string {
	has_record := project.json_property(raw, 'record') or { '' }
	has_records := project.json_property(raw, 'records') or { '' }
	if (has_record.len > 0) == (has_records.len > 0) {
		return error('give exactly one of record or records')
	}
	if req.types.len > 0 { return error('analysis_override does not accept types') }
	text := if has_record.len > 0 { has_record.clone() } else { has_records.clone() }
	records := project.parse_analysis_records(&text)!
	mut change := state.session.change_analysis(&records, &req.expect_analysis, req.dry_run)!
	response := change.session.analysis_json(req.dry_run, if req.dry_run { 0 } else { records.len })
	if !req.dry_run {
		mut next := ServerState{ session: change.session, prepared: change.prepared, prepared_ready: true, token: state.token + 1 }
		for index, function in next.session.program.functions {
			next.texts[function.address] = resident_hash(&next.session, &next.prepared, index)
		}
		state.publish(mut next)
	}
	return response
}

fn changes_request(state &ServerState, req &Request) !string {
	if req.token > state.token { return error('token is later than this session') }
	if req.token == state.token {
		return '{"functions":[],"removed":[],"since":${req.token},"next":null}'
	}
	mut removed := []string{}
	mut removed_addresses := state.removed.keys()
	removed_addresses.sort()
	for address in removed_addresses {
		if state.removed[address] > req.token { removed << '0x${address:x}' }
	}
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
	return '{"functions":${json2.encode(rows[req.cursor..end])},"removed":${json2.encode(removed)},"since":${req.token},"confirmed":true,"next":${if end < rows.len {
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
			return '{"tools":[{"name":"info","description":"Describe the loaded binary","inputSchema":{"type":"object","properties":{}}},{"name":"memory_map","description":"List mapped image addresses and permissions","inputSchema":{"type":"object","properties":{}}},{"name":"bytes","description":"Read bytes at an image virtual address","inputSchema":{"type":"object","required":["address","length"],"properties":{"address":{"type":"string"},"length":{"type":"integer","minimum":1,"maximum":${pipeline.memory_read_limit}}}}},{"name":"analysis_overrides","description":"Read explicit analyst assumptions and provenance","inputSchema":{"type":"object","properties":{}}},{"name":"functions","description":"List functions by name","inputSchema":{"type":"object","properties":{"name":{"type":"string"}}}},{"name":"decompile","description":"Read C-like pseudocode","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"disasm","description":"Read disassembly","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"cfg","description":"Inspect a function control-flow graph","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}},"oneOf":[{"required":["function"]},{"required":["address"]}]}},{"name":"strings","description":"Search static strings","inputSchema":{"type":"object","properties":{"grep":{"type":"string"}}}},{"name":"xrefs","description":"List references","inputSchema":{"type":"object","properties":{"function":{"type":"string"},"address":{"type":"string"}}}},{"name":"globals","description":"Inspect referenced global objects","inputSchema":{"type":"object","properties":{"name":{"type":"string"}}}},{"name":"vcalls","description":"Inspect virtual call sites","inputSchema":{"type":"object","properties":{}}},{"name":"vtables","description":"Inspect possible virtual method tables","inputSchema":{"type":"object","properties":{}}}]}'
		}
		'tools/call' {
			args := &req.params.arguments
			operation := Request{ op: req.params.name.clone(), function: args.function.clone(), address: args.address.clone(), name: args.name.clone(), grep: args.grep.clone(), length: args.length }
			result := session_request(&state.session, &state.prepared, &operation) or { return '{"content":[{"type":"text","text":${json2.encode(err.msg())}}],"isError":true}' }
			return '{"content":[{"type":"text","text":${json2.encode(result)}}],"isError":false}'
		}
		else { return error('unknown MCP method ${req.method}') }
	}
}
