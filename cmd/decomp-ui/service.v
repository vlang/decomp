module main

import json2
import os
import strings
import time
import ui2

struct ServiceRequest {
mut:
	id               int
	op               string
	address          string
	function_address string @[omitempty]
	scope            string
	complement       string   @[omitempty]
	calls            bool     @[omitempty]
	length           int      @[omitempty]
	grep             string   @[omitempty]
	name             string   @[omitempty]
	category         string   @[omitempty]
	encoding         string   @[omitempty]
	pattern          string   @[omitempty]
	end              string   @[omitempty]
	resume           string   @[omitempty]
	origin           string   @[omitempty]
	find_in_listing  bool     @[skip]
	seed_pattern     bool     @[skip]
	max_matches      int      @[skip]
	stop_at_limit    bool     @[omitempty]
	referenced_only  bool     @[omitempty]
	match_case       bool     @[omitempty]
	ignore_case      bool     @[omitempty]
	escape_sequences bool     @[omitempty]
	code_types       []string @[omitempty]
	include_context  bool     @[omitempty]
	dynamic_labels   bool     @[omitempty]
	minimum          string   @[omitempty]
	maximum          string   @[omitempty]
	signed           bool     @[omitempty]
	width            int      @[omitempty]
	unsigned         bool     @[omitempty]
	byte_order       string   @[omitempty]
	alignment        int      @[omitempty]
	cursor           int
	index            int
	limit            int = 5000
	offset           int
	max_bytes        int = 512 * 1024

	selection_ranges []MemorySelection    @[omitempty]
	regions          []string             @[omitempty]
	stage            string               @[omitempty]
	refresh_matches  []MemoryRefreshMatch @[omitempty]
	refresh_target   string               @[omitempty]
	refresh_rows     []ServiceMemoryBytes @[skip]
	scan_mode        MemoryScanMode       @[skip]
}

struct ServiceReply[T] {
	id     int
	ok     bool
	result T
	err    ServiceError @[json: 'error']
}

struct ServiceError {
	message string
}

struct ServiceInfo {
	format       string
	architecture string
}

struct ServiceFunctions {
	functions []Function
	total     int
}

struct ServiceText {
	address     string
	text        string
	signature   ServiceSignature
	frame_slots []ServiceFrameSlot
	truncated   bool
}

struct ServiceSignature {
	text   string
	params []ServiceParameter
}

struct ServiceParameter {
	position      int
	name          string
	location      string
	status        string
	typ           string @[json: 'type']
	name_override string
	type_override string
}

struct Function {
	address   string
	name      string
	c_name    string
	demangled string
}

struct Service {
	cancel chan bool
mut:
	process &os.Process
	id      int
	stderr  string
}

fn (mut service Service) call[T](request ServiceRequest) !T {
	if !service.process.is_alive() {
		return error(service.exit_message())
	}
	service.id++
	service.process.stdin_write(json2.encode(ServiceRequest{
		...request
		id: service.id
	}) + '\n')
	mut line := strings.new_builder(4096)
	for !cancelled(service.cancel) {
		service.read_stderr()
		chunk := service.process.stdout_read()
		if chunk.len > 0 {
			line.write_string(chunk)
			// The client sends one request at a time, so there is one reply line.
			if chunk.ends_with('\n') {
				reply := json2.decode[ServiceReply[T]](line.str()) or {
					return error('Invalid decomp reply for ${request.op}')
				}
				if reply.id != service.id {
					return error('Unexpected reply from decomp')
				}
				if !reply.ok {
					return error(reply.err.message)
				}
				return reply.result
			}
		} else {
			if !service.process.is_alive() {
				return error(service.exit_message())
			}
			time.sleep(10 * time.millisecond)
		}
	}
	return error('Analysis cancelled')
}

fn (mut service Service) read_stderr() {
	chunk := service.process.stderr_read()
	if service.stderr.len < 4096 {
		service.stderr += chunk
	}
}

fn (mut service Service) exit_message() string {
	service.read_stderr()
	if service.stderr.len > 0 {
		return service.stderr.trim_space()
	}
	return 'decomp exited (status ${service.process.code})'
}

fn (mut service Service) functions() ![]Function {
	mut all := []Function{}
	for {
		page := service.call[ServiceFunctions](ServiceRequest{ op: 'functions', cursor: all.len })!
		all << page.functions
		if all.len >= page.total {
			return all
		}
		if page.functions.len == 0 {
			return error('decomp returned an incomplete function list')
		}
	}
	return all
}

fn (mut service Service) function_text(op string, address string) !ServiceText {
	mut out := strings.new_builder(4096)
	for {
		page := service.call[ServiceText](ServiceRequest{ op: op, address: address, offset: out.len })!
		out.write_string(page.text)
		if page.address != address {
			return error('Requested function at ${address}, but decomp returned ${page.address}.')
		}
		if !page.truncated {
			return ServiceText{ address: address, text: out.str(), signature: page.signature, frame_slots: page.frame_slots }
		}
		if page.text.len == 0 {
			return error('decomp returned an incomplete ${op} result')
		}
	}
}

enum UpdateKind {
	opened
	open_failed
	disassembly
	pseudocode
	reference_sites
	control_flow
	instruction_info
	defined_data
	data_details
	relocations_page
	call_tree
	memory_map
	sections_page
	section_details
	memory_bytes
	memory_seed_bytes
	checksums
	memory_search
	memory_refresh
	memory_pattern
	program_text
	scalar_search
	comments_page
	comment_details
	strings_page
	string_details
	symbols_page
	annotations
	go_to
}

struct Update {
	kind              UpdateKind
	format            string
	architecture      string
	functions         []Function
	address           string
	document          CodeDocument
	signature         string
	parameters        []ServiceParameter
	frame_slots       []ServiceFrameSlot
	references        ServiceReferences
	flow              ControlFlowGraph
	instruction_info  InstructionDetails
	defined_data      DefinedDataPage
	data_details      DefinedDataDetails
	relocations       RelocationPage
	call_tree         ServiceCallTreePage
	memory_map        ServiceMemoryMap
	sections          SectionPage
	section_details   SectionDetails
	memory_bytes      ServiceMemoryBytes
	checksums         ChecksumReport
	memory_search     ServiceMemorySearch
	memory_comparison MemoryComparisonView
	memory_pattern    ServiceMemoryPattern
	program_text      ServiceProgramText
	scalars           ServiceScalars
	string_results    ServiceStrings
	string_row        RecoveredString
	symbol_results    ServiceSymbols
	annotations       ServiceAnnotationFields
	annotation_target AnnotationTarget
	jump_results      JumpResults
	query             string
	scope             string
	cursor            int
	err               string
}

fn cancelled(cancel chan bool) bool {
	mut unused := false
	return cancel.try_pop(mut unused) == .closed
}

fn publish(cancel chan bool, updates chan Update, update Update) {
	if !cancelled(cancel) {
		updates <- update
		ui2.request_refresh()
	}
}

fn (mut service Service) view(op string, kind UpdateKind, address string) Update {
	result := service.function_text(op, address) or {
		return Update{ kind: kind, address: address, err: err.msg() }
	}
	return Update{ kind: kind, address: address, document: highlight_code(result.text, kind), signature: result.signature.text, parameters: result.signature.params, frame_slots: result.frame_slots }
}

fn open_read_only_service(cli string, path string, options []string, cancel chan bool) Service {
	mut process := os.new_process(cli)
	mut args := ['serve', path, '--read-only']
	args << options
	process.set_args(args)
	process.set_redirect_stdio()
	process.create_no_window = true
	process.run()
	return Service{ process: process, cancel: cancel }
}

fn (mut service Service) close() {
	if service.process.is_alive() { service.process.signal_kill() }
	service.process.wait()
	service.process.close()
}

fn analyze_file(cli string, path string, requests chan ServiceRequest, updates chan Update, cancel chan bool) {
	mut service := open_read_only_service(cli, path, [], cancel)
	defer { service.close() }
	info := service.call[ServiceInfo](ServiceRequest{ op: 'info' }) or {
		publish(cancel, updates, Update{ kind: .open_failed, err: err.msg() })
		return
	}
	functions := service.functions() or {
		publish(cancel, updates, Update{ kind: .open_failed, err: err.msg() })
		return
	}
	publish(cancel, updates, Update{
		kind:         .opened
		format:       info.format
		architecture: info.architecture
		functions:    functions
	})
	for !cancelled(cancel) {
		request := <-requests or { break }
		if request.op in ['go_to', 'navigate_unit'] {
			query := if request.op == 'navigate_unit' { request.address } else { request.name }
			update := Update{ kind: .go_to, query: query }
			result := service.call[JumpResults](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, jump_results: result })
			continue
		}
		if request.op == 'relocations_page' {
			update := Update{ kind: .relocations_page, cursor: request.cursor }
			result := service.call[RelocationPage](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, relocations: result })
			continue
		}
		if request.op == 'data_page' {
			update := Update{ kind: .defined_data, cursor: request.cursor }
			result := service.call[DefinedDataPage](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, defined_data: result })
			continue
		}
		if request.op == 'data_details' {
			update := Update{ kind: .data_details, address: request.address }
			details := service.call[DefinedDataDetails](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, data_details: details })
			continue
		}
		if request.op == 'instruction_info' {
			update := Update{ kind: .instruction_info, address: request.address, scope: request.function_address }
			details := service.call[InstructionDetails](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, instruction_info: details })
			continue
		}
		if request.op in ['function_annotations', 'line_annotations', 'global_annotations'] {
			target := AnnotationTarget{ address: request.address, instruction: request.op == 'line_annotations', data: request.op == 'global_annotations' }
			kind := if request.scope == 'comments' {
				UpdateKind.comment_details
			} else {
				.annotations
			}
			update := Update{ kind: kind, annotation_target: target }
			annotations := service.call[ServiceAnnotationFields](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, annotations: annotations })
			continue
		}
		if request.op == 'symbols_page' {
			result := service.call[ServiceSymbols](request) or {
				publish(cancel, updates, Update{ kind: .symbols_page, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .symbols_page, symbol_results: result, cursor: request.cursor })
			continue
		}
		if request.op == 'strings_page' {
			result := service.call[ServiceStrings](request) or {
				publish(cancel, updates, Update{ kind: .strings_page, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .strings_page, string_results: result, cursor: request.cursor })
			continue
		}
		if request.op == 'string_details' {
			result := service.call[RecoveredString](request) or {
				publish(cancel, updates, Update{ kind: .string_details, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .string_details, string_row: result })
			continue
		}
		if request.op == 'sections_page' {
			update := Update{ kind: .sections_page, cursor: request.cursor }
			result := service.call[SectionPage](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, sections: result })
			continue
		}
		if request.op == 'section_details' {
			update := Update{ kind: .section_details, cursor: request.index }
			result := service.call[SectionDetails](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, section_details: result })
			continue
		}
		if request.op == 'memory_map' {
			result := service.call[ServiceMemoryMap](request) or {
				publish(cancel, updates, Update{ kind: .memory_map, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .memory_map, memory_map: result })
			continue
		}
		if request.op == 'bytes' {
			update := Update{
				kind:   if request.seed_pattern { .memory_seed_bytes } else { .memory_bytes }
				cursor: request.cursor
			}
			result := service.call[ServiceMemoryBytes](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, memory_bytes: result })
			continue
		}
		if request.op == 'checksums' {
			result := service.call[ChecksumReport](request) or {
				publish(cancel, updates, Update{ kind: .checksums, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .checksums, checksums: result })
			continue
		}
		if request.op in ['search_memory', 'find_memory'] {
			result := service.call[ServiceMemorySearch](request) or {
				publish(cancel, updates, Update{ kind: .memory_search, err: err.msg() })
				continue
			}
			format := MemoryMatchFormat{ encoding: request.encoding, width: request.width, unsigned: request.unsigned, byte_order: request.byte_order }
			mut update := Update{
				kind:          .memory_search
				memory_search: ServiceMemorySearch{ ...result, matches: result.matches.map(ServiceMemoryBytes{ ...it, search_format: format }) }
			}
			if request.find_in_listing && result.matches.len > 0 && !result.matches[0].address.starts_with('file:') {
				location := service.call[JumpResults](ServiceRequest{
					op:   'go_to'
					name: result.matches[0].address
				}) or { JumpResults{} }
				update = Update{ ...update, jump_results: location }
			}
			publish(cancel, updates, update)
			continue
		}
		if request.op == 'refresh_memory' {
			result := service.refresh_memory_results(&request) or {
				publish(cancel, updates, Update{ kind: .memory_refresh, err: err.msg() })
				continue
			}
			update := if request.refresh_target == '' {
				Update{ kind: .memory_refresh, memory_search: ServiceMemorySearch{ matches: result.rows } }
			} else {
				Update{
					kind:              .memory_refresh
					memory_comparison: MemoryComparisonView{
						target:  request.refresh_target
						rows:    result.rows
						skipped: result.skipped
						mode:    request.scan_mode
					}
				}
			}
			publish(cancel, updates, update)
			continue
		}
		if request.op == 'preview_memory_pattern' {
			update := Update{ kind: .memory_pattern, cursor: request.cursor }
			result := service.call[ServiceMemoryPattern](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, memory_pattern: result })
			continue
		}
		if request.op == 'search_scalars' {
			update := Update{ kind: .scalar_search, cursor: request.cursor }
			result := service.call[ServiceScalars](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, scalars: result })
			continue
		}
		if request.op in ['search_text', 'comments_page'] {
			kind := if request.op == 'comments_page' {
				UpdateKind.comments_page
			} else {
				.program_text
			}
			update := Update{ kind: kind, cursor: request.cursor }
			result := service.call[ServiceProgramText](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, program_text: result })
			continue
		}
		if request.op == 'cfg' {
			flow := service.call[ControlFlowGraph](request) or {
				publish(cancel, updates, Update{ kind: .control_flow, address: request.address, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ kind: .control_flow, address: request.address, flow: flow })
			continue
		}
		if request.op == 'call_tree' {
			update := Update{ kind: .call_tree, address: request.address, scope: request.scope }
			page := service.call[ServiceCallTreePage](request) or {
				publish(cancel, updates, Update{ ...update, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{ ...update, call_tree: page })
			continue
		}
		if request.op == 'references' {
			references := service.call[ServiceReferences](request) or {
				publish(cancel, updates, Update{ kind: .reference_sites, err: err.msg() })
				continue
			}
			publish(cancel, updates, Update{
				kind:       .reference_sites
				references: references
				cursor:     request.cursor
			})
			continue
		}
		address := request.address
		listing := service.view('disasm', .disassembly, address)
		publish(cancel, updates, listing)
		pseudocode := service.view('decompile', .pseudocode, address)
		publish(cancel, updates, pseudocode)
	}
}
