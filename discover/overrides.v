// SPDX-License-Identifier: MIT
// Analyst assertions are explicit inputs, separate from machine-derived evidence.
module discover

import image
import x86

pub struct AnalysisOverrides implements IClone {
pub:
	functions    []FunctionBoundary
	ranges       []RangeOverride
	returns      []ReturnOverride
	call_returns []CallReturnOverride
	targets      []TargetOverride
}

pub struct FunctionBoundary implements IClone {
pub:
	address u64
	// Exclusive end; zero asserts only the function entry.
	end  u64
	by   string
	note string
}

pub struct RangeOverride implements IClone {
pub:
	start u64
	end   u64
	code  bool
	by    string
	note  string
}

pub struct ReturnOverride implements IClone {
pub:
	// A function entry or an import slot. false explicitly vetoes noreturn inference.
	address  u64
	noreturn bool
	by       string
	note     string
}

pub struct CallReturnOverride implements IClone {
pub:
	// Override this call's continuation independently of its callee's contract.
	address  u64
	noreturn bool
	by       string
	note     string
}

pub enum TargetKind {
	call
	jump
}

pub struct TargetOverride implements IClone {
pub:
	address u64
	kind    TargetKind
	// A complete list is an analyst assertion, never a machine proof.
	targets             []u64
	complete            bool
	table_address       u64
	table_count         int
	table_entry_size    int = 8
	table_relative_base u64
	table_relative      bool
	table_shift         int
	by                  string
	note                string
}

// Classification applies to every byte in an asserted range, including bytes
// inside an instruction. Decoding alignment is a separate discovery constraint.
// Image mapping permissions remain the loader's original observations.
pub fn (p &Program) is_code_address(img &image.Image, address u64) bool {
	for range in p.analysis_ranges {
		if address >= range.start && address < range.end { return range.code }
	}
	return img.is_executable(address)
}

fn assertion_text(kind &string, address u64, by &string, note &string) string {
	mut text := '0x${address:x}: analyst assertion: ${*kind}'
	if by.len > 0 { text += ' (by ${*by})' }
	if note.len > 0 { text += ': ${*note}' }
	return text
}

fn overlap_range(a CodeRange, b CodeRange) bool {
	return a.start < b.end && b.start < a.end
}

fn mapped_override_range(img &image.Image, start u64, end u64, backed bool) ! {
	if start == 0 || end <= start {
		return error('analysis range must have a nonzero start and an exclusive end above it')
	}
	mut at := start
	for at < end {
		mapping := img.mapping_at(at) or { return error('analysis range contains unmapped address 0x${at:x}') }
		stop := if backed { mapping.va + mapping.file_size } else { mapping.va + mapping.size }
		if stop <= at { return error('analysis range contains unbacked address 0x${at:x}') }
		if backed {
			span := img.file_span(at) or { return error('analysis range contains unbacked address 0x${at:x}') }
			if u64(span.size) < (if end < stop { end } else { stop }) - at {
				return error('analysis range exceeds file backing at 0x${at:x}')
			}
		}
		at = if stop < end { stop } else { end }
	}
}

fn override_code_address(img &image.Image, overrides &AnalysisOverrides, address u64) bool {
	if address == 0 { return false }
	mut code := img.is_executable(address)
	for range in overrides.ranges {
		if address >= range.start && address < range.end {
			if !range.code { return false }
			code = true
		}
	}
	return code && (img.arch != .aarch64 || address & 3 == 0)
}

fn validate_code_address(img &image.Image, overrides &AnalysisOverrides, address u64, purpose string) !x86.Instruction {
	if !override_code_address(img, overrides, address) {
		return error('${purpose} at 0x${address:x} is not an aligned executable or asserted code address')
	}
	ins := decode_instruction(img, address)!
	next := ins.next_address()
	if next <= address {
		return error('${purpose} at 0x${address:x} has an invalid instruction extent')
	}
	for range in overrides.ranges {
		if !range.code && overlap_range(CodeRange{ start: address, end: next }, CodeRange{ start: range.start, end: range.end }) {
			return error('${purpose} at 0x${address:x} overlaps asserted data')
		}
	}
	for at in address .. next {
		if !img.is_executable(at) && !overrides.ranges.any(it.code && at >= it.start && at < it.end) {
			return error('${purpose} at 0x${address:x} crosses the asserted code range')
		}
	}
	return ins
}

fn table_encoding(target &TargetOverride) EntryEncoding {
	return EntryEncoding{ size: target.table_entry_size, signed: target.table_relative, base: target.table_relative_base, shift: target.table_shift }
}

fn override_target_values(img &image.Image, target &TargetOverride) ![]u64 {
	if target.table_count == 0 { return target.targets.clone() }
	encoding := table_encoding(target)
	mut values := []u64{cap: target.table_count}
	for index in 0 .. target.table_count {
		address := target.table_address + u64(index) * u64(target.table_entry_size)
		raw := img.read_constant(address, target.table_entry_size * 8) or {
			return error('jump-table assertion at 0x${target.address:x}: entry ${index} is not immutable mapped data')
		}
		values << encoding.decode(raw)
	}
	return values
}

// Validate against the binary before persisting a replacement project state.
// Discovery additionally checks that asserted sites are recovered instruction starts.
pub fn validate_overrides(img &image.Image, overrides &AnalysisOverrides) ! {
	for i, range in overrides.ranges {
		mapped_override_range(img, range.start, range.end, range.code)!
		if range.code && img.arch == .aarch64 && (range.start & 3 != 0 || range.end & 3 != 0) {
			return error('ARM64 code range boundaries must be four-byte aligned')
		}
		for j in 0 .. i {
			other := overrides.ranges[j]
			if range.code != other.code && overlap_range(CodeRange{ start: range.start, end: range.end }, CodeRange{ start: other.start, end: other.end }) {
				return error('conflicting code and data assertions at 0x${range.start:x}')
			}
		}
	}
	for i, boundary in overrides.functions {
		ins := validate_code_address(img, overrides, boundary.address, 'function boundary')!
		if boundary.end != 0 {
			mapped_override_range(img, boundary.address, boundary.end, true)!
			if ins.next_address() > boundary.end {
				return error('function end cuts its entry instruction at 0x${boundary.address:x}')
			}
			if img.arch == .aarch64 && boundary.end & 3 != 0 {
				return error('ARM64 function end must be four-byte aligned')
			}
		}
		for j in 0 .. i {
			other := overrides.functions[j]
			if boundary.address == other.address || (boundary.end != 0 && other.address >= boundary.address && other.address < boundary.end) || (other.end != 0 && boundary.address >= other.address && boundary.address < other.end) {
				return error('overlapping or duplicate function assertions at 0x${boundary.address:x}')
			}
		}
	}
	for i, behavior in overrides.returns {
		is_import := img.imports.any(it.slot == behavior.address)
		if !is_import {
			_ = validate_code_address(img, overrides, behavior.address, 'return behavior')!
		}
		for j in 0 .. i {
			if overrides.returns[j].address == behavior.address {
				return error('duplicate return-behavior assertion at 0x${behavior.address:x}')
			}
		}
	}
	for i, behavior in overrides.call_returns {
		ins := validate_code_address(img, overrides, behavior.address, 'call return behavior')!
		if ins.flow !in [.call, .indirect_call, .jump, .indirect_jump] {
			return error('call-return assertion at 0x${behavior.address:x} is not a call or tail-jump instruction')
		}
		for j in 0 .. i {
			if overrides.call_returns[j].address == behavior.address {
				return error('duplicate call-return assertion at 0x${behavior.address:x}')
			}
		}
	}
	for i, target in overrides.targets {
		ins := validate_code_address(img, overrides, target.address, 'indirect target')!
		if (target.kind == .call && ins.flow != .indirect_call) || (target.kind == .jump && ins.flow != .indirect_jump) {
			return error('target assertion at 0x${target.address:x} does not name an indirect ${target.kind}')
		}
		for j in 0 .. i {
			if overrides.targets[j].address == target.address {
				return error('duplicate indirect-target assertion at 0x${target.address:x}')
			}
		}
		if target.table_count < 0 || target.table_count > 65536 {
			return error('jump-table count must be between 1 and 65536')
		}
		if target.table_count > 0 {
			if target.kind != .jump || target.targets.len > 0 {
				return error('table bounds require a jump assertion without a separate target list')
			}
			if target.table_entry_size !in [1, 2, 4, 8] || target.table_shift < 0 || target.table_shift > 63 {
				return error('invalid jump-table entry size or shift')
			}
			if !target.table_relative && target.table_relative_base != 0 {
				return error('absolute jump tables cannot have a relative base')
			}
			if target.table_address == 0 || u64(target.table_count) > (~u64(0) - target.table_address) / u64(target.table_entry_size) {
				return error('jump-table address range overflows')
			}
			end := target.table_address + u64(target.table_count) * u64(target.table_entry_size)
			mapped_override_range(img, target.table_address, end, true)!
			for range in overrides.ranges {
				if range.code && overlap_range(CodeRange{ start: target.table_address, end: end }, CodeRange{ start: range.start, end: range.end }) {
					return error('jump-table assertion overlaps asserted code')
				}
			}
		} else if target.table_address != 0 || target.table_relative_base != 0 || target.table_relative || target.table_shift != 0 {
			return error('jump-table metadata requires a positive table count')
		}
		values := override_target_values(img, &target)!
		if values.len == 0 || values.len > 65536 {
			return error('target assertions require between 1 and 65536 targets')
		}
		for destination in values {
			_ = validate_code_address(img, overrides, destination, 'target destination')!
		}
	}
}

fn remove_code_ranges(data &[]CodeRange, code &[]CodeRange) []CodeRange {
	mut out := []CodeRange{}
	for range in data {
		mut start := range.start
		for forced in code {
			if forced.end <= start || forced.start >= range.end { continue }
			if forced.start > start { out << CodeRange{ start: start, end: forced.start } }
			if forced.end > start { start = forced.end }
			if start >= range.end { break }
		}
		if start < range.end { out << CodeRange{ start: start, end: range.end } }
	}
	return out
}

fn (mut ctx DiscoveryContext) apply_overrides(img &image.Image, overrides &AnalysisOverrides) ! {
	for range in overrides.ranges {
		if range.code {
			ctx.forced_code << CodeRange{ start: range.start, end: range.end }
			ctx.code << CodeRange{ start: range.start, end: range.end }
		} else {
			ctx.data << CodeRange{ start: range.start, end: range.end }
		}
	}
	normalize_ranges(mut ctx.forced_code)
	normalize_ranges(mut ctx.code)
	ctx.data = remove_code_ranges(&ctx.data, &ctx.forced_code)
	normalize_ranges(mut ctx.data)
	for boundary in overrides.functions {
		ctx.function_bounds[boundary.address] = boundary.end
		if boundary.end != 0 {
			ctx.function_ranges << CodeRange{ start: boundary.address, end: boundary.end }
		}
	}
	ctx.function_ranges.sort(a.start < b.start)
	for behavior in overrides.returns { ctx.return_overrides[behavior.address] = behavior.clone() }
	// Imported entries inherit slot assertions, retaining the original source.
	// An explicit assertion at an entry remains the more specific provenance.
	for address, slot in img.import_stubs {
		if address !in ctx.return_overrides {
			if behavior := ctx.return_overrides[slot] {
				ctx.return_overrides[address] = behavior.clone()
			}
		}
	}
	for imported in img.imports {
		if imported.stub != 0 && imported.stub !in ctx.return_overrides {
			if behavior := ctx.return_overrides[imported.slot] {
				ctx.return_overrides[imported.stub] = behavior.clone()
			}
		}
	}
	for behavior in overrides.returns {
		if behavior.noreturn {
			ctx.noreturn[behavior.address] = true
		} else {
			ctx.returning[behavior.address] = true
			ctx.noreturn.delete(behavior.address)
			for address, slot in img.import_stubs {
				if slot == behavior.address {
					ctx.returning[address] = true
					ctx.noreturn.delete(address)
				}
			}
			for imported in img.imports {
				if imported.slot == behavior.address && imported.stub != 0 {
					ctx.returning[imported.stub] = true
					ctx.noreturn.delete(imported.stub)
				}
			}
		}
	}
	for target in overrides.targets {
		ctx.target_overrides[target.address] = target.clone()
		ctx.override_destinations[target.address] = override_target_values(img, &target)!
	}
	for behavior in overrides.call_returns { ctx.call_returns[behavior.address] = behavior.clone() }
}

fn (ctx &DiscoveryContext) is_code(img &image.Image, address u64) bool {
	if _ := range_at(&ctx.data, address) { return false }
	return img.is_executable(address) || range_at(&ctx.forced_code, address) != none
}

fn (ctx &DiscoveryContext) permits_entry(address u64) bool {
	if range := range_at(&ctx.function_ranges, address) { return range.start == address }
	return true
}

fn (ctx &DiscoveryContext) outside_function(entry u64, address u64) bool {
	if end := ctx.function_bounds[entry] {
		return end != 0 && (address < entry || address >= end)
	}
	return false
}

fn (ctx &DiscoveryContext) declared_returning(target u64, slot u64) bool {
	return target in ctx.returning || slot in ctx.returning
}

fn (ctx &DiscoveryContext) call_noreturn(target u64, slot u64, origin u64) bool {
	if ctx.declared_returning(target, slot) { return false }
	return origin != 0 || (target != 0 && target in ctx.noreturn) || (slot != 0 && slot in ctx.noreturn)
}

fn apply_call_return_overrides(ctx &DiscoveryContext, mut f Function) {
	for i in 0 .. f.calls.len {
		mut assertion := ''
		if behavior := ctx.call_returns[f.calls[i].address] {
			kind := if behavior.noreturn {
				'call does not return'
			} else {
				'call may return (callee noreturn overridden)'
			}
			assertion = assertion_text(&kind, behavior.address, &behavior.by, &behavior.note)
			f.calls[i].noreturn = behavior.noreturn
			f.calls[i].return_site_asserted = true
		} else if behavior := ctx.callee_return_override(f.calls[i].target, f.calls[i].slot) {
			kind := 'call ${if f.calls[i].noreturn { 'does not return' } else { 'may return' }} according to callee assertion at 0x${behavior.address:x}'
			assertion = assertion_text(&kind, f.calls[i].address, &behavior.by, &behavior.note)
		}
		if assertion.len == 0 { continue }
		f.calls[i].return_asserted = true
		f.calls[i].asserted = true
		f.calls[i].argument_origin = 0
		f.calls[i].heuristic = false
		f.calls[i].assertion = if f.calls[i].assertion.len > 0 {
			f.calls[i].assertion + '\n' + assertion
		} else {
			assertion.clone()
		}
		if assertion !in f.diagnostics { f.diagnostics << assertion.clone() }
	}
}

fn (ctx &DiscoveryContext) callee_return_override(target u64, slot u64) ?ReturnOverride {
	if behavior := ctx.return_overrides[target] { return behavior.clone() }
	if behavior := ctx.return_overrides[slot] { return behavior.clone() }
	return none
}

fn decode_context(img &image.Image, ctx &DiscoveryContext, address u64) !x86.Instruction {
	if !ctx.is_code(img, address) {
		return error('address 0x${address:x} is not executable or asserted code')
	}
	ins := decode_instruction(img, address)!
	for at in address .. ins.next_address() {
		if !ctx.is_code(img, at) {
			return error('instruction at 0x${address:x} crosses a code/data boundary')
		}
	}
	return ins
}

fn override_diagnostics(overrides &AnalysisOverrides) []string {
	mut out := []string{}
	for boundary in overrides.functions {
		kind := if boundary.end == 0 {
			'function start'
		} else {
			'function range ending at 0x${boundary.end:x}'
		}
		out << assertion_text(&kind, boundary.address, &boundary.by, &boundary.note)
	}
	for range in overrides.ranges {
		kind := '${if range.code { 'code' } else { 'data' }} through exclusive end 0x${range.end:x}'
		out << assertion_text(&kind, range.start, &range.by, &range.note)
	}
	for behavior in overrides.returns {
		kind := if behavior.noreturn { 'noreturn' } else { 'returns (noreturn inference disabled)' }
		out << assertion_text(&kind, behavior.address, &behavior.by, &behavior.note)
	}
	for behavior in overrides.call_returns {
		kind := if behavior.noreturn {
			'call does not return'
		} else {
			'call may return (callee noreturn overridden)'
		}
		out << assertion_text(&kind, behavior.address, &behavior.by, &behavior.note)
	}
	for target in overrides.targets {
		kind := '${target.kind} targets (${if target.complete {
			'exhaustive'
		} else {
			'partial; dynamic fallback retained'
		}})'
		out << assertion_text(&kind, target.address, &target.by, &target.note)
	}
	return out
}

fn annotate_function_overrides(mut f Function, overrides &AnalysisOverrides) {
	for boundary in overrides.functions {
		if boundary.address != f.address { continue }
		kind := if boundary.end == 0 {
			'function start'
		} else {
			'function range ending at 0x${boundary.end:x}'
		}
		f.diagnostics << assertion_text(&kind, boundary.address, &boundary.by, &boundary.note)
	}
	for range in overrides.ranges {
		if !f.blocks.any(it.address < range.end && range.start < it.end_address) { continue }
		kind := '${if range.code { 'code' } else { 'data' }} through exclusive end 0x${range.end:x}'
		f.diagnostics << assertion_text(&kind, range.start, &range.by, &range.note)
	}
	for behavior in overrides.returns {
		if behavior.address != f.address && !f.calls.any(it.target == behavior.address || it.slot == behavior.address || behavior.address in it.targets) {
			continue
		}
		kind := if behavior.noreturn { 'noreturn' } else { 'returns (noreturn inference disabled)' }
		f.diagnostics << assertion_text(&kind, behavior.address, &behavior.by, &behavior.note)
	}
}

fn validate_recovered_overrides(img &image.Image, program &Program, overrides &AnalysisOverrides) ! {
	for boundary in overrides.functions {
		index := program.function_at(boundary.address) or { return error('asserted function 0x${boundary.address:x} was not discovered') }
		f := &program.functions[index]
		if f.instructions.len == 0 {
			return error('asserted function 0x${boundary.address:x} has no decodable instructions')
		}
		if boundary.end != 0 {
			if f.diagnostics.any(it.contains('crosses asserted function end')) {
				return error('asserted function end cuts an instruction for 0x${boundary.address:x}')
			}
			for ins in f.instructions {
				if ins.address < boundary.address || ins.next_address() > boundary.end {
					return error('instruction crosses asserted function boundary at 0x${ins.address:x}')
				}
			}
		}
	}
	for target in overrides.targets {
		mut found := false
		for f in program.functions {
			for block in f.blocks {
				for id in block.instructions {
					if f.instructions[id].address == target.address { found = true }
				}
			}
		}
		if !found {
			return error('asserted target site 0x${target.address:x} is not a recovered instruction start; define its function or code range first')
		}
		values := override_target_values(img, &target)!
		for destination in values {
			mut recovered := program.function_at(destination) != none
			if target.kind == .jump && !recovered {
				for f in program.functions {
					if _ := f.block_at(destination) { recovered = true }
				}
			}
			if !recovered {
				return error('asserted destination 0x${destination:x} is not a recovered ${if target.kind == .call {
					'function'
				} else {
					'block'
				}} start')
			}
		}
	}
	for behavior in overrides.returns {
		if !img.imports.any(it.slot == behavior.address) && program.function_at(behavior.address) == none {
			return error('return assertion at 0x${behavior.address:x} does not name a recovered function entry')
		}
	}
	for behavior in overrides.call_returns {
		mut found := false
		for f in program.functions {
			if f.calls.any(it.address == behavior.address) { found = true }
		}
		if !found {
			return error('call-return assertion at 0x${behavior.address:x} does not name a recovered call or tail call')
		}
	}
}
