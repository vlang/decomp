module main

#pkgconfig libpcre2-8
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

fn C.pcre2_compile_8(&u8, uint, u32, &int, &uint, voidptr) voidptr
fn C.pcre2_get_error_message_8(int, &u8, uint) int
fn C.pcre2_code_free_8(voidptr)
fn C.pcre2_match_data_create_from_pattern_8(voidptr, voidptr) voidptr
fn C.pcre2_match_data_free_8(voidptr)
fn C.pcre2_match_context_create_8(voidptr) voidptr
fn C.pcre2_match_context_free_8(voidptr)
fn C.pcre2_set_match_limit_8(voidptr, u32) int
fn C.pcre2_match_8(voidptr, &u8, uint, uint, u32, voidptr, voidptr) int

struct MemoryResultRegex {
	code    voidptr
	data    voidptr
	context voidptr
}

fn compile_memory_result_regex(pattern string, case_sensitive bool, whole_cell bool) !MemoryResultRegex {
	if pattern.len > 4096 { return error('The filter expression is too long.') }
	mut code := 0
	mut offset := uint(0)
	mut flags := u32(C.PCRE2_UTF | C.PCRE2_UCP | C.PCRE2_DOTALL) |
		if case_sensitive { u32(0) } else { u32(C.PCRE2_CASELESS) }
	if whole_cell { flags |= u32(C.PCRE2_ANCHORED | C.PCRE2_ENDANCHORED) }
	compiled := C.pcre2_compile_8(pattern.str, uint(pattern.len), flags, &code, &offset, unsafe { nil })
	if compiled == unsafe { nil } {
		mut buffer := [256]u8{}
		length := C.pcre2_get_error_message_8(code, &buffer[0], uint(buffer.len))
		reason := if length >= 0 {
			unsafe { tos(&buffer[0], length).clone() }
		} else {
			'error ${code}'
		}
		return error('Filter expression at byte ${offset + 1}: ${reason}.')
	}
	regex := MemoryResultRegex{
		code:    compiled
		data:    C.pcre2_match_data_create_from_pattern_8(compiled, unsafe { nil })
		context: C.pcre2_match_context_create_8(unsafe { nil })
	}
	if regex.data == unsafe { nil } || regex.context == unsafe { nil } {
		regex.release()
		return error('Could not allocate filter expression match data.')
	}
	C.pcre2_set_match_limit_8(regex.context, 100_000)
	return regex
}

fn (regex &MemoryResultRegex) release() {
	C.pcre2_match_context_free_8(regex.context)
	C.pcre2_match_data_free_8(regex.data)
	C.pcre2_code_free_8(regex.code)
}

fn (regex &MemoryResultRegex) matches(text string) !bool {
	status := C.pcre2_match_8(regex.code, text.str, uint(text.len), 0, 0, regex.data, regex.context)
	if status == C.PCRE2_ERROR_NOMATCH { return false }
	if status < 0 {
		return error('Filter expression could not match the result text (PCRE2 error ${status}).')
	}
	return true
}
