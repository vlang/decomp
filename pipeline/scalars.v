// SPDX-License-Identifier: MIT
module pipeline

import strconv
import x86

pub struct ScalarSearch {
pub:
	minimum          string
	maximum          string
	signed           bool
	width            int
	category         string
	function_address ?u64
	cursor           int
	limit            int = 100
}

pub struct ScalarHit {
pub:
	address          string
	function_address string
	function_name    string
	data_address     string @[omitempty]
	operand          int
	kind             string
	width            int
	hex              string
	signed           string
	unsigned         string
	text             string
}

pub struct ScalarPage {
pub:
	matches []ScalarHit
	total   int
}

fn scalar_bound(text &string, signed bool) !u64 {
	raw := text.trim_space()
	negative := raw.starts_with('-')
	offset := if negative || raw.starts_with('+') { 1 } else { 0 }
	value := raw[offset..]
	hex := value.starts_with('0x') || value.starts_with('0X')
	digits := if hex { value[2..] } else { value }
	base := if hex { 16 } else { 10 }
	message := if signed {
		'Enter a signed 64-bit decimal or hexadecimal value.'
	} else {
		'Enter an unsigned 64-bit decimal or hexadecimal value.'
	}
	magnitude := strconv.parse_uint(digits, base, 64) or { return error(message) }
	sign_bit := u64(1) << 63
	if negative {
		if !signed || magnitude > sign_bit { return error(message) }
		return u64(0) - magnitude
	}
	if signed && magnitude >= sign_bit { return error(message) }
	return magnitude
}

struct ScalarOperand {
	value u64
	width int
	kind  string
}

fn instruction_scalar(ins &x86.Instruction, op &x86.Operand) ?ScalarOperand {
	if op.kind == .imm && !op.is_relative {
		// An encoded imm8 such as ADD EAX, -1 represents a sign-extended value.
		width := if !ins.is_arm64 && op.is_signed && ins.operand_width > op.width {
			ins.operand_width
		} else {
			op.width
		}
		return ScalarOperand{ value: op.immediate, width: width, kind: 'immediate' }
	}
	if op.kind == .memory && !op.mem.has_constant_offset && !op.mem.has_absolute
		&& op.mem.displacement != 0 {
		return ScalarOperand{
			value: u64(op.mem.displacement)
			width: op.mem.address_width
			kind:  'displacement'
		}
	}
	return none
}

fn scalar_signed(value u64, width int) i64 {
	shift := 64 - width
	return i64(value << shift) >> shift
}

fn scalar_order(value u64, signed bool) u64 {
	return if signed { value ^ (u64(1) << 63) } else { value }
}

struct ScalarScan {
	minimum u64
	maximum u64
	signed  bool
	width   int
	cursor  int
	limit   int
mut:
	matches []ScalarHit
	total   int
}

fn (scan &ScalarScan) allows_width(width int) bool {
	return width > 0 && width <= 64 && (scan.width == 0 || scan.width == width)
}

// Count every hit while formatting only the requested page.
fn (mut scan ScalarScan) accepts(value u64, width int) bool {
	shift := 64 - width
	ordered := if scan.signed {
		scalar_order(u64(scalar_signed(value, width)), true)
	} else {
		(value << shift) >> shift
	}
	if ordered < scan.minimum || ordered > scan.maximum { return false }
	scan.total++
	return scan.total > scan.cursor && scan.matches.len < scan.limit
}

fn scalar_hit(value u64, width int) ScalarHit {
	shift := 64 - width
	unsigned := (value << shift) >> shift
	return ScalarHit{
		width:    width
		hex:      '0x${unsigned:x}'
		signed:   scalar_signed(value, width).str()
		unsigned: unsigned.str()
	}
}

fn (s &Session) scan_instruction_scalars(first int, end int, mut scan ScalarScan) {
	for f in s.program.functions[first..end] {
		for block in f.blocks {
			for id in block.instructions {
				ins := &f.instructions[id]
				for operand, op in ins.operands {
					if !op.visible { continue }
					scalar := instruction_scalar(ins, &op) or { continue }
					if !scan.allows_width(scalar.width) || !scan.accepts(scalar.value, scalar.width) {
						continue
					}
					scan.matches << ScalarHit{
						...scalar_hit(scalar.value, scalar.width)
						address:          '0x${ins.address:x}'
						function_address: '0x${f.address:x}'
						function_name:    f.name.clone()
						operand:          operand
						kind:             scalar.kind.clone()
						text:             ins.text.clone()
					}
				}
			}
		}
	}
}

// Match decoded numeric values rather than the spelling chosen by the formatter.
// Only the requested page materializes the previews and value strings.
pub fn (s &Session) search_scalars(search &ScalarSearch) !ScalarPage {
	if search.cursor < 0 || search.limit < 1 || search.limit > 500 {
		return error('Invalid scalar search cursor or limit (1..500).')
	}
	if search.width < 0 || search.width > 64 {
		return error('Scalar width must be 0 (any) or between 1 and 64 bits.')
	}
	if search.category !in ['', 'instructions', 'data'] {
		return error('Scalar category must be instructions, data, or empty.')
	}
	if search.category == 'data' && search.function_address != none {
		return error('Defined data search applies to the whole program.')
	}
	minimum := scalar_order(scalar_bound(&search.minimum, search.signed)!, search.signed)
	maximum := if search.maximum.trim_space() == '' {
		minimum
	} else {
		scalar_order(scalar_bound(&search.maximum, search.signed)!, search.signed)
	}
	if minimum > maximum { return error('Maximum must be at least the minimum.') }
	index := if entry := search.function_address {
		s.program.function_at(entry) or { return error('No function starts at 0x${entry:x}.') }
	} else {
		-1
	}
	first := if index < 0 { 0 } else { index }
	end := if index < 0 { s.program.functions.len } else { index + 1 }
	mut scan := ScalarScan{
		minimum: minimum
		maximum: maximum
		signed:  search.signed
		width:   search.width
		cursor:  search.cursor
		limit:   search.limit
		matches: []ScalarHit{cap: search.limit}
	}
	if search.category != 'data' { s.scan_instruction_scalars(first, end, mut scan) }
	if index < 0 && search.category != 'instructions' && s.has_project {
		s.scan_defined_scalars(mut scan)!
	}
	return ScalarPage{ matches: scan.matches, total: scan.total }
}
