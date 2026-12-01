// SPDX-License-Identifier: MIT
module pipeline

import project
import strconv

struct LocationExpression {
	session &Session
	source  &string
	options LocationQueryOptions
mut:
	pos int
}

fn (mut p LocationExpression) skip_spaces() {
	for p.pos < p.source.len && (*p.source)[p.pos].is_space() { p.pos++ }
}

fn (mut p LocationExpression) operator() string {
	p.skip_spaces()
	if p.pos == p.source.len { return '' }
	current := (*p.source)[p.pos]
	if current in [`+`, `-`, `*`, `/`] { return current.ascii_str() }
	if current in [`<`, `>`] && p.pos + 1 < p.source.len && (*p.source)[p.pos + 1] == current {
		return if current == `<` { '<<' } else { '>>' }
	}
	return ''
}

fn location_precedence(op &string) int {
	return match *op {
		'<<', '>>' { 0 }
		'+', '-' { 1 }
		'*', '/' { 2 }
		else { -1 }
	}
}

fn location_operation(left u64, op &string, right u64) !u64 {
	maximum := ~u64(0)
	match *op {
		'+' {
			if right <= maximum - left { return left + right }
		}
		'-' {
			if right <= left { return left - right }
		}
		'*' {
			if right == 0 || left <= maximum / right { return left * right }
		}
		'/' {
			if right == 0 { return error('Cannot divide an address by zero.') }
			return left / right
		}
		'<<' {
			if right < 64 && left <= maximum >> right { return left << right }
		}
		'>>' {
			if right < 64 { return left >> right }
		}
		else {}
	}
	return error('Address arithmetic is outside the unsigned 64-bit range.')
}

fn (mut p LocationExpression) expression(minimum int, depth int, initial ?u64) !u64 {
	if depth > 32 { return error('Address expression nesting exceeds 32 levels.') }
	mut left := initial or { p.atom(depth)! }
	for {
		op := p.operator()
		precedence := location_precedence(&op)
		if precedence < minimum { return left }
		p.pos += op.len
		right := p.expression(precedence + 1, depth + 1, none)!
		left = location_operation(left, &op, right)!
	}
	return left
}

fn (mut p LocationExpression) atom(depth int) !u64 {
	p.skip_spaces()
	if p.pos == p.source.len { return error('Expected an address or symbol in the expression.') }
	if (*p.source)[p.pos] == `(` {
		p.pos++
		value := p.expression(0, depth + 1, none)!
		p.skip_spaces()
		if p.pos == p.source.len || (*p.source)[p.pos] != `)` {
			return error('Missing closing parenthesis in the address expression.')
		}
		p.pos++
		return value
	}
	quoted := (*p.source)[p.pos] == `"`
	if quoted { p.pos++ }
	start := p.pos
	for p.pos < p.source.len {
		ch := (*p.source)[p.pos]
		if ch == `"` || (!quoted && (ch.is_space() || ch in [`+`, `-`, `*`, `/`, `<`, `>`, `(`,
			`)`])) {
			break
		}
		p.pos++
	}
	if p.pos == start { return error('Expected an address or symbol in the expression.') }
	token := (*p.source)[start..p.pos]
	if quoted {
		if p.pos == p.source.len { return error('Missing closing quote around the symbol.') }
		p.pos++
	}
	if !quoted && (token.starts_with('0x') || token.starts_with('0X')) {
		return strconv.parse_uint(token[2..], 16, 64) or {
			return error('Invalid hexadecimal address literal ${token}.')
		}
	}
	// Bare expression numbers are hexadecimal. A symbol composed entirely of
	// hex digits can still be used by quoting it.
	if !quoted && token.bytes().all(it.is_hex_digit()) {
		return strconv.parse_uint(token, 16, 64) or {
			return error('Invalid hexadecimal address literal ${token}.')
		}
	}
	symbol := p.session.location_symbols(&token, 1, p.options)
	if symbol.total == 0 { return error('No mapped symbol named ${token}.') }
	if symbol.total > 1 {
		return error('Symbol ${token} has multiple addresses. Use a numeric address.')
	}
	address := symbol.rows[0].navigation_address()
	return project.parse_address(&address)
}

fn (s &Session) evaluate_location(query &string, origin ?u64, options LocationQueryOptions) !u64 {
	if query.len > 1024 { return error('Address expressions must fit in 1024 bytes.') }
	relative := query.starts_with('+') || query.starts_with('-')
	if relative && origin == none { return error('A relative jump requires a current address.') }
	mut parser := LocationExpression{ session: s, source: query, options: options }
	value := parser.expression(0, 0, if relative { origin } else { none })!
	parser.skip_spaces()
	if parser.pos != query.len {
		return error('Unexpected text in the address expression at byte ${parser.pos + 1}.')
	}
	return value
}
