module main

import json2
import strings

const displayed_diff_rows = 200

type ReportFields = map[string]json2.Any

fn (fields ReportFields) text(key string) string {
	value := fields[key] or { return '' }
	if value is json2.Null {
		return ''
	}
	return value.str()
}

fn (fields ReportFields) number(key string) u64 {
	return (fields[key] or { return 0 }).u64()
}

fn (fields ReportFields) rows(key string) []json2.Any {
	value := fields[key] or { return [] }
	if value is []json2.Any {
		return value
	}
	return []
}

fn (fields ReportFields) object(key string) ReportFields {
	value := fields[key] or { return ReportFields{} }
	if value is map[string]json2.Any {
		return ReportFields(value)
	}
	return ReportFields{}
}

fn write_diff_heading(mut out strings.Builder, title string, count int) int {
	out.writeln('\n${title}  ·  ${count}')
	if count == 0 {
		out.writeln('  No changes')
	}
	return if count < displayed_diff_rows { count } else { displayed_diff_rows }
}

fn write_diff_truncation(mut out strings.Builder, shown int, total int) {
	if shown < total {
		out.writeln('  … ${total - shown} more rows')
	}
}

fn diff_byte_count(count u64) string {
	return if count == 1 { '1 byte' } else { '${count} bytes' }
}

fn describe_diff_side(fields ReportFields, section string) string {
	return match section {
		'Mappings' { '${fields.text('permissions')} ${fields.text('backing')}' }
		'Instructions' { '${fields.text('text')}  [${fields.text('hex')}]' }
		'Data definitions' {
			typ := fields.text('type')
			data_type := if typ == '' { fields.text('kind') } else { typ }
			'${data_type} (${diff_byte_count(fields.number('size'))})'
		}
		'Annotations' { fields.text('value') }
		else { '${fields.text('type')} ${fields.text('category')}  ${fields.text('comment')}' }
	}
}

fn write_diff_changes(mut out strings.Builder, section string, rows []json2.Any) {
	shown := write_diff_heading(mut out, section, rows.len)
	for value in rows[..shown] {
		row := ReportFields(value.as_map())
		subject := if row.text('subject') != '' {
			'${row.text('subject')} ${row.text('property')}'
		} else if row.text('address') != '' {
			row.text('address')
		} else {
			row.text('start')
		}
		size := if row.number('length') > 0 {
			' · ${diff_byte_count(row.number('length'))}'
		} else {
			''
		}
		layout := if row.text('layout_changed') == 'true' { ' · type layout changed' } else { '' }
		out.writeln('  ${subject}  ${row.text('status')}${size}${layout}')
		before := row.object('before')
		after := row.object('after')
		if before.len > 0 {
			out.writeln('    − ${describe_diff_side(before, section)}')
		}
		if after.len > 0 {
			out.writeln('    + ${describe_diff_side(after, section)}')
		}
	}
	write_diff_truncation(mut out, shown, rows.len)
}

fn format_diff_report(output string) !string {
	diff := ReportFields(json2.decode[map[string]json2.Any](output)!)
	coordinate := diff.text('coordinates')
	if coordinate == '' {
		return error('Missing address coordinates')
	}
	coordinates := if coordinate == 'mapping_offset' {
		'Relative to first mapping'
	} else {
		'Virtual addresses'
	}
	mut out := strings.new_builder(4096)
	out.writeln('Addresses  ·  ${coordinates}')
	out.writeln('${diff_byte_count(diff.number('compared_bytes'))} compared  ·  ${diff.number('changed_bytes')} changed  ·  ${diff.number('added_bytes')} added  ·  ${diff.number('removed_bytes')} removed')

	bytes := diff.rows('byte_ranges')
	shown := write_diff_heading(mut out, 'Changed byte ranges', bytes.len)
	for value in bytes[..shown] {
		row := ReportFields(value.as_map())
		out.writeln('  ${row.text('start')}  ·  ${diff_byte_count(row.number('length'))}')
		out.writeln('    − ${row.text('before_hex')}')
		out.writeln('    + ${row.text('after_hex')}')
	}
	write_diff_truncation(mut out, shown, bytes.len)
	if diff.number('omitted_byte_ranges') > 0 {
		out.writeln('  … ${diff.number('omitted_byte_ranges')} additional ranges omitted by decomp')
	}

	write_diff_changes(mut out, 'Mappings', diff.rows('mappings'))
	metadata := diff.rows('metadata')
	metadata_shown := write_diff_heading(mut out, 'Metadata', metadata.len)
	for value in metadata[..metadata_shown] {
		row := ReportFields(value.as_map())
		item := row.object('item')
		namespace := if item.text('namespace') == '' { '' } else { '${item.text('namespace')} / ' }
		out.writeln('  ${item.text('address')}  ${row.text('status')} ${item.text('category')}  ${namespace}${item.text('name')}')
		if item.text('details') != '' {
			out.writeln('    ${item.text('details')}')
		}
	}
	write_diff_truncation(mut out, metadata_shown, metadata.len)

	instructions := diff.object('instructions')
	if instructions.len > 0 {
		write_diff_changes(mut out, 'Instructions', instructions.rows('changes'))
	}
	references := diff.object('references')
	if references.len > 0 {
		rows := references.rows('changes')
		count := write_diff_heading(mut out, 'References', rows.len)
		for value in rows[..count] {
			row := ReportFields(value.as_map())
			out.writeln('  ${row.text('source')}  ${row.text('status')} ${row.text('kind')}${reference_destination(row)}')
		}
		write_diff_truncation(mut out, count, rows.len)
	}
	data := diff.object('data')
	if data.len > 0 {
		write_diff_changes(mut out, 'Data definitions', data.rows('changes'))
	}
	project := diff.object('project')
	if project.len > 0 {
		write_diff_changes(mut out, 'Annotations', project.rows('annotations'))
		write_diff_changes(mut out, 'Bookmarks', project.rows('bookmarks'))
		header := project.object('type_header')
		if header.len > 0 {
			out.writeln('\nProject type header changed\n  Before\n${header.text('before')}\n  After\n${header.text('after')}')
		}
	}
	return out.str()
}

fn reference_destination(row ReportFields) string {
	mut details := []string{}
	if row.text('target') != '' {
		details << '→ ${row.text('target')}'
	}
	if row.text('slot') != '' {
		details << 'slot ${row.text('slot')}'
	}
	if row.text('symbol') != '' {
		library := row.text('library')
		details << if library == '' {
			row.text('symbol')
		} else {
			'${library} / ${row.text('symbol')}'
		}
	}
	if row.text('stack_offset') != '' {
		details << '${row.text('stack_area')} ${row.text('stack_offset')}'
	}
	if row.text('register') != '' {
		details << '${row.text('register')} ← ${row.text('entry_register')} bit ${row.text('entry_bit')}'
	}
	if row.text('operand') != '' {
		details << 'operand ${row.text('operand')}'
	}
	if row.text('argument_slot') != '' {
		details << 'argument slot ${row.text('argument_slot')}'
	}
	if row.number('width') > 0 {
		details << '${row.number('width')} bits'
	}
	return if details.len == 0 { '' } else { '  ·  ' + details.join('  ·  ') }
}
