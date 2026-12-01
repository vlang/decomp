module main

import ui2

const checksum_start_id = 'checksum-start'
const checksum_end_id = 'checksum-end'

struct ChecksumValue {
	name       string
	hex        string
	decimal    string
	byte_order string
}

struct ChecksumReport {
	start  string
	end    string
	bytes  u64
	spans  int
	values []ChecksumValue
}

struct ChecksumsView {
mut:
	start      string
	end        string
	mode       string = 'sum'
	complement string
	format     string = 'hex'
	busy       bool
	report     ChecksumReport
	note       string
}

fn (mut view ChecksumsView) clear_checksums() {
	view.report = ChecksumReport{}
	view.note = ''
}

fn (app &Workbench) checksum_has_mapped_range() bool {
	return !app.memory.file && app.memory.region >= 0 && app.memory.region < app.memory.ranges.len
}

fn (mut app Workbench) set_checksum_bounds(start string, end string) {
	if start == app.checksums.start && end == app.checksums.end { return }
	app.checksums.start = start
	app.checksums.end = end
	app.checksums.clear_checksums()
}

fn (mut app Workbench) checksum_use_memory_range() {
	if !app.checksum_has_mapped_range() { return }
	region := app.memory.ranges[app.memory.region]
	app.set_checksum_bounds('0x${region.start:x}', '0x${region.end:x}')
}

fn (mut app Workbench) request_checksums() {
	view := &app.checksums
	if app.format == '' || view.busy { return }
	app.checksums.clear_checksums()
	app.checksums.busy = true
	app.requests <- ServiceRequest{
		op:         'checksums'
		address:    view.start
		end:        view.end
		scope:      view.mode
		complement: view.complement
	}
}

fn (mut app Workbench) receive_checksums(update Update) {
	app.checksums.busy = false
	app.checksums.note = update.err
	app.checksums.report = update.checksums
}

fn (value ChecksumValue) formatted(format string) string {
	return match format {
		'bytes' { value.byte_order }
		'decimal' {
			if value.decimal != '' { value.decimal } else { value.hex }
		}
		else { value.hex }
	}
}

fn (view &ChecksumsView) checksum_text() string {
	return view.report.values.map('${it.name:-16}  ${it.formatted(view.format)}').join('\n')
}

fn (mut app Workbench) handle_checksum_event(event string) bool {
	if event == 'workspace-checksums' && app.page == .memory {
		app.page = .checksums
		if !app.checksums.busy { app.checksum_use_memory_range() }
		return true
	}
	if app.page != .checksums || !event.starts_with('checksum-') { return false }
	view := &app.checksums
	if view.busy { return true }
	match event {
		checksum_start_id { app.set_checksum_bounds(ui2.text(checksum_start_id), view.end) }
		checksum_end_id { app.set_checksum_bounds(view.start, ui2.text(checksum_end_id)) }
		'checksum-use-range' { app.checksum_use_memory_range() }
		'checksum-whole' { app.set_checksum_bounds('', '') }
		'checksum-run' { app.request_checksums() }
		'checksum-open' {
			if view.report.start != '' { app.open_memory_at(view.report.start) }
		}
		'checksum-copy' {
			if view.report.values.len > 0 && ui2.set_clipboard_text(view.checksum_text()) {
				app.checksums.note = 'Copied checksums.'
			}
		}
		else {
			value := event.all_after(':')
			if event.starts_with('checksum-mode:') && value in ['sum', 'carry', 'xor'] {
				if app.checksums.mode != value {
					app.checksums.mode = value
					app.checksums.clear_checksums()
				}
			} else if event.starts_with('checksum-complement:') && value in ['', 'ones', 'twos'] {
				if app.checksums.complement != value {
					app.checksums.complement = value
					app.checksums.clear_checksums()
				}
			} else if event.starts_with('checksum-format:') && value in ['hex', 'decimal', 'bytes'] {
				app.checksums.format = value
			} else {
				return false
			}
		}
	}
	return true
}
