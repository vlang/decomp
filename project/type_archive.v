// SPDX-License-Identifier: MIT
module project

import crypto.sha256
import json2

pub struct TypeArchive implements IClone {
pub:
	format  string = 'decomp-type-archive'
	version int    = 1
	name    string
	abi     string
	header  string
	by      string
	note    string
pub mut:
	revision string
}

fn (archive &TypeArchive) content_revision() string {
	return sha256.sum('${archive.abi}\n${archive.header}'.bytes()).hex()
}

pub fn type_archive(name string, header &string, abi TargetAbi, by string, note string) !TypeArchive {
	if name.len == 0 || name.len > 1024 {
		return error('type archive needs a name of 1 to 1024 bytes')
	}
	if by.len > 4096 || note.len > 65536 { return error('type archive provenance is too long') }
	if header.len > type_header_limit { return error('type archive header exceeds 4 MiB') }
	_ := parse_types_for_target(header, abi)!
	mut draft := TypeArchive{ name: name, abi: abi.str(), header: header.clone(), by: by, note: note }
	draft.revision = draft.content_revision()
	return draft
}

pub fn read_type_archive(path &string, abi TargetAbi) !TypeArchive {
	text := read_bounded(*path, 8 * 1024 * 1024, false)!
	_ := project_json(&text)!
	archive := json2.decode[TypeArchive](text, strict: true)!
	if archive.format != 'decomp-type-archive' || archive.version != 1 {
		return error('unsupported shared type archive format')
	}
	if archive.abi != abi.str() {
		return error('type archive ABI ${archive.abi} does not match ${abi}')
	}
	if archive.content_revision() != archive.revision {
		return error('type archive revision mismatch')
	}
	_ := type_archive(archive.name.clone(), &archive.header, abi, archive.by.clone(), archive.note.clone())!
	return archive
}

pub fn (archive &TypeArchive) merge_into(header &string, abi TargetAbi) !string {
	if archive.abi != abi.str() { return error('type archive ABI does not match the project') }
	if archive.content_revision() != archive.revision {
		return error('type archive revision mismatch')
	}
	return merge_type_headers(&archive.header, header, abi)
}
