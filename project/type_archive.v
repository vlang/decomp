// SPDX-License-Identifier: MIT
module project

import crypto.sha256
import json2
import os

pub struct TypeArchive {
pub:
	format int = 1
	name   string
	abi    string
	header string
	sha256 string
	by     string
}

pub fn (p &Project) type_archive(name &string, by &string, abi TargetAbi) !TypeArchive {
	if name.trim_space().len == 0 || name.len > 1024 {
		return error('type archive needs a name of 1..1024 bytes')
	}
	_ := parse_types_for_target(&p.types, abi)!
	return TypeArchive{ name: name.clone(), abi: abi.str(), header: p.types.clone(), sha256: p.type_header_revision(), by: by.clone() }
}

pub fn read_type_archive(path &string, abi TargetAbi) !TypeArchive {
	text := read_bounded(*path, type_header_limit * 2, false)!
	validate_json_keys(&text)!
	archive := json2.decode[TypeArchive](text)!
	if archive.format != 1 { return error('unsupported shared type archive format') }
	if archive.abi != abi.str() {
		return error('type archive ABI ${archive.abi} does not match ${abi}')
	}
	if archive.name.trim_space().len == 0 || archive.header.len > type_header_limit
		|| archive.sha256 != sha256.sum(archive.header.bytes()).hex() {
		return error('invalid type archive identity, name, or size')
	}
	_ := parse_types_for_target(&archive.header, abi)!
	return archive
}

pub fn (archive &TypeArchive) write(path &string) ! {
	if os.exists(*path) { return error('type archive output already exists: ${*path}') }
	os.write_file(*path, json2.encode(archive) + '\n')!
}

// Existing declarations remain unchanged; incompatible definitions fail with
// a reviewable error. Import is staged against every current annotation.
pub fn (p &Project) import_type_archive(archive &TypeArchive, abi TargetAbi) !string {
	if archive.abi != abi.str() { return error('shared type archive has a different target ABI') }
	if archive.sha256 != sha256.sum(archive.header.bytes()).hex() {
		return error('type archive checksum mismatch')
	}
	merged := merge_type_headers(&archive.header, &p.types, abi)!
	if merged.len == 0 { return p.types.clone() }
	preview := Project{ types: merged.clone(), records: p.records.clone() }
	preview.validate_for_target(abi)!
	return merged
}
