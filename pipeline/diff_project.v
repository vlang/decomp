// SPDX-License-Identifier: MIT
module pipeline

import image
import project

pub struct ProjectAnnotationValue implements IClone {
pub:
	subject string
	value   string
}

pub struct ProjectAnnotationDiff implements IClone {
pub:
	subject  string
	property string
	status   string
	before   ?ProjectAnnotationValue @[json_null]
	after    ?ProjectAnnotationValue @[json_null]
}

pub struct ProjectTypeHeaderDiff {
pub:
	before string
	after  string
}

pub struct ProjectDiff {
pub:
	before      string
	after       string
	annotations []ProjectAnnotationDiff
	bookmarks   []BookmarkChange
	type_header ?ProjectTypeHeaderDiff
}

fn diff_subjects(p &project.Project, origin u64, window bool, start u64, end u64) map[string]string {
	mut subjects := map[string]string{}
	for subject in p.subjects() {
		if window {
			if subject.kind == .field || subject.address < origin { continue }
			offset := subject.address - origin
			if offset < start || offset >= end { continue }
		}
		key := subject.key()
		coordinate := if origin == 0 { key.clone() } else { subject.relative_key(origin) }
		subjects[coordinate] = key
	}
	return subjects
}

fn diff_annotation_side(subject &string, value &string) ?ProjectAnnotationValue {
	if value.len == 0 { return none }
	return ProjectAnnotationValue{ subject: subject.clone(), value: value.clone() }
}

// Compare the effective overlay at the same coordinates as the loaded bytes.
pub fn diff_projects(before &image.Image, after &image.Image, left &project.Project, right &project.Project, opts DiffOptions) !ProjectDiff {
	for p in [left, right] {
		if !p.verified { return error('diff requires a verified project at ${p.path}') }
		if p.diagnostics.len > 0 { return error('${p.path}: ${p.diagnostics.join('\n')}') }
	}
	start, end := diff_window(opts)!
	left_origin := diff_origin(before, opts.relative)
	right_origin := diff_origin(after, opts.relative)
	left_bookmarks := left.bookmarks()!
	right_bookmarks := right.bookmarks()!
	mut old_marks := map[string]DiffBookmark{}
	mut new_marks := map[string]DiffBookmark{}
	diff_bookmark_entries(&left_bookmarks, left_origin, opts.window, start, end, mut old_marks)
	diff_bookmark_entries(&right_bookmarks, right_origin, opts.window, start, end, mut new_marks)
	left_keys := diff_subjects(left, left_origin, opts.window, start, end)
	right_keys := diff_subjects(right, right_origin, opts.window, start, end)
	left_facts := left.effective()
	right_facts := right.effective()
	mut keys := left_keys.keys()
	for key in right_keys.keys() {
		if key !in left_keys { keys << key.clone() }
	}
	keys.sort()
	mut changes := []ProjectAnnotationDiff{}
	for key in keys {
		left_key := left_keys[key].clone()
		right_key := right_keys[key].clone()
		a := left_facts[left_key].clone()
		b := right_facts[right_key].clone()
		for property in ['name', 'sig', 'type', 'comment'] {
			old_value := annotation_property_value(&a, &property)
			new_value := annotation_property_value(&b, &property)
			if old_value == new_value { continue }
			status := if old_value.len == 0 {
				'added'
			} else if new_value.len == 0 {
				'removed'
			} else {
				'changed'
			}
			changes << ProjectAnnotationDiff{
				subject:  key.clone()
				property: property.clone()
				status:   status
				before:   diff_annotation_side(&left_key, &old_value)
				after:    diff_annotation_side(&right_key, &new_value)
			}
		}
	}
	return ProjectDiff{
		before:      left.path.clone()
		after:       right.path.clone()
		annotations: changes
		bookmarks:   diff_bookmark_sets(&old_marks, &new_marks)
		type_header: if !opts.window && left.types != right.types {
			ProjectTypeHeaderDiff{ before: left.types.clone(), after: right.types.clone() }
		} else {
			none
		}
	}
}
