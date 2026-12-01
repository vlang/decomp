// Copyright (c) 2026 Dimitri Fourny and V decomp contributors. MIT license.
// fd-analysis/types/unify.rs: deterministic whole-program structure unification.
module analysis

pub struct RecordedView {
pub:
	tag    u64
	fields int
}

pub struct RecordedField implements IClone {
pub:
	offset  u32
	bits    int
	kind    TypeKind
	pointee u64
	name    string
}

pub struct TypeRecord implements IClone {
pub mut:
	views      []RecordedView
	fields     []RecordedField
	merges     []TypeMerge
	links      []TypeLink
	passes     []ObjectPass
	first_role u8
}

// type_record owns the compact facts retained after a function's IR is released.
pub fn type_record(types &TypeFacts) ?TypeRecord {
	if types.views.len == 0 && types.merges.len == 0 && types.links.len == 0 && types.passes.len == 0 {
		return none
	}
	mut result := TypeRecord{ merges: types.merges.clone(), links: types.links.clone(), passes: types.passes.clone(), first_role: types.first_role }
	fill_type_record(types, mut result)
	return result
}

fn fill_type_record(types &TypeFacts, mut result TypeRecord) {
	for view in types.views {
		start := result.fields.len
		if view.fields_start >= 0 && view.fields_len >= 0 && view.fields_start <= types.fields.len && view.fields_len <= types.fields.len - view.fields_start {
			for i in view.fields_start .. view.fields_start + view.fields_len {
				field := &types.fields[i]
				pointee := if field.pointee >= 0 && field.pointee < types.views.len {
					types.views[field.pointee].tag
				} else {
					u64(0)
				}
				result.fields << RecordedField{ offset: field.offset, bits: field.bits, kind: field.kind, pointee: pointee, name: field.name.clone() }
			}
		}
		result.views << RecordedView{ tag: view.tag, fields: result.fields.len - start }
	}
}

pub struct MergedStruct {
pub mut:
	tag           u64
	aliases_start int
	aliases_len   int
	fields_start  int
	fields_len    int
}

pub struct MergedField implements IClone {
pub:
	offset  u32
	bits    int
	kind    TypeKind
	float_  bool
	pointee int = -1
	name    string
}

pub struct TagGroup {
pub:
	tag   u64
	group u64
}

pub struct CallerGroup {
pub:
	callee u64
	tag    u64
}

pub struct UnifyStats {
pub mut:
	tags            u32
	structs         u32
	fields          u32
	views           u64
	merged          u32
	refused         u32
	refused_classes u32
	object_pairs    u32
}

pub struct TypeTable implements IClone {
pub mut:
	structs    []MergedStruct
	fields     []MergedField
	aliases    []u64
	groups     []TagGroup
	by_callers []CallerGroup
	stats      UnifyStats
}

pub fn (table &TypeTable) group(tag u64) u64 {
	mut lo := 0
	mut hi := table.groups.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if table.groups[mid].tag < tag { lo = mid + 1 } else { hi = mid }
	}
	return if lo < table.groups.len && table.groups[lo].tag == tag {
		table.groups[lo].group
	} else {
		tag
	}
}

pub fn (table &TypeTable) struct_index(tag u64) ?int {
	mut lo := 0
	mut hi := table.structs.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if table.structs[mid].tag < tag { lo = mid + 1 } else { hi = mid }
	}
	if lo < table.structs.len && table.structs[lo].tag == tag { return lo }
	for i, s in table.structs {
		for k in s.aliases_start .. s.aliases_start + s.aliases_len {
			if k >= 0 && k < table.aliases.len && table.aliases[k] == tag { return i }
		}
	}
	return none
}

pub fn (table &TypeTable) struct_fields(s &MergedStruct) []MergedField {
	if s.fields_start < 0 || s.fields_len < 0 || s.fields_start > table.fields.len || s.fields_len > table.fields.len - s.fields_start {
		return []MergedField{}
	}
	return table.fields[s.fields_start..s.fields_start + s.fields_len].clone()
}

pub fn (table &TypeTable) struct_aliases(s &MergedStruct) []u64 {
	if s.aliases_start < 0 || s.aliases_len < 0 || s.aliases_start > table.aliases.len || s.aliases_len > table.aliases.len - s.aliases_start {
		return []u64{}
	}
	return table.aliases[s.aliases_start..s.aliases_start + s.aliases_len].clone()
}

struct UnifyField {
mut:
	offset  u32
	bits    int
	kind    TypeKind
	float_  bool
	pointee int = -1
	name    int = -1
}

fn (field UnifyField) end() u64 { return u64(field.offset) + u64(field.bits / 8) }

fn (field UnifyField) key() u64 { return (u64(field.offset) << 16) | u64(field.bits) }

// One shared arena of AVL nodes gives ordered lookup without owning pointers.
// Merges move the smaller tree's nodes into the larger tree: O(n log² n).
struct UnifyNode {
mut:
	field  UnifyField
	left   int = -1
	right  int = -1
	height int = 1
	end    u64
}

struct UnifyPair {
	first  int
	second int
	field  bool
}

struct UnifyPass {
	kind   int
	object u64
	offset u64
	tag    u64
	callee u64
}

struct UnifySeed {
	tag   int
	field UnifyField
}

struct UnifyMember {
	owner  int
	offset u64
	callee int
}

struct UnifyNamed {
	name int
	root int
}

struct UnifyAlias {
	structure int
	tag       int
}

struct UnifyObject {
	kind   int
	object u64
	offset u64
	typed  int
	callee u64
}

struct UnifyEvidence {
	callee u64
	group  int
}

struct TypeUnifier {
mut:
	tags       []u64
	indices    map[u64]int
	parents    []int
	groups     []int
	least      []int
	classes    []int
	class_ends []u64
	roots      []int
	counts     []int
	nodes      []UnifyNode
	names      []string
	name_index map[string]int
	queue      []UnifyPair
	passes     []UnifyPass
	stats      UnifyStats
}

pub fn unify_types(records &[]TypeRecord, shapes &map[u64]TypeShape) TypeTable {
	classes := map[int]u32{}
	return unify_types_classes(records, shapes, &classes)
}

// Known class sizes bound absorption; an unknown size uses the class's own views.
pub fn unify_types_classes(records &[]TypeRecord, shapes &map[u64]TypeShape, class_sizes &map[int]u32) TypeTable {
	mut table := TypeTable{}
	build_type_table(records, shapes, class_sizes, mut table)
	return table
}

fn unify_shape_tag(shape TypeShape, slot int) u64 {
	if slot == type_result_slot { return shape.result_tag }
	return if slot >= 0 && slot < 8 { shape.tags[slot] } else { u64(0) }
}

fn build_type_table(records &[]TypeRecord, shapes &map[u64]TypeShape, class_sizes &map[int]u32, mut table TypeTable) {
	mut work := TypeUnifier{}
	mut tags := []u64{}
	mut candidates := []TypeMerge{}
	for record_index in 0 .. records.len {
		r := &(*records)[record_index]
		for pass in r.passes {
			shape := (*shapes)[pass.callee] or { TypeShape{} }
			tag := shape.tags[0]
			if tag != 0 { tags << tag }
			kind := match pass.key.kind {
				.frame { 0 }
				.global { 1 }
				.member { 2 }
				.struct_ { 3 }
			}
			object := match pass.key.kind {
				.frame { u64(record_index) }
				.global { pass.key.address }
				else { pass.key.tag }
			}
			offset := if pass.key.kind == .frame {
				u64(u32(pass.key.offset))
			} else if pass.key.kind == .member {
				u64(pass.key.offset)
			} else {
				u64(0)
			}
			work.passes << UnifyPass{kind, object, offset, tag, pass.callee}
		}
		for view in r.views { tags << view.tag }
		for field in r.fields { if field.pointee != 0 { tags << field.pointee } }
		candidates << r.merges
		work.stats.views += u64(r.views.len)
		for link in r.links {
			shape := (*shapes)[link.callee] or { continue }
			other := unify_shape_tag(shape, link.slot)
			if other != 0 && other != link.tag { candidates << TypeMerge{link.tag, other} }
		}
	}
	work.passes.sort_with_compare(unify_pass_compare)
	mut unique_passes := []UnifyPass{}
	for pass in work.passes {
		if unique_passes.len == 0 || unique_passes[unique_passes.len - 1] != pass {
			unique_passes << pass
		}
	}
	work.passes = unique_passes
	mut objects := []TypeMerge{}
	mut start := 0
	for start < work.passes.len {
		mut end := start + 1
		for end < work.passes.len && unify_same_object(work.passes[start], work.passes[end]) {
			end++
		}
		if work.passes[start].kind == 1 {
			mut first := u64(0)
			for i in start .. end {
				tag := work.passes[i].tag
				if tag == 0 { continue }
				if first == 0 {
					first = tag
				} else if tag != first {
					objects << TypeMerge{first, tag}
				}
			}
		}
		start = end
	}
	objects.sort_with_compare(unify_merge_compare)
	mut object_pairs := []TypeMerge{}
	for pair in objects {
		if object_pairs.len == 0 || object_pairs[object_pairs.len - 1] != pair {
			object_pairs << pair
		}
	}
	work.stats.object_pairs = u32(object_pairs.len)
	for pair in candidates {
		tags << pair.first
		tags << pair.second
	}
	tags.sort()
	for tag in tags {
		if work.tags.len == 0 || work.tags[work.tags.len - 1] != tag {
			work.indices[tag] = work.tags.len
			work.tags << tag
		}
	}
	n := work.tags.len
	work.stats.tags = u32(n)
	work.parents = []int{len: n, init: index}
	work.groups = []int{len: n, init: index}
	work.least = []int{len: n, init: index}
	work.classes = []int{len: n, init: -1}
	work.class_ends = []u64{len: n}
	work.roots = []int{len: n, init: -1}
	work.counts = []int{len: n}
	unify_initial_fields(records, mut work)
	for i in 0 .. n {
		class_id := tag_class(work.tags[i])
		if class_id < 0 { continue }
		work.classes[i] = i
		work.class_ends[i] = if size := (*class_sizes)[class_id] {
			u64(size)
		} else {
			work.tree_end(work.roots[i])
		}
	}
	candidates.sort_with_compare(unify_merge_compare)
	for i, pair in candidates {
		if i > 0 && candidates[i - 1] == pair { continue }
		work.queue << UnifyPair{work.indices[pair.first] or { -1 }, work.indices[pair.second] or { -1 }, false}
	}
	for pair in object_pairs {
		work.queue << UnifyPair{work.indices[pair.first] or { -1 }, work.indices[pair.second] or { -1 }, true}
	}
	unify_run(mut work)
	unify_finish(mut work, mut table)
}

fn unify_initial_fields(records &[]TypeRecord, mut work TypeUnifier) {
	mut seeds := []UnifySeed{}
	for r in records {
		mut at := 0
		for view in r.views {
			index := work.indices[view.tag] or { -1 }
			if view.fields < 0 || at > r.fields.len || view.fields > r.fields.len - at { break }
			if index >= 0 {
				for i in at .. at + view.fields {
					field := &r.fields[i]
					if field.bits <= 0 || field.bits > 65535 || field.bits % 8 != 0 { continue }
					mut name := -1
					if field.name.len > 0 {
						if found := work.name_index[field.name] {
							name = found
						} else {
							name = work.names.len
							work.name_index[field.name.clone()] = name
							work.names << field.name.clone()
						}
					}
					pointee := if field.pointee == 0 {
						-1
					} else {
						work.indices[field.pointee] or { -1 }
					}
					seeds << UnifySeed{index, UnifyField{ offset: field.offset, bits: field.bits, kind: field.kind, float_: field.kind == .float_, pointee: pointee, name: name }}
				}
			}
			at += view.fields
		}
	}
	seeds.sort_with_compare(unify_seed_compare)
	for seed in seeds {
		root := work.roots[seed.tag]
		if found := work.lookup(root, seed.field.key()) {
			work.combine(found, seed.field, false)
			continue
		}
		id := work.nodes.len
		work.nodes << UnifyNode{ field: seed.field, end: seed.field.end() }
		work.roots[seed.tag] = work.insert_node(root, id)
		work.counts[seed.tag]++
	}
}

fn unify_same_object(a UnifyPass, b UnifyPass) bool {
	return a.kind == b.kind && a.object == b.object && a.offset == b.offset
}

fn unify_pass_compare(a &UnifyPass, b &UnifyPass) int {
	if a.kind != b.kind { return if a.kind < b.kind { -1 } else { 1 } }
	if a.object != b.object { return if a.object < b.object { -1 } else { 1 } }
	if a.offset != b.offset { return if a.offset < b.offset { -1 } else { 1 } }
	if a.tag != b.tag { return if a.tag < b.tag { -1 } else { 1 } }
	return if a.callee < b.callee {
		-1
	} else if a.callee > b.callee {
		1
	} else {
		0
	}
}

fn unify_merge_compare(a &TypeMerge, b &TypeMerge) int {
	if a.first != b.first { return if a.first < b.first { -1 } else { 1 } }
	return if a.second < b.second {
		-1
	} else if a.second > b.second {
		1
	} else {
		0
	}
}

fn unify_seed_compare(a &UnifySeed, b &UnifySeed) int {
	if a.tag != b.tag { return if a.tag < b.tag { -1 } else { 1 } }
	if a.field.key() != b.field.key() { return if a.field.key() < b.field.key() { -1 } else { 1 } }
	// NO_TAG sorts last, matching u32::MAX in the source.
	if a.field.pointee == b.field.pointee { return 0 }
	if a.field.pointee < 0 { return 1 }
	if b.field.pointee < 0 { return -1 }
	return if a.field.pointee < b.field.pointee { -1 } else { 1 }
}

fn (work &TypeUnifier) height(node int) int {
	return if node < 0 { 0 } else { work.nodes[node].height }
}

fn (work &TypeUnifier) tree_end(node int) u64 {
	return if node < 0 { u64(0) } else { work.nodes[node].end }
}

fn (mut work TypeUnifier) update_node(node int) {
	left := work.nodes[node].left
	right := work.nodes[node].right
	lh := work.height(left)
	rh := work.height(right)
	work.nodes[node].height = 1 + if lh > rh { lh } else { rh }
	mut end := work.nodes[node].field.end()
	if work.tree_end(left) > end { end = work.tree_end(left) }
	if work.tree_end(right) > end { end = work.tree_end(right) }
	work.nodes[node].end = end
}

fn (mut work TypeUnifier) rotate_right(node int) int {
	left := work.nodes[node].left
	work.nodes[node].left = work.nodes[left].right
	work.nodes[left].right = node
	work.update_node(node)
	work.update_node(left)
	return left
}

fn (mut work TypeUnifier) rotate_left(node int) int {
	right := work.nodes[node].right
	work.nodes[node].right = work.nodes[right].left
	work.nodes[right].left = node
	work.update_node(node)
	work.update_node(right)
	return right
}

fn (mut work TypeUnifier) insert_node(root int, node int) int {
	if root < 0 { return node }
	if work.nodes[node].field.key() < work.nodes[root].field.key() {
		left := work.nodes[root].left
		work.nodes[root].left = work.insert_node(left, node)
	} else {
		right := work.nodes[root].right
		work.nodes[root].right = work.insert_node(right, node)
	}
	work.update_node(root)
	left := work.nodes[root].left
	right := work.nodes[root].right
	balance := work.height(left) - work.height(right)
	if balance > 1 {
		if work.nodes[node].field.key() > work.nodes[left].field.key() {
			work.nodes[root].left = work.rotate_left(left)
		}
		return work.rotate_right(root)
	}
	if balance < -1 {
		if work.nodes[node].field.key() < work.nodes[right].field.key() {
			work.nodes[root].right = work.rotate_right(right)
		}
		return work.rotate_left(root)
	}
	return root
}

fn (work &TypeUnifier) lookup(root int, key u64) ?int {
	mut at := root
	for at >= 0 {
		value := work.nodes[at].field.key()
		if value == key { return at }
		at = if key < value { work.nodes[at].left } else { work.nodes[at].right }
	}
	return none
}

fn (work &TypeUnifier) node_indices(root int) []int {
	mut result := []int{}
	mut stack := []int{}
	mut at := root
	for at >= 0 || stack.len > 0 {
		for at >= 0 {
			stack << at
			at = work.nodes[at].left
		}
		at = stack.pop()
		result << at
		at = work.nodes[at].right
	}
	return result
}

fn (mut work TypeUnifier) combine(node int, incoming UnifyField, link bool) {
	prior := work.nodes[node].field
	if link && prior.pointee >= 0 && incoming.pointee >= 0 && prior.pointee != incoming.pointee {
		work.queue << UnifyPair{prior.pointee, incoming.pointee, true}
	}
	if prior.kind == .unknown {
		work.nodes[node].field.kind = incoming.kind
	} else if incoming.kind != .unknown && incoming.kind != prior.kind {
		work.nodes[node].field.kind = .unknown
	}
	if prior.pointee < 0 { work.nodes[node].field.pointee = incoming.pointee }
	work.nodes[node].field.float_ = prior.float_ || incoming.float_
	if prior.name < 0 { work.nodes[node].field.name = incoming.name }
}

fn unify_find(mut parents []int, index int) int {
	if index < 0 || index >= parents.len { return -1 }
	mut root := index
	for parents[root] != root { root = parents[root] }
	mut at := index
	for parents[at] != at {
		next := parents[at]
		parents[at] = root
		at = next
	}
	return root
}

fn unify_direct(first u64, second u64) bool {
	return tag_owner(first) > 0 && u16(first) < type_result_index && tag_owner(second) > 0 && u16(second) < type_result_index
}

fn (mut work TypeUnifier) join_groups(first int, second int) {
	a := unify_find(mut work.groups, first)
	b := unify_find(mut work.groups, second)
	if a != b && a >= 0 && b >= 0 {
		if a < b { work.groups[b] = a } else { work.groups[a] = b }
	}
}

fn (work &TypeUnifier) compatible_field(root int, field UnifyField) bool {
	// Every source field is at most 16 bytes. Using the augmented maximum end
	// also handles larger future field widths without missing a preceding overlap.
	mut pending := []int{}
	if root >= 0 { pending << root }
	for pending.len > 0 {
		at := pending.pop()
		node := work.nodes[at]
		if node.end <= u64(field.offset) { continue }
		other := node.field
		if other.offset >= field.end() {
			if node.left >= 0 { pending << node.left }
			continue
		}
		if other.end() > u64(field.offset) {
			other_outer := other.offset <= field.offset && other.end() >= field.end()
			field_outer := field.offset <= other.offset && field.end() >= other.end()
			same := other.offset == field.offset && other.bits == field.bits
			kinds := other.kind != .unknown && field.kind != .unknown && other.kind != field.kind
			bad_nesting := !same && ((other_outer && other.kind in [.pointer, .float_]) || (field_outer && field.kind in [
				.pointer,
				.float_,
			]))
			if (!other_outer && !field_outer) || (same && kinds) || bad_nesting { return false }
		}
		if node.left >= 0 { pending << node.left }
		if node.right >= 0 { pending << node.right }
	}
	return true
}

fn (work &TypeUnifier) compatible(big int, nodes &[]int) bool {
	for i in 0 .. nodes.len {
		if !work.compatible_field(big, work.nodes[(*nodes)[i]].field) { return false }
	}
	return true
}

fn (work &TypeUnifier) common(big int, nodes &[]int) bool {
	if big < 0 || nodes.len == 0 { return true }
	for i in 0 .. nodes.len {
		if _ := work.lookup(big, work.nodes[(*nodes)[i]].field.key()) { return true }
	}
	return false
}

fn unify_run(mut work TypeUnifier) {
	mut round := 0
	for {
		before := work.stats.merged
		mut next := 0
		for next < work.queue.len {
			pair := work.queue[next]
			next++
			if pair.first < 0 || pair.second < 0 { continue }
			ra := unify_find(mut work.parents, pair.first)
			rb := unify_find(mut work.parents, pair.second)
			direct := unify_direct(work.tags[pair.first], work.tags[pair.second])
			if ra == rb {
				if direct { work.join_groups(pair.first, pair.second) }
				continue
			}
			big := if work.counts[ra] > work.counts[rb] || (work.counts[ra] == work.counts[rb] && ra < rb) {
				ra
			} else {
				rb
			}
			small := if big == ra { rb } else { ra }
			cb := work.classes[big]
			cs := work.classes[small]
			if cb >= 0 && cs >= 0 {
				work.stats.refused_classes++
				continue
			}
			if (cb >= 0 && work.tree_end(work.roots[small]) > work.class_ends[cb]) || (cs >= 0 && work.tree_end(work.roots[big]) > work.class_ends[cs]) {
				work.stats.refused++
				continue
			}
			nodes := work.node_indices(work.roots[small])
			if !work.compatible(work.roots[big], &nodes) || (!pair.field && !work.common(work.roots[big], &nodes)) {
				work.stats.refused++
				continue
			}
			work.stats.merged++
			if direct { work.join_groups(pair.first, pair.second) }
			for node in nodes {
				field := work.nodes[node].field
				if existing := work.lookup(work.roots[big], field.key()) {
					work.combine(existing, field, true)
				} else {
					work.nodes[node].left = -1
					work.nodes[node].right = -1
					work.nodes[node].height = 1
					work.nodes[node].end = field.end()
					root := work.roots[big]
					work.roots[big] = work.insert_node(root, node)
					work.counts[big]++
				}
			}
			work.roots[small] = -1
			work.counts[small] = 0
			work.parents[small] = big
			if work.least[small] < work.least[big] { work.least[big] = work.least[small] }
			work.classes[big] = if cb >= 0 { cb } else { cs }
		}
		work.queue.clear()
		round++
		if round > 4 || (round > 1 && work.stats.merged == before) { break }
		mut members := []UnifyMember{}
		for pass in work.passes {
			if pass.kind != 2 || pass.tag == 0 { continue }
			owner := work.indices[pass.object] or { continue }
			callee := work.indices[pass.tag] or { continue }
			members << UnifyMember{unify_find(mut work.parents, owner), pass.offset, callee}
		}
		members.sort_with_compare(unify_member_compare)
		mut start := 0
		for start < members.len {
			mut end := start + 1
			for end < members.len && members[end].owner == members[start].owner && members[end].offset == members[start].offset {
				end++
			}
			for i in start + 1 .. end {
				if members[i] == members[i - 1] { continue }
				work.queue << UnifyPair{members[start].callee, members[i].callee, true}
				if round == 1 { work.stats.object_pairs++ }
			}
			start = end
		}
		if work.queue.len == 0 { break }
	}
}

fn unify_member_compare(a &UnifyMember, b &UnifyMember) int {
	if a.owner != b.owner { return if a.owner < b.owner { -1 } else { 1 } }
	if a.offset != b.offset { return if a.offset < b.offset { -1 } else { 1 } }
	return if a.callee < b.callee {
		-1
	} else if a.callee > b.callee {
		1
	} else {
		0
	}
}

fn unify_finish(mut work TypeUnifier, mut table TypeTable) {
	mut roots := []int{len: work.tags.len}
	mut groups := []int{len: work.tags.len}
	mut named := []UnifyNamed{}
	for i in 0 .. work.tags.len {
		roots[i] = unify_find(mut work.parents, i)
		groups[i] = unify_find(mut work.groups, i)
		if roots[i] == i {
			if work.classes[i] >= 0 { work.least[i] = work.classes[i] }
			named << UnifyNamed{work.least[i], i}
		}
		if groups[i] != i { table.groups << TagGroup{work.tags[i], work.tags[groups[i]]} }
	}
	named.sort(a.name < b.name)
	mut struct_of := []int{len: work.tags.len, init: -1}
	for item in named {
		struct_of[item.root] = table.structs.len
		table.structs << MergedStruct{ tag: work.tags[item.name] }
	}
	table.by_callers = unify_by_callers(&work, &roots, &groups)
	mut members := []UnifyAlias{}
	for i, root in roots { members << UnifyAlias{struct_of[root], i} }
	members.sort_with_compare(unify_alias_compare)
	mut m := 0
	for i, item in named {
		start := table.aliases.len
		for m < members.len && members[m].structure == i {
			tag := work.tags[members[m].tag]
			if tag != table.structs[i].tag { table.aliases << tag }
			m++
		}
		table.structs[i].aliases_start = start
		table.structs[i].aliases_len = table.aliases.len - start
		field_start := table.fields.len
		nodes := work.node_indices(work.roots[item.root])
		for node in nodes {
			field := work.nodes[node].field
			pointee := if field.pointee >= 0 { struct_of[roots[field.pointee]] } else { -1 }
			name := if field.name >= 0 { work.names[field.name].clone() } else { '' }
			table.fields << MergedField{ offset: field.offset, bits: field.bits, kind: field.kind, float_: field.float_, pointee: pointee, name: name }
		}
		table.structs[i].fields_start = field_start
		table.structs[i].fields_len = table.fields.len - field_start
	}
	work.stats.structs = u32(table.structs.len)
	work.stats.fields = u32(table.fields.len)
	table.stats = work.stats
}

fn unify_alias_compare(a &UnifyAlias, b &UnifyAlias) int {
	if a.structure != b.structure { return if a.structure < b.structure { -1 } else { 1 } }
	return if a.tag < b.tag {
		-1
	} else if a.tag > b.tag {
		1
	} else {
		0
	}
}

fn unify_by_callers(work &TypeUnifier, roots &[]int, groups &[]int) []CallerGroup {
	mut evidence := []UnifyEvidence{}
	mut objects := []UnifyObject{}
	for pass in work.passes {
		mut typed := -1
		if pass.tag != 0 {
			if index := work.indices[pass.tag] { typed = (*groups)[index] } else { continue }
		}
		mut object := pass.object
		if pass.kind == 2 {
			if owner := work.indices[pass.object] {
				object = u64((*roots)[owner])
			} else {
				continue
			}
		}
		if pass.kind == 3 {
			if pass.tag == 0 {
				if owner := work.indices[pass.object] {
					evidence << UnifyEvidence{pass.callee, (*groups)[owner]}
				}
			}
			continue
		}
		objects << UnifyObject{pass.kind, object, pass.offset, typed, pass.callee}
	}
	objects.sort_with_compare(unify_object_compare)
	mut start := 0
	for start < objects.len {
		mut end := start + 1
		for end < objects.len && objects[end].kind == objects[start].kind && objects[end].object == objects[start].object && objects[end].offset == objects[start].offset {
			end++
		}
		first := objects[start].typed
		mut one := first >= 0
		if one {
			for i in start + 1 .. end {
				if objects[i].typed >= 0 && objects[i].typed != first {
					one = false
					break
				}
			}
		}
		if one {
			for i in start .. end {
				if objects[i].typed < 0 { evidence << UnifyEvidence{objects[i].callee, first} }
			}
		}
		start = end
	}
	evidence.sort_with_compare(unify_evidence_compare)
	mut result := []CallerGroup{}
	start = 0
	for start < evidence.len {
		mut end := start + 1
		mut unique := true
		for end < evidence.len && evidence[end].callee == evidence[start].callee {
			if evidence[end].group != evidence[start].group { unique = false }
			end++
		}
		if unique {
			result << CallerGroup{evidence[start].callee, work.tags[evidence[start].group]}
		}
		start = end
	}
	return result
}

fn unify_object_compare(a &UnifyObject, b &UnifyObject) int {
	if a.kind != b.kind { return if a.kind < b.kind { -1 } else { 1 } }
	if a.object != b.object { return if a.object < b.object { -1 } else { 1 } }
	if a.offset != b.offset { return if a.offset < b.offset { -1 } else { 1 } }
	if a.typed != b.typed {
		if a.typed < 0 { return 1 }
		if b.typed < 0 { return -1 }
		return if a.typed < b.typed { -1 } else { 1 }
	}
	return if a.callee < b.callee {
		-1
	} else if a.callee > b.callee {
		1
	} else {
		0
	}
}

fn unify_evidence_compare(a &UnifyEvidence, b &UnifyEvidence) int {
	if a.callee != b.callee { return if a.callee < b.callee { -1 } else { 1 } }
	return if a.group < b.group {
		-1
	} else if a.group > b.group {
		1
	} else {
		0
	}
}
