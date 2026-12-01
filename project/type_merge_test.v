// SPDX-License-Identifier: MIT
module project

fn test_type_merge_keeps_existing_text_and_completes_forward_declarations() {
	source := 'typedef uint64_t Count; typedef struct Node { Count value; struct Node *next; } Node;'
	destination := 'typedef uint64_t /* local comment */ Count;\nstruct Node;\ntypedef int Local;\n'
	merged := merge_type_headers(&source, &destination, .sysv_amd64) or { panic(err) }
	assert merged.starts_with(destination)
	assert merged.count('Count;') == 1
	assert merged.contains('typedef struct Node { Count value; struct Node *next; } Node;')
	again := merge_type_headers(&source, &merged, .sysv_amd64) or { panic(err) }
	assert again == ''
}

fn test_type_merge_rejects_a_different_existing_definition() {
	source := 'struct Node { int value; }; typedef int Extra;'
	destination := 'struct Node { float value; };'
	if _ := merge_type_headers(&source, &destination, .sysv_amd64) {
		assert false
	}
}

fn test_referenced_type_comparison_handles_recursion_and_unrelated_types() {
	source := 'struct Node { int value; struct Node *next; };'
	same := 'struct Unused { double extra; }; struct Node { int value; struct Node *next; };'
	changed := 'struct Node { unsigned int value; struct Node *next; };'
	left := parse_types_for_target(&source, .sysv_amd64) or { panic(err) }
	middle := parse_types_for_target(&same, .sysv_amd64) or { panic(err) }
	right := parse_types_for_target(&changed, .sysv_amd64) or { panic(err) }
	name := 'Node'
	signature := 'struct Node *read_node(const struct Node *head)'
	builtin := 'uint64_t[3]'
	assert same_named_type(&left, &middle, &name)
	assert same_annotation_signature(&signature, &left, &middle)
	assert !same_annotation_signature(&signature, &left, &right)
	assert same_annotation_type(&builtin, &left, &right)
}
