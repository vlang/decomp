// SPDX-License-Identifier: MIT
module pipeline

import crypto.sha256
import project

// Analyst decisions are bound to the exact source and destination images.
// Accepted pairs take precedence; rejected pairs never return as automatic matches.
pub fn compare_reviewed(before &Session, after &Session, decisions &[]project.MatchDecision) !ProgramComparison {
	if decisions.len == 0 { return compare(before, after) }
	baseline := compare(before, after)!
	before_hash := sha256.sum(before.img.source_bytes()).hex()
	after_hash := sha256.sum(after.img.source_bytes()).hex()
	before_input := before.img.input_identity()
	after_input := after.img.input_identity()
	mut left_indices := map[string]int{}
	mut right_indices := map[string]int{}
	for i, function in before.program.functions { left_indices['0x${function.address:x}'] = i }
	for i, function in after.program.functions { right_indices['0x${function.address:x}'] = i }
	mut pairs := []int{len: before.program.functions.len, init: -1}
	mut used := []bool{len: after.program.functions.len}
	mut rejected := map[string]bool{}
	mut evidence := map[int]string{}
	mut relevant := false
	for decision in *decisions {
		if decision.before_sha256 != before_hash || decision.after_sha256 != after_hash { continue }
		if decision.before_input_identity != before_input
			&& (decision.before_input_identity != '' || before.img.requires_input_identity()) {
			continue
		}
		if decision.after_input_identity != after_input
			&& (decision.after_input_identity != '' || after.img.requires_input_identity()) {
			continue
		}
		relevant = true
		left := left_indices[decision.before] or { return error('saved match source ${decision.before} is not a function entry') }
		right := right_indices[decision.after] or { return error('saved match destination ${decision.after} is not a function entry') }
		if decision.action == 'reject' {
			rejected['${left}:${right}'] = true
			continue
		}
		if decision.action != 'accept' { continue }
		if pairs[left] >= 0 || used[right] {
			return error('saved accepted matches are not one-to-one')
		}
		pairs[left] = right
		used[right] = true
		evidence[left] = 'user_accepted'
	}
	if !relevant { return baseline }
	for row in baseline.functions {
		if row.status != 'matched' { continue }
		left_function := row.before or { continue }
		right_function := row.after or { continue }
		left := left_indices[left_function.address]
		right := right_indices[right_function.address]
		if pairs[left] >= 0 || used[right] || '${left}:${right}' in rejected { continue }
		pairs[left] = right
		used[right] = true
		evidence[left] = row.evidence.clone()
	}
	left_keys := comparison_keys(before)
	right_keys := comparison_keys(after)
	mut rows := []FunctionComparison{}
	for i, function in before.program.functions {
		if pairs[i] >= 0 {
			right := pairs[i]
			rows << FunctionComparison{
				before:   comparison_function(&function)
				after:    comparison_function(&after.program.functions[right])
				status:   'matched'
				evidence: evidence[i].clone()
				code:     comparison_code(&left_keys[i], &right_keys[right])
				moved:    function.address != after.program.functions[right].address
			}
		} else {
			rows << FunctionComparison{ before: comparison_function(&function), status: 'removed', evidence: 'none' }
		}
	}
	for i, function in after.program.functions {
		if !used[i] {
			rows << FunctionComparison{ after: comparison_function(&function), status: 'added', evidence: 'none' }
		}
	}
	return ProgramComparison{
		before:       baseline.before.clone()
		after:        baseline.after.clone()
		architecture: baseline.architecture.clone()
		abi:          baseline.abi.clone()
		functions:    rows
	}
}
