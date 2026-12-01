// SPDX-License-Identifier: MIT
module pipeline

import discover
import image

struct AnalyzedImage {
	references   map[string]DiffReference
	instructions map[u64]InstructionFact
}

struct AnalysisDiff {
	references   ?ReferenceDiff
	instructions ?InstructionDiff
}

fn collect_diff_analysis(img &image.Image, opts DiffOptions, start u64, end u64) !AnalyzedImage {
	program := discover.discover(img, &discover.Options{})!
	mut instructions := map[u64]InstructionFact{}
	if opts.instructions {
		collect_diff_instructions(img, &program, diff_origin(img, opts.relative), end, mut instructions)
	}
	return AnalyzedImage{
		references:   if opts.references || opts.stack_references || opts.register_references {
			collect_diff_references(img, &program, opts, start, end)!
		} else {
			map[string]DiffReference{}
		}
		instructions: instructions
	}
}

fn diff_analysis(before &image.Image, after &image.Image, opts DiffOptions, start u64, end u64) !AnalysisDiff {
	left := collect_diff_analysis(before, opts, start, end)!
	right := collect_diff_analysis(after, opts, start, end)!
	return AnalysisDiff{
		references:   if opts.references || opts.stack_references || opts.register_references {
			diff_reference_sets(&left.references, &right.references)
		} else {
			none
		}
		instructions: if opts.instructions {
			diff_instruction_sets(before, after, &left.instructions, &right.instructions, start)
		} else {
			none
		}
	}
}
