// vtest vflags: -ownership
module pipeline

import discover
import image
import project
import x86

fn metadata_fixture() Session {
	return Session{
		has_project: true
		project:     project.Project{ sha256: 'a'.repeat(64), verified: true }
		img:         image.Image{
			mappings: [
				image.Mapping{ va: 0x1000, size: 0x1000, readable: true, executable: true },
				image.Mapping{ va: 0x4000, size: 32, readable: true, writable: true },
			]
		}
		program:     discover.Program{
			functions: [
				discover.Function{
					address:      0x1000
					instructions: [
						x86.Instruction{ address: 0x1000 },
						x86.Instruction{ address: 0x1080 },
					]
					references:   [discover.Reference{ target: 0x4000 }]
				},
				discover.Function{
					address:      0x1100
					instructions: [
						x86.Instruction{ address: 0x1100 },
						x86.Instruction{ address: 0x1080 },
					]
				},
				discover.Function{ address: 0x1200, instructions: [x86.Instruction{ address: 0x1200 }], references: [discover.Reference{ target: 0x4000 }] },
			]
		}
	}
}

fn metadata_project(text string) !project.Project {
	mut p := project.Project{ sha256: 'a'.repeat(64), verified: true }
	p.apply(project.parse_record(&text)!)
	return p
}

fn test_incremental_comments_follow_exact_function_instruction_and_global_dependencies() {
	s := metadata_fixture()
	function := metadata_project('{"func":"0x1000","comment":"entry note"}')!
	plan := s.metadata_edit_plan(&function)
	assert plan.safe && plan.indices == [0]
	assert plan.annotations['func:0x1000'].comment == 'entry note'
	assert function.records[0].comment == 'entry note'
	line := metadata_project('{"line":"0x1080","comment":"shared tail"}')!
	lines := s.metadata_edit_plan(&line)
	assert lines.safe && lines.indices == [0, 1]
	global := metadata_project('{"global":"0x4000","comment":"shared global"}')!
	globals := s.metadata_edit_plan(&global)
	assert globals.safe && globals.indices == [0, 2]
}

fn test_incremental_names_and_analysis_require_full_fallback() {
	s := metadata_fixture()
	function := metadata_project('{"func":"0x1000","name":"renamed"}')!
	assert !s.metadata_edit_plan(&function).safe
	global := metadata_project('{"global":"0x4000","type":"int"}')!
	assert !s.metadata_edit_plan(&global).safe
	local := metadata_project('{"local":{"func":"0x1100","param":1},"name":"count"}')!
	plan := s.metadata_edit_plan(&local)
	assert plan.safe && plan.indices == [1]
	changed_types := project.Project{ sha256: 'a'.repeat(64), verified: true, types: 'typedef int foo;' }
	assert !s.metadata_edit_plan(&changed_types).safe
	changed_flow := project.Project{ sha256: 'a'.repeat(64), verified: true, analysis_text: '{}' }
	assert !s.metadata_edit_plan(&changed_flow).safe
}

fn test_incremental_retraction_and_noop_keep_precise_invalidation() {
	mut s := metadata_fixture()
	first := metadata_project('{"func":"0x1000","comment":"note"}')!
	plan := s.metadata_edit_plan(&first)
	s.publish_metadata(first, &plan)!
	assert s.annotations['func:0x1000'].comment == 'note'
	unchanged := s.metadata_edit_plan(&s.project)
	assert unchanged.safe && unchanged.indices.len == 0
	empty := project.Project{ sha256: 'a'.repeat(64), verified: true }
	deleted := s.metadata_edit_plan(&empty)
	assert deleted.safe && deleted.indices == [0]
	bad := metadata_project('{"func":"0x9999","comment":"not a function"}')!
	assert !s.metadata_edit_plan(&bad).safe
	mut stale := metadata_fixture()
	stale.project = metadata_project('{"func":"0x9999","comment":"old binding warning"}')!
	assert !stale.metadata_edit_plan(&empty).safe
}
