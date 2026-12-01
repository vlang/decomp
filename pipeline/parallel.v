module pipeline

import arrays.parallel

pub struct Outcome {
pub:
	index  int
	result Result
	error  string
}

// The session is borrowed and immutable for the complete joined map. Each worker
// owns its function-local IR and output. amap preserves the input address order.
pub fn (s &Session) decompile_many(indices &[]int, jobs int) []Outcome {
	prepared := s.prepare(indices) or {
		mut failed := []Outcome{}
		for index in *indices { failed << Outcome{ index: index, error: err.msg() } }
		return failed
	}
	return s.decompile_many_prepared(indices, jobs, &prepared, true)
}

// Reuse facts from this immutable session across bounded output batches. Workers
// borrow the same preparation and own only their function-local results.
pub fn (s &Session) decompile_many_using(indices &[]int, jobs int, prepared &Prepared) []Outcome {
	return s.decompile_many_prepared(indices, jobs, prepared, true)
}

// decompile_many_prepared renders a batch using immutable retained facts. With
// headers=true each result includes the shared type declarations. With
// headers=false callers store or count prepared.declarations.text once; function
// comments, bodies, facts, verification results and errors are unchanged.
pub fn (s &Session) decompile_many_prepared(indices &[]int, jobs int, prepared &Prepared, headers bool) []Outcome {
	return parallel.amap(*indices, fn [s, prepared, headers] (index int) Outcome {
		result := s.decompile_prepared(index, prepared, headers) or { return Outcome{ index: index, error: err.msg() } }
		return Outcome{ index: index, result: result }
	}, workers: jobs)
}
