"""Runner integration tests with deterministic adapters and independent facts.

The adapters are substituted so these policy/reporting checks need neither V nor
Ghidra. Adapter protocols and source execution have their own integration tests.
"""

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run as runner


class RunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        binary = self.root / "fixture.bin"
        binary.write_bytes(b"independent fixture identity")
        self.corpus = {"schema_version": 1, "profile": "test", "cases": [{
            "id": "case-a", "binary": str(binary), "sha256": runner.corpus.sha256(binary),
            "architecture": "x86_64", "format": "elf", "language": "c", "compiler": "test", "opt": "O2",
            "reference": {"source": "independent hand-encoded fixture", "complete": True, "functions": [{
                "name": "bench_mix", "entry": 0x1000, "ranges": [[0x1000, 0x1008]],
                "selected": True, "oracle": "bench_mix", "tags": ["switch"],
            }]},
        }], "skipped": [], "failures": []}
        self.text = "uint64_t bench_mix(uint64_t value) { return value; }"
        self.tool_calls = {"decomp": 0, "ghidra": 0}
        self.fail_later_decomp = False
        self.fail_later_behavior = False
        self.available_tools = set()
        self.addCleanup(patch.stopall)
        self.builder = patch.object(runner.corpus, "build_corpus", side_effect=lambda *a, **k: copy.deepcopy(self.corpus)).start()
        patch.object(runner.flow, "build_flow_corpus", return_value=[]).start()
        patch.object(runner, "environment", return_value={"git": {"revision": "test-revision"}, "tools": {}}).start()
        patch.object(runner, "executable", side_effect=lambda name: str(name) if name in self.available_tools else None).start()
        self.decomp = patch.object(runner.adapters, "run_decomp", side_effect=lambda *a, **k: self.adapter("decomp", *a, **k)).start()
        self.ghidra = patch.object(runner.adapters, "run_ghidra", side_effect=lambda *a, **k: self.adapter("ghidra", *a, **k)).start()
        self.behavior = patch.object(runner.behavior, "run_behavior", side_effect=self.source_oracle).start()

    def adapter(self, tool, executable, binary, output, **options):
        self.tool_calls[tool] += 1
        number = self.tool_calls[tool]
        duration = (1.0, 3.0, 2.0)[(number - 1) % 3]
        observation = {
            "tool": tool, "status": "ok", "discovery": {"complete": True, "status": "ok", "functions": [
                {"address": "0x1000", "name": "bench_mix", "ranges": [[0x1000, 0x1008]]}]},
            "functions": {"0x1000": {"status": "ok", "text": self.text, "unknown_effects": 0}},
            "timing": {"wall_seconds": duration, "discovery_seconds": 0.2, "warm_decompile_seconds": [0.01]},
            "memory": {"status": "measured", "peak_rss_bytes": 1024},
        }
        if self.fail_later_decomp and tool == "decomp" and number > 1:
            observation = runner.skipped_observation(tool, "later fresh-process failure")
            observation["status"] = "failed"
        self.assertEqual(options["entries"], [0x1000])
        runner.write_json(Path(output) / "observation.json", observation)
        return observation

    def source_oracle(self, case, observation, output, *, samples, **options):
        matched = observation.get("status") == "ok" and observation.get("functions", {}).get("0x1000", {}).get("status") == "ok"
        failure = self.fail_later_behavior and observation.get("tool") == "decomp" and self.tool_calls["decomp"] > 1
        matched = matched and not failure
        planned = samples * 2
        count = planned if matched else 0
        state = "mismatch" if failure else "passed" if matched else "skipped"
        executed = 1 if failure else count
        return {
            "status": "failed" if failure else "ok" if matched else "skipped", "functions": [{"name": "bench_mix", "status": state,
                "reason": "matched independent source" if matched else "no successful exact-entry decompilation"}],
            "totals": {"planned_samples": planned, "matched_samples": count, "executed_samples": executed,
                       "mismatched_samples": int(failure), "skipped_samples": planned - executed,
                       "failed_functions": int(failure), "statuses": {state: 1}},
        }

    def invoke(self, name="output", *arguments):
        output = self.root / name
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = runner.main(["--out", str(output), "--decomp", "fake-decomp", "--ghidra", "fake-ghidra",
                                "--samples", "8", *arguments])
        return code, output

    def report(self, output):
        return json.loads((output / "report.json").read_text())

    def enable_tools(self):
        self.available_tools = {"fake-decomp", "fake-ghidra"}

    def test_missing_tools_generate_explicit_skipped_evidence(self):
        code, output = self.invoke()
        self.assertEqual(code, 0)  # Recording evidence is allowed without acceptance gates.
        report = self.report(output)
        self.assertEqual(len(report["results"]), 2)
        for result in report["results"]:
            self.assertEqual(result["status"], "skipped")
            self.assertFalse(result["metrics"]["discovery"]["discovery_complete"])
            self.assertIsNone(result["metrics"]["discovery"]["false_positives"])
            self.assertEqual(result["metrics"]["decompilation"]["responses"], 0)
            self.assertEqual(result["metrics"]["behavior"]["totals"]["matched_samples"], 0)
            self.assertEqual(result["metrics"]["behavior"]["totals"]["skipped_samples"], 16)
            self.assertTrue(Path(result["runs"][0]["observation"]).is_file())
        self.assertIn("skipped", (output / "scorecard.md").read_text())
        self.decomp.assert_not_called()
        self.ghidra.assert_not_called()

    def test_required_tools_and_complete_behavior_cannot_pass_when_tools_are_missing(self):
        code, output = self.invoke("required", "--require-comparison", "--require-complete-behavior")
        self.assertEqual(code, 1)
        gates = {row["name"]: row["passed"] for row in self.report(output)["gates"]}
        self.assertFalse(gates["required tool workflows"])
        self.assertFalse(gates["complete planned behavior"])

    def test_build_only_writes_corpus_and_never_invokes_analysis(self):
        self.enable_tools()
        code, output = self.invoke("built", "--build-only")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads((output / "corpus.json").read_text())["cases"]), 1)
        self.assertFalse((output / "report.json").exists())
        self.decomp.assert_not_called()
        self.ghidra.assert_not_called()
        self.behavior.assert_not_called()
        self.corpus["skipped"] = [{"id": "unavailable-target", "status": "skipped", "reason": "compiler unavailable"}]
        code, _ = self.invoke("incomplete-build", "--build-only", "--require-full-matrix")
        self.assertEqual(code, 1)

    def test_decomp_canary_requires_executed_behavior_without_ghidra(self):
        self.available_tools = {'fake-decomp'}
        code, output = self.invoke('canary', '--tool', 'decomp', '--require-decomp',
                                   '--require-complete-behavior', '--fail-on-behavior-failure')
        self.assertEqual(code, 0)
        report = self.report(output)
        self.assertEqual([row['tool'] for row in report['results']], ['decomp'])
        self.assertEqual(report['results'][0]['metrics']['behavior']['totals']['matched_samples'], 16)
        self.ghidra.assert_not_called()

    def test_comparison_cannot_omit_one_tool(self):
        with self.assertRaises(SystemExit) as error:
            self.invoke('omitted', '--tool', 'decomp', '--require-comparison')
        self.assertEqual(error.exception.code, 2)

    def test_complete_behavior_cannot_pass_a_skipped_canary(self):
        code, output = self.invoke('skipped-canary', '--tool', 'decomp', '--require-decomp',
                                   '--require-complete-behavior')
        self.assertEqual(code, 1)
        gates = {row['name']: row['passed'] for row in self.report(output)['gates']}
        self.assertFalse(gates['complete planned behavior'])
        self.assertFalse(gates['required tool workflows'])

    def test_required_tool_gate_rejects_a_missing_result_row(self):
        self.enable_tools()
        _, output = self.invoke('missing-row')
        report = self.report(output)
        report['results'] = [row for row in report['results'] if row['tool'] == 'ghidra']
        args = runner.parser().parse_args(['--require-comparison'])
        gates = runner.acceptance_gates(args, report)
        self.assertFalse(gates[0]['passed'])
        self.assertIn('case-a/decomp (missing)', gates[0]['reason'])

    def test_repeat_timings_aggregate_without_multiplying_behavioral_denominator(self):
        self.enable_tools()
        code, output = self.invoke("repeat", "--repeats", "3", "--require-comparison", "--require-complete-behavior")
        self.assertEqual(code, 0)
        report = self.report(output)
        for result in report["results"]:
            self.assertEqual(result["repeats"]["count"], 3)
            self.assertTrue(result["repeats"]["quality_stable"])
            self.assertEqual(result["repeats"]["cold_workflow_seconds"]["median"], 2.0)
            self.assertEqual(len(result["runs"]), 3)
            self.assertEqual(result["metrics"]["behavior"]["totals"]["planned_samples"], 16)
            self.assertEqual(result["metrics"]["behavior"]["totals"]["matched_samples"], 16)
        self.assertEqual(self.behavior.call_count, 6)
        self.assertEqual(sum(row["metrics"]["behavior"]["totals"]["matched_samples"] for row in report["results"]), 32)

    def test_failed_later_repeat_must_fail_required_workflow_gate(self):
        self.enable_tools()
        self.fail_later_decomp = True
        code, output = self.invoke("unstable", "--repeats", "2", "--require-decomp")
        report = self.report(output)
        decomp = next(row for row in report["results"] if row["tool"] == "decomp")
        self.assertFalse(decomp["repeats"]["quality_stable"])
        self.assertEqual(code, 1)
        self.assertFalse(report["gates"][0]["passed"])

    def test_nonmatching_or_empty_case_filter_is_an_error_in_all_modes(self):
        for index, arguments in enumerate((("--case", "does-not-exist*"), ("--case", ""),
                                            ("--case", "does-not-exist*", "--build-only"))):
            with self.subTest(arguments=arguments):
                code, output = self.invoke(f"empty-{index}", *arguments)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads((output / "corpus.json").read_text())["cases"], [])
        self.decomp.assert_not_called()

    def test_failed_behavior_in_later_repeat_fails_behavior_gates(self):
        self.enable_tools()
        self.fail_later_behavior = True
        code, output = self.invoke("unstable-behavior", "--repeats", "2", "--fail-on-behavior-failure", "--require-complete-behavior")
        self.assertEqual(code, 1)
        report = self.report(output)
        decomp = next(row for row in report["results"] if row["tool"] == "decomp")
        self.assertFalse(decomp["repeats"]["quality_stable"])
        self.assertEqual(decomp["metrics"]["behavior"]["totals"]["matched_samples"], 16)
        gates = {row["name"]: row["passed"] for row in report["gates"]}
        self.assertFalse(gates["independent behavior"])
        self.assertFalse(gates["complete planned behavior"])

    def test_existing_nonempty_output_is_not_overwritten(self):
        output = self.root / "occupied"
        output.mkdir()
        evidence = output / "report.json"
        evidence.write_text("existing evidence\n")
        with self.assertRaises(SystemExit) as raised:
            self.invoke("occupied")
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(evidence.read_text(), "existing evidence\n")
        self.builder.assert_not_called()

    def test_output_path_collision_with_file_is_a_clean_argument_error(self):
        evidence = self.root / "occupied-file"
        evidence.write_text("existing evidence\n")
        with self.assertRaises(SystemExit) as raised:
            self.invoke("occupied-file")
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(evidence.read_text(), "existing evidence\n")

    def test_baseline_gate_rejects_disappearing_case_tool_rows(self):
        self.enable_tools()
        self.corpus["cases"].append({**copy.deepcopy(self.corpus["cases"][0]), "id": "case-b"})
        code, initial = self.invoke("baseline")
        self.assertEqual(code, 0)
        code, current = self.invoke("after-removal", "--case", "case-a", "--baseline", str(initial / "report.json"), "--fail-on-regression")
        self.assertEqual(code, 1)
        report = self.report(current)
        missing = [row for row in report["baseline"]["regressions"] if row["metric"] == "measurement_present"]
        self.assertEqual({(row["case_id"], row["tool"]) for row in missing}, {("case-b", "decomp"), ("case-b", "ghidra")})
        self.assertFalse(report["gates"][0]["passed"])

    def test_review_templates_bind_binary_and_exact_text_and_stale_reviews_are_rejected(self):
        self.enable_tools()
        code, output = self.invoke("review-source")
        self.assertEqual(code, 0)
        review_path = output / "review-template.json"
        reviews = json.loads(review_path.read_text())
        self.assertEqual(len(reviews["reviews"]), 2)
        for row in reviews["reviews"]:
            self.assertEqual(row["binary_sha256"], self.corpus["cases"][0]["sha256"])
            self.assertEqual(row["text_sha256"], runner.metrics.digest_text(self.text))
            self.assertEqual(row["ratings"], {})
            self.assertIsNone(row["corrections_needed"])
            row.update(reviewer="analyst", reviewed_at="2026-12-02", ratings={"structure": 4}, corrections_needed=0)
        review_path.write_text(json.dumps(reviews))
        code, reviewed = self.invoke("reviewed", "--reviews", str(review_path))
        self.assertEqual(code, 0)
        self.assertTrue(all(row["metrics"]["readability"]["human"]["status"] == "reviewed" for row in self.report(reviewed)["results"]))
        self.text += "\n/* changed pseudocode */\n"
        code, stale = self.invoke("stale", "--reviews", str(review_path))
        self.assertEqual(code, 0)
        for result in self.report(stale)["results"]:
            human = result["metrics"]["readability"]["human"]
            self.assertEqual(human["status"], "unreviewed")
            self.assertEqual(len(human["stale_reviews"]), 1)

    def test_invalid_sampling_and_regression_arguments_fail_before_writing(self):
        for arguments in (("--repeats", "0"), ("--samples", "0"), ("--timeout", "0"),
                          ("--max-functions", "0"), ("--seed", "-1"), ("--fail-on-regression",)):
            with self.subTest(arguments=arguments):
                with self.assertRaises(SystemExit) as raised:
                    self.invoke("bad-arguments", *arguments)
                self.assertEqual(raised.exception.code, 2)
                self.assertFalse((self.root / "bad-arguments").exists())


if __name__ == "__main__":
    unittest.main()
