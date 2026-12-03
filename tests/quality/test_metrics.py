"""Guard the distinctions that prevent a coverage score becoming a parity claim."""

import copy
import unittest

import metrics


def reference_function(at=0x1000, **extra):
    return {"name": f"f_{at:x}", "entry": at, "selected": True, **extra}


def case(functions=None):
    return {"id": "fixture", "sha256": "a" * 64, "format": "elf",
            "reference": {"source": "independent handwritten fixture", "complete": True,
                          "functions": functions if functions is not None else [reference_function()]}}


def score(functions, references=None):
    return metrics.score(case(references), {"tool": "test", "functions": functions,
        "discovery": {"complete": True, "functions": [{"entry": int(at, 16)} for at in functions]}},
        {"totals": {"matched_samples": 10, "executed_samples": 10, "mismatched_samples": 0, "skipped_samples": 0}})


def baseline_report():
    scored = score({"0x1000": {"status": "ok", "text": "int f(void) { return 7; }", "unknown_effects": 0}})
    return {"measurement_contract": {"schema_version": 1, "samples": 10, "max_functions": 50},
            "results": [{"case_id": "fixture", "tool": "test", "binary_sha256": "a" * 64,
                         "reference_sha256": "b" * 64, "metrics": scored}]}


class DiscoveryTests(unittest.TestCase):
    def test_partial_reference_cannot_label_unmatched_functions_false(self):
        known = {"source": "partial independent symbols", "complete": False,
                 "functions": [reference_function(0x1000), reference_function(0x2000)]}
        observed = {"complete": True, "functions": [{"entry": 0x1000}, {"entry": 0x3000}]}
        result = metrics.discovery_metrics(known, observed)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["missed"], 1)
        self.assertEqual(result["unmatched_discovered"], 1)
        self.assertIsNone(result["false_positives"])
        self.assertIsNone(result["precision"])
        known["complete"] = True
        complete = metrics.discovery_metrics(known, observed)
        self.assertEqual(complete["false_positives"], 1)
        self.assertEqual(complete["precision"], 0.5)

    def test_incomplete_collection_cannot_call_unobserved_entries_missed(self):
        known = {"complete": True, "functions": [reference_function(0x1000), reference_function(0x2000, address_taken=True)]}
        result = metrics.discovery_metrics(known, {"complete": False, "functions": [{"entry": 0x1000}]})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["not_observed"], 1)
        self.assertIsNone(result["missed"])
        self.assertIsNone(result["false_positives"])
        self.assertIsNone(result["address_taken"]["missed"])

    def test_aliases_count_once_and_preserve_size_and_address_taken_evidence(self):
        known = {"complete": True, "functions": [
            reference_function(name="pointer_target", address_taken=True),
            reference_function(name="sized_alias", size=8, address_taken=False),
        ]}
        result = metrics.discovery_metrics(known, {"complete": True, "functions": [
            {"entry": 0x1000, "size": 8}, {"entry": 0x1000, "size": 8}]})
        self.assertEqual(result["reference_functions"], 1)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["duplicate_entries"], 1)
        self.assertEqual(result["boundaries"]["exact"], 1)
        self.assertEqual(result["address_taken"], {"expected": 1, "matched": 1, "missed": 0})

    def test_boundaries_account_for_holes_overlaps_and_exclusive_ends(self):
        known = {"complete": True, "functions": [reference_function(100, ranges=[[100, 104], [108, 112]])]}
        observed = {"complete": True, "functions": [{"entry": 100, "ranges": [[100, 103], [102, 110]]}]}
        result = metrics.discovery_metrics(known, observed)["boundaries"]
        self.assertEqual(result["compared"], 1)
        self.assertEqual(result["different"], 1)
        self.assertEqual(result["undercovered_bytes"], 2)
        self.assertEqual(result["overcovered_bytes"], 4)
        self.assertEqual(metrics.intersection_size([(100, 104)], [(104, 108)]), 0)

    def test_unsized_symbols_are_unmeasured_boundaries(self):
        result = metrics.discovery_metrics({"functions": [reference_function()]},
                                           {"complete": True, "functions": [{"entry": 0x1000, "size": 9}]})
        self.assertEqual(result["boundaries"]["compared"], 0)
        self.assertEqual(result["boundaries"]["exact"], 0)
        self.assertEqual(result["boundaries"]["unmeasured"], 1)


class EvidenceTests(unittest.TestCase):
    def test_missing_empty_and_truncated_output_are_not_responses(self):
        refs = [reference_function(at) for at in (0x1000, 0x2000, 0x3000, 0x4000)]
        functions = {
            "0x1000": {"status": "ok", "text": "int f(void) { return 7; }"},
            "0x2000": {"status": "ok", "text": "   "},
            "0x3000": {"status": "ok", "truncated": True, "text": "int f(void) { return"},
        }
        result = score(functions, refs)["decompilation"]
        self.assertEqual(result["responses"], 1)
        self.assertEqual(result["missing_or_failed"], 3)
        self.assertEqual(result["statuses"]["missing"], 1)
        self.assertEqual(result["statuses"]["empty"], 1)

    def test_unknown_markers_remain_distinct_from_unmarked_coverage(self):
        refs = [reference_function(at) for at in (0x1000, 0x2000, 0x3000, 0x4000)]
        functions = {
            "0x1000": {"status": "ok", "text": "int f(void) { return 7; }"},
            "0x2000": {"status": "ok", "text": 'int f(void) { __unknown("x87"); return 7; }'},
            "0x3000": {"status": "ok", "text": "int f(void) { __indirect_jump(3); }"},
            "0x4000": {"status": "ok", "text": "int f(void) { return 7; }", "unknown_effects": 1},
        }
        result = score(functions, refs)["decompilation"]
        self.assertEqual(result["responses"], 4)
        self.assertEqual(result["unmarked"], 1)
        self.assertEqual(result["marked"], 3)
        self.assertEqual(result["missing_or_failed"], 0)

    def test_instruction_occurrences_deduplicate_and_keep_unclassified_effects(self):
        result = metrics.instruction_metrics({
            "0x1000": {"instructions": [
                {"address": 0x1000, "form": "mov:r64,r64", "unknown": False},
                {"address": 0x1003, "form": "fld1", "unknown": False},
                {"address": 0x1005, "form": "opaque-decoded"}]},
            "0x1003": {"instructions": [{"address": 0x1003, "form": "fld1", "unknown": True}]},
        })
        self.assertEqual(result["instruction_sites"], 3)
        self.assertEqual(result["unknown_sites"], 1)
        self.assertEqual(result["unclassified_sites"], 1)
        self.assertIsNone(result["reported_unknown_effects"])
        self.assertEqual(result["forms"][0]["form"], "fld1")

    def test_cfg_unavailable_or_incomplete_is_not_a_successful_comparison(self):
        refs = [reference_function(cfg={"complete": True, "edges": [{"from": 0x1000, "to": 0x1004}]})]
        for status in ("failed", "skipped", "timeout", "truncated", "incomplete"):
            with self.subTest(status=status):
                result = metrics.control_flow_metrics(refs, {
                    "0x1000": {"cfg_status": status, "cfg": {"edges": []}}})
                self.assertEqual(result["status"], "unmeasured")
                self.assertEqual(result["functions_unavailable"], 1)
                self.assertEqual(result["functions_measured"], 0)
                self.assertEqual(result["edges_expected"], 1)
                self.assertEqual(result["edges_matched"], 0)

    def test_partial_cfg_truth_does_not_call_unlisted_edges_wrong(self):
        reference = reference_function(cfg={"complete": False, "edges": [{"from": 0x1000, "to": 0x1004}]})
        actual = {"0x1000": {"cfg": {"edges": [
            {"from": 0x1000, "to": 0x1004, "kind": "taken"},
            {"from": 0x1000, "to": 0x1008, "kind": "fallthrough"}]}}}
        result = metrics.control_flow_metrics([reference], actual)
        self.assertEqual(result["edges_matched"], 1)
        self.assertEqual(result["edges_missing"], 0)
        self.assertEqual(result["edges_extra"], 0)

    def test_cfg_comparison_ignores_only_harmless_fallthrough_block_splits(self):
        reference = reference_function(cfg={"complete": True, "edges": [
            {"from": 0x1000, "to": 0x1020}, {"from": 0x1000, "to": 0x1030}]})
        graph = {"blocks": [{"address": at} for at in (0x1000, 0x1010, 0x1020, 0x1030)], "edges": [
            {"from": 0x1000, "to": 0x1010, "kind": "fallthrough"},
            {"from": 0x1010, "to": 0x1020, "kind": "computed_jump"},
            {"from": 0x1010, "to": 0x1030, "kind": "computed_jump"}]}
        result = metrics.control_flow_metrics([reference], {"0x1000": {"cfg": graph}})
        self.assertEqual((result['edges_matched'], result['edges_missing'], result['edges_extra']), (2, 0, 0))
        self.assertEqual(len(result['details'][0]['contracted_fallthrough_blocks']), 1)
        for changed in ('jump', 'another_predecessor', 'another_successor'):
            with self.subTest(changed=changed):
                invalid = copy.deepcopy(graph)
                if changed == 'jump':
                    invalid['edges'][0]['kind'] = 'jump'
                elif changed == 'another_predecessor':
                    invalid['edges'].append({'from': 0x1030, 'to': 0x1010, 'kind': 'jump'})
                else:
                    invalid['edges'].append({'from': 0x1000, 'to': 0x1030, 'kind': 'taken'})
                result = metrics.control_flow_metrics([reference], {"0x1000": {"cfg": invalid}})
                self.assertFalse(result['details'][0]['contracted_fallthrough_blocks'])

    def test_undefined_width_is_not_a_recovered_integer_type(self):
        reference = reference_function(expected_signature={"return_type": "uint64_t", "parameters": ["uint64_t"]})
        actual = {"0x1000": {"signature": {"params": [{"type": "undefined8"}], "result": {"type": "undefined8"}}}}
        result = metrics.type_metrics([reference], actual)
        self.assertEqual(result["types_expected"], 2)
        self.assertEqual(result["types_equal"], 0)
        self.assertEqual(metrics.canonical_type("unsigned long", long_bits=32), "u32")
        self.assertEqual(metrics.canonical_type("unsigned long", long_bits=64), "u64")
        self.assertNotEqual(metrics.canonical_type("undefined8"), metrics.canonical_type("uint64_t"))

    def test_stack_expectations_remain_visible_without_signature_recovery(self):
        reference = reference_function(stack_variables=[{"name": "buffer", "offset": -32, "size": 16}],
                                       expected_signature={"return_type": "int", "parameters": []})
        result = metrics.type_metrics([reference], {})
        self.assertEqual(result["functions_unavailable"], 1)
        self.assertEqual(result["stack_variables_expected"], 1)
        self.assertEqual(result["stack_variables_matched"], 0)

    def test_stale_reviews_and_unfilled_templates_are_not_human_evidence(self):
        text = "int f(void) { return 7; }"
        review = {"case_id": "fixture", "tool": "test", "address": "0x1000", "binary_sha256": "a" * 64,
                  "text_sha256": metrics.digest_text(text), "reviewer": "analyst", "reviewed_at": "2026-12-02",
                  "ratings": {"structure": 4}, "corrections_needed": 1}
        stale_binary = {**review, "binary_sha256": "b" * 64}
        stale_text = {**review, "text_sha256": metrics.digest_text(text + "\n")}
        template = {**review, "ratings": {}, "corrections_needed": None, "reviewer": "", "reviewed_at": ""}
        result = metrics.review_metrics(case(), "test", {"0x1000": {"text": text}},
                                        [review, stale_binary, stale_text, template])
        self.assertEqual(result["status"], "reviewed")
        self.assertEqual(len(result["reviews"]), 1)
        self.assertEqual(len(result["stale_reviews"]), 2)
        empty = metrics.review_metrics(case(), "test", {"0x1000": {"text": text}}, [template])
        self.assertEqual(empty["status"], "unreviewed")

    def test_absent_pseudocode_cannot_receive_a_completed_human_review(self):
        review = {"case_id": "fixture", "tool": "test", "address": "0x1000", "binary_sha256": "a" * 64,
                  "text_sha256": metrics.digest_text(""), "reviewer": "analyst", "reviewed_at": "2026-12-02",
                  "ratings": {"structure": 4}}
        result = metrics.review_metrics(case(), "test", {}, [review])
        self.assertEqual(result["status"], "unreviewed")
        self.assertEqual(result["reviews"], [])


class BaselineTests(unittest.TestCase):
    def test_changed_contract_or_binary_or_reference_are_incomparable(self):
        old = baseline_report()
        for field in ("measurement_contract", "binary_sha256", "reference_sha256"):
            with self.subTest(field=field):
                current = copy.deepcopy(old)
                if field == "measurement_contract":
                    current[field]["samples"] = 11
                else:
                    current["results"][0][field] = "c" * 64
                result = metrics.compare_baseline(current, old)
                self.assertEqual(result["compared"], 0)
                self.assertTrue(result["incomparable"])
                self.assertFalse(result["regressions"])

    def test_new_missing_unknown_and_skipped_executions_are_regressions(self):
        old = baseline_report()
        current = copy.deepcopy(old)
        scores = current["results"][0]["metrics"]
        scores["discovery"]["matched"] = 0
        scores["decompilation"].update(unmarked=0, marked=1, missing_or_failed=1)
        scores["instruction_semantics"]["unknown_sites"] = 1
        scores["behavior"]["totals"].update(matched_samples=0, executed_samples=0, skipped_samples=10)
        result = metrics.compare_baseline(current, old)
        self.assertEqual(result["status"], "regressed")
        failed = {row["metric"] for row in result["regressions"]}
        self.assertTrue({"discovery.matched", "decompilation.unmarked", "decompilation.marked",
                         "decompilation.missing_or_failed", "instruction_semantics.unknown_sites",
                         "behavior.matched_samples", "behavior.executed_samples", "behavior.skipped_samples"} <= failed)

    def test_missing_case_or_tool_does_not_look_unchanged(self):
        old = baseline_report()
        current = copy.deepcopy(old)
        current["results"] = []
        result = metrics.compare_baseline(current, old)
        self.assertNotEqual(result["status"], "unchanged_or_improved")
        self.assertTrue(result["regressions"] or result["incomparable"])

    def test_improvement_keeps_the_same_measurement_denominator(self):
        old = baseline_report()
        old["results"][0]["metrics"]["decompilation"].update(unmarked=0, marked=1)
        result = metrics.compare_baseline(baseline_report(), old)
        self.assertEqual(result["status"], "unchanged_or_improved")
        self.assertEqual(result["compared"], 1)
        self.assertFalse(result["regressions"])

    def test_equal_totals_cannot_hide_a_different_missing_function(self):
        old = baseline_report()
        old['results'][0]['metrics']['discovery']['missing_entries'] = ['0x2000']
        current = copy.deepcopy(old)
        current['results'][0]['metrics']['discovery']['missing_entries'] = ['0x1000']
        result = metrics.compare_baseline(current, old)
        self.assertTrue(any(row['metric'] == 'discovery.function_observed'
                            and row['address'] == '0x1000' for row in result['regressions']))

    def test_one_output_improvement_cannot_pay_for_another_regression(self):
        old = baseline_report()
        old['results'][0]['metrics']['decompilation']['functions'] = [
            {'address': '0x1000', 'status': 'ok'}, {'address': '0x2000', 'status': 'marked'}]
        current = copy.deepcopy(old)
        current['results'][0]['metrics']['decompilation']['functions'] = [
            {'address': '0x1000', 'status': 'marked'}, {'address': '0x2000', 'status': 'ok'}]
        result = metrics.compare_baseline(current, old)
        self.assertTrue(any(row['metric'] == 'decompilation.function_status'
                            and row['address'] == '0x1000' for row in result['regressions']))

    def test_type_boundary_and_cfg_regressions_remain_function_specific(self):
        old = baseline_report()
        score = old['results'][0]['metrics']
        score['types']['details'] = [{'address': '0x1000', 'types_equal': 3},
                                     {'address': '0x2000', 'types_equal': 1}]
        score['discovery']['boundaries']['functions'] = [
            {'address': '0x1000', 'missing_bytes': 0, 'extra_bytes': 0},
            {'address': '0x2000', 'missing_bytes': 4, 'extra_bytes': 0}]
        score['control_flow']['details'] = [
            {'address': '0x1000', 'missing': [], 'extra': []},
            {'address': '0x2000', 'missing': [['0x2000', '0x2004']], 'extra': []}]
        current = copy.deepcopy(old)
        score = current['results'][0]['metrics']
        score['types']['details'][0]['types_equal'] = 2
        score['types']['details'][1]['types_equal'] = 2
        score['discovery']['boundaries']['functions'][0]['missing_bytes'] = 4
        score['discovery']['boundaries']['functions'][1]['missing_bytes'] = 0
        score['control_flow']['details'][0]['missing'] = [['0x1000', '0x1004']]
        score['control_flow']['details'][1]['missing'] = []
        result = metrics.compare_baseline(current, old)
        failed = {row['metric'] for row in result['regressions']}
        self.assertTrue({'types.function_types_equal', 'discovery.function_boundary_missing_bytes',
                         'control_flow.function_missing_edges'} <= failed)


if __name__ == "__main__":
    unittest.main()
