"""Regressions for discovery isolation, accounting, pagination, and timeouts."""

import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

import adapters


FAKE_RESIDENT = r'''
import json, pathlib, sys, time
mode = MODE
if mode == "memory_diagnostic": print("double string.free detected", file=sys.stderr, flush=True)
token = 0
note = None
functions = [dict(address="0x1000", name="first", size=2),
             dict(address="0x2000", name="second", size=2)]
for line in sys.stdin:
    request = json.loads(line)
    op = request["op"]
    if mode == "slow": time.sleep(20)
    if op == "functions":
        cursor = request["cursor"]
        if mode == "partial_exit" and cursor: sys.exit(7)
        result = dict(functions=functions[cursor:cursor + 1], total=2,
                      next=cursor + 1 if cursor == 0 else None)
        if mode == "stalled_page": result["next"] = 0
    elif op in ("decompile", "ir"):
        entry = request["address"]
        if mode == "reject_decompile" and op == "decompile":
            print(json.dumps(dict(id=request["id"], ok=False, token=token,
                                  error={"message":"deliberate decompile rejection"})), flush=True)
            continue
        text = "uint64_t f(uint64_t x) { return x; }\n"
        if note: text = "// " + note + "\n" + text
        if op == "ir": text = "    v3:i0 = unknown site=0  // " + entry + "\n"
        if op == "ir" and mode == "named_intrinsics":
            text = ("v1:i64 = intrinsic name=arm64_pacia, model=external, v0 // " + entry + "\n"
                    "v2:i64 = intrinsic name=pdep, model=portable, v0 // " + entry + "\n")
        if op == "ir" and mode == "legacy_intrinsic":
            text = "v1:i64 = intrinsic // " + entry + "\n"
        result = dict(address=entry, text=text, truncated=False, next_offset=None,
                      unknown_effects=1, diagnostics=[], signature={"text":"uint64_t f(uint64_t x)"},
                      project={"comment":note})
        if mode == "utf8" and op == "decompile":
            result["text"] = "μ" if request["offset"] == 0 else " tail"
            result["truncated"] = request["offset"] == 0
            result["next_offset"] = 2 if request["offset"] == 0 else None
        if mode == "bad_utf8_offset" and op == "decompile":
            result.update(text="μ", truncated=True, next_offset=1)
        if mode == "wrong_entry" and op == "decompile": result["address"] = "0x9999"
    elif op == "cfg":
        entry = request["address"]
        result = dict(address=entry, name="f", edges=[], blocks=[dict(address=entry,
            end_address=hex(int(entry,16)+2), end="ret", unresolved=False,
            instructions=[dict(address=entry,text="ret")])])
    elif op == "instruction_info":
        result = dict(address=request["address"], mnemonic="ret", encoding="legacy", hex="c3",
                      length=1, operands=[], prefixes=[], unsupported=False)
    elif op == "project_init":
        token += 1
        result = {"created":"disposable"}
    elif op == "annotate":
        note = request["record"]["comment"]
        token += 1
        result = {"written":1}
    elif op == "changes_since":
        result = dict(functions=[functions[0]], removed=[], next=None, confirmed=True)
    else:
        raise RuntimeError(op)
    reply = dict(id=request["id"], ok=True, result=result, token=token)
    if mode == "wrong_id": reply["id"] += 1
    print(json.dumps(reply), flush=True)
'''


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.binary = self.root / "fixture.bin"
        self.binary.write_bytes(b"original binary bytes")

    def tearDown(self):
        self.temporary.cleanup()

    def tool(self, mode="normal"):
        path = self.root / f"tool-{mode}"
        path.write_text(f"#!{sys.executable}\n" + FAKE_RESIDENT.replace("MODE", repr(mode), 1))
        path.chmod(0o755)
        return path

    def run_tool(self, mode="normal", **kwargs):
        return adapters.run_decomp(self.tool(mode), self.binary, self.root / "output", **kwargs)

    def test_discovery_is_complete_before_reference_filter_and_never_seeded(self):
        result = self.run_tool(entries=[0x2000, 0x9999])
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["discovery"]["complete"])
        self.assertEqual(len(result["discovery"]["functions"]), 2)
        self.assertEqual(result["functions"]["0x9999"]["status"], "missing")
        self.assertEqual(result["functions"]["0x1000"]["status"], "skipped")
        self.assertEqual(result["functions"]["0x2000"]["status"], "ok")
        requests = [json.loads(line) for line in (self.root / "output" / "requests.jsonl").read_text().splitlines()]
        self.assertEqual([row["op"] for row in requests[:2]], ["functions", "functions"])
        self.assertTrue(all("address" not in row for row in requests[:2]))
        self.assertFalse(any(row.get("address") == "0x9999" for row in requests))
        self.assertFalse(any(row["op"] in ("annotate", "analysis_override", "project_init") for row in requests))
        function = result["functions"]["0x2000"]
        self.assertTrue(function["warm_decompile"]["text_identical"])
        self.assertTrue(function["instructions"][0]["unknown"])
        self.assertEqual(function["instructions"][0]["bytes"], "c3")
        self.assertEqual(function["instruction_summary"]["unknown_instructions"], 1)
        self.assertFalse(function["instruction_summary"]["independently_validated"])

    def test_limit_preserves_skipped_denominator(self):
        result = self.run_tool(max_functions=1)
        self.assertEqual(result["selection"], {"discovered":2,"requested":2,"selected":1,"max_functions":1})
        self.assertEqual(result["functions"]["0x2000"]["status"], "skipped")
        self.assertIn("max_functions", result["functions"]["0x2000"]["reason"])

    def test_failed_decompile_still_exports_instruction_semantics(self):
        result = self.run_tool("reject_decompile", max_functions=1)
        function = result["functions"]["0x1000"]
        self.assertEqual(function["status"], "failed")
        self.assertEqual(function["cfg"]["status"], "ok")
        self.assertEqual(function["instruction_summary"]["unknown_instructions"], 1)

    def test_nonprogressing_discovery_does_not_look_complete(self):
        result = self.run_tool("stalled_page")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["discovery"]["complete"])
        self.assertEqual(len(result["discovery"]["functions"]), 1)
        self.assertEqual(result["functions"], {})

    def test_process_exit_preserves_partial_discovery(self):
        result = self.run_tool("partial_exit")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["discovery"]["complete"])
        self.assertEqual(len(result["discovery"]["functions"]), 1)
        self.assertEqual(result["returncode"], 7)

    def test_zero_exit_memory_diagnostic_cannot_pass_quality_gate(self):
        result = self.run_tool("memory_diagnostic", max_functions=1)
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["discovery"]["complete"])
        self.assertIn("memory diagnostic", result["reason"])
        self.assertEqual(result["runtime_diagnostics"], ["double string.free detected"])

    def test_utf8_pages_use_byte_offsets_and_export_complete_text(self):
        result = self.run_tool("utf8", max_functions=1)
        self.assertEqual(result["functions"]["0x1000"]["text"], "μ tail")
        self.assertFalse(result["functions"]["0x1000"]["truncated"])

    def test_invalid_utf8_pagination_is_rejected(self):
        result = self.run_tool("bad_utf8_offset", max_functions=1)
        self.assertEqual(result["status"], "failed")
        self.assertIn("pagination", result["reason"])

    def test_containing_function_response_is_not_exact_entry_success(self):
        result = self.run_tool("wrong_entry", max_functions=1)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["functions"]["0x1000"]["status"], "failed")
        self.assertIn("containing", result["reason"])

    def test_response_identity_is_checked(self):
        result = self.run_tool("wrong_id")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["discovery"]["complete"])

    def test_timeout_is_bounded_and_explicit(self):
        started = time.monotonic()
        result = self.run_tool("slow", timeout=0.15)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(result["status"], "timeout")
        self.assertFalse(result["discovery"]["complete"])
        self.assertIsNotNone(result["returncode"])

    @unittest.skipUnless(os.name == "posix" and Path("/proc/self/stat").is_file(), "Linux process-group regression")
    def test_exited_launcher_does_not_leave_its_child_running(self):
        pidfile = self.root / "child.pid"
        code = ("import pathlib, subprocess, sys; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(p.pid))")
        resident = adapters.Resident([sys.executable, "-c", code], self.root / "orphan", 3)
        try:
            resident.process.wait(timeout=2)
            child = int(pidfile.read_text())
            self.assertEqual(resident.process.returncode, 0)
        finally:
            resident.finish()
        status = Path(f"/proc/{child}/stat")
        # A dead grandchild can remain a zombie until the host reaper runs.
        self.assertTrue(not status.exists() or status.read_text().rsplit(")", 1)[1].split()[0] == "Z")

    def test_stale_exports_cannot_mask_a_failed_rerun(self):
        self.run_tool(max_functions=0)
        with self.assertRaisesRegex(ValueError, "fresh output"):
            self.run_tool("slow", timeout=0.1)

    def test_edit_uses_a_copy_and_explicit_disposable_project(self):
        original = self.binary.read_bytes()
        result = adapters.run_decomp_edit(self.tool(), self.binary, self.root / "edit", address="0x1000")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.binary.read_bytes(), original)
        self.assertNotEqual(Path(result["isolated_binary"]), self.binary)
        self.assertIn("--project", result["command"])
        self.assertNotIn("--no-project", result["command"])
        self.assertEqual(result["changed_functions"], 1)
        self.assertTrue(result["text_changed"])
        self.assertGreaterEqual(result["edit_to_output_seconds"], result["mutation_seconds"])

    def test_edit_memory_diagnostic_is_not_success(self):
        result = adapters.run_decomp_edit(self.tool("memory_diagnostic"), self.binary,
                                         self.root / "edit", address="0x1000")
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["status"], "failed")
        self.assertIn("memory diagnostic", result["reason"])

    def test_invalid_addresses_and_limits_rejected(self):
        for value in (True, None, -1, 1.5, 1 << 64, "nonsense"):
            with self.subTest(value=value), self.assertRaises(adapters.AdapterError):
                adapters.address(value)
        self.assertEqual(adapters.address("0x000A"), "0xa")
        with self.assertRaises(ValueError):
            self.run_tool(max_functions=-1)

    def test_opaque_userops_are_separate_from_unknown_instructions(self):
        summary = adapters.instruction_summary([
            {"form":"aes", "unknown":False, "unknown_effects":False, "opaque_operations":["aes"]},
            {"form":"unsupported", "unknown":True, "unknown_effects":True},
            {"form":"unmeasured", "unknown":None},
        ])
        self.assertEqual(summary["unknown_instructions"], 1)
        self.assertEqual(summary["opaque_instructions"], 1)
        self.assertEqual(summary["semantics_unmeasured"], 1)

    def test_decomp_external_models_are_counted_separately_from_supported_intrinsics(self):
        result = self.run_tool("named_intrinsics", max_functions=1)
        function = result["functions"]["0x1000"]
        self.assertEqual(function["instructions"][0]["opaque_operations"], ["arm64_pacia"])
        self.assertEqual(function["instruction_summary"]["opaque_instructions"], 1)
        self.assertEqual(function["instruction_summary"]["unknown_instructions"], 0)

    def test_legacy_unclassified_intrinsic_is_not_assumed_concrete(self):
        result = self.run_tool("legacy_intrinsic", max_functions=1)
        function = result["functions"]["0x1000"]
        self.assertEqual(function["instructions"][0]["opaque_operations"], ["unclassified_intrinsic"])
        self.assertEqual(function["instruction_summary"]["opaque_instructions"], 1)

    def ghidra_tool(self, *, complete=True, finish=True, duplicate=False):
        path = self.root / "fake-analyzeHeadless"
        script = r'''
import json, pathlib, sys
output = pathlib.Path(sys.argv[sys.argv.index("QualityBenchmark.java") + 1])
function = dict(address="0x1000", name="f", size=1, ranges=[dict(start="0x1000",end="0x1001")])
functions = [function, function] if DUPLICATE else [function]
(output / "discovery.json").write_text(json.dumps(dict(status="ok" if COMPLETE else "timeout",
    complete=COMPLETE, total=len(functions), functions=functions)))
(output / "functions").mkdir()
(output / "functions" / "1000.json").write_text(json.dumps(dict(address="0x1000", status="ok",
    text="int f(void) { return 1; }", unknown_effects=0, instructions=[], requested=True,
    warm_decompile=dict(status="ok", seconds=0.01, text_identical=True))))
if FINISH: (output / "adapter.json").write_text(json.dumps(dict(status="ok", version="fake-test-version")))
'''
        script = script.replace("COMPLETE", repr(complete)).replace("FINISH", repr(finish)).replace("DUPLICATE", repr(duplicate))
        path.write_text(f"#!{sys.executable}\n" + script)
        path.chmod(0o755)
        return path

    def test_ghidra_export_preserves_misses_and_warm_measurements(self):
        result = adapters.run_ghidra(self.ghidra_tool(), self.binary, self.root / "ghidra",
                                    entries=[0x1000, 0x9999])
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["discovery"]["complete"])
        self.assertEqual(result["functions"]["0x9999"]["status"], "missing")
        self.assertEqual(result["timing"]["warm_decompile_seconds"], [0.01])

    def test_ghidra_partial_export_is_evidence_not_a_success(self):
        result = adapters.run_ghidra(self.ghidra_tool(finish=False), self.binary, self.root / "ghidra")
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["discovery"]["complete"])
        self.assertEqual(result["functions"]["0x1000"]["status"], "ok")
        self.assertIn("did not finish", result["reason"])

    def test_ghidra_analysis_timeout_does_not_count_as_complete_discovery(self):
        result = adapters.run_ghidra(self.ghidra_tool(complete=False), self.binary, self.root / "ghidra")
        self.assertEqual(result["status"], "timeout")
        self.assertFalse(result["discovery"]["complete"])

    def test_ghidra_duplicate_discovery_is_rejected(self):
        result = adapters.run_ghidra(self.ghidra_tool(duplicate=True), self.binary, self.root / "ghidra")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["discovery"]["complete"])
        self.assertIn("duplicate", result["reason"])


if __name__ == "__main__":
    unittest.main()
