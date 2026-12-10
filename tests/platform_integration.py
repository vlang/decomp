#!/usr/bin/env python3
"""Portable CLI acceptance checks for firmware, emulation and project workflows.

The raw x86 fixture is decoded/emulated on every host and is never launched.
"""
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "bin" / ("decomp.exe" if os.name == "nt" else "decomp")
FLAGS = ["--format", "raw", "--arch", "x86_64", "--base", "0x1000"]


def run(*args, input=None, success=True):
    result = subprocess.run([str(EXE), *map(str, args)], input=input, capture_output=True,
                            text=True, timeout=180)
    assert (result.returncode == 0) == success, (args, result.returncode, result.stdout, result.stderr)
    assert not re.search(r"double[- ]free|use[- ]after[- ]free|invalid pointer|AddressSanitizer",
                         result.stderr, re.I), result.stderr
    return result.stdout


def document(*args):
    return json.loads(run(*args))


def main():
    parent = ROOT / "build"
    parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="platform-integration-", dir=parent) as directory:
        work = Path(directory)
        binary = work / "fixture.bin"
        # call 0x1010; ret; padding; mov eax,42; eight adds; ret.
        callee = bytes.fromhex("b82a000000") + bytes.fromhex("83c001") * 8 + b"\xc3"
        binary.write_bytes(bytes.fromhex("e80b000000c3") + b"\xcc" * 10 + callee)
        info = document("info", binary, *FLAGS, "--json")
        assert info["format"] == "raw" and info["functions"] >= 2, info
        text = run("decompile", binary, *FLAGS, "--address", "0x1010")
        assert "0x32" in text and "return" in text, text
        run("info", binary, "--format", "raw", "--arch", "mips", "--base", "0x1000", success=False)
        run("info", binary, "--format", "raw", "--arch", "x86_64", success=False)

        emulated = document("emulate", binary, *FLAGS, "--address", "0x1010")
        assert emulated["ok"] and emulated["state"]["halted"], emulated
        assert emulated["state"]["return_value"] == "0x32", emulated
        run("emulate", binary, *FLAGS, "--address", "0x1000", success=False)
        setup = work / "model.json"
        setup.write_text(json.dumps({"models": [{"target": "0x1010", "kind": "constant",
                                                 "value": "0x32"}]}))
        modeled = document("emulate", binary, *FLAGS, "--address", "0x1000", "--state", setup)
        assert modeled["state"]["return_value"] == "0x32", modeled
        assert modeled["state"]["modeled_calls"] == 1, modeled
        arm = work / "arm64.bin"
        # mov x0, #42; ret. Decode and emulate without executing guest machine code.
        arm.write_bytes(bytes.fromhex("400580d2c0035fd6"))
        arm_result = document("emulate", arm, "--format", "raw", "--arch", "aarch64",
                              "--base", "0x1000", "--address", "0x1000")
        assert arm_result["state"]["return_value"] == "0x2a", arm_result
        script = work / "steps.jsonl"
        script.write_text('\n'.join(json.dumps(row) for row in [
            {"op": "emulation_run", "steps": 1000},
            {"op": "emulation_rewind"},
            {"op": "emulation_status"},
            {"op": "emulation_step"},
        ]) + '\n')
        rows = [json.loads(line) for line in run("emulate", binary, *FLAGS, "--address", "0x1010",
                                               "--script", script).splitlines()]
        assert all(row["ok"] for row in rows), rows
        assert rows[0]["result"]["halted"] and not rows[2]["result"]["halted"], rows
        assert rows[3]["result"]["return_value"] == "0x32", rows

        project = work / "project"
        run("project", "init", binary, *FLAGS, "--dir", project)
        arguments = [binary, *FLAGS, "--project", project]
        # Byte identity alone cannot authorize a different firmware interpretation.
        relocated = [binary, "--format", "raw", "--arch", "x86_64", "--base", "0x2000",
                     "--project", project]
        run("info", *relocated, "--json", success=False)
        run("info", *relocated, "--force", "--json", success=False)
        run("annotate", *relocated, "func", "0x2010", "--comment", "wrong image",
            "--force", success=False)
        assert "wrong image" not in (project / "annotations.jsonl").read_text()
        base = work / "base.json"
        initial = document("workspace", "snapshot", *arguments, "--out", base)
        assert len(initial["revision"]) == 64
        requests = [
            {"id": 1, "op": "annotate", "record": {"func": "0x1010", "comment": "local annotation"}},
            {"id": 2, "op": "resident_stats"},
            {"id": 3, "op": "changes_since", "token": 0},
            {"id": 4, "op": "decompile", "address": "0x1010"},
            {"id": 5, "op": "emulation_start", "address": "0x1010", "record": {}},
            {"id": 6, "op": "emulation_run", "steps": 1000},
        ]
        outputs = [json.loads(line) for line in run("serve", *arguments,
                    input='\n'.join(json.dumps(row) for row in requests) + '\n').splitlines()]
        assert all(row["ok"] for row in outputs), outputs
        assert outputs[1]["result"]["refresh"] == "metadata", outputs[1]
        assert outputs[1]["result"]["recomputed_functions"] == 1, outputs[1]
        assert [row["address"] for row in outputs[2]["result"]["functions"]] == ["0x1010"], outputs[2]
        assert "local annotation" in outputs[3]["result"]["text"], outputs[3]
        assert outputs[5]["result"]["return_value"] == "0x32", outputs[5]
        # A normal reopen provides an independent reference for the cached path.
        reference = document("decompile", *arguments, "--address", "0x1010", "--json")
        assert outputs[3]["result"]["text"] == reference["text"]

        ours = document("workspace", "status", *arguments)["revision"]
        run("workspace", "restore", *arguments, "--from", base, "--apply", "--expect-state",
            initial["revision"], success=False)
        assert "local annotation" in run("decompile", *arguments, "--address", "0x1010")
        run("workspace", "restore", *arguments, "--from", base, "--apply", "--expect-state", ours)
        assert "local annotation" not in run("decompile", *arguments, "--address", "0x1010")

        run("annotate", *arguments, "func", "0x1010", "--comment", "peer comment")
        peer = work / "peer.json"
        document("workspace", "snapshot", *arguments, "--out", peer)
        peer_revision = document("workspace", "status", *arguments)["revision"]
        run("workspace", "restore", *arguments, "--from", base, "--apply", "--expect-state", peer_revision)
        run("annotate", *arguments, "func", "0x1010", "--name", "answer")
        revision = document("workspace", "status", *arguments)["revision"]
        merge = document("workspace", "merge", *arguments, "--ancestor", base, "--from", peer)
        assert merge["unresolved"] == 0, merge
        document("workspace", "merge", *arguments, "--ancestor", base, "--from", peer,
                 "--apply", "--expect-state", revision)
        merged = run("decompile", *arguments, "--address", "0x1010")
        assert "answer" in merged and "peer comment" in merged, merged
        assert document("workspace", "history", *arguments)

        run("annotate", *arguments, "types", "--decl", "struct shared { int value; };")
        archive = work / "types.json"
        document("workspace", "types-export", *arguments, "--out", archive)
        archived = json.loads(archive.read_text())
        assert "struct shared" in archived["header"], archived
        imported = document("workspace", "types-import", *arguments, "--from", archive)
        assert imported["dry_run"] and not imported["changed"], imported

        comparison = document("workspace", "compare", binary, binary, *FLAGS, "--project", project)
        choice = json.dumps({"before": "0x1010", "after": "0x1010", "action": "reject"})
        reviewed = document("workspace", "compare", binary, binary, *FLAGS, "--project", project,
                            "--record", choice, "--apply", "--expect-state", comparison["revision"])
        assert any(row["action"] == "reject" for row in reviewed["decisions"]), reviewed
        reloaded = document("workspace", "compare", binary, binary, *FLAGS, "--project", project)
        assert reloaded["decisions"] == reviewed["decisions"]
        index = work / "functions.json"
        indexed = document("workspace", "index", binary, *FLAGS, "--out", index)
        assert indexed["functions"] >= 1, indexed
        hits = document("workspace", "search", binary, *FLAGS, "--from", index, "--address", "0x1010")
        assert hits == [], hits  # The exact function itself is deliberately excluded.
        changed_binary = work / "changed.bin"
        changed_bytes = bytearray(binary.read_bytes())
        changed_bytes[17] = 43
        changed_binary.write_bytes(changed_bytes)
        hits = document("workspace", "search", changed_binary, *FLAGS, "--from", index, "--address", "0x1010")
        assert hits, hits
        print("PASS firmware, emulation, incremental resident edits, snapshots, merge, archives, match decisions, and similarity CLI workflows")


if __name__ == "__main__":
    main()
