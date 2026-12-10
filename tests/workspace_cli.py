#!/usr/bin/env python3
"""Focused CLI regressions for conflict choices, shared types, and match corrections."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "bin" / ("decomp.exe" if os.name == "nt" else "decomp")
DECOMP = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT
INPUT = ["--format", "raw", "--arch", "x86_64", "--base", "0x1000", "--entry", "0x1000"]
DIAGNOSTIC = re.compile(r"double[- ]free|use[- ]after[- ]free|invalid pointer|AddressSanitizer", re.I)


def run(*arguments: str | Path, success: bool = True):
    command = [str(DECOMP), *(str(argument) for argument in arguments), *INPUT]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    if (result.returncode == 0) != success or DIAGNOSTIC.search(result.stdout + result.stderr):
        raise AssertionError(f"{command!r}\nexit={result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def workspace(action: str, binary: Path, *arguments: str | Path):
    return json.loads(run("workspace", action, binary, *arguments).stdout)


def main() -> None:
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="workspace-review-", dir=build) as temporary:
        directory = Path(temporary)
        source = directory / "before.bin"
        destination = directory / "after.bin"
        # Entry calls the function at 0x1020. The second function's bytes differ
        # in the destination; accepted decisions must still transfer its name.
        body = bytes.fromhex("89f883c00383f00583c00783f00983c00b83f00d83c00f83f011c3")
        code = bytes.fromhex("e81b000000c3") + b"\xcc" * 26 + body
        source.write_bytes(code)
        changed = bytearray(code)
        changed[0x20 + 4] = 4
        destination.write_bytes(changed)
        run("project", "init", source)
        run("project", "init", destination)
        source_project = Path(f"{source}.fdproj")
        destination_project = Path(f"{destination}.fdproj")

        # Competing edits to the same property require a concrete choice. A
        # failed unresolved apply must leave all tracked working state intact.
        baseline = directory / "baseline.json"
        workspace("snapshot", source, "--out", baseline)
        peer_project = directory / "peer.fdproj"
        shutil.copytree(source_project, peer_project)
        run("annotate", source, "func", "0x1020", "--name", "local_name")
        run("annotate", source, "func", "0x1020", "--name", "incoming_name",
            "--comment", "source comment", "--project", peer_project)
        peer = directory / "peer.json"
        workspace("snapshot", source, "--project", peer_project, "--out", peer)
        current = workspace("status", source)["revision"]
        plan = workspace("merge", source, "--ancestor", baseline, "--from", peer)
        assert plan["unresolved"] == 1, plan
        key = "annotation:func:0x1020:name"
        assert plan["conflicts"][0]["key"] == key, plan
        run("workspace", "merge", source, "--ancestor", baseline, "--from", peer,
            "--apply", "--expect-state", current, success=False)
        assert workspace("status", source)["revision"] == current
        choices = directory / "choices.json"
        choices.write_text(json.dumps({key: "theirs"}))
        resolved = workspace("merge", source, "--ancestor", baseline, "--from", peer,
                             "--resolutions", choices, "--apply", "--expect-state", current)
        assert resolved["unresolved"] == 0
        text = run("decompile", source, "--address", "0x1020").stdout
        assert "incoming_name" in text and "source comment" in text, text

        # Import into a fresh project, then prove target ABI mismatches do not
        # silently reinterpret a shared declaration's layout.
        run("annotate", source, "types", "--decl", "struct Shared { int value; };")
        archive = directory / "common-types.json"
        workspace("types-export", source, "--out", archive, "--name", "Common")
        current = workspace("status", destination)["revision"]
        assert workspace("types-import", destination, "--from", archive)["changed"]
        assert "Shared" not in (destination_project / "types.h").read_text()
        workspace("types-import", destination, "--from", archive, "--apply", "--expect-state", current)
        assert "struct Shared" in (destination_project / "types.h").read_text()
        windows_project = directory / "windows.fdproj"
        run("project", "init", destination, "--dir", windows_project, "--abi", "win64")
        mismatched = run("workspace", "types-import", destination, "--project", windows_project,
                         "--abi", "win64", "--from", archive, success=False)
        assert "ABI" in mismatched.stderr, mismatched.stderr
        assert "Shared" not in (windows_project / "types.h").read_text()

        def decision(after: str, action: str):
            revision = workspace("status", destination)["revision"]
            record = json.dumps({"before": "0x1020", "after": after, "action": action})
            return workspace("compare", source, destination, "--record", record,
                             "--apply", "--expect-state", revision)

        accepted = decision("0x1020", "accept")
        assert any(row["evidence"] == "user_accepted" and row["code"] == "different"
                   for row in accepted["comparison"]["functions"]), accepted
        initial_transfer = json.loads(run("transfer", source, destination, "--json").stdout)
        assert any(row["property"] == "name" and row["to"] == "func:0x1020"
                   and row["status"] == "ready" for row in initial_transfer["rows"]), initial_transfer

        # Correcting a match rejects the superseded pair. Transfer must use the
        # newly accepted endpoint, even when it differs from an automatic pair.
        corrected = decision("0x1000", "accept")
        states = {(row["before"], row["after"]): row["action"] for row in corrected["decisions"]}
        assert states[("0x1020", "0x1020")] == "reject", states
        assert states[("0x1020", "0x1000")] == "accept", states
        transfer = json.loads(run("transfer", source, destination, "--json").stdout)
        names = [row for row in transfer["rows"] if row["property"] == "name" and row["status"] == "ready"]
        assert any(row["to"] == "func:0x1000" and row["evidence"] == "user_accepted" for row in names), transfer
        assert all(row["to"] != "func:0x1020" for row in names), transfer
        run("transfer", source, destination, "--json", "--apply", "--expect-plan", transfer["revision"])
        assert "incoming_name" in run("decompile", destination, "--address", "0x1000").stdout

        cleared = decision("0x1000", "clear")
        assert all(row["action"] != "accept" for row in cleared["decisions"]), cleared
        assert any(row["after"] == "0x1020" and row["action"] == "reject" for row in cleared["decisions"]), cleared
        assert decision("0x1020", "clear")["decisions"] == []
    print("PASS workspace conflict choices, fresh type import/ABI gate, match correction/clear, reviewed transfer")


if __name__ == "__main__":
    main()
