#!/usr/bin/env python3
"""Portable platform regression lane; no guest compiler or display required."""
from pathlib import Path
import argparse
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DIAGNOSTIC = re.compile(r"double[- ]free|use[- ]after[- ]free|invalid pointer|AddressSanitizer", re.I)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--v", default=os.environ.get("VEXE", "v"))
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--ui", action="store_true", help="also compile the desktop workbench")
    args = parser.parse_args()
    build = ROOT / "build" / "platform"
    build.mkdir(parents=True, exist_ok=True)
    (ROOT / "bin").mkdir(exist_ok=True)
    suffix = ".exe" if os.name == "nt" else ""

    def run(command, rejected_move=False):
        print("RUN", " ".join(map(str, command)), flush=True)
        with tempfile.TemporaryDirectory(prefix="tmp-", dir=build) as temporary:
            environment = dict(os.environ, TMPDIR=temporary, VTMP=temporary)
            result = subprocess.run(list(map(str, command)), cwd=ROOT, env=environment,
                                    capture_output=True, text=True, timeout=1200)
        output = result.stdout + result.stderr
        if rejected_move:
            if result.returncode == 0 or "use of moved value" not in output or "owned" not in output:
                print(output, file=sys.stderr)
                raise SystemExit("Ownership checker did not reject the invalid aggregate move")
            print("PASS ownership rejects use after aggregate move", flush=True)
            return
        if result.returncode or DIAGNOSTIC.search(output):
            print(output, file=sys.stderr)
            raise SystemExit(result.returncode or 1)
        if result.stdout:
            print(result.stdout, end="", flush=True)

    compiler = [args.v, "-ownership", "-cc", args.cc]
    run([args.v, "-ownership", "-check", ROOT / "tests" / "ownership" / "use_after_move.v"],
        rejected_move=True)
    run([*compiler, "-o", ROOT / "bin" / ("decomp" + suffix), ROOT / "cmd" / "decomp"])
    suites = ["ir/emulator_test.v", "image/firmware_test.v", "image/input_identity_test.v", "pipeline/firmware_test.v",
              "pipeline/incremental_test.v", "project/program_state_test.v",
              "pipeline/compare_platform_test.v"]
    suites += [str(path.relative_to(ROOT)) for path in sorted((ROOT / "debugger").glob("*_test.v"))]
    for name in suites:
        path = ROOT / name
        if not path.is_file():
            raise SystemExit(f"Missing required platform regression: {name}")
        binary = build / (path.parent.name + "_" + path.stem + suffix)
        run([*compiler, "-o", binary, path])
        run([binary])
    run([sys.executable, ROOT / "tests" / "platform_integration.py"])
    run([sys.executable, ROOT / "tests" / "workspace_cli.py"])
    run([sys.executable, "-m", "unittest", "discover", "-s", ROOT / "tests" / "extensions", "-p", "test_*.py", "-v"])
    run([sys.executable, ROOT / "tests" / "extension_cli.py"])
    if args.ui:
        run([args.v, "-cc", args.cc, "-o", ROOT / "bin" / ("decomp-ui" + suffix),
             ROOT / "cmd" / "decomp-ui"])
        ui_test = build / ("debug_memory_view_test" + suffix)
        run([args.v, "-cc", args.cc, "-o", ui_test,
             ROOT / "cmd" / "decomp-ui" / "debug_memory_test.v"])
        run([ui_test])
    print(f"PASS {len(suites)} platform suites, CLI workflows" +
          (", desktop build and view-state tests" if args.ui else ""))


if __name__ == "__main__":
    main()
