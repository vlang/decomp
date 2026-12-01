#!/usr/bin/env python3
"""Compare production Decomp builds and Ghidra on the same known function entries."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
MARKERS = re.compile(
    r"__unknown\s*\(|__indirect_jump\s*\(|WARNING: (?:Bad instruction|Could not recover jumptable)"
    r"|\bhlt_baddata\s*\("
)


def build_corpus(args, work):
    for arch, opt in [("x86_64", "O0"), ("x86_64", "O2"), ("aarch64", "O2")]:
        name = f"{arch}-{opt}"
        binary = work / name
        subprocess.run([
            args.clang, f"--target={arch}-linux-gnu", f"--ld-path={args.lld}",
            "-nostdlib", "-static", "-Wl,-e,entry", "-fno-pie", "-ffreestanding",
            "-fasynchronous-unwind-tables", f"-{opt}", "-g", HERE / "corpus.c", "-o", binary,
        ], check=True)
        symbols = subprocess.check_output([
            args.nm, "--format=posix", "--defined-only", binary,
        ], text=True)
        targets = {
            symbol: address for symbol, kind, address, *_ in map(str.split, symbols.splitlines())
            if re.fullmatch(r"bench_\w+", symbol) and kind == "T"
        }
        if len(targets) < 1:
            raise RuntimeError(f"No reference function addresses in {binary}")
        entries = work / f"{name}.tsv"
        entries.write_text("".join(f"{symbol}\t{address}\n" for symbol, address in targets.items()))
        yield binary, targets, entries
        if arch == "x86_64" and opt == "O2":
            stripped = work / f"{name}-stripped"
            subprocess.run([args.strip, "--strip-all", "-o", stripped, binary], check=True)
            yield stripped, targets, entries
            no_unwind = work / f"{name}-stripped-no-unwind"
            subprocess.run([
                args.strip, "--strip-all", "--remove-section=.eh_frame",
                "--remove-section=.eh_frame_hdr", "-o", no_unwind, binary,
            ], check=True)
            yield no_unwind, targets, entries


def decomp_run(tool, binary, targets, output):
    requests = [{"id": name, "op": "decompile", "address": "0x" + address, "max_bytes": 2000000}
                for name, address in targets.items()]
    start = time.perf_counter()
    result = subprocess.run(
        [tool, "serve", binary, "--read-only", "--no-project"],
        input="".join(json.dumps(request) + "\n" for request in requests),
        capture_output=True, text=True, timeout=240,
    )
    elapsed = time.perf_counter() - start
    (output / "tool.log").write_text(result.stderr)
    if result.returncode == 2 and "only x86-64 ELF is supported" in result.stderr:
        return elapsed, {name: "unsupported" for name in targets}
    result.check_returncode()
    statuses = {}
    for line in result.stdout.splitlines():
        row = json.loads(line)
        name = row["id"]
        if row["ok"]:
            body = row["result"]
            if body["truncated"]:
                raise RuntimeError(f"Incomplete Decomp response for {name}")
            if int(body["address"], 16) == int(targets[name], 16):
                (output / f"{name}.c").write_text(body["text"])
                statuses[name] = "ok"
            else:
                (output / f"{name}.txt").write_text(f"Address resolved inside {body['address']}\n")
                statuses[name] = "missing"
        else:
            (output / f"{name}.txt").write_text(row["error"]["message"] + "\n")
            statuses[name] = "failed"
    return elapsed, statuses


def ghidra_run(tool, binary, entries, output):
    start = time.perf_counter()
    result = subprocess.run([
        tool, output, "project", "-import", binary, "-deleteProject", "-max-cpu", "1",
        "-analysisTimeoutPerFile", "120", "-scriptPath", HERE,
        "-postScript", "DecompBenchmark.java", output, entries,
    ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=240)
    elapsed = time.perf_counter() - start
    (output / "tool.log").write_text(result.stdout)
    result.check_returncode()
    status_path = output / "status.tsv"
    if not status_path.is_file():
        raise RuntimeError(f"Ghidra did not run the export script. See {output / 'tool.log'}")
    return elapsed, dict(line.split("\t") for line in status_path.read_text().splitlines())


def run_case(args, tool, binary, targets, entries, out):
    elapsed = []
    results = []
    for run in range(1, args.repeats + 1):
        output = out / f"run-{run}"
        output.mkdir(parents=True)
        if tool == args.ghidra:
            duration, statuses = ghidra_run(tool, binary, entries, output)
        else:
            duration, statuses = decomp_run(tool, binary, targets, output)
        if statuses.keys() != targets.keys():
            raise RuntimeError(f"Incomplete result set for {binary.name}. See {output}")
        elapsed.append(duration)
        for name, status in statuses.items():
            if status == "ok" and MARKERS.search((output / f"{name}.c").read_text()):
                statuses[name] = "marked"
        (output / "result.json").write_text(json.dumps(
            {"wall_seconds": duration, "functions": statuses}, indent=2) + "\n")
        results.append(statuses)
    if any(result != results[0] for result in results[1:]):
        raise RuntimeError(f"Coverage changed between repeated runs. See {out}")
    return Counter(results[0].values()), statistics.median(elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--decomp", action="append", type=lambda path: Path(path).resolve())
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--lld", default="ld.lld")
    parser.add_argument("--nm", default="llvm-nm")
    parser.add_argument("--strip", default="llvm-strip")
    parser.add_argument("--out", type=Path, default=Path("build/ghidra"))
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="comparison-", dir=args.out.resolve()))
    tools = (args.decomp or [(HERE.parent.parent / "bin" / "decomp")]) + [args.ghidra]
    print(f"Raw results in {work}", flush=True)
    print("| Input | Tool | Pseudocode | Marked | Missing or failed | Median wall time |")
    print("| --- | --- | ---: | ---: | ---: | ---: |", flush=True)
    for binary, targets, entries in build_corpus(args, work):
        for index, tool in enumerate(tools):
            counts, seconds = run_case(args, tool, binary, targets, entries,
                                       work / "results" / binary.name / f"{index}-{tool.name}")
            complete = counts["ok"] + counts["marked"]
            duration = "unsupported" if counts["unsupported"] else f"{seconds:.3f} s"
            label = "Ghidra" if tool == args.ghidra else tool.name
            print(f"| {binary.name} | {label} | {complete}/{len(targets)} | "
                  f"{counts['marked']} | {len(targets) - complete} | {duration} |", flush=True)


if __name__ == "__main__":
    main()
