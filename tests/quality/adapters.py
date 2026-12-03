#!/usr/bin/env python3
"""Read-only tool adapters for the quality benchmark.

Discovery is frozen before any reference-address filtering or decompilation.
Addresses are canonical hexadecimal strings and ranges are half-open. An
instruction census describes recovered instructions, not independent semantic
validation. Internal Decomp verification remains explicitly labelled as such.
Only the Python standard library is required.
"""

from __future__ import annotations

from collections import Counter
import json
import math
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
UNKNOWN_IR = re.compile(r"=\s+unknown\b[^\n]*//\s*(0x[0-9a-fA-F]+)")
INTRINSIC_IR = re.compile(r"=\s+intrinsic\b([^\n]*?)//\s*(0x[0-9a-fA-F]+)")
MARKERS = re.compile(
    r"__unknown\s*\(|__indirect_jump\s*\(|\bhlt_baddata\s*\("
    r"|WARNING: (?:Bad instruction|Could not recover jumptable)"
)
MEMORY_DIAGNOSTIC = re.compile(
    r"double\s+(?:[A-Za-z_][A-Za-z_0-9]*\.)?free|double[- ]free|"
    r"use[- ]after[- ]free|invalid\s+(?:pointer\s+)?free|"
    r"AddressSanitizer|LeakSanitizer|MemorySanitizer|"
    r"runtime error:.*(?:out of bounds|misaligned|pointer|overflow)",
    re.IGNORECASE,
)


def check_runtime_diagnostics(observation, output):
    """A resident's zero exit status cannot hide ownership/runtime errors."""
    log = output / "tool.log"
    if not log.is_file():
        return
    with log.open(encoding="utf-8", errors="replace") as stream:
        diagnostics = []
        for line in stream:
            if MEMORY_DIAGNOSTIC.search(line):
                diagnostics.append(line.rstrip())
                if len(diagnostics) == 32:
                    break
    if diagnostics:
        observation["runtime_diagnostics"] = diagnostics
        if observation["status"] == "ok":
            observation.update(status="failed", reason="runtime memory diagnostic; see tool.log")


def external_intrinsics(text):
    """Keep named operations that require an external execution model visible."""
    sites = {}
    for fields, site in INTRINSIC_IR.findall(text):
        name = re.search(r"\bname=([A-Za-z_][A-Za-z_0-9]*)\b", fields)
        model = re.search(r"\bmodel=(portable|external)\b", fields)
        if model and model.group(1) == "portable":
            continue
        # Older exporters do not identify the operation/model. Absence of that
        # evidence cannot be interpreted as a concrete implementation.
        sites.setdefault(address(site), set()).add(name.group(1) if name else "unclassified_intrinsic")
    return {site: sorted(names) for site, names in sites.items()}


class AdapterError(RuntimeError):
    pass


class AdapterTimeout(AdapterError):
    pass


class RequestError(AdapterError):
    """A well-formed tool response rejecting one request."""


def address(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise AdapterError(f"invalid address type: {type(value).__name__}")
    try:
        number = int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as error:
        raise AdapterError(f"invalid address: {value!r}") from error
    if number < 0 or number >= 1 << 64:
        raise AdapterError(f"address outside the 64-bit address space: {value!r}")
    return hex(number)


_canonical_address = address


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def prepare_output(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if (any((output / name).exists() for name in ("observation.json", "discovery.json", "adapter.json"))
            or (output / "functions").exists()):
        raise ValueError("benchmark output already contains exports; choose a fresh output directory")
    return output


def instruction_form(instruction):
    """Retain encoding and operand classes/widths, plus exact text and bytes elsewhere."""
    operands = ",".join(
        f"{operand.get('kind', 'unknown')}:{operand.get('width', '?')}"
        for operand in instruction.get("operands", [])
        if operand.get("visible", True)
    )
    prefixes = "+".join(instruction.get("prefixes", []))
    return "|".join((instruction.get("encoding", "unknown"), prefixes,
                     instruction.get("mnemonic", "unknown"), operands))


def instruction_summary(instructions):
    measured = [row for row in instructions if row.get("status", "ok") == "ok"]
    forms = Counter(row.get("form") or instruction_form(row) for row in measured)
    unknown_forms = Counter(row.get("form") or instruction_form(row)
                            for row in measured if row.get("unknown_effects", False))
    opaque_forms = Counter(row.get("form") or instruction_form(row)
                           for row in measured if row.get("opaque_operations"))
    return {
        "population": "recovered instruction addresses; static frequency, not execution frequency",
        "observed": len(measured), "failed": len(instructions) - len(measured),
        "unknown_instructions": sum(unknown_forms.values()),
        "semantics_unmeasured": sum(row.get("unknown") is None for row in measured),
        "opaque_instructions": sum(opaque_forms.values()),
        "forms": dict(sorted(forms.items())),
        "unknown_forms": dict(sorted(unknown_forms.items())),
        "opaque_forms": dict(sorted(opaque_forms.items())),
        "independently_validated": False,
    }


class ProcessMeasurement:
    """Sample aggregate RSS for the launched process group on Linux.

    This is a sampled high-water mark, not an exact OS peak, and may miss short
    spikes. It includes child processes (not just Ghidra's launcher shell).
    Unsupported hosts report an unavailable measurement, never a zero peak.
    """

    def __init__(self, process, started, discovery_path=None):
        self.process = process
        self.started = started
        self.discovery_path = discovery_path
        self.discovery_seconds = None
        self.peak = 0
        self.samples = 0
        self.stop_event = threading.Event()
        self.supported = os.name == "posix" and Path("/proc/self/stat").is_file()
        self.thread = threading.Thread(target=self._sample, daemon=True)
        self.thread.start()

    def _sample(self):
        while not self.stop_event.is_set():
            if (self.discovery_seconds is None and self.discovery_path is not None
                    and self.discovery_path.exists()):
                self.discovery_seconds = time.perf_counter() - self.started
            if self.supported:
                total = 0
                observed = False
                try:
                    entries = list(Path("/proc").iterdir())
                except OSError:
                    entries = []
                for path in entries:
                    if not path.name.isdigit():
                        continue
                    try:
                        # /proc/PID/stat's command can contain spaces and ')'.
                        tail = (path / "stat").read_text().rsplit(")", 1)[1].split()
                        if int(tail[2]) != self.process.pid:  # process group (field 5)
                            continue
                        total += int(tail[21]) * os.sysconf("SC_PAGE_SIZE")  # RSS (24)
                        observed = True
                    except (OSError, ValueError, IndexError):
                        continue  # A process can exit during the sample.
                if observed:
                    self.samples += 1
                    self.peak = max(self.peak, total)
            self.stop_event.wait(0.02)

    def finish(self):
        self.stop_event.set()
        self.thread.join(timeout=2)
        return {
            "status": "measured" if self.samples else "unavailable",
            "peak_rss_bytes": self.peak if self.samples else None,
            "method": "sampled_process_group_rss_20ms" if self.supported else None,
            "samples": self.samples,
            "qualification": "sampled aggregate RSS; shared pages may be counted more than once",
        }


def launch_process(command, **options):
    """Tag only process groups created by this harness as safe to terminate."""
    process = subprocess.Popen(command, start_new_session=os.name == "posix", **options)
    process._quality_process_group = process.pid if os.name == "posix" else None
    return process


def stop_process(process):
    group = getattr(process, "_quality_process_group", None)
    if os.name == "posix" and group is not None:
        # A launcher may exit while a Java/native child still holds stdout or
        # consumes CPU. Its returncode does not prove its process group is gone.
        if group == os.getpgrp():
            raise AdapterError("refusing to terminate the harness process group")
        try:
            os.killpg(group, signal.SIGTERM)
        except ProcessLookupError:
            pass
        else:
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                try:
                    os.killpg(group, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.01)
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.wait(timeout=5)
        return
    if process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=0.5)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except OSError:
            pass
        process.wait(timeout=5)


class Resident:
    def __init__(self, command, output, timeout):
        self.command = list(map(str, command))
        self.output = Path(output)
        self.output.mkdir(parents=True, exist_ok=True)
        self.started = time.perf_counter()
        self.deadline = self.started + timeout
        self.stderr = (self.output / "tool.log").open("w")
        self.transcript = (self.output / "responses.jsonl").open("w")
        self.requests = (self.output / "requests.jsonl").open("w")
        try:
            self.process = launch_process(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=self.stderr, text=True, encoding="utf-8", errors="replace",
                bufsize=1,
            )
        except OSError:
            self.stderr.close()
            self.transcript.close()
            self.requests.close()
            raise
        self.measurement = ProcessMeasurement(self.process, self.started)
        self.lines = queue.Queue()
        self.serial = 0
        self.token = None
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.process.stdout:
                self.transcript.write(line)
                self.transcript.flush()
                self.lines.put(line)
        finally:
            self.lines.put(None)

    def request(self, operation, timeout=None, **fields):
        self.serial += 1
        request = {"id": self.serial, "op": operation, **fields}
        payload = json.dumps(request) + "\n"
        self.requests.write(payload)
        self.requests.flush()
        remaining = self.deadline - time.perf_counter()
        if timeout is not None:
            remaining = min(remaining, timeout)
        if remaining <= 0:
            raise AdapterTimeout("whole-workflow timeout")
        try:
            self.process.stdin.write(payload)
            self.process.stdin.flush()
        except (OSError, BrokenPipeError) as error:
            raise AdapterError(f"resident process closed its input: {error}") from error
        try:
            line = self.lines.get(timeout=remaining)
        except queue.Empty as error:
            raise AdapterTimeout(f"{operation} exceeded its request/workflow timeout") from error
        if line is None:
            raise AdapterError(f"resident process exited before replying to {operation}")
        try:
            response = json.loads(line)
        except json.JSONDecodeError as error:
            raise AdapterError(f"invalid JSON response to {operation}: {line[:200]!r}") from error
        if not isinstance(response, dict) or response.get("id") != self.serial:
            raise AdapterError(f"unexpected response identity for {operation}")
        if response.get("ok") is not True:
            raise RequestError(str(response.get("error", "request failed")))
        self.token = response.get("token")
        result = response.get("result")
        if not isinstance(result, dict):
            raise AdapterError(f"non-object result for {operation}")
        return result

    def text(self, operation, entry, timeout=None, **fields):
        chunks = []
        offset = 0
        started = time.perf_counter()
        first = None
        while True:
            remaining = None if timeout is None else timeout - (time.perf_counter() - started)
            if remaining is not None and remaining <= 0:
                raise AdapterTimeout(f"{operation} text pagination timed out")
            row = self.request(operation, remaining, address=entry, offset=offset,
                               max_bytes=2_000_000, **fields)
            if address(row.get("address")) != entry:
                raise AdapterError(f"{operation} returned a containing function for {entry}")
            chunk = row.get("text")
            if not isinstance(chunk, str) or not isinstance(row.get("truncated"), bool):
                raise AdapterError(f"malformed {operation} text page")
            if first is None:
                first = row.copy()
            chunks.append(chunk)
            offset += len(chunk.encode("utf-8"))
            if offset > 64 * 1024 * 1024:
                raise AdapterError(f"{operation} text exceeds the explicit 64 MiB export bound")
            if not row["truncated"]:
                if row.get("next_offset") is not None:
                    raise AdapterError(f"unexpected next_offset in complete {operation} page")
                break
            if not chunk or row.get("next_offset") != offset:
                raise AdapterError(f"invalid or non-progressing {operation} pagination")
        first.update(text="".join(chunks), truncated=False, next_offset=None)
        return first

    def finish(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=max(0.05, min(2, self.deadline - time.perf_counter())))
        except (OSError, subprocess.TimeoutExpired):
            stop_process(self.process)
        stop_process(self.process)
        self.reader.join(timeout=2)
        memory = self.measurement.finish()
        self.process.stdout.close()
        self.stderr.close()
        self.transcript.close()
        self.requests.close()
        return memory


def _base(tool, command):
    return {
        "tool": tool, "status": "ok", "command": list(map(str, command)),
        "discovery": {"status": "not_run", "complete": False, "functions": []},
        "functions": {}, "timing": {"warm_decompile_seconds": [],
            "warm_method": "immediate repeat in the same resident/decompiler; native caches retained"},
        "edit_latency": {"status": "skipped", "reason": "read-only adapter; no analyst mutation specified"},
        "memory": {"status": "unavailable", "peak_rss_bytes": None, "method": None},
        "qualifications": ["Tool agreement and internal transformation checks are not a native/source oracle."],
    }


def _discover(resident, observation):
    rows = observation["discovery"]["functions"]
    cursor = 0
    total = None
    seen = set()
    while True:
        page = resident.request("functions", cursor=cursor, limit=5000)
        batch = page.get("functions")
        count = page.get("total")
        if (not isinstance(batch, list) or not isinstance(count, int) or isinstance(count, bool)
                or count < 0 or (total is not None and count != total)):
            raise AdapterError("malformed or changing discovery page total")
        total = count
        for function in batch:
            if not isinstance(function, dict):
                raise AdapterError("malformed discovery function")
            entry = address(function.get("address"))
            if entry in seen:
                raise AdapterError(f"duplicate discovered entry {entry}")
            seen.add(entry)
            size = function.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise AdapterError("invalid discovered function size")
            rows.append({**function, "address": entry,
                         "ranges": [{"start": entry, "end": hex(int(entry, 16) + size)}] if size else [],
                         "range_source": "function_size_extent"})
        cursor += len(batch)
        next_cursor = page.get("next")
        if next_cursor is None:
            if cursor != total:
                raise AdapterError("discovery ended before its advertised total")
            break
        if not batch or next_cursor != cursor or cursor >= total:
            raise AdapterError("invalid or non-progressing discovery cursor")
    observation["discovery"].update(status="ok", complete=True, total=total)


def _selections(observation, entries, max_functions):
    discovered = {row["address"]: row for row in observation["discovery"]["functions"]}
    requested = set(discovered) if entries is None else {address(value) for value in entries}
    selected = sorted(requested & discovered.keys(), key=lambda value: int(value, 16))
    allowed = set(selected if max_functions is None else selected[:max_functions])
    for entry in sorted(discovered.keys() | requested, key=lambda value: int(value, 16)):
        reason = ("not discovered without reference entry hints" if entry not in discovered
                  else "outside requested entries" if entry not in requested
                  else "explicit max_functions limit" if entry not in allowed
                  else "not yet attempted")
        observation["functions"][entry] = {
            "address": entry, "name": discovered.get(entry, {}).get("name", ""),
            "status": "missing" if entry not in discovered else "skipped",
            "reason": reason, "requested": entry in requested,
        }
    observation["selection"] = {"discovered": len(discovered), "requested": len(requested),
                                "selected": len(allowed), "max_functions": max_functions}
    return sorted(allowed, key=lambda value: int(value, 16)), discovered


def validate_discovery(discovery):
    if (not isinstance(discovery, dict) or not isinstance(discovery.get("complete"), bool)
            or not isinstance(discovery.get("functions"), list)):
        raise AdapterError("malformed discovery export")
    seen = set()
    for function in discovery["functions"]:
        if not isinstance(function, dict):
            raise AdapterError("malformed discovered function")
        entry = address(function.get("address"))
        if entry in seen:
            raise AdapterError(f"duplicate discovered entry {entry}")
        seen.add(entry)
        function["address"] = entry
        ranges = function.get("ranges")
        if not isinstance(ranges, list):
            raise AdapterError("missing discovered function ranges")
        for interval in ranges:
            if not isinstance(interval, dict):
                raise AdapterError("malformed discovered function range")
            interval["start"] = address(interval.get("start"))
            interval["end"] = address(interval.get("end"))
            if int(interval["start"], 16) >= int(interval["end"], 16):
                raise AdapterError("empty or reversed discovered function range")
    if discovery.get("total") != len(seen):
        raise AdapterError("discovery export total does not match its entries")
    return discovery


def _decomp_function(resident, entry, output, function_timeout, discovery_row, result=None):
    result = {} if result is None else result
    result.pop("reason", None)
    result.update(address=entry, name=discovery_row.get("name", ""), requested=True,
                  instructions_status="not_run")
    started = time.perf_counter()
    try:
        body = resident.text("decompile", entry, timeout=function_timeout)
    except RequestError as error:
        result.update(status="failed", reason=str(error), decompile_seconds=time.perf_counter() - started)
        body = {}
    else:
        result.update(body, status="ok", requested=True, decompile_seconds=time.perf_counter() - started)
        result["verification_kind"] = "internal_transformation_only"
        result["marker_count"] = len(MARKERS.findall(body["text"]))
        text_path = output / "functions" / f"{entry[2:]}.c"
        text_path.parent.mkdir(parents=True, exist_ok=True)
        text_path.write_text(body["text"])
        result["text_path"] = str(text_path.resolve())
        # A second request has prepared whole-program facts. Retain its status
        # and repeatability; a failed repeat is not a fast success.
        started = time.perf_counter()
        try:
            repeated = resident.text("decompile", entry, timeout=function_timeout)
            result["warm_decompile"] = {"status": "ok", "seconds": time.perf_counter() - started,
                                        "text_identical": repeated["text"] == body["text"]}
        except RequestError as error:
            result["warm_decompile"] = {"status": "failed", "reason": str(error),
                                        "seconds": time.perf_counter() - started}
    unknown_addresses = {address(row["address"]) for row in body.get("diagnostics", [])
                         if row.get("code") == "IncompleteSemantics" and row.get("address")}
    opaque_sites = {}
    try:
        raw = resident.text("ir", entry, timeout=function_timeout, stage="lifted")
        unknown_addresses.update(address(value) for value in UNKNOWN_IR.findall(raw["text"]))
        opaque_sites = external_intrinsics(raw["text"])
        (output / "functions").mkdir(parents=True, exist_ok=True)
        (output / "functions" / f"{entry[2:]}.lifted.ir").write_text(raw["text"])
        result["lifted_semantics"] = {"status": "ok", "unknown_sites": sorted(unknown_addresses),
                                      "opaque_sites": opaque_sites}
    except RequestError as error:
        result["lifted_semantics"] = {"status": "failed", "reason": str(error)}
    try:
        graph = resident.request("cfg", function_timeout, address=entry, calls=True)
        if address(graph.get("address")) != entry:
            raise AdapterError("CFG returned the wrong function")
        result["cfg"] = {**graph, "status": "ok"}
        ranges = [{"start": address(block["address"]), "end": address(block["end_address"])}
                  for block in graph.get("blocks", [])]
        if ranges:
            discovery_row.update(ranges=ranges, range_source="recovered_basic_blocks")
        instructions = {}
        for block in graph.get("blocks", []):
            for instruction in block.get("instructions", []):
                instructions[address(instruction["address"])] = instruction
        observations = []
        for site in sorted(instructions, key=lambda value: int(value, 16)):
            try:
                instruction = resident.request("instruction_info", function_timeout,
                                               address=site, function_address=entry)
                if address(instruction.get("address")) != site:
                    raise AdapterError("instruction_info returned the wrong address")
                instruction.update(status="ok", form=instruction_form(instruction),
                                   bytes=instruction.get("hex"), size=instruction.get("length"))
                unknown = (True if site in unknown_addresses or instruction.get("unsupported", False)
                           else False if result.get("lifted_semantics", {}).get("status") == "ok" else None)
                instruction.update(unknown=unknown, unknown_effects=unknown,
                                   opaque_operations=opaque_sites.get(site, []))
                observations.append(instruction)
            except RequestError as error:
                observations.append({"address": site, "status": "failed", "reason": str(error),
                                     "text": instructions[site].get("text", "")})
        result["instructions"] = observations
        result["instructions_status"] = "ok" if all(row["status"] == "ok" for row in observations) else "partial"
        result["instruction_summary"] = instruction_summary(observations)
    except RequestError as error:
        result["cfg"] = {"status": "failed", "reason": str(error)}
        result["instructions_status"] = "failed"
    return result


def run_decomp(tool, binary, output, *, timeout=240, function_timeout=30,
               max_functions=None, entries=None):
    """Export a read-only resident workflow; entries only filter frozen discovery."""
    if timeout <= 0 or function_timeout <= 0 or (max_functions is not None and max_functions < 0):
        raise ValueError("timeouts must be positive and max_functions nonnegative")
    output = prepare_output(output)
    command = [str(tool), "serve", str(Path(binary).resolve()), "--read-only", "--no-project"]
    observation = _base("decomp", command)
    started = time.perf_counter()
    resident = None
    current = None
    try:
        resident = Resident(command, output, timeout)
        _discover(resident, observation)
        discovery_seconds = time.perf_counter() - started
        observation["discovery"]["seconds"] = discovery_seconds
        observation["timing"]["discovery_seconds"] = discovery_seconds
        write_json(output / "discovery.json", observation["discovery"])
        selected, discovered = _selections(observation, entries, max_functions)
        for current in selected:
            row = _decomp_function(resident, current, output, function_timeout, discovered[current],
                                   observation["functions"][current])
            observation["functions"][current] = row
            write_json(output / "functions" / f"{current[2:]}.json", row)
            warm = row.get("warm_decompile", {})
            if warm.get("status") == "ok":
                observation["timing"]["warm_decompile_seconds"].append(warm["seconds"])
            if warm.get("text_identical") is False:
                observation["qualifications"].append(f"Repeated pseudocode changed at {current}.")
            current = None
    except (OSError, AdapterError) as error:
        status = "timeout" if isinstance(error, AdapterTimeout) else "failed"
        observation.update(status=status, reason=str(error))
        if not observation["discovery"]["complete"]:
            observation["discovery"].update(status=status, reason=str(error))
        if current is not None:
            observation["functions"][current].update(status=status, reason=str(error))
        for row in observation["functions"].values():
            if row.get("reason") == "not yet attempted":
                row["reason"] = f"workflow stopped: {error}"
    finally:
        if resident is not None:
            observation["memory"] = resident.finish()
            observation["returncode"] = resident.process.returncode
            if resident.process.returncode and observation["status"] == "ok":
                observation.update(status="failed", reason=f"resident exited with {resident.process.returncode}")
            check_runtime_diagnostics(observation, output)
        observation["timing"]["wall_seconds"] = time.perf_counter() - started
        write_json(output / "observation.json", observation)
    return observation


def run_ghidra(tool, binary, output, *, timeout=240, function_timeout=30,
               max_functions=None, entries=None):
    """Run automatic analysis then export its unassisted function database."""
    if timeout <= 0 or function_timeout <= 0 or (max_functions is not None and max_functions < 0):
        raise ValueError("timeouts must be positive and max_functions nonnegative")
    output = prepare_output(output)
    # The Java script deliberately reads this filter only after writing the
    # entire automatic-discovery snapshot. It never calls createFunction.
    entry_file = output / "requested_entries.txt"
    entry_file.write_text("*\n" if entries is None else "".join(
        value + "\n" for value in sorted({address(item) for item in entries}, key=lambda value: int(value, 16))))
    project = output / "project"
    project.mkdir(exist_ok=True)
    command = [str(tool), str(project), "quality", "-import", str(Path(binary).resolve()),
               "-deleteProject", "-max-cpu", "1", "-analysisTimeoutPerFile", str(math.ceil(timeout)),
               "-scriptPath", str(HERE), "-postScript", "QualityBenchmark.java", str(output),
               str(entry_file), str(math.ceil(function_timeout)),
               str(-1 if max_functions is None else max_functions)]
    observation = _base("ghidra", command)
    started = time.perf_counter()
    process = None
    measurement = None
    try:
        with (output / "tool.log").open("w") as log:
            process = launch_process(command, stdout=log, stderr=subprocess.STDOUT)
            measurement = ProcessMeasurement(process, started, output / "discovery.json")
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired as error:
                stop_process(process)
                raise AdapterTimeout("Ghidra whole-workflow timeout") from error
        if process.returncode:
            raise AdapterError(f"Ghidra exited with {process.returncode}; see tool.log")
        if not (output / "adapter.json").is_file():
            raise AdapterError("Ghidra did not finish its export script; see tool.log")
    except (OSError, AdapterError) as error:
        observation.update(status="timeout" if isinstance(error, AdapterTimeout) else "failed", reason=str(error))
    finally:
        if process is not None:
            stop_process(process)
            observation["returncode"] = process.returncode
        if measurement is not None:
            observation["memory"] = measurement.finish()
            observation["timing"]["discovery_seconds"] = measurement.discovery_seconds
        observation["timing"]["wall_seconds"] = time.perf_counter() - started
    try:
        if (output / "discovery.json").is_file():
            discovery = validate_discovery(json.loads((output / "discovery.json").read_text()))
            observation["discovery"] = discovery
            discovery["seconds"] = observation["timing"].get("discovery_seconds")
            if not discovery.get("complete") and observation["status"] == "ok":
                observation.update(status="timeout", reason="Ghidra automatic analysis did not complete")
            _selections(observation, entries, max_functions)
        else:
            observation["discovery"].update(status=observation["status"], reason=observation.get("reason", "missing export"))
        for path in sorted((output / "functions").glob("*.json")):
            row = json.loads(path.read_text())
            entry = address(row["address"])
            if (entry not in observation["functions"]
                    or observation["functions"][entry]["status"] == "missing"):
                raise AdapterError(f"unexpected exported Ghidra function {entry}")
            if (row.get("status") not in ("ok", "failed", "timeout", "skipped")
                    or (row["status"] == "ok" and not isinstance(row.get("text"), str))):
                raise AdapterError(f"malformed Ghidra function result {entry}")
            row["instruction_summary"] = instruction_summary(row.get("instructions", []))
            if isinstance(row.get("text"), str):
                row["marker_count"] = len(MARKERS.findall(row["text"]))
            observation["functions"][entry] = row
            warm = row.get("warm_decompile", {})
            if warm.get("status") == "ok":
                observation["timing"]["warm_decompile_seconds"].append(warm["seconds"])
        if (output / "adapter.json").is_file():
            final = json.loads((output / "adapter.json").read_text())
            observation["tool_metadata"] = final
            if final.get("status") != "ok" and observation["status"] == "ok":
                observation.update(status="failed", reason=final.get("reason", "Ghidra export failed"))
        for row in observation["functions"].values():
            if row.get("reason") == "not yet attempted":
                row["reason"] = "Ghidra did not export this selected function"
                row["status"] = "failed" if observation["status"] == "ok" else "skipped"
                if observation["status"] == "ok":
                    observation.update(status="failed", reason="Ghidra export omitted selected functions")
    except (OSError, ValueError, KeyError, AdapterError) as error:
        observation.update(status="failed", reason=f"invalid Ghidra export: {error}")
        observation["discovery"]["complete"] = False
    write_json(output / "observation.json", observation)
    return observation


def run_decomp_edit(tool, binary, output, *, address, timeout=240):
    """Measure one comment edit in a disposable copied binary/project.

    The result includes the resident mutation/refresh and the first subsequent
    decompile separately. It is not a claim about dependency-incremental edits,
    type changes, or all analyst operations.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    entry = _canonical_address(address)
    output = prepare_output(output)
    isolated = Path(tempfile.mkdtemp(prefix="isolated-edit-", dir=output))
    copied = isolated / "input.bin"
    source = Path(binary).resolve()
    shutil.copyfile(source, copied)
    project = isolated / "project.fdproj"
    command = [str(tool), "serve", str(copied), "--project", str(project)]
    result = {"tool": "decomp", "status": "not_run", "address": entry,
              "command": command, "scenario": "function comment mutation and resident refresh",
              "isolated_binary": str(copied), "isolated_project": str(project),
              "qualification": "single edit sample; copied binary only, with no adjacent debug files"}
    resident = None
    started = time.perf_counter()
    try:
        resident = Resident(command, output, timeout)
        resident.request("project_init")
        before = resident.text("decompile", entry)
        token = resident.token
        if not isinstance(token, int):
            raise AdapterError("resident did not return a baseline revision token")
        note = f"quality benchmark edit at {entry}"
        mutation_started = time.perf_counter()
        edited = resident.request("annotate", record={"func": entry, "comment": note,
                                                       "by": "quality-benchmark"})
        result["mutation_seconds"] = time.perf_counter() - mutation_started
        if edited.get("written") != 1:
            raise AdapterError("annotation was not written")
        decompile_started = time.perf_counter()
        after = resident.text("decompile", entry)
        result["first_decompile_seconds"] = time.perf_counter() - decompile_started
        result["edit_to_output_seconds"] = time.perf_counter() - mutation_started
        result["text_changed"] = before["text"] != after["text"]
        if after.get("project", {}).get("comment") != note:
            raise AdapterError("edited comment was not visible in the refreshed function")
        changed = set()
        removed = set()
        cursor = 0
        while True:
            page = resident.request("changes_since", token=token, cursor=cursor, limit=5000)
            rows = page.get("functions")
            if not isinstance(rows, list):
                raise AdapterError("malformed changes_since response")
            for row in rows:
                site = _canonical_address(row["address"])
                if site in changed:
                    raise AdapterError("duplicate changed function")
                changed.add(site)
            removed.update(map(_canonical_address, page.get("removed", [])))
            cursor += len(rows)
            if page.get("next") is None:
                break
            if not rows or page["next"] != cursor:
                raise AdapterError("non-progressing changes_since cursor")
        result.update(status="ok", changed_functions=len(changed), removed_functions=len(removed),
                      changed_addresses=sorted(changed), baseline_token=token, final_token=resident.token)
    except (OSError, KeyError, AdapterError) as error:
        result.update(status="timeout" if isinstance(error, AdapterTimeout) else "failed", reason=str(error))
    finally:
        if resident is not None:
            result["memory"] = resident.finish()
            result["returncode"] = resident.process.returncode
            if resident.process.returncode and result["status"] == "ok":
                result.update(status="failed", reason=f"resident exited with {resident.process.returncode}")
            check_runtime_diagnostics(result, output)
        result["wall_seconds"] = time.perf_counter() - started
        write_json(output / "observation.json", result)
    return result
