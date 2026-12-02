"""Version 1 of Decomp's dependency-free Python resident-session API.

The subprocess is owned by the client and never launched through a shell.
Local extensions use the same validated requests as the workbench.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
from queue import Empty, Full, Queue
import signal
import subprocess
import threading
import time
from typing import Any, Sequence

API_VERSION = 1
MAX_REPLY = 16 * 1024 * 1024


class DecompError(RuntimeError):
    """A protocol error, failed request, timeout, or closed session."""


def _close_stream(stream: Any) -> None:
    if stream is not None:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


def _kill(process: subprocess.Popen) -> None:
    try:
        if os.name == 'posix':
            # Each owned process starts a separate session. Also stop children
            # retaining the pipes after their parent has exited.
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass


def _write_all(stream: Any, payload: bytes) -> None:
    remaining = memoryview(payload)
    while remaining:
        count = stream.write(remaining)
        if not count:
            raise BrokenPipeError('subprocess closed its input')
        remaining = remaining[count:]


class Session:
    def __init__(self, binary: str | Path, *, executable: str | Path | Sequence[str] = 'decomp',
                 project: str | Path | None = None, writable: bool = False,
                 options: Sequence[str] = (), timeout: float = 60):
        prefix = [str(executable)] if isinstance(executable, (str, Path)) else list(executable)
        if not prefix or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('executable and finite positive timeout are required')
        command = prefix + ['serve', str(binary)]
        if project is not None:
            command += ['--project', str(project)]
        if not writable:
            command.append('--read-only')
        command += list(options)
        # Raw pipes do not hold BufferedReader/Writer locks during blocking I/O;
        # shutdown can close them even when a descendant retains a pipe handle.
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, bufsize=0,
                                        start_new_session=os.name == 'posix')
        self.timeout = timeout
        self.token = 0
        self._next_id = 0
        self._lock = threading.Lock()
        self._replies: Queue[bytes | Exception] = Queue(maxsize=2)
        self._stderr = bytearray()
        self._closed = False
        self._stopping = threading.Event()
        self._writer: threading.Thread | None = None
        self._reader = threading.Thread(target=self._read_replies, daemon=True)
        self._errors = threading.Thread(target=self._read_errors, daemon=True)
        self._reader.start()
        self._errors.start()

    def _read_replies(self) -> None:
        assert self.process.stdout is not None
        pending = bytearray()
        try:
            while not self._stopping.is_set():
                block = self.process.stdout.read(65536)
                if not block:
                    raise DecompError('resident response is truncated' if pending else
                                      'resident session closed')
                pending.extend(block)
                while (end := pending.find(b'\n')) >= 0:
                    if end + 1 > MAX_REPLY:
                        raise DecompError('resident response exceeds 16 MiB')
                    line = bytes(pending[:end + 1])
                    del pending[:end + 1]
                    while not self._stopping.is_set():
                        try:
                            self._replies.put(line, timeout=0.05)
                            break
                        except Full:
                            continue
                if len(pending) >= MAX_REPLY:
                    raise DecompError('resident response exceeds 16 MiB or is truncated')
        except Exception as error:
            while not self._stopping.is_set():
                try:
                    self._replies.put(error, timeout=0.05)
                    break
                except Full:
                    continue

    def _read_errors(self) -> None:
        assert self.process.stderr is not None
        try:
            while not self._stopping.is_set() and (block := self.process.stderr.read(4096)):
                self._stderr.extend(block)
                del self._stderr[:-65536]
        except (OSError, ValueError):
            pass

    def request(self, operation: str, **arguments: Any) -> Any:
        if 'id' in arguments or 'op' in arguments:
            raise ValueError('request IDs and operation names are managed by Session')
        with self._lock:
            if self._closed:
                raise DecompError('session is closed')
            self._next_id += 1
            message = json.dumps(dict(id=self._next_id, op=operation, **arguments),
                                 separators=(',', ':'), allow_nan=False).encode() + b'\n'
            if len(message) > MAX_REPLY:
                raise ValueError('request exceeds 16 MiB')
            deadline = time.monotonic() + self.timeout
            written = threading.Event()
            write_errors: list[Exception] = []

            def send() -> None:
                try:
                    assert self.process.stdin is not None
                    _write_all(self.process.stdin, message)
                except (OSError, ValueError) as error:
                    write_errors.append(error)
                finally:
                    written.set()

            self._writer = threading.Thread(target=send, daemon=True)
            try:
                self._writer.start()
                if not written.wait(max(0, deadline - time.monotonic())):
                    raise DecompError('resident request timed out while writing')
                if write_errors:
                    raise write_errors[0]
                raw = self._replies.get(timeout=max(0, deadline - time.monotonic()))
                if isinstance(raw, Exception):
                    raise raw
                response = json.loads(raw)
                if not isinstance(response, dict) or type(response.get('id')) is not int or response['id'] != self._next_id:
                    raise DecompError('resident response ID does not match request')
                if type(response.get('ok')) is not bool:
                    raise DecompError('malformed resident response')
                if 'token' in response and (type(response['token']) is not int or response['token'] < 0):
                    raise DecompError('malformed resident response token')
            except (OSError, Empty, ValueError, DecompError) as error:
                self.close()
                diagnostic = bytes(self._stderr).decode(errors='replace').strip()
                detail = 'resident request timed out' if isinstance(error, Empty) else str(error)
                raise DecompError(f'{detail}: {diagnostic}' if diagnostic else detail) from error
            self.token = response.get('token', self.token)
            if not response['ok']:
                raise DecompError(str(response.get('error', 'request failed')))
            return response.get('result')

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stopping.set()
        _close_stream(self.process.stdin)
        try:
            self.process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            _kill(self.process)
            self.process.wait()
        threads = [self._reader, self._errors]
        if self._writer is not None:
            threads.append(self._writer)
        if any(thread.is_alive() for thread in threads):
            _kill(self.process)
        for stream in (self.process.stdout, self.process.stderr):
            _close_stream(stream)
        for thread in threads:
            thread.join(timeout=0.25)

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def run_bounded(command: Sequence[str], payload: bytes, *, cwd: Path,
                timeout: float = 30, limit: int = 8 * 1024 * 1024) -> bytes:
    """Execute one local analyzer with bounded stdout/stderr and a deadline."""
    if not math.isfinite(timeout) or timeout <= 0 or limit < 1:
        raise ValueError('timeout must be finite and timeout/output limit must be positive')
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(list(command), cwd=cwd, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                               start_new_session=os.name == 'posix')
    outputs = [bytearray(), bytearray()]
    failures: Queue[Exception] = Queue()
    stopping = threading.Event()

    def drain(index: int, stream: Any, cap: int) -> None:
        try:
            while not stopping.is_set() and (block := stream.read(4096)):
                if len(outputs[index]) + len(block) > cap:
                    failures.put(DecompError('extension output limit exceeded'))
                    _kill(process)
                    return
                outputs[index].extend(block)
        except (OSError, ValueError) as error:
            if not stopping.is_set():
                failures.put(error)

    def feed() -> None:
        try:
            assert process.stdin is not None
            _write_all(process.stdin, payload)
        except (OSError, ValueError):
            pass
        finally:
            _close_stream(process.stdin)

    threads = [threading.Thread(target=drain, args=(0, process.stdout, limit), daemon=True),
               threading.Thread(target=drain, args=(1, process.stderr, 65536), daemon=True),
               threading.Thread(target=feed, daemon=True)]
    for thread in threads:
        thread.start()
    try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
        # A parent can exit while a child still holds stdin/stdout/stderr open.
        # Completion requires both process exit and all I/O finishing by the
        # same deadline; never return an arbitrary truncated response.
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            raise subprocess.TimeoutExpired(command, timeout)
    except subprocess.TimeoutExpired as error:
        _kill(process)
        process.wait()
        raise DecompError('extension timed out') from error
    finally:
        stopping.set()
        if process.poll() is None or any(thread.is_alive() for thread in threads):
            _kill(process)
            process.wait()
        for stream in (process.stdout, process.stderr, process.stdin):
            _close_stream(stream)
        for thread in threads:
            thread.join(timeout=0.25)
    if not failures.empty():
        raise failures.get()
    if process.returncode:
        raise DecompError(f'extension exited {process.returncode}: '
                          + outputs[1].decode(errors='replace'))
    return bytes(outputs[0])
