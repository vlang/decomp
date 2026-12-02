import json
import hashlib
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'sdk'))
from decomp_sdk import DecompError, Session, run_bounded
from run_analyzer import analyzer_command, load_manifest, validate_proposal


class ExtensionTests(unittest.TestCase):
    def test_manifest_is_versioned_and_has_explicit_capabilities(self):
        manifest = load_manifest(ROOT / 'examples/extensions/large_functions.json')
        self.assertEqual(manifest['capabilities'], ['annotations'])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.json'
            path.write_text(json.dumps(dict(schema='decomp-extension/2')))
            with self.assertRaises(ValueError):
                load_manifest(path)

    def test_manifest_read_is_bounded_and_unicode_is_portable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'manifest.json'
            source = dict(schema='decomp-extension/1', id='unit',
                          command=['${python}', 'analyzer_\u03bb.py'], capabilities=['annotations'])
            path.write_bytes(json.dumps(source, ensure_ascii=False).encode('utf-8'))
            self.assertEqual(load_manifest(path), source)
            path.write_bytes(b' ' * 65537)
            with self.assertRaisesRegex(ValueError, '64 KiB'):
                load_manifest(path)

    def test_manifest_relative_executable_is_resolved_without_a_shell(self):
        directory = ROOT / 'examples/extensions'
        command = analyzer_command(dict(command=['./tool', 'literal argument']), directory)
        self.assertEqual(command, [str((directory / 'tool').resolve()), 'literal argument'])
        self.assertEqual(analyzer_command(dict(command=['tool', '*.bin']), directory),
                         ['tool', '*.bin'])
        self.assertEqual(analyzer_command(dict(command=['${python}', 'analyzer.py']), directory),
                         [sys.executable, 'analyzer.py'])

    def test_proposal_cannot_impersonate_provenance(self):
        result = validate_proposal(json.dumps(dict(schema='decomp-analyzer-result/1',
            annotations=[dict(func='0x1000', comment='review', by='someone else')])).encode(), 'unit')
        self.assertEqual(result['annotations'][0]['by'], 'extension:unit')
        with self.assertRaises(ValueError):
            validate_proposal(b'{"schema":"decomp-analyzer-result/1","annotations":[],"command":"oops"}', 'unit')

    def test_bounded_runner_timeout_overflow_and_exit_status(self):
        self.assertEqual(run_bounded([sys.executable, '-c',
            'import sys; sys.stdout.buffer.write(b"ok\\n")'], b'', cwd=ROOT), b'ok\n')
        for code, timeout, limit in [('import time; time.sleep(10)', .05, 1024),
                                      ('print("x"*10000)', 5, 100),
                                      ('raise SystemExit(3)', 5, 1024)]:
            with self.assertRaises(DecompError):
                run_bounded([sys.executable, '-c', code], b'', cwd=ROOT, timeout=timeout, limit=limit)

    def test_bounded_runner_delivers_large_input_and_bounds_stderr(self):
        payload = b'\x00abcdef\xff' * 131072
        code = 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
        output = run_bounded([sys.executable, '-c', code], payload, cwd=ROOT)
        self.assertEqual(output.strip(), hashlib.sha256(payload).hexdigest().encode())
        with self.assertRaisesRegex(DecompError, 'output limit'):
            run_bounded([sys.executable, '-c',
                'import sys; sys.stderr.buffer.write(b"x" * 65537)'], b'', cwd=ROOT)

    def test_bounded_runner_deadline_includes_inherited_pipe_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / 'child.pid'
            code = '''import subprocess,sys
from pathlib import Path
child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(8)'])
Path(sys.argv[1]).write_text(str(child.pid))
'''
            started = time.monotonic()
            try:
                with self.assertRaisesRegex(DecompError, 'timed out'):
                    run_bounded([sys.executable, '-c', code, str(pidfile)], b'',
                                cwd=ROOT, timeout=0.5)
                self.assertLess(time.monotonic() - started, 4)
            finally:
                # Windows does not expose POSIX process-group termination.
                # Reap this deliberately backgrounded test child on every host.
                if pidfile.is_file():
                    try:
                        os.kill(int(pidfile.read_text()), signal.SIGTERM)
                    except (OSError, ValueError):
                        pass

    def test_timeouts_must_be_finite_before_process_creation(self):
        for timeout in (0, -1, float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                Session('unused', timeout=timeout)
            with self.assertRaises(ValueError):
                run_bounded([sys.executable], b'', cwd=ROOT, timeout=timeout)

    def test_session_correlates_requests_and_survives_rejected_operation(self):
        code = '''import json,sys
for line in sys.stdin:
 r=json.loads(line)
 print(json.dumps(dict(id=r['id'],ok=r['op']!='bad',result=r['op'],error='rejected',token=4)),flush=True)
'''
        with Session('unused', executable=[sys.executable, '-u', '-c', code]) as session:
            self.assertEqual(session.request('info'), 'info')
            with self.assertRaises(DecompError):
                session.request('bad')
            self.assertEqual(session.request('functions'), 'functions')
            self.assertEqual(session.token, 4)

    def test_session_rejects_mismatched_response_id(self):
        code = 'import sys; sys.stdin.readline(); print(\'{"id":999,"ok":true}\',flush=True)'
        with Session('unused', executable=[sys.executable, '-u', '-c', code]) as session:
            with self.assertRaises(DecompError):
                session.request('info')

    def test_session_rejects_boolean_id_and_malformed_token(self):
        for response in ({'id': True, 'ok': True}, {'id': 1, 'ok': True, 'token': '4'}):
            code = f'import sys; sys.stdin.readline(); print({json.dumps(response)!r},flush=True)'
            with Session('unused', executable=[sys.executable, '-u', '-c', code]) as session:
                with self.assertRaises(DecompError):
                    session.request('info')
                self.assertIsNotNone(session.process.poll())

    def test_session_deadline_includes_a_blocked_large_request(self):
        code = 'import time; time.sleep(8)'
        with Session('unused', executable=[sys.executable, '-u', '-c', code], timeout=.1) as session:
            started = time.monotonic()
            with self.assertRaisesRegex(DecompError, 'timed out'):
                session.request('annotate', payload='x' * (1024 * 1024))
            self.assertLess(time.monotonic() - started, 4)
            self.assertIsNotNone(session.process.poll())

    def test_session_rejects_truncated_and_oversized_replies(self):
        for payload in (b'{"id":1', b'x' * 300 + b'\n'):
            code = f'import sys; sys.stdin.readline(); sys.stdout.buffer.write({payload!r})'
            with patch('decomp_sdk.MAX_REPLY', 256):
                with Session('unused', executable=[sys.executable, '-u', '-c', code]) as session:
                    with self.assertRaises(DecompError):
                        session.request('info')


if __name__ == '__main__':
    unittest.main()
