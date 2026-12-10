# Extension interfaces

The resident service also supports a versioned Python client and a local
analyzer proposal protocol. For compiled V loader and analyzer extensions, see
[Native extensions](platform-inputs.md). Neither interface is a sandbox or a
dynamic native/UI plugin system.

## Python resident client

`sdk/decomp_sdk.py` has no dependencies beyond Python 3.11+. It owns one resident
process, correlates request IDs, preserves error responses, applies deadlines,
limits response size, drains bounded diagnostics, and closes its process when
the context ends. A request deadline includes sending its input, so a resident
process that stops reading cannot leave the caller blocked on a large edit.
Timeouts must be finite and positive. It defaults to a read-only session.

```python
from decomp_sdk import Session

with Session('application', executable='./bin/decomp') as program:
    functions = program.request('functions')
    result = program.request('decompile', function='main')
    print(result['text'])
```

Pass `writable=True` to use the existing validated annotation and analysis-edit
operations. `project_revision` requires a writable session; it reloads under
the project's edit lock and returns the workspace content revision and binary
SHA-256. Supply that revision as `expect_project` on `annotate` to reject stale
edits under the same lock. Analysis overrides retain their separate
`expect_analysis` guard. `resident_stats` reports the last refresh mode and
number of functions recomputed.

The resident `help` request is the operation catalogue. See
[the platform guide](platform.md) for resident refresh and emulation.

## Local analyzer protocol, version 1

An analyzer is an explicitly invoked local process. The runner never starts it
through a shell. Extensions have the operating-system privileges of the user
running them; the manifest is a compatibility and capability declaration, not
an execution sandbox. `${python}` in an argv item selects the runner's Python.
Manifest text uses JSON's Unicode encoding. An executable path such as
`./analyzer` resolves relative to the manifest directory on every host; a plain
executable name uses `PATH`. Other arguments are passed literally.

```json
{
  "schema": "decomp-extension/1",
  "id": "example.large-functions",
  "command": ["${python}", "large_functions.py"],
  "capabilities": ["annotations"]
}
```

The process receives one `decomp-analyzer-input/1` JSON document on stdin with
the binary path/SHA-256, image information, the first page of recovered functions,
and memory map.
It returns one `decomp-analyzer-result/1` document containing `annotations` and
optional diagnostic strings. The runner stamps `by: extension:ID` on each record.
The current runner accepts one atomic annotation batch. The underlying SDK also
supports explicit, separately validated analysis requests in custom scripts.

```sh
./bin/decomp project init build/demo
python3 sdk/run_analyzer.py examples/extensions/large_functions.json build/demo
python3 sdk/run_analyzer.py examples/extensions/large_functions.json build/demo --apply
```

The first command after project initialization previews the analyzer output and
validates it without saving. `--apply` submits the complete batch through the
resident validator. A malformed record rejects the whole batch. Concurrent
project changes reject the proposal using the digest captured before the
analyzer ran. The runner does not create projects implicitly or bypass binary
identity, type, fingerprint, or analysis binding checks.

The runner limits manifest size, annotation/diagnostic counts, stdout, stderr,
and execution time. Its deadline includes input delivery and completion of
both output streams, including pipes inherited by child processes. Supply
repeated `--loader-option=...` arguments for firmware,
for example `--loader-option=--format --loader-option=raw` followed by the
architecture and base flags. See `tests/extensions/test_sdk.py` and
`tests/extension_cli.py` for protocol, timeout, preview/apply and validation checks.

