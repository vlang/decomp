# LLDB debugger and captured state

The desktop workbench's **Memory → Debug Memory…** panel uses the LLDB
Debug Adapter Protocol (DAP) executable `lldb-dap`. The protocol and trace
model live in the reusable `debugger` V module; the native UI is its client.
The module has no UI dependency.

## Start a session

Open the local executable image before starting the debugger. Install an
LLDB distribution with `lldb-dap` on `PATH`. On macOS, the workbench also
tries `xcrun --find lldb-dap`.

* **Launch** starts the opened executable with the arguments entered as a JSON
  string array, such as `["--verbose", "an argument with spaces"]`. The target
  stops at entry. ASLR remains enabled.
* **Attach** attaches to the positive process ID in the PID field. The opened
  local image supplies symbols. The host's normal debugging permissions apply.
* **Remote** connects to an already running LLDB/GDB debug server using the
  host and port fields. This uses LLDB's `gdb-remote-hostname` and
  `gdb-remote-port` attach configuration. Starting a remote debug server,
  uploading executables, authentication, and SSH tunnels are outside this UI.

**End Session** terminates a process that this session launched. For PID and
remote sessions it requests detach with `terminateDebuggee: false`. Closing
the workbench or opening another binary uses the same distinction.

Initialization handles adapters that delay the launch/attach response until
`configurationDone`. Responses are matched by sequence number, while stop,
continue, module, exit, and termination events can arrive between them.
Unsupported reverse requests are rejected with a response; the client does
not advertise integrated-terminal or child-session support.

## Execution and breakpoints

**Continue**, **Pause**, **Step In**, **Step Over**, and **Step Out** operate on
the selected thread. Step In and Step Over request `granularity: instruction`
and are enabled only when the adapter advertises that capability. Step Out
finishes the selected frame according to the adapter's normal semantics.

In **Breakpoints**, enter instruction addresses separated by spaces or commas
and select **Apply**. The list replaces this session's instruction breakpoints;
an empty list clears them. Each returned breakpoint displays whether LLDB
verified it. These are address breakpoints, not source-line breakpoints.

**Run to Address** temporarily adds an instruction breakpoint at the Memory
tab's address, continues execution, and removes that temporary breakpoint at
the next stop, preserving the permanent list. Failure to verify the temporary
breakpoint prevents execution. A different breakpoint or signal may stop the
process before the requested address is reached.

The watchpoint control replaces the session's watchpoint list with one pointer
expression, for example `&counter` or `(int*)0x1234`. Choose `read`, `write`, or
`readWrite`. An empty expression clears the watchpoints. The reusable module
accepts up to 16 watchpoint expressions per request; available hardware slots
are determined by LLDB and the target. The UI reports an unverified watchpoint
as a failure. It never silently substitutes an ordinary breakpoint.

## State inspection and editing

At each stop, the worker requests the thread list, the selected thread's first 64 stack
frames, and the selected frame's non-expensive scopes. Register scopes are
expanded one level to show register banks. Values are supplied by LLDB;
optimized-out or unavailable debug variables remain unavailable.

The **State** tab lists thread and frame IDs. Enter an ID and select **Thread**
or **Frame** to change the context. Variable containers and children display
their DAP references; enter a reference and select **Expand** to inspect up to
256 children. The register and variable views use the same scope mechanism.

**Evaluate** sends an expression to LLDB in the selected frame. LLDB commands
can be entered with LLDB's command escape prefix (normally a backtick).
Expressions and commands can modify or execute the target. **Set Value** uses
the selected container reference, variable/register name, and new value.
These operations are disabled while viewing a historical stop.

**Memory** accepts reads up to 64 KiB, preserves partial-read counts, and
highlights changed bytes when rereading the same address. **Write Bytes**
writes the entered hexadecimal bytes at that address, requests no partial
writes, and reports a short write if the adapter returns one. Reading and
writing are available only when the adapter advertises the corresponding
capability. Explicit writes do not alter the static executable image.

Commands that depend on stopped state carry the stop number that produced
their frame and variable handles. The worker rejects a queued command after
the process advances to another stop, including changes observed while
resolving breakpoint prerequisites. Explicit writes, variable edits, expression
evaluation, and watchpoint expression resolution invalidate the current
stop's cached memory before requesting fresh scope state; old memory bytes
are not mixed with new register values. A failed stack/scope capture still
leaves a minimal stop record so that the analyst can refresh or continue.

The UI update channel is bounded. If a busy UI misses intermediate updates,
every later update still carries the current phase, capabilities, stop token,
memory-invalidation generation, and last completed command ID. This prevents
stale memory and permanently busy controls after overflow. Intermediate
captures may be omitted; **Refresh** obtains the current complete state.

## Static and dynamic addresses

Address inputs have three explicit forms:

| Form | Meaning |
| --- | --- |
| `0x...` or decimal | Absolute runtime virtual address |
| `+0x...` | Offset from the reported or manually entered runtime image base |
| `image:0x...` | Static virtual address, converted through the explicit image mapping |

The workbench accepts a module base event only when its path matches the
opened local image or an explicitly configured module path. Remote path
differences therefore require a manually supplied runtime base; matching
only a filename could select the wrong module.

In **Trace / Map**, enter the static image base, corresponding runtime base,
and image span. Select **Map**. Both directions check the mapping bounds and
64-bit arithmetic, including downward rebasing. **Open Static PC** converts
the selected frame's instruction pointer and opens that location in static
Image Memory. A mapping is a single contiguous image interval; it does not
model overlays, separately relocated sections, or multiple modules.

## Persistent captured stops

**Previous Stop**, **Next Stop**, and **Live** switch between captured history
and the current target. Historical state is read-only. The history contains
at most 128 stops; the UI reports evicted older stops. Refreshing the selected
thread/frame updates the current stop instead of adding a duplicate. Historical
selection follows the stop number when the ring shifts. If that stop is
evicted, the UI reports it and shows the oldest remaining stop.

Memory is captured only when explicitly read. Each stop retains at most 16
read ranges, replacing repeated reads at the same start address. Snapshots
are limited to 256 KiB and trace files to 32 MiB. Oversized snapshots are
reported, not silently represented as complete.

**Save Trace** writes a versioned JSON file using a staged rename. The file
includes the executable SHA-256, explicit image mapping, captured values,
timestamps, stop numbers, and dropped-stop count. **Open Trace** requires the
live session to be ended and verifies the current image's SHA-256 before
showing the saved state. Saved DAP references are descriptive metadata;
opening a trace does not reactivate them or change a target process.

This history is stopped-state inspection. It is not instruction recording,
reverse execution, deterministic replay, a complete memory snapshot, or a
multi-process trace database. The separate IR emulator does not automatically
import LLDB snapshots.

## Validation

`debugger/model_test.v` checks fragmented and adjacent UTF-8 DAP frames,
invalid lengths, configuration and detach policy, address correlation and
overflow, exact breakpoint address serialization, memory reply validation,
bounded trace retention, and executable fingerprint checks.

`debugger/adapter_test.v` starts `tests/fixtures/fake_lldb_dap.py` as a real
stdio subprocess. The fixture delays launch/attach completion until
configuration, fragments packets, emits stop events before execution
responses, and exercises register-bank expansion, reads/writes, stale-stop
rejection, stepping, thread selection, watchpoints, temporary-breakpoint
cleanup, and detach-only shutdown. The tests require Python and run without
LLDB or a window server.

These tests validate protocol handling, not every LLDB release, target OS,
hardware watchpoint implementation, remote transport, or native UI renderer.
Live LLDB launch/attach/remote checks and native UI checks remain host-specific
qualification gates.

Primary protocol references:

* [LLDB DAP configuration](https://github.com/llvm/llvm-project/blob/main/lldb/tools/lldb-dap/README.md)
* [Debug Adapter Protocol schema](https://github.com/microsoft/debug-adapter-protocol/blob/main/debugAdapterProtocol.json)
* [LLDB data-breakpoint resolution](https://github.com/llvm/llvm-project/blob/main/lldb/tools/lldb-dap/Handler/DataBreakpointInfoRequestHandler.cpp)
* [LLDB scope/frame selection](https://github.com/llvm/llvm-project/blob/main/lldb/tools/lldb-dap/Handler/ScopesRequestHandler.cpp)
