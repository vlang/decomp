# Analyst debugger and captured-state history

The desktop **Debug Memory** workspace now contains an LLDB debugger. The
`debugger` V module implements the protocol and state model independently of the
UI so other frontends can reuse it. This is an LLDB Debug Adapter Protocol (DAP)
backend; it does not claim compatibility with every DAP adapter.

## Requirements and starting a session

Build the desktop workbench as described in the main README, and install an LLDB
build that provides `lldb-dap` on `PATH`. On macOS, Decomp also asks
`xcrun --find lldb-dap`. The debugger reports a missing adapter in the workspace.
Open the executable image in Decomp before starting a debug session.

Select a mode, fill its fields, and press **Start**:

| Mode | Fields and behavior |
| --- | --- |
| Launch | Starts the selected local executable, using its directory as the working directory, and requests a stop on entry. |
| Attach PID | Attaches to the positive process ID entered in the PID field. The opened image supplies symbols. The operating system's normal debugging permissions apply. |
| Remote | Connects to an LLDB-compatible gdb-remote server using the hostname and TCP port. The local image supplies symbols. An optional **Exact remote module path** identifies that image for address correlation. |

**End** terminates a process launched by Decomp. **Detach** ends a PID or remote
session with `terminateDebuggee: false`; it does not request termination of the
attached process. Closing the workbench or opening another image uses the same
mode-aware shutdown behavior.

The startup handshake handles adapters that defer their launch/attach response
until after `configurationDone`. Debugger events continue to be processed while a
request is awaiting its reply.

## Execution and stopping

The workspace exposes **Continue**, **Pause**, **Step instruction**, **Step over**,
and **Step out**. The first two step controls request instruction granularity;
step-out asks LLDB to return from the selected frame. Selecting a thread in the
State view changes the thread used by these controls. Decomp does not request
single-thread execution; other threads follow LLDB's normal execution policy.

The address field is shared by memory reads, instruction breakpoints, watchpoints,
and run-to-location:

| Control | Behavior |
| --- | --- |
| Read memory | Reads 1–65,536 bytes while stopped. Successive reads at the same address highlight changed bytes. |
| Toggle breakpoint | Adds or removes an instruction breakpoint at the resolved runtime address. The State view reports LLDB's verification status and message. |
| Run to address | Installs and verifies a temporary instruction breakpoint before continuing. It is removed at the next confirmed stop while preserving permanent breakpoints, even if a different breakpoint or signal stopped the process first. |
| Watch address | Requests an address-based hardware watchpoint using the watch byte-count field. The access button cycles through `write`, `read`, and `readWrite`. Hardware size/alignment/slot limits are reported by LLDB. |
| Clear stops | Clears instruction breakpoints and watchpoints managed by this session. |

An unverified run-to breakpoint never resumes execution. If a control request
fails after LLDB has already reported a stop or continuation, the newer event
remains authoritative. If a mutating request times out without an authoritative
event, Decomp displays an **unconfirmed** execution state and disables reads and
stepping. **Pause** can recover a confirmed stop; **End/Detach** remains available.
A temporary run-to breakpoint is retained while the target may still be running.
A failed or incomplete breakpoint/watchpoint update is also marked unconfirmed;
execution remains blocked until a successful stop-set update or **Clear stops**
reconciles the target. Cleanup intent survives an unconfirmed run-to installation.

Capabilities are negotiated during initialization and displayed in the State
view. Instruction breakpoints require `supportsInstructionBreakpoints`;
instruction stepping requires `supportsSteppingGranularity`; memory reads require
`supportsReadMemoryRequest`; address watchpoints require both
`supportsDataBreakpoints` and `supportsDataBreakpointBytes`. Unsupported controls
are disabled. Other debugger features can still be used when memory reads or
watchpoints are unavailable.

## Threads, frames, registers, and variables

At each confirmed stop, Decomp captures the thread list, the selected thread's
stack, and the selected frame's scopes. LLDB register banks are expanded one level
automatically. Local variables and their types are shown when the binary and LLDB
provide that information; stripped binaries may provide registers and addresses
without source-level locals.

Enter a displayed **Thread ID** and **Frame ID**, then press **Inspect**. Clear the
frame ID when changing threads to select the new thread's top frame. Enter a
variable's displayed child reference and press **Expand** to inspect its children.
IDs are adapter handles for the current stop, not permanent program identifiers.
A stopped-state change during a read discards the stale memory or variable reply
instead of combining values from different stops.

Inspection bounds are explicit: up to 256 displayed threads, 128 stack frames,
256 variables per group, and 16 automatically captured scope/register groups.
Manual expansions retain up to 32 groups. These are display/capture limits;
Decomp does not assert that omitted state does not exist.

## Runtime and static addresses

The address field accepts three forms:

| Input | Interpretation |
| --- | --- |
| `0x7fff12340000` | Absolute runtime address. |
| `+0x1200` | Offset from the opened image's reported runtime load base. |
| `@0x401200` | Static address translated using the manually entered preferred static image base and the runtime load base. |

For example, with a preferred static base of `0x400000` and a runtime load base of
`0x70000000`, `@0x401200` resolves to `0x70001200`. Decomp deliberately requires an
explicit static base rather than guessing whether an ELF, PE, or Mach-O image is
position independent. Invalid, negative, underflowing, or overflowing ranges are
rejected.

**Open static PC** opens the selected frame's corresponding location in Image
Memory. This additionally requires a DAP module ID proving that the frame belongs
to the opened executable. Frames in shared libraries or unidentified modules are
not mapped into the executable by arithmetic alone. For remote targets, the
reported module path must exactly match the specified remote path or the local
image path; a matching basename alone is insufficient. Module removal invalidates
the live mapping. If different loaded module IDs match the same selected image
path, automatic correlation is disabled for that session.

## Persistent captured-state history

The History tab records stopped-state snapshots and memory ranges the analyst
actually read. It retains at most 512 captures and approximately 64 MiB of encoded
capture content, evicting oldest captures as necessary. A single capture over
32 MiB is rejected with a message. A saved trace must fit in 64 MiB.

Use **Previous**, **Next**, and **Live** to inspect captures. Historical records
include their captured thread/frame/register/variable data, read memory bytes,
load/static bases, breakpoint status, and adapter capabilities. Selecting the
State or Memory tab returns to live state. Historical inspection is read only;
it does not rewind, resume, or modify the target.

The trace filename defaults to `<executable>.decomp.trace.json`. **Save trace**
writes a staged JSON file and renames it into place. **Load trace** is available
while no live session is active. Traces include a SHA-256 fingerprint, and loading
requires that the opened executable has identical contents. The image may have
moved; a successful import rebinds the write guard to its new path. Saving a trace
over the opened executable is rejected. Failed validation leaves an existing
trace intact. Starting another session begins a new capture history, so save any
history you want to retain first.

These captures are not instruction recording, deterministic replay, reverse
execution, complete process memory dumps, or time-travel debugging. They do not
reconstruct bytes that were never read. The separate IR emulation workflow is
independent of this LLDB captured-state history.

## Reusable API and regression coverage

The public API in `debugger/model.v` provides `StartOptions`, `Command`, `Update`,
`Snapshot`, address translation, and the backend's phases and capabilities.
`debugger.run` is intended to run in a worker with bounded command/update channels,
a cancellation channel, and a no-argument UI wakeup callback. Closing cancellation
requests mode-aware disconnection. Trace construction, bounded append, save, and
load are available independently through `debugger/trace.v`.

The module's V tests run without the desktop UI or a real LLDB installation. The
Python fixture in `debugger/testdata/mock_adapter.py` is a protocol peer over real
stdio pipes. It covers deferred startup responses, thread/frame and register-bank
inspection, instruction-step granularity, breakpoint verification, temporary
breakpoint cleanup, watchpoints, mode-aware disconnect arguments, late control
errors, timeouts, and replies crossing stop transitions. Additional tests cover
fragmented/malformed protocol framing, address arithmetic, module identity,
trace round trips, capture bounds, executable fingerprint mismatches, relocated
image protection, and preservation of an earlier trace after a rejected save.

A real backend's launch/attach permissions, remote connection, target-specific
watchpoint support, register naming, and source-level variable recovery still
require host/target integration testing. Mock protocol tests cannot establish
those properties. No real-process debugging or remote target smoke test has been
performed in the implementation environment.

Protocol references:

- [LLDB DAP configuration and capability reference](https://lldb.llvm.org/use/lldbdap.html)
- [Debug Adapter Protocol specification](https://microsoft.github.io/debug-adapter-protocol/specification)
