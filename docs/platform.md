# Platform workflows

The platform additions provide an LLDB debugger, an interactive IR emulator,
firmware inputs, versioned project snapshots and merging, shared type archives,
reviewed function matches, structural similarity collections, native extension
hooks, and a bounded resident refresh path. They do **not** establish full Ghidra
platform parity. The implemented interfaces and limits are below.

| Area | Available workflow | Boundary |
|---|---|---|
| Debugging | Launch, attach, remote targets, adapter-supported stepping and stop points, thread/stack/register/variable inspection, saved stop captures | LLDB DAP backend; historical captures are not reverse execution |
| Emulation | Detached, strict lifted-IR execution, state edits, breakpoints, bounded undo, explicit external call models | Function-local x86-64/ARM64 IR; no operating-system simulation or automatic execution of external functions |
| Inputs | Raw firmware, Intel HEX, Motorola S-record, explicit target and address settings, sparse maps | Implemented instruction processors remain little-endian x86-64 and ARM64 |
| Program state | Binary-bound snapshots, three-way merge, conflict choices, stale-write detection, recoverable transactions | Portable revision files/shared filesystem workflow; no collaboration server |
| Shared types | Versioned archives, ABI checks, declaration/layout validation | Same-target ABI imports; no universal cross-ABI layout conversion |
| Version tracking | Persisted accept/reject/correct decisions, safe transfer, structural candidate ranking and collection search | Candidates are evidence for review, not proof of equivalent behavior; no cross-architecture matching |
| Extensions | Versioned native loader and pre-discovery analyzer registration, Python resident client and local annotation proposals | Explicit V embedding or a deliberately invoked local process; no dynamic native/UI plugin loader or processor specifications |
| Resident updates | Function/line/global comment and local-name dependencies | Shared names, types, signatures, and analysis overrides use full reanalysis |

See [Debugger](platform-debugger.md), [Inputs and extensions](platform-inputs.md),
[Project history and comparison](platform-workspace.md), and [Python client and
local analyzer proposals](EXTENSIONS.md) for those interfaces.

## Interactive emulation

Emulation uses the unoptimized register-form lift and the same scalar evaluator
as the existing verification interpreter. It never enables the verification
oracle's synthetic register, call, or unknown-memory behavior. It operates on a
private image and never launches the binary or writes into a live process.
Memory edits change data observed by that lift; they do not decode modified
instructions. Self-modifying code needs a new image analysis and emulation session.

Execute one function with a step budget:

```sh
decomp emulate program.elf --function calculate --state state.json --steps 10000
decomp emulate firmware.bin --format raw --arch x86_64 --base 0x1000 --address 0x1000
```

All responses are JSON. A normal run returns `ok` and `state`, including the
current source address, block and IR cursor, known/unknown register values,
step count, stop reason, return value, and retained undo count. A fault includes
the current state and returns a nonzero CLI exit status. Missing registers can
flow as unknown values, but a branch, return, address, store, or potentially
trapping operation that consumes unknown data stops execution.

An initial state file can define registers, extra memory, call models, and
breakpoints:

```json
{
  "registers": {"rdi": "0x7000", "rsp": "0x8ff0"},
  "regions": [
    {"name": "input", "address": "0x7000", "size": 32,
     "hex": "0100000002000000", "writable": true, "zero_fill": true},
    {"name": "stack", "address": "0x8000", "size": 4096,
     "writable": true, "zero_fill": false}
  ],
  "memory": [{"address": "0x8ff0", "hex": "0000000000000000"}],
  "models": [{"target": "0x4020", "kind": "constant", "value": "7"}],
  "breakpoints": ["0x1050"]
}
```

Addresses and scalar values are strings so JSON consumers never round a 64-bit
integer. Register names are IR roots (`rax`, `rdi`, `rsp`, `x0`, `sp`, scalar
vector limbs, etc.), rather than arbitrary subregister aliases. Set the correct
names for the selected ABI. Initial values are limited to registers and lanes
of at most 64 bits; opaque wider state cannot be declared known with a scalar.
The x86 ABI's clear direction flag is the only
implicitly initialized machine register. The explicit `zero_fill` option states
an assumption about new memory; otherwise unwritten bytes are unknown.

Image memory preserves mapping permissions and loader-known bytes. Runtime
imports, IFUNCs, and unresolved or unsupported relocations remain unknown.
`memory` entries are explicit analyst initialization and can seed captured values
in read-only mappings without changing their execution permissions. Dynamic
runtime addresses must be translated into the static image address space before
using them in this detached emulator. This is not automatic debugger-state import.

### Scripted and resident operations

Use `--script commands.jsonl`, or `--script -` to read commands from standard
input. Each line receives a separate success/error response; after a fault the
cursor remains on the failing operation, allowing a deliberate edit and retry.
`decomp serve` exposes the same operations plus session creation:

```jsonl
{"id":1,"op":"emulation_start","function":"calculate","record":{"registers":{"rdi":"7"}}}
{"id":2,"op":"emulation_step","steps":1}
{"id":3,"op":"emulation_register","name":"rdi","value":"9"}
{"id":4,"op":"emulation_run","steps":1000}
{"id":5,"op":"emulation_rewind"}
{"id":6,"op":"emulation_status"}
```

| Operation | Additional fields | Effect |
|---|---|---|
| `emulation_start` | `function` or `address`; optional `record` with the state schema above | Creates/replaces a detached resident emulation |
| `emulation_status` | — | Reads state |
| `emulation_step` | `steps`, default 1 | Executes IR operations, including block terminators |
| `emulation_run` | `steps`, 1–1,000,000 | Runs until a breakpoint, return, fault, or budget |
| `emulation_rewind` | — | Reverses one retained IR operation or state edit |
| `emulation_register` | `name`, `value` | Sets one register root |
| `emulation_memory` | `address`, `length` | Reads up to 65,536 known bytes |
| `emulation_write` | `address`, `hex` | Edits mapped writable memory |
| `emulation_initialize` | `address`, `hex` | Explicitly initializes analyst-supplied state, including read-only mappings |
| `emulation_model` | `model` with the call-model schema | Installs/replaces an external-call model |
| `emulation_breakpoint` | `address`, `enabled`, default true | Adds/removes a source-instruction breakpoint |

An IR operation is not a CPU instruction: one machine instruction can lift into
several operations. Address breakpoints stop at source-instruction boundaries;
continuing executes the current position before checking the next boundary.
Undo is limited to 256 operations/edits and 8 MiB. Modified memory is limited to
16 MiB, initial image bytes to 128 MiB, and each read/model operation to 65,536
bytes. Full analysis reload invalidates the detached session; a presentation-only
metadata edit leaves it intact.

### External call models

Models are explicit assumptions selected by direct target address, concrete
indirect target, or the distinct import slot when a call has no direct target.
An ambiguous zero target is rejected. The available models are:

| Kind | Behavior |
|---|---|
| `constant` | Returns the configured `value`, with no memory effects |
| `identity` | Returns the first integer argument |
| `memset` | Writes argument 3 bytes of argument 2 to argument 1, returning the destination |
| `memcpy` | Copies argument 3 bytes from argument 2 to argument 1; rejects overlapping ranges |
| `strlen` | Returns the offset of the first zero byte before the configured limit |

`limit` defaults to 65,536 and cannot exceed it. Arguments use the call's ABI
register roots and the lift's register snapshot mapping, not the order in which
registers happen to appear in a snapshot. A custom storage convention can specify
`"arguments":["rax","rdx","rcx"]` in its model. Incompatible implicit storage
is rejected. Volatile outputs become unknown except for the modeled return
register. Noreturn calls cannot receive a returning model. Memory effects check
the complete range before mutation, so a failed model cannot leave a partial
copy or fill behind.

Models do not follow calls into other recovered functions, execute the original
callee, emulate system calls, or prove the modeled assumption correct. Unsupported
instructions and opaque intrinsics stop the session. Native execution of the
original binary remains a separate debugger workflow.

## Resident refresh behavior

Function comments affect their function. Instruction comments affect every
recovered function containing that instruction. Global comments affect functions
with a recovered reference to that address. Parameter and frame names affect
their owner. The server binds and validates the complete proposal, keeps cached
analysis facts, and confirms text hashes only for those functions. Byte-identical
edits keep their existing `changes_since` markers.

Anything outside this set uses the original full preparation and hash-confirmation
path. Externally changed binary bytes reject a metadata edit until reload.
`{"op":"resident_stats"}` exposes the last refresh mode and count of functions
whose text was recomputed, making the optimization observable and testable.

## Validation

`make platform-test V=/path/to/v` builds the ownership CLI and runs the dedicated
firmware, emulator, incremental, project, comparison, and debugger suites plus the
portable CLI workflows. `PLATFORM_ARGS=--ui` adds a desktop build after installing
ui and host dependencies. `.github/workflows/platform.yml` configures Linux,
macOS, and Windows coverage; the original Linux x86-64/ARM64 ownership and semantic
test matrix remains in place. Configured CI jobs are not evidence of a passing
remote run until their results have completed.
