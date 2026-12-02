# Interactive emulation

`decomp emulate` runs one recovered function's register-form IR in a stateful
session. It supports x86-64 and AArch64 on either host architecture. It does not
execute the input binary on the host, and it does not use the verification
interpreter's synthetic memory or effect oracle.

```sh
./bin/decomp emulate build/demo --function list_sum --state initial.json
```

The command reads one JSON object per line on stdin and writes one JSON reply
per line on stdout. Requests can include an `id`; replies preserve it. `help`
reports `decomp-emulator/1`. Failed requests include the stopped state as well as
an error, so they do not destroy the session.

## Initial state

The optional input file supplies named scalar register roots, additional mapped
memory regions, and explicit external-call models. Values and addresses are
strings to preserve full 64-bit precision in JSON clients.

```json
{
  "registers": {"rdi": "0x8000", "rsp": "0x9000", "mxcsr": "0x1f80"},
  "regions": [
    {"address": "0x8000", "size": 4096, "hex": "0000000000000000", "writable": true},
    {"address": "0x9000", "size": 4096, "writable": true}
  ],
  "models": [
    {"name": "external_helper", "kind": "constant", "value": "42"}
  ]
}
```

Unspecified registers remain unknown. Undefined values propagate until they
affect an observable operation, a trapping calculation, or control flow; the
emulator then stops. Seed the stack pointer and required parameters explicitly.
Floating-point operations may also require explicit environment registers.
Vector roots use the existing scalar lane names, such as `xmm0_lo64`,
`xmm0_hi64`, `v0_lo64`, and `v0_hi64`; whole-vector aliases are not scalar inputs.

The initial memory snapshot consists of the image mappings, their file bytes,
zero-filled tails, and resolved loader relocations. It is **not live process
memory**. Imports and runtime relocations are not resolved by executing a
loader. Extra stack/heap regions must not overlap existing mappings. Region
tails after `hex` bytes are initialized to zero. New region mappings are fixed
for the session. Resolved pointers in zero-filled tails use sparse initial
bytes, including pointers crossing adjacent mappings; no large BSS allocation
is needed. A resolved pointer crossing unmapped memory rejects initialization.

## Commands

| Request | Effect |
|---|---|
| `{"op":"state"}` | Current machine address, IR cursor, known/unknown registers, return result, stop reason and declared models. |
| `{"op":"step"}` | Execute the IR operations associated with one machine instruction, stopping at its terminator or next address. |
| `{"op":"step_ir"}` | Execute one IR operation or terminator. |
| `{"op":"run","limit":10000}` | Run up to the specified IR-operation budget, return, breakpoint, or unsupported effect. |
| `{"op":"set_register","register":"rdi","value":"42"}` | Edit a scalar register. |
| `{"op":"read_memory","address":"0x8000","length":16}` | Read snapshot bytes, including edits and emulated writes. |
| `{"op":"write_memory","address":"0x8000","hex":"2a000000"}` | Patch mapped snapshot data. |
| `{"op":"breakpoint","address":"0x1000"}` | Stop before executing that image virtual address. Add `"remove":true` to remove it. |
| `{"op":"checkpoint","label":"before experiment"}` | Retain a state and return its numeric checkpoint ID. |
| `{"op":"restore","checkpoint":1}` | Restore state and discard newer checkpoints. |
| `{"op":"history"}` | List retained checkpoint IDs, addresses and operation counts. |
| `{"op":"model","model":{"target":"0x1234","kind":"constant","value":"0"}}` | Install an explicit external-call model. |
| `{"op":"model","replace":true,"model":{"target":"0x1234","kind":"constant","value":"42"}}` | Correct an existing model with the same target/name identity. |
| `{"op":"model","remove":true,"model":{"target":"0x1234"}}` | Remove that model. A subsequent call stops until a model is supplied. |
| `{"op":"quit"}` | Close the session. |

`run` checks a breakpoint before executing it. Use `step` to pass that stop or
remove the breakpoint before running again. `step_ir` exposes the actual IR
cursor: register edits do not retroactively recompute already evaluated
temporaries. Restore a checkpoint before the relevant instruction to change its
inputs. The same applies after a missing-input diagnostic.

Register and memory edits create a checkpoint first. Normal emulated stores
respect mapping permissions, and a rejected cross-boundary store leaves all
bytes unchanged. Analyst data edits can modify a read-only mapping, but they
cannot create a new mapping or re-lift instructions. Patching executable bytes
does not change the already lifted function's instructions.

## Explicit call models

Models match an exact target address or an exact call-site name, and ambiguous
matches are rejected. They are never installed automatically based on familiar
library names. Supported kinds are:

- `constant`: return the supplied `value`.
- `identity`: return the selected scalar argument (`argument`, zero-based).
- `memcpy`: copy argument 2 bytes from argument 1 to argument 0, returning the
  destination; overlapping or wrapping ranges are rejected.
- `memset`: fill argument 2 bytes at argument 0 with the low byte of argument 1,
  returning the destination.

For asserted prototypes, argument positions follow the asserted scalar argument
order. Otherwise they use the callee ABI's argument registers and the call's
recorded register identities. Unsupported stack-only model arguments stop with
an error. A successful call model marks unspecified volatile register results
unknown. A declared return register becomes known; an asserted void signature
does not invent a return-register write. Preserved registers retain their values.
The memory models
validate every read/write before changing bytes. Returning models cannot be
applied to a nonreturning call.

All models are analyst assumptions, displayed in the state response. Unknown
instructions, unresolved exits, explicit traps, and intrinsics lacking an exact
model remain visible stops. Calls to another recovered function also require a
model; this version does not recursively execute a whole program or emulate
an operating system.

Models and breakpoints are session-wide analyst settings. Restoring a checkpoint
restores machine and memory state while retaining these settings. Use `replace`
or `remove` to correct a model, with the same complete target/name identity shown
by `state`; changing assumptions does not replay operations already executed.

## Resource bounds and validation

The initial image is limited to 256 MiB of file-backed bytes plus conservatively
estimated sparse initial-patch storage, 4,096 mappings,
and 100,000 IR values in the selected function. A request reads or edits at most
64 KiB, and modified memory is limited to 1 MiB. `run` accepts 1 through
1,000,000 IR operations. History keeps at most 128 checkpoints with an estimated
64 MiB retention budget; older checkpoints are evicted. A state larger than the
budget still retains one checkpoint. History is session-local; persistent live
debugger snapshots use the separate [debugger trace format](DEBUGGER.md).

`ir/emulator_test.v` compares arithmetic execution with the existing reference
interpreter and checks undefined inputs, memory atomicity, explicit models,
register ordering, return-at-budget behavior, and history bounds.
`pipeline/emulation_test.v` checks resolved relocations in zero-fill tails and
across adjacent mappings, restoration, and rejection of unmapped pointer slots.
`tests/emulation_cli.py` uses independently hand-encoded x86-64 and AArch64
instructions to check the complete JSON workflow and expected return values.
