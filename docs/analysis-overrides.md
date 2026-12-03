# Analyst analysis overrides

Analysis overrides let an analyst correct the program model used by discovery,
lifting, interface analysis, and emitted pseudocode. They are explicit assumptions
with provenance. Ordinary names, comments, types, and `annotate --sig` continue to
be presentation annotations in `annotations.jsonl`.

Overrides live in the separate `analysis.jsonl` log of a verified project. They
are applied before discovery and replayed whenever the binary is opened. The
binary must match the project's hash; `--force` cannot enable analysis overrides
on a different binary. `--no-project` disables the entire project overlay.

## Editing and validation

```sh
decomp project init program
decomp analysis program --json
decomp analysis program --from corrections.json --dry-run --json
decomp analysis program --from corrections.json --expect-analysis REVISION --json
```

`corrections.json` contains one record or an array of records. `--record JSON` is
an alternative for a single command-line JSON value. Addresses are **strings**
containing hexadecimal or decimal image virtual addresses, so JSON number
rounding cannot silently change an address. Ends are exclusive.

The JSON read response contains `has_project`, `revision`, effective `records`,
the original log `text`, and a `provenance` array with line, author, note, and a
human-readable message. `revision` is the SHA-256 of the exact current log.
Pass that revision to `--expect-analysis` to reject stale edits. Mutations return
the same snapshot plus `dry_run` and the number of records `written`.

An edit validates the complete resulting set of assumptions, discovers the
program, prepares all functions, and checks their decompilation before publishing
the log. Newly failing functions reject the edit; unchanged pre-existing failures
elsewhere do not block a repair. Failed edits and dry runs do not write the log.
If the old saved log no longer binds, a repair compares against its still-applicable
original assumptions. Only assumptions explicitly replaced or retracted by the edit
can be excluded; old assumptions that still bind are restored for this comparison.
New or changed assumptions are never used to excuse their own analysis failures.
The proposed revision returned by a dry run is **not** the current saved revision.
Writers share the project edit lock, and the log is replaced atomically.

The workbench's **Analysis Overrides** page, available from **Annotations**, reads
the saved snapshot, accepts a JSON object or batch, and offers **Validate**,
**Apply**, and **Refresh**. Applying a valid batch reloads the binary analysis.

## Record identity and provenance

Every record has `kind` and `address`. Optional `by` and `note` fields explain who
supplied the assumption and why. The last record for a `(kind, address)` pair wins.
Replacement records replace the whole assumption, not individual properties.

```json
{"kind":"noreturn","address":"0x401020","noreturn":true,"by":"reviewer","note":"Verified termination routine"}
```

Retract an assumption by appending its identity and `delete: true`:

```json
{"kind":"noreturn","address":"0x401020","delete":true,"note":"Restore automatic return inference"}
```

A deletion accepts only `kind`, `address`, `delete`, `by`, and `note`. History stays
in the log. `project compact` continues to compact presentation annotations only.
Unknown fields, duplicate JSON keys, conflicting ranges, and unbound instruction
sites are errors. Invalid lines in this log are errors rather than skipped facts.
The editor can still list and retract a syntactically valid saved record that no
longer binds under the current discovery options; the replacement must pass
reanalysis.

## Function boundaries and code/data classification

| Kind | Additional fields | Meaning |
|---|---|---|
| `function` | Optional `end` | Assert a function entry and, optionally, its exclusive upper bound. |
| `code` | Required `end` | Permit decoding of the mapped, file-backed range, even without executable loader permissions. |
| `data` | Required `end` | Exclude the range from instruction discovery, function seeding, and traversal. |

```json
[
  {"kind":"code","address":"0x405000","end":"0x405020","note":"Code stored in a data section"},
  {"kind":"function","address":"0x405000","end":"0x405020"},
  {"kind":"data","address":"0x401080","end":"0x4010a0","note":"Inline constant table"}
]
```

A code range permits traversal; pair it with a function entry to seed isolated
code. Loader memory permissions remain unchanged. Code and data assumptions must
not overlap; explicit function bodies must not overlap. ARM64 code boundaries
must be aligned to four bytes. Function starts and bound control-flow sites must
survive discovery as actual instruction boundaries. Function extents currently
describe one contiguous interval, not a list of disjoint body chunks.

## Returning and nonreturning control flow

`noreturn` requires a boolean value. `true` cuts call fallthrough; `false` explicitly
vetoes nonreturning inference, including known-name and runtime heuristics.
The address identifies a function entry or import slot.

```json
{"kind":"noreturn","address":"0x401020","noreturn":false,"note":"This wrapper returns on error"}
```

Function `signature` records can also carry `noreturn`. Conflicting function
return assumptions are rejected. A `call_signature` can override return behavior
at one call instruction, including restoring fallthrough for that specific call.

## Indirect calls and jumps

`call` and `jump` identify the indirect instruction itself and provide `targets`.
`complete` defaults to `false`.

```json
[
  {"kind":"call","address":"0x401050","targets":["0x402000"],"complete":true},
  {"kind":"jump","address":"0x401090","targets":["0x4010a0","0x4010c0"],"complete":false}
]
```

A complete singleton call resolves to that callee. Multiple or incomplete call
targets are retained as candidate call-graph edges while the indirect computation
remains explicit. Incomplete jumps retain their unresolved fallback. Complete
jumps restrict successors under the analyst's assumption; they are not labeled
as machine-proven targets. Targets must be valid instruction boundaries.

For a bounded immutable jump table, replace `targets` with `table` and `count`:

```json
{"kind":"jump","address":"0x401090","table":"0x403000","count":4,"entry_size":4,"relative_base":"0x403000","shift":0,"complete":true}
```

`count` is 1–4096. `entry_size` is 1, 2, 4, or 8 bytes and defaults to 8. Without
`relative_base`, entries are absolute targets. With it, entries are signed,
shifted left by `shift` (0–3), then added to that base. Slot order and duplicate
destinations are retained. Table bytes must be available and immutable in the
loaded image. Recovery still checks the real dispatch expression before emitting
a structured switch; an override does not invent an index expression.

## Calling conventions and scalar storage

`signature` describes a function entry or import; `call_signature` describes one
recovered call instruction. Site signatures take precedence over function
signatures, which take precedence over inferred or catalogued interfaces.
An explicit analysis signature also takes precedence over debug metadata for
parameter names, types, storage, and the selected return value. The original debug
signature remains visible as metadata in the decompilation comment.
Import-slot signatures propagate through inspected PLT stubs and import thunks
that preserve their declared inputs and effects. Wrappers that transform arguments
retain a derived interface while their outgoing call uses the slot signature.
An explicit signature on a particular stub takes precedence for that stub.

Both kinds require `params` and `result`. `result: null` means void. An optional
`abi` selects `sysv`, `win64`, `aapcs64`, `darwin_arm64`, or `windows_arm64`; it must
match the image's instruction set. Omission uses the image default. To select an
ABI with its standard storage, omit storage from **all** parameter objects:

```json
{"kind":"signature","address":"0x402000","abi":"win64","params":[{"name":"value","bits":32},{"name":"scale","class":"floating","bits":64}],"result":{"bits":32}}
```

A function's ABI controls its own entry and result. Unknown outgoing calls retain
the image default convention until a target or call-site signature specifies one.
Known callees retain their own ABI when called from a function with another ABI.

For custom storage, supply `register` or `stack` on **every** parameter:

```json
{"kind":"call_signature","address":"0x401050","params":[{"register":"r10","name":"buffer","class":"pointer"},{"stack":8,"name":"count","bits":32}],"result":{"register":"r11","bits":32},"clobbers":["rax","rcx","rdx"],"note":"Custom scalar calling convention"}
```

| Storage field | Meaning |
|---|---|
| `register` | Architecture register root, such as `rax`, `r10`, `x0`, `x8`, `xmm0`, or `v0`. Vector aliases select their low scalar limb. |
| `stack` | Signed integer byte offset from the **callee's entry SP**. Explicit arguments start at 8 on x86-64 and 0 on ARM64. Win64 automatic placement includes the return address and 32-byte shadow area. |
| `bits` | 8, 16, 32, or 64; default 64. |
| `class` | `integer` (default), `pointer` (64 bits), or `floating` (32 or 64 bits). |
| `name` | Optional C identifier for a parameter. |

The result uses one scalar register or ABI default result storage. Stack results,
overlapping storage, SP/flags as value storage, and unsupported widths are rejected.
Up to 32 scalar parameters are supported. Native aggregate and wide-vector values
are not part of this schema; represent independently meaningful scalar parts
explicitly where appropriate.

Optional `clobbers` supplies an exact asserted register clobber set; an empty list
means no additional register clobbers. If absent, ABI caller-saved registers are
clobbered except for the separately defined result. Memory effects remain
conservative. Optional `variadic: true` retains ABI variadic inputs. Stack offsets
must be in the supported argument area (at most 1 MiB from entry SP).

Explicit interfaces carry `asserted` evidence through calls and function results.
Inferred caller-demand slot propagation is withheld across explicit interfaces
because arbitrary registers or another ABI cannot share the image ABI's slot
numbering. Machine dependencies in the body still contribute to its sound summary.

## Resident protocol and verification

```json
{"id":1,"op":"analysis_overrides"}
{"id":2,"op":"analysis_override","expect_analysis":"REVISION","records":[{"kind":"function","address":"0x405000"}],"dry_run":true}
```

`analysis_override` accepts exactly one of `record` or `records`. Invalid edits and
dry runs retain the current resident token. A successful edit publishes a fully
prepared replacement session and advances the token. `changes_since` includes
confirmed changed `functions` plus a `removed` array of function addresses.
Read-only resident sessions and MCP reject mutations.

Decompilation JSON and verification include `assumptions` with log provenance.
Verification checks transformations of the asserted analysis model; it does not
prove that a supplied boundary, target list, convention, or return behavior is
true of every execution of the original binary.
