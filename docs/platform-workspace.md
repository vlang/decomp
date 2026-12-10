# Program revisions, shared types, and function tracking

The `workspace` commands expose portable program-state revisions, three-way
merges, shared C type archives, persisted function-match decisions, and structural
function search. Run `decomp workspace --help` for the command summary. Output is
JSON, including when `--json` is omitted.

These facilities work with the existing binary-bound projects. Initialize a
project first with `decomp project init BINARY`. The default project directory is
`BINARY.fdproj`; `--project DIRECTORY` selects another directory.

## Review and apply a change

`merge`, `restore`, `types-import`, and `compare --record` preview their changes
by default. Applying a change requires both `--apply` and the exact current
program-state revision from the preview or `workspace status`:

```sh
decomp workspace status ./app
decomp workspace types-import ./app --from common-types.json
decomp workspace types-import ./app --from common-types.json \
    --apply --expect-state CURRENT_REVISION
```

`CURRENT_REVISION` is the 64-character `revision` returned by `status`, or the
`ours_revision` in a merge plan. Any intervening change to the tracked state
files invalidates that token. The project edit lock serializes cooperating
writers. A mismatched revision fails before publishing the proposed state.

Snapshots and merges are bound to the source binary's SHA-256, source size,
target ABI, and stored input-interpretation identity. Raw firmware, Intel HEX,
Motorola S-records, and extension loaders need their explicit loader identity;
the same bytes at a different base or entry point are not silently treated as
the same project. Native-format projects created before interpretation binding
remain readable with their original, deterministic native loader. Snapshot merges
and restores require the same stored identity, including whether it is absent;
conversion between a legacy native project and a newly bound project is not
automatically performed.

All commands accept the input options `--format`, `--arch`, `--abi`, `--base`,
`--entry`, and `--byte-order` when applicable. For example:

```sh
decomp workspace status firmware.bin --format raw --arch aarch64 \
    --base 0x80000000 --entry 0x80000000
```

The merge ancestor option is named `--ancestor`; `--base` always means the
firmware load address.

## Save, list, and restore revisions

```sh
decomp workspace snapshot ./app --out baseline.json \
    --by Alice --note 'Before reviewing the parser'
decomp workspace history ./app
decomp workspace restore ./app --from baseline.json
decomp workspace restore ./app --from baseline.json \
    --apply --expect-state CURRENT_REVISION
```

`snapshot` stores an immutable object under
`PROJECT/revisions/REVISION.json`. `--out` additionally exports a portable copy;
it refuses to overwrite an existing file. `history` lists revision, parent,
author, note, and timestamp without dumping all file contents. The history is
a set of distinct content states, rather than an audit event for every edit or
every restoration of an already known state.

A snapshot includes these files, in this order:

| File | Captured state |
|---|---|
| `annotations.jsonl` | Function, instruction, global, parameter, frame, and field assertions, including provenance. |
| `types.h` | Project C declarations. |
| `analysis.jsonl` | Explicit function, classification, control-flow, and calling-interface overrides. |
| `bookmarks.jsonl` | Address bookmarks and their categories/comments. |
| `function-tags.jsonl` | Tag definitions and assigned functions. |
| `matches.jsonl` | Accepted and rejected function matches. |

The source binary, debugger trace files, UI settings, caches, lock files, and
the history directory itself are not embedded. A snapshot records whether each
tracked file originally existed, so restoring can also remove files that were
absent in the saved state.

### Snapshot format

The exported JSON object has these fields:

| Field | Meaning |
|---|---|
| `format` | Exactly `decomp-program-snapshot`. |
| `version` | Exactly `1`. |
| `binary_sha256`, `binary_size` | SHA-256 and byte length of the source input file. For textual firmware, these identify the textual source file. |
| `abi` | One of `sysv_amd64`, `win64`, `aapcs64`, `darwin_arm64`, `windows_arm64`. |
| `input_identity` | Stored SHA-256 of the loader interpretation, or an empty string for a legacy native project. |
| `revision` | SHA-256 identifying the tracked contents. |
| `parent` | Earlier saved revision, or an empty string. |
| `by`, `note`, `created` | Descriptive provenance and RFC 3339 creation time. |
| `files` | Exactly the six ordered objects described above. Each object has `name`, `present` (boolean), and `text` (UTF-8 string). An absent file must have empty text. |

The revision hashes length-delimited UTF-8 strings: binary SHA-256, decimal
binary size, ABI, input identity, followed by each file's name, `true`/`false`
presence, and contents. Each value is preceded by its decimal byte length and a
colon. Descriptive metadata and the parent are not part of the content hash.
Readers verify the revision and reject unexpected paths, unsupported versions,
and oversized files. Generate snapshots through the CLI rather than manually
editing their content hash.

## Merge another analyst's state

Share a common baseline snapshot and the same binary. Each analyst can work in
a separate project directory and export a new snapshot. The receiving analyst
merges the incoming snapshot against the shared baseline and their current
project:

```sh
decomp workspace merge ./app --ancestor baseline.json --from colleague.json
```

The result contains `base_revision`, `ours_revision`, `theirs_revision`,
`conflicts`, `unresolved`, and the proposed `snapshot`. Independent changes are
combined automatically. The merge operates at these boundaries:

- Individual name, signature, type, and comment properties for ordinary
  annotation subjects.
- A complete field assertion, including its name/type pair and provenance.
- An effective analysis override identified by its kind and address.
- A bookmark identified by address, type, and category.
- A function-tag definition identified by its name.
- A function-match decision identified by its binary identities and addresses.
- The complete `types.h` file when both sides changed its contents.

If one side retains the baseline, the other side wins. Identical changes agree.
Different changes to the same item, including deletion versus modification,
produce a conflict. Field assertions and competing type headers are kept
conservative because merging their individual pieces can change layouts or
break dependent declarations.

A conflict contains its exact `key`, the serialized `base`, `ours`, and `theirs`
values, and any selected `resolution`. Write a JSON object mapping conflict keys
to `ours`, `theirs`, `base`, or `delete`:

```json
{
  "annotation:func:0x401000:name": "theirs",
  "types.h": "ours"
}
```

Then repeat the preview with `--resolutions choices.json`. Unknown conflict
keys and unsupported choices are errors, which prevents an obsolete choices
file from silently selecting the wrong state.

```sh
decomp workspace merge ./app --ancestor baseline.json --from colleague.json \
    --resolutions choices.json
decomp workspace merge ./app --ancestor baseline.json --from colleague.json \
    --resolutions choices.json --apply --expect-state OURS_REVISION
```

Unresolved conflicts block both application and export of a candidate snapshot.
After resolution, `--out merged.json` can export the candidate. The CLI loads
the candidate as an isolated project, validates bookmarks/tags/match records,
prepares analysis, and checks decompilation before publishing it. Existing
failures elsewhere in the binary do not block a change when the same failures
are present in the current project; new failures reject the candidate.

## Interrupted changes and recovery

Multi-file application stages the old and new data in a private directory,
persists immutable history objects, and publishes a transaction marker before
replacing working files. The project loader refuses to read a pending
transaction. It also checks a publication epoch before and after loading to
detect a restore that overlapped its read.

If a process is interrupted during publication, the marker and backup remain.
Recover the previous complete state with:

```sh
decomp workspace recover ./app
```

Recovery takes the same edit lock, verifies that the backup belongs to the
project, restores all tracked files and the history head, and removes the
marker. It is safe to repeat; the result reports `recovered: false` when no
transaction is pending. Symlinked transaction/history files and unexpected
snapshot paths are rejected.

This protocol handles process interruption and ordinary file-operation
failures. It does not provide a server transaction service or guarantee
power-loss durability on every filesystem. A shared filesystem is suitable
only when it supplies the file-lock and rename semantics used by the project.

## Shared type archives

```sh
decomp workspace types-export ./app --out common-types.json --name Common \
    --by Alice --note 'Reviewed protocol layouts'
decomp workspace types-import ./other-app --from common-types.json
decomp workspace types-import ./other-app --from common-types.json \
    --apply --expect-state CURRENT_REVISION
```

A type archive is independent of the source binary. It contains `format`
(`decomp-type-archive`), `version` (`1`), `name`, `abi`, `header`, `revision`,
`by`, and `note`. Its revision is SHA-256 of the ABI string, one newline, and
the exact header. The header is limited to 4 MiB and parsed using the selected
target's data model. The encoded archive is limited to 8 MiB on export and import.

Import requires the same target ABI. It appends original declarations in source
order, ignores token-identical duplicates, permits valid forward-declaration
completion, and rejects incompatible definitions or changed layouts. The
combined project, including existing typed annotations, must still validate.
Imports are snapshots of an archive's declarations; there is no background
synchronization with a central type server.

## Persist and correct function matches

`workspace compare OLD NEW` combines the existing automatic comparator with
decisions stored in the destination project's `matches.jsonl`. Both binaries
must have compatible architectures and calling conventions. Accepted pairs
take precedence over automatic matching; rejected pairs are suppressed.

```sh
decomp workspace compare old-app new-app
decomp workspace compare old-app new-app \
    --record '{"before":"0x401000","after":"0x402000","action":"accept"}'
decomp workspace compare old-app new-app \
    --record '{"before":"0x401000","after":"0x402000","action":"accept"}' \
    --apply --expect-state DESTINATION_REVISION --by Alice
```

The short `--record` object has `before`, `after`, and `action`. Addresses must
be discovered function entries. The command fills the source/destination
SHA-256 and interpretation identities, and uses `--by`/`--note` as provenance.
Stored records contain `before_sha256`, `after_sha256`,
`before_input_identity`, `after_input_identity`, `before`, `after`, `action`,
`by`, and `note`. Decisions for another binary or interpretation do not apply.

Actions are:

| Action | Result |
|---|---|
| `accept` | Selects the pair. Any prior accepted pair sharing either endpoint is changed to `reject`, making this a correction as well as an acceptance. |
| `reject` | Prevents that pair from becoming an automatic match. |
| `clear` | Removes the saved decision and returns the pair to normal automatic matching. |

Accepted matches must remain one-to-one. A decision naming an entry that no
longer exists in the selected discovery result is rejected.

The existing `decomp transfer OLD NEW` workflow consumes destination match
decisions. An explicitly accepted changed function can transfer its name and
function comment. Signatures, parameter/frame annotations, and instruction
comments keep their existing identical-code and type-compatibility gates.
Accepting a match does not assert semantic equivalence or override those gates.

## Search a collection for structurally similar functions

```sh
decomp workspace index old-app --out old.index.json
decomp workspace index another-app --from old.index.json --out collection.index.json
decomp workspace search new-app --from collection.index.json --address 0x402000
```

The index command exports fingerprints and can combine a previous index with
the selected binary's functions. Entries for the same binary and interpretation
are replaced; entries for other binaries remain. The output path must be new.
Indexes contain a `format` of `decomp-function-index`, `version: 1`, and a
`functions` array with binary/interpretation identities, address/name,
architecture/ABI, instruction/block counts, and operation/graph histograms.
Indexes are limited to 100,000 functions and 64 MiB of JSON.

Fingerprints require at least eight decoded instructions and known flow. They
normalize register identities and most immediate values while retaining
instruction mnemonics, operand shapes, adjacent instruction pairs, block ends
and outgoing edge counts, and call shapes/names. Relocation and many constant
changes therefore do not erase all structural evidence.

Search compares only the same architecture and ABI. Its score combines
operation-histogram overlap (75%), graph/call overlap (20%), and instruction
count ratio (5%). It is a heuristic similarity score, not a probability or an
equivalence proof. The default threshold is `--minimum 0.75`, and the default
result limit is `--limit 20`; accepted ranges are 0.5–1 and 1–1000.

Results explicitly say `candidate_requires_review`. No candidate automatically
accepts a match or transfers annotations. Review candidates with the existing
comparison/disassembly/decompilation tools, then record a decision if warranted.
Compiler transformations that change instruction selection or control flow can
still defeat this fingerprint. Cross-architecture matching, learned semantic
embeddings, and a distributed similarity service are not implemented here.

## Scope of collaboration

These commands provide local versioned state, portable snapshots, deterministic
conflict handling, and shared type files. Analysts can exchange these files
through their existing repository or file-sharing workflow. There is no
multi-user project server, live synchronization, account/role management,
automatic common-ancestor discovery, or global type-archive service. Debugger
trace history is handled separately by the debugging workflow.
