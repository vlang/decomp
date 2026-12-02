# Project revisions, shared types, and reviewed function matches

`decomp platform` adds versioned project snapshots, three-way merge, recoverable
publication, portable type archives, reviewed match decisions, and structural
similarity candidates. Run `decomp platform help` for the command summary. These
commands emit JSON and use the existing verified project and target type model.

The ordinary annotation, analysis-override, bookmark, and tag commands continue
to work. A snapshot includes `annotations.jsonl`, `analysis.jsonl`, `types.h`,
`bookmarks.jsonl`, `function-tags.jsonl`, and the firmware `loader.json` when one
exists. Binary SHA-256 and size identify the program. A firmware load
configuration is part of that identity: identical source bytes loaded at a
different base address cannot receive a project merge from the other mapping.

## Checkpoint and exchange project revisions

Initialize a project normally, then checkpoint it:

```sh
./bin/decomp project init build/demo
./bin/decomp platform checkpoint build/demo \
  --by alice --note 'Reviewed parser entry points' --out parser-review.fdrev.json
./bin/decomp platform history build/demo --limit 20
```

Use `--project DIR` when the project is not `BINARY.fdproj`. A checkpoint writes
an immutable, content-addressed object under the project's `.history` directory
and atomically updates its `HEAD`. The JSON response contains the revision ID,
parent ID, merge parent (when present), UTC creation time, author, note, and the
current state revision. An exported revision is a complete portable JSON
snapshot; reading it checks its digest, file limits, annotation syntax, and
binary identity. Existing export files are not overwritten.

There are two different revision values:

* **`id`** identifies the immutable history object, including parent and author
  metadata. It is suitable for provenance and exchanging a particular review.
* **`state_revision`**, or **`revision`** in a preview, hashes the complete current
  project state. It is the optimistic concurrency token required by `--expect`
  when publishing a merge or importing shared types.

Ordinary working edits are not automatically checkpointed. Use explicit
checkpoints at review boundaries. Merge and archive import preserve a checkpoint
of the working state before replacing it and record the completed state after
publication. The existing text logs retain their normal edit behavior;
the history stores complete snapshots rather than a database of every analysis
pass. Projects and exported revisions can be shared through ordinary file
exchange or version control. This does not introduce a network collaboration
server, user authentication, or live multi-user editing.

## Three-way merge and conflict review

Start from the revision both analysts used as their common ancestor. Each
analyst edits a separate copy of the same binary-bound project. Export the
incoming analyst's checkpoint, then preview it against the current project:

```sh
./bin/decomp platform merge build/demo \
  --ancestor common.fdrev.json --incoming reviewed.fdrev.json
```

The response includes the current `revision`, proposed `result` snapshot,
`changed` keys, all `conflicts`, and the number of `unresolved` conflicts.
Different properties of an annotation merge independently. For example, a local
function rename and an incoming comment edit both survive. A property deleted
on one side and changed on the other is a conflict. Per-property provenance,
including existing fingerprints and authors, is preserved.

Some project objects have atomic semantics and merge as one item:

| Object | Merge identity |
| --- | --- |
| Function, line, global, parameter, frame annotations | Subject plus property |
| Structure field annotations | Entire field annotation, including the paired name/type |
| Analysis overrides | Override kind plus address |
| Bookmarks | Address, type, and category |
| Function tags | Tag name, including its membership set |
| Type declarations | Complete `types.h` |

Two simultaneous edits to `types.h` are deliberately presented for review.
The shared archive importer described below can combine independent compatible
type declarations without replacing the destination header.

Resolve each conflict by its exact key in a JSON file:

```json
{
  "annotation/func:0x401100/comment": "incoming",
  "types.h": "local"
}
```

The choices are `local`, `incoming`, `base`, and `delete`. Unknown choices or
keys that are no longer conflicts are rejected. Preview the resolved plan,
then publish with the state revision from that preview:

```sh
./bin/decomp platform merge build/demo \
  --ancestor common.fdrev.json --incoming reviewed.fdrev.json \
  --resolve choices.json

./bin/decomp platform merge build/demo \
  --ancestor common.fdrev.json --incoming reviewed.fdrev.json \
  --resolve choices.json --apply --expect STATE_REVISION \
  --by alice --note 'Merged reviewed annotations'
```

Publication requires zero unresolved conflicts, a matching destination state
revision, the same binary and loader configuration, valid types, and valid
annotation subjects. The proposed project is opened and whole-program facts
are prepared in a private staging directory before publication. This catches
invalid analysis overrides using the same discovery and analysis validation
as normal project loading. It is not a new behavioral correctness oracle for
the binary. An applied merge creates a checkpoint recording the incoming
revision as its merge parent. The incoming revision object is retained locally
even if the exchange file is later removed. History listing follows the local
first-parent chain; retain exchanged branch histories when ancestors beyond the
incoming snapshot matter.

## Transaction and recovery behavior

Merge and archive import hold the normal project edit lock across reading,
validation, and publication. A complete before/after journal is published before
any destination file changes. New project readers refuse to use a project while
that transaction marker exists. A generation check also detects a transaction
that starts and completes during a read. Publishing the completed generation
and atomically renaming the transaction directory ends the transaction; journal
cleanup happens after that point.

If a process is interrupted during publication, explicitly finish or roll back:

```sh
./bin/decomp platform recover build/demo --mode finish
./bin/decomp platform recover build/demo --mode rollback
```

Recovery checks the journal digests and the binary/project identity. Each
destination file must still equal its before or after version. An independent
external edit stops recovery so that it cannot be silently overwritten. Preserve
and reconcile that file before retrying. A damaged journal is an error, not an
instruction to discard state. The original and proposed snapshots remain in
the active journal until recovery succeeds.

This is process-interruption recovery for cooperating filesystem clients. It
does not add distributed locking or guarantee durability after a machine loses
power; the implementation does not promise a storage-device `fsync` protocol.
Readers or editors that bypass Decomp's project APIs do not participate in its
lock/generation checks. Existing single-file edit commands keep their existing
atomic replacement or append behavior.

## Shared type archives

Export a named archive from a verified project:

```sh
./bin/decomp platform types-export build/source \
  --name 'Protocol structures' --by alice --out protocol.types.json

./bin/decomp platform types-import build/destination --from protocol.types.json
./bin/decomp platform types-import build/destination --from protocol.types.json \
  --apply --expect STATE_REVISION
```

The archive records its format, name, author, target ABI, original C header, and
header SHA-256. The importer rejects another target ABI and corrupted content.
Token-identical declarations are deduplicated; compatible declarations and
forward-declaration completions are appended in dependency-preserving source
order. Conflicting existing names or layouts fail. The proposed combined header
must preserve both libraries' declared types and remain compatible with every
destination type assertion and signature. The preview returns both current
and proposed state revisions plus the complete proposed header.

Archives use the project's supported C type grammar and target layout model.
They are portable between matching target ABIs, not universal cross-ABI type
translation. This version does not link projects to an automatically updating
archive server or attach external namespace identifiers to individual types.

## Persist accepted, rejected, and corrected function matches

The original `compare OLD NEW` remains a read-only automatic comparison. Use a
decision store to record analyst review:

```sh
./bin/decomp platform compare build/old build/new --store matches.json

./bin/decomp platform match build/old build/new --store matches.json \
  --from-address 0x401100 --to-address 0x402200 --decision accept \
  --by alice --note 'Confirmed by call sites and constants'

./bin/decomp platform compare build/old build/new --store matches.json
```

Once the store exists, each edit must include `--expect STORE_REVISION` from the
preceding comparison or edit response. The store is bound to the SHA-256 of both
ordered binaries, firmware loader configurations, architecture, and ABI. A stable edit lock and atomic file
replacement prevent lost updates. `reject` excludes a pair from every automatic
matching pass; `clear` removes that decision. Accepting a corrected destination
supersedes an earlier accepted pair that used either endpoint, keeping accepted
pairs one-to-one. Both addresses must identify discovered function entries.

An accepted pair appears as `evidence: "analyst"`. Its `code` evidence is still
calculated independently from recovered bytes and relocation-masked signatures.
A user decision cannot turn changed code into identical code. These stores do
not relax the existing annotation transfer rules; `transfer` continues to use
its existing automatic evidence and identical-code requirements.

## Structural similarity candidates

Build and search an index:

```sh
./bin/decomp platform similarity-index build/known --out known.similarity.json
./bin/decomp platform similarity-search build/unknown \
  --address 0x401100 --index known.similarity.json --limit 20
```

The versioned `cfg-operand-bag-v1` algorithm compares multisets of instruction
mnemonics and operand kinds/widths, CFG in/out degrees and edge/end patterns,
and call categories. It omits concrete register numbers, constants, relocation
addresses, and block addresses so candidates can survive register allocation
or layout changes. Scores are multiset Jaccard similarity in the range 0 to 1.
Results include binary identity, function address/name, instruction and block
counts, and an explicit unknown-flow flag. Output is deterministically ordered
and bounded to the requested 1..1000 hits.

A score of 1 does **not** establish semantic equality: two functions with
different constants can intentionally have identical feature bags. Every result
is labelled `structural_similarity_candidate`; searching never creates a match
decision or transfers an annotation. This first algorithm requires matching
architecture and ABI. Cross-architecture/compiler BSim-style learned or IR-level
similarity, an indexed collection server, and performance claims on large
corpora remain separate work.

## Validation

`project/platform_test.v` covers independent-property merges, provenance,
delete/modify conflicts, stale resolutions and revisions, complete publication,
interrupted-transaction recovery, outside edits during recovery, history
integrity, archive ABI/layout checks, and match-store optimistic concurrency.
`pipeline/platform_test.v` covers analyst precedence, rejected pairs, binary
binding, independent code-identity evidence, normalized similarity, and invalid
queries. `tests/platform_cli.py` exercises the CLI workflows against the checked
ARM64 ELF fixture on either supported host. The existing project and comparison
regression suites continue to exercise their original paths.
