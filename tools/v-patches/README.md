# Pinned V compiler patch

`map-rehash-prealloc.patch` applies to V
`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`. It fixes a runtime allocation bug
encountered while compiling Decomp with ownership checking enabled. It does
not disable ownership checking or change generated ownership contracts.

## Cause

The map's full rehash called `v_realloc(old_metadata, new_size)` and then
immediately zeroed the result. In a compiler built with `-prealloc`,
`v_realloc` cannot recover the old allocation size and copies `new_size`
bytes. Growing the metadata therefore reads past the smaller old allocation.
Whether the read crosses an unmapped arena boundary depends on allocation
layout, explaining intermittent crashes in the large visited-node map used
by `ownership_collect_synthetic_drop_types`, including serial compilation.

Rehash reconstructs every metadata entry from dense key/value storage, so
none of the previous metadata bytes are needed. The patch allocates a fresh
zeroed table, frees the old table, and retains the existing rehash loop. It
updates both the V3 and legacy map implementations. It also removes the
unnecessary old-table copy; this is not a broader allocator change.

## Deterministic regression

The patch adds `vlib/builtin/map_rehash_prealloc_test.c.v` and its small C
guard-page fixture. The test creates a four-entry map, relocates its metadata
to end exactly at a protected page, and forces a full rehash. The unpatched
runtime deterministically faults in `VMapData__reserve_metas`. The fixed
runtime must preserve the entries and successfully grow/check 4,096 values.

In a patched V checkout:

```sh
./v -prealloc -gc none -d v3_backend -cc gcc \
  -o map-rehash-regression vlib/builtin/map_rehash_prealloc_test.c.v
./map-rehash-regression
```

Use `tools/build_v.sh` for Decomp's pinned compiler setup. The patch is applied
before bootstrapping, so CI and local builds use the same source correction.
The V and VC bootstrap revisions remain pinned; no floating compiler update
is needed to obtain this fix. The build script compiles and runs the guard
regression directly after bootstrapping, fails on a nonzero status or a memory
diagnostic, and retains its output as `map-rehash-regression.log` in the compiler
directory. The test explicitly exercises the V3 map; the legacy map receives
the same reviewed allocation correction.

The regression is a memory-correctness check, not a compiler throughput
benchmark. Hardware retired-instruction counters were unavailable in the
review environment, so no numerical compiler performance claim is made.
