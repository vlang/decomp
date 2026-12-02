# Pinned V compiler correction

`v-map-rehash.patch` applies to V revision
[`bcc7f9b287e07a8f2dbaaeed4b01c659445840a4`](https://github.com/vlang/v/commit/bcc7f9b287e07a8f2dbaaeed4b01c659445840a4).
It changes only `reserve_metas` in `vlib/builtin/map.v` and
`vlib/builtin/map_d_v3_backend.v`.

## Why this patch is needed

At this revision, the `-prealloc` branch of `v_realloc` allocates the requested
new size and copies that many bytes from the old allocation. Growing an
allocation therefore reads beyond its old extent. A sufficiently large map
rehash reaches this path while V generates recursive ownership helpers for
Decomp. We observed compiler crashes in `reserve_metas`, called from
`ownership_collect_synthetic_drop_types`.

The map metadata does not need to be copied: `reserve_metas` immediately zeroed
the whole allocation and then rebuilt every live entry from the separate dense
key/value storage. The patch allocates a fresh zeroed metadata array with
`vcalloc_noscan`, frees the old metadata, and keeps the existing reconstruction
loop unchanged. The new allocation happens before the old one is freed.

Map metadata contains integer hash and index fields, so the allocator's
non-scanning form is appropriate. With the preallocation arena, `free` is a
no-op and the old allocation remains valid until arena teardown; with ordinary
allocation, it releases metadata that the reconstruction loop no longer uses.
The dense keys, values, map dimensions, and rehash algorithm remain unchanged.

This correction retains the compiler's arena and Decomp's ownership checking.
It does not change `v_realloc` generally, disable validation, or alter the
compiler's ownership analysis. Other calls to `v_realloc` are outside this
patch's scope. Building this revision without its arena avoided the faulty
copy, but exceeded this workspace's available memory during a full Decomp
ownership check, so that workaround is not the build recipe.

`tests/compiler_map_rehash.v` reserves a million slots in a populated map,
checks all live entries and iteration, and exercises subsequent growth. Both
CI workflows compile it with `-prealloc -gc none` and execute it. The separate
negative ownership fixture still verifies that moved-value checking is active.

## Applying the correction

Apply it to a clean checkout of the pinned revision before building V:

```sh
git -C /path/to/v rev-parse HEAD
git -C /path/to/v apply --check /path/to/decomp/tools/v-map-rehash.patch
git -C /path/to/v apply /path/to/decomp/tools/v-map-rehash.patch
```

The reported revision must match the full commit above. Follow the repository
[build instructions](../README.md) after applying the patch. Rebuild V and any
pre-existing ownership-checker executable so they include the corrected
builtin map code; changing the source alone does not repair an already built
compiler. Decomp builds and tests must still use `-ownership`.

The patch is intentionally limited to this pinned revision. Recheck the
upstream implementation before changing the pin, and remove the patch when
the corrected behavior is available upstream. Patch application alone does
not establish compiler correctness; the build and regression suites remain
the acceptance gates.
