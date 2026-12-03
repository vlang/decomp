# Reproducible ownership compiler build

Decomp requires V's ownership checker. Neither the application build nor the
test runner silently disables it when the compiler fails. The negative fixture
in `tests/ownership/use_after_move.v` must still be rejected as a moved-value
error before the test suite can pass.

Build the reviewed toolchain with:

```sh
sh tools/build_v.sh
make V="$PWD/.tools/v/v" check
make V="$PWD/.tools/v/v" test
make V="$PWD/.tools/v/v" all
```

The script requires Git, Make, GCC, and `ar` (provided by Binutils on Linux).
Decomp also needs PCRE2 and `pkg-config`. It creates a fresh directory and refuses to
reset an existing checkout. An alternative fresh destination can be passed as
its sole argument.

| Component | Reviewed revision |
| --- | --- |
| V source | `bcc7f9b287e07a8f2dbaaeed4b01c659445840a4` |
| V C bootstrap (`vlang/vc`) | `3f67d2da1a2a220fc0a9ca0ec5ca735230f460cc` |
| Local compiler correction | `tools/v-patches/map-rehash-prealloc.patch` |

The build applies the patch before compiling V, uses GCC for both compiler
stages, and passes `local=1` to prevent replacement of the pinned bootstrap or
downloads of a moving TCC bundle. CI limits V's worker count to two. The
application retains its normal garbage collector and `-ownership` checks.

The script also builds the Boehm collector archive from the amalgamated source
and headers in that pinned V revision. It installs the archive at V's expected
`thirdparty/tcc/lib/libgc.a` path; this path is used by normal GCC builds too.
Thread registration, thread-local allocation, parallel marking, interior
pointers, mmap/unmap, and fork handling are enabled. The setup does not depend
on an unpinned runtime download or an externally installed GC archive.

A final non-production, `-ownership` smoke check uses V's default collector,
allocates arrays and maps, and forces collection in the main and a spawned
thread. Its log is retained as `gc-smoke.log`. This exercises the same collector
path that normal formatter/test tools use.

## Map metadata allocation correction

The pinned compiler intermittently crashed during large ownership builds in
`ownership_collect_synthetic_drop_types`, while its visited-node map rehashed.
This also occurred with serial code generation. The crash was in the compiler,
before any Decomp executable ran.

The map metadata allocator used `v_realloc` and then cleared the allocation.
Under the compiler's preallocation mode, that reallocation path copied the new,
larger byte count from the smaller old allocation. A large rehash could therefore
read beyond the old buffer. The metadata contents were immediately discarded;
the map rebuilds them from its dense entries.

The patch allocates fresh zeroed metadata and releases the old allocation,
avoiding the unnecessary out-of-bounds copy. It makes the same correction in
the current and legacy map implementations. It does not change ownership
diagnostics, lower validation limits, or bypass any Decomp test.

The patch includes a guarded-allocation regression for this failure. It is
kept beside the pinned source revision so the correction is reviewable and can
be removed when a verified upstream compiler contains the fix.

After building, the script runs the following commands directly from the V
checkout, without the vtest driver:

```sh
./v -prealloc -gc none -d v3_backend -cc gcc \
  -o map-rehash-regression vlib/builtin/map_rehash_prealloc_test.c.v
./map-rehash-regression
```

The fixture places a four-entry map's metadata immediately before a protected
page, forces rehashing, then grows and checks 4,096 values. The unpatched
runtime faults at the protected page. The setup script rejects a nonzero
compile/run status or a memory-error diagnostic, preserves the log as
`map-rehash-regression.log`, and removes the successful test executable.
This regression explicitly tests the V3 backend; the legacy backend receives
the same source-reviewed fix.
