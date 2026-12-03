#!/bin/sh
# Build the reviewed compiler and bootstrap sources in a fresh directory.
set -eu

if [ "$#" -gt 1 ]; then
    echo "Usage: sh tools/build_v.sh [new-compiler-directory]" >&2
    exit 2
fi
decomp_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler_dir=${1:-"$decomp_root/.tools/v"}
if [ -e "$compiler_dir" ]; then
    echo "Compiler destination already exists: $compiler_dir" >&2
    echo "Reuse its v executable or choose a new directory; this script does not reset existing work." >&2
    exit 2
fi

v_revision=bcc7f9b287e07a8f2dbaaeed4b01c659445840a4
bootstrap_revision=3f67d2da1a2a220fc0a9ca0ec5ca735230f460cc
git init "$compiler_dir"
compiler_dir=$(CDPATH= cd -- "$compiler_dir" && pwd)
git -C "$compiler_dir" remote add origin https://github.com/vlang/v.git
git -C "$compiler_dir" fetch --depth 1 origin "$v_revision"
git -C "$compiler_dir" checkout --detach FETCH_HEAD
git -C "$compiler_dir" apply --check "$decomp_root/tools/v-patches/map-rehash-prealloc.patch"
git -C "$compiler_dir" apply "$decomp_root/tools/v-patches/map-rehash-prealloc.patch"

git init "$compiler_dir/vc"
git -C "$compiler_dir/vc" remote add origin https://github.com/vlang/vc.git
git -C "$compiler_dir/vc" fetch --depth 1 origin "$bootstrap_revision"
git -C "$compiler_dir/vc" checkout --detach FETCH_HEAD

# local=1 prevents make from replacing the reviewed bootstrap or fetching a
# moving TCC bundle. GCC builds both compiler stages; the application keeps
# its default garbage collector and its required -ownership checking.
make -C "$compiler_dir" -j2 local=1 CC=gcc VFLAGS='-prod -cc gcc'

# Ordinary (non-production) V programs and compiler tools expect this archive
# even when their C compiler is GCC. Build it from the same pinned source tree
# instead of downloading the moving TCC/runtime bundle. These flags match the
# pinned collector's threaded, interior-pointer, mmap/fork configuration.
gc_dir="$compiler_dir/thirdparty/tcc/lib"
mkdir -p "$gc_dir"
set -- -O2 -fPIC -pthread -DGC_THREADS=1 -DTHREAD_LOCAL_ALLOC=1 \
    -DGC_BUILTIN_ATOMIC=1 -DALL_INTERIOR_POINTERS=1 -DPARALLEL_MARK=1 \
    -DUSE_MMAP=1 -DUSE_MUNMAP=1 -DHANDLE_FORK=1
case $(uname -s) in
    Linux) ;;
    Darwin) set -- "$@" -DMPROTECT_VDB=1 -DLARGE_CONFIG=1 ;;
    *) echo 'The reviewed compiler setup supports Linux and macOS hosts.' >&2; exit 2 ;;
esac
gcc "$@" -I "$compiler_dir/thirdparty/libgc/include" \
    -c "$compiler_dir/thirdparty/libgc/gc.c" -o "$gc_dir/decomp-libgc.o"
ar rcs "$gc_dir/libgc.a" "$gc_dir/decomp-libgc.o"
rm -f "$gc_dir/decomp-libgc.o"

# Run the regression directly: the vtest driver is not needed to establish
# that the newly built allocator can grow guarded map metadata safely.
guard_binary="$compiler_dir/map-rehash-regression"
guard_log="$compiler_dir/map-rehash-regression.log"
(cd "$compiler_dir" && ./v -prealloc -gc none -d v3_backend -cc gcc \
    -o "$guard_binary" vlib/builtin/map_rehash_prealloc_test.c.v) > "$guard_log" 2>&1 || {
    cat "$guard_log" >&2
    exit 1
}
"$guard_binary" >> "$guard_log" 2>&1 || {
    cat "$guard_log" >&2
    exit 1
}
if grep -Eq 'RUNTIME ERROR|V panic|invalid memory access|Assertion failed' "$guard_log"; then
    cat "$guard_log" >&2
    echo 'Pinned compiler guarded rehash regression failed.' >&2
    exit 1
fi
rm -f "$guard_binary"
echo 'Pinned compiler guarded rehash regression passed.'

# Verify the default collector path used by normal tools and tests, including
# allocations from a registered V thread. Do not use -prod or a GC override.
gc_binary="$compiler_dir/gc-smoke"
gc_log="$compiler_dir/gc-smoke.log"
(cd "$compiler_dir" && ./v -ownership -cc gcc \
    -o "$gc_binary" "$decomp_root/tools/v-patches/gc_smoke.v") > "$gc_log" 2>&1 || {
    cat "$gc_log" >&2
    exit 1
}
"$gc_binary" >> "$gc_log" 2>&1 || {
    cat "$gc_log" >&2
    exit 1
}
if grep -Eq 'RUNTIME ERROR|V panic|invalid memory access|Assertion failed' "$gc_log"; then
    cat "$gc_log" >&2
    echo 'Pinned compiler default-GC smoke check failed.' >&2
    exit 1
fi
rm -f "$gc_binary"
echo 'Pinned compiler default-GC smoke check passed.'
"$compiler_dir/v" version
git -C "$compiler_dir/vc" rev-parse HEAD
