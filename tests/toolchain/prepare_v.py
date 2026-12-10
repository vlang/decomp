#!/usr/bin/env python3
"""Apply the audited map-growth compatibility patch to the pinned V checkout.

This does not fetch, build, or change the compiler revision. Both preimage and
postimage digests are pinned so a changed or partially patched tree fails closed.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys


REVISION = "bcc7f9b287e07a8f2dbaaeed4b01c659445840a4"
PATCH_SHA256 = "bee98dfc799e5b2c5cc1571b68b6b03914ff8b949ede681ed9cc021a85dab053"
SOURCE_SHA256 = {
    "vlib/builtin/map.v": (
        "784ff6d4ac391380cfeb51048539b0cda4b0671341a02d48cd9bc920255b4614",
        "e289312c6e683fdeca08fb5f48c8072e36930b38d1b48ba8350270822a2bdd44",
    ),
    "vlib/builtin/map_d_v3_backend.v": (
        "3c6dde64c79a548b9cb00770509f6e0bb56cfb28761d8097e6e34814b6884d44",
        "f3072d0f719eac47e2c88ecce389074d9911ef8ec39e20736b812f8ab0272ee8",
    ),
}


def digest(path: Path) -> str:
    # Git checkouts may use CRLF on Windows. The patch and source fingerprints
    # describe their canonical LF text; Git applies the same textual patch.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def prepare(root: Path, verify_only: bool) -> None:
    if git(root, "rev-parse", "HEAD") != REVISION:
        raise ValueError(f"expected pinned V revision {REVISION}")
    patch = Path(__file__).resolve().with_name("v-prealloc-map.patch")
    if digest(patch) != PATCH_SHA256:
        raise ValueError("the compiler compatibility patch checksum changed")
    states = []
    for relative, (before, after) in SOURCE_SHA256.items():
        current = digest(root / relative)
        if current not in (before, after):
            raise ValueError(f"unexpected compiler source contents: {relative}")
        states.append(current == after)
    if any(states) and not all(states):
        raise ValueError("compiler checkout is only partially patched")
    if not all(states):
        if verify_only:
            raise ValueError("compiler compatibility patch has not been applied")
        git(root, "apply", "--check", "--ignore-space-change", str(patch))
        git(root, "apply", "--ignore-space-change", str(patch))
    for relative, (_, expected) in SOURCE_SHA256.items():
        if digest(root / relative) != expected:
            raise ValueError(f"compiler compatibility patch verification failed: {relative}")
    print(f"V source revision: {REVISION}")
    print(f"V compatibility patch SHA-256: {PATCH_SHA256}")
    print("Verified prealloc map metadata rebuild fix; ownership checking is unchanged.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="the pinned V source checkout")
    parser.add_argument("--verify-only", action="store_true", help="verify an already patched checkout")
    args = parser.parse_args()
    try:
        prepare(args.checkout.resolve(), args.verify_only)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"V toolchain preparation failed: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.strip(), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
