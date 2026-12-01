# Upstream Mach-O fixture

`macho-arm64` and its source `macho-arm64.c` are copied unchanged from
`crates/fd-image/tests/fixtures` in DimitriFourny/fast-decomp at
`b64727aded1f6bcd60d866de425a349978522f7b` (MIT; see the repository LICENSE).

The fixture is read as metadata only. Its native ARM64 instructions are never
executed. The matching upstream assertions are in
`crates/fd-image/tests/macho.rs::zig_fixture`.

SHA-256 of `macho-arm64`:
`141efe56d59a1c0c84a56004482bbc50891bc6e58602e35a3ce6314062f925d7`.
