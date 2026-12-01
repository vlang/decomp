# Library interface data

This module reads the original `fd-libdata` interface tables with native V code.
The table files and their provenance lines are retained unchanged from
fast-decomp commit `b64727aded1f6bcd60d866de425a349978522f7b`; see `NOTICE.md` for
their sources and notices.

`builtin(abi)` builds an owned, immutable-after-construction catalogue for SysV
AMD64, Windows x64, Darwin ARM64, ELF AAPCS64, or Windows ARM64. Lookup borrows the catalogue. Use
`lookup_index` to borrow a prototype directly from `catalogue.prototypes`, or
`lookup` to obtain an independent clone. Function and data declarations, scalar
type widths, typedefs, callback types, format/allocator flags, explicit noreturn
additions, floating-point environment writers, record layouts, and named
constant sets are decoded. Library names,
ELF versions, loader decorations, and aliases follow the upstream identity rules.
An unrelated DLL or soname never receives a declaration merely because its
symbol has the same spelling.

The bundled catalogue contains these distinct `(family, name)` declarations:

| ABI | Families | Functions | Data symbols | Records | Constants |
| --- | ---: | ---: | ---: | ---: | ---: |
| SysV AMD64 | 2 | 2,855 | 32 | 190 | 262 |
| Windows x64 | 100 | 10,254 | 12 | 1,945 | 346 |
| Darwin ARM64 | 8 | 3,150 | 412 | 140 | 209 |

Each ABI has the 64 curated constant sets; names unavailable in that ABI are
excluded when a set is rendered.

ELF AAPCS64 inherits the SysV scalar declarations, library identities, and
typedefs with the AAPCS64 scalar widths. Windows ARM64 similarly inherits Windows
declarations and DLL identities with LLP64 scalar widths. These fallbacks do
not import x86-64 record layouts or constant values. The bundled tables do not
yet provide ELF AAPCS64 or Windows ARM64 record layouts and constant values;
record parameters such as Windows `CONTEXT` remain incomplete. Additional
sources can provide exact `!records aapcs64`, `!constants aapcs64`,
`!records windows-arm64`, and `!constants windows-arm64` sections. The existing
Darwin ARM64 catalogue retains its own layouts and constants.

When a container supplies a library identity, that identity selects admissible
families. Without a library, known ELF version nodes select glibc or the C++
runtime; otherwise the first matching family in upstream source order wins.
Windows system DLL forwarding follows the upstream fallback among Windows C
and API families. C runtime aliases are tried only after direct lookup fails,
and only in C library families. The first source that declares a particular
family/name wins. Builds eagerly decode applicable declarations, then lookups use
immutable indexes; there is no mutation or shared lazy cache on the lookup path.

The reader checks type-code bounds and nesting, typedef cycles, header indexes,
prototype row shape, ABI names, library rules, flag parameter indexes, record
aliases, field bounds, alignments, and constant-set references.
Malformed applicable declarations return an error containing the source file
and line. Unit tests decode all three bundled catalogues and check family
collisions, unknown-library rejection, ABI widths, callbacks, aliases,
fortified prototypes, and malformed declarations. Native C assertions compare
selected Linux record sizes, alignments, field offsets, and constants with the
host headers.

`record_index(name)` resolves a record or typedef alias to `catalogue.records`;
`record(name)` returns an independent clone. Each record retains its header,
provenance, known size/alignment, and typed fields. Flattened anonymous-union
members may overlap. Zero size or alignment means unknown. `DataType.children`
preserves pointer and array elements and callback signatures through typedefs.
`pointee_record(type)` links imported pointer parameters/results to their record,
and `layout(type)` computes record and nested-array layouts without inventing an
extent for incomplete types.

`constant_expression(function, parameter, value, bits)` renders a value from the
curated set for a C function's zero-based parameter index. It supports exact
names, OR expressions, value fields inside flag words, hexadecimal remainders,
and octal file modes. Combined masks take priority over their component bits;
aliases keep source order. `constant_names_for` returns every exact alias.
`constant_set_index` and `constant_values` expose the immutable set and its
ABI-specific members. Signed constants retain all 128 bits in `ConstantValue`;
matching truncates them to the argument width. Consumers select a concrete
library prototype before using these spellings.

Types passed by value remain explicitly classified as records or arrays; their
known layout does not imply a scalar calling convention. Swift declarations retain a `swift` flag and
must not be treated as platform C calls. Darwin ARM64 data is not a contract for
x86-64 Mach-O programs.

These declarations describe an import conditionally on the named library being
the expected library. They carry no memory-effect or library-authentication
claims. Static-runtime noreturn names are name evidence only. Rust recognition
accepts the source's bounded legacy and v0 plain-function encodings and rejects
closures, generic instances, and deeper paths masquerading as those functions.
