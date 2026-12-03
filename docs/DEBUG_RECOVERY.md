# Debug metadata recovery

Decomp uses validated debug metadata to improve names, scalar signatures,
callback prototypes, and local-variable presentation. The reader and the
decompiler preserve unsupported facts as unknown instead of choosing storage
or an ABI from a display name.

## Finding DWARF

ELF images can provide image-local DWARF or a separate debug file. The loader
searches the executable's directory, its `.debug` subdirectory, and the standard
`/usr/lib/debug` and build-ID locations. A `.gnu_debuglink` companion must match
the recorded CRC32. A build-ID companion must match the image's build ID, and a
present conflicting build ID or machine architecture rejects a companion.
Missing or rejected automatic companions produce notes and leave analysis
available without those facts.

Mach-O images can provide `__debug_*` sections directly or an adjacent
`program.dSYM/Contents/Resources/DWARF/program`. A dSYM must have the same UUID
and architecture as the executable. Thin and fat Mach-O64 containers are read
without requiring a dSYM to be an executable image.

ELF `SHF_COMPRESSED` zlib sections and GNU `.zdebug_*` sections are decompressed
with a 256 MiB aggregate debug-section bound and an exact expanded-size check.
Other compression algorithms are reported as unsupported.

The reader resolves references between compile units, DWARF4 `.debug_types`
units and DWARF5 type units, including signature-based declarations. A skeleton
unit can locate its DWARF4 or DWARF5 `.dwo` companion by name; the companion must
match the skeleton's DWO identity. Split units use the skeleton's relocated
address table. DWARF32 and DWARF64 split table headers are recognized. Packed
`.dwp` indexes and supplementary-file references are not implemented and do not
silently resolve as ordinary unit references.

## Types and calls

DWARF and PDB supply canonical integer, Boolean, floating, and supported pointer
types, including scalar result types and parameters placed in ordinary ABI
registers or incoming stack slots. CodeView widths follow Windows LLP64, so a
Windows `long` remains 32 bits in a 64-bit image. Unsupported widths, aggregates,
custom conventions and unresolved type references remain unknown.

A direct pointer to a function can carry a separate, nonrecursive prototype:
scalar parameter types, a scalar or explicitly void result, a variadic flag, and
calling-convention evidence. DWARF unprototyped declarations and unresolved,
aggregate or nested callable types do not become complete prototypes. PDB
procedure records supply the corresponding supported scalar prototype.

The analysis uses a known nonvariadic normal-ABI callback prototype only when
SSA proves that the indirect target is the unchanged incoming callback
parameter. It retains the ABI's clobbers and does not infer target identity from
an arbitrary memory load. Presentation can emit the function-pointer parameter
declarator and the corresponding typed indirect-call cast. An explicit analyst
function interface or call-site assertion takes precedence over debug facts.

## Local storage and lifetimes

Function-local variables and parameter locations are retained with image-PC
intervals whose end address is exclusive. A location may contain a register,
register-relative address, frame-base offset, CFA offset, fixed address,
constant, or a sequence of explicit pieces. DWARF frame-base offsets retain
their relation to `DW_AT_frame_base`; they are not guessed to be entry-SP
offsets. Unsupported location expressions retain their original bytes and an
explicit unsupported status.

DWARF2–4 location lists and DWARF5 location lists handle base-address changes,
indexed addresses, lexical scopes and moving locations. A DWARF5 default
location applies only outside explicit intervals, including intervals with
unsupported expressions. A default with unknown scope is not applied across
the whole function. CodeView register, register-relative, and supported
frame-relative definition ranges are converted to the same model, with range
gaps removed. Malformed, overlapping, or out-of-function PDB gaps are rejected.

Recovered local names appear in output only where the decompiler can prove a
single scalar location at the relevant PC. Register snapshots can identify SSA
values; frame memory needs a matching proven access and offset, with consistent
lifetimes across shared address uses. Dynamic or aligned frames, ambiguous
identities and multipiece values are kept as metadata rather than flattened
into a fabricated local. Analyst-provided frame names take precedence.

This is a conservative subset. Arbitrary DWARF stack programs, entry-value
evaluation, dynamic unwind-based locations, full aggregate/vector ABI
reconstruction and general optimized-variable reconstruction are not claimed.

## Validation

`debuginfo/recovery_test.v` compiles a C fixture with the native compiler and
checks compressed sections, a stripped image plus its debuglink companion,
rejected companion identities, DWARF4/5 split files, type units, scalar and void
callbacks, and local frame locations. It also checks a synthetic Mach-O dSYM,
cross-unit references, default-location exclusions, DWARF64 table headers and
decompression bounds. The original DWARF fixtures continue to cover malformed
and unsupported input behavior.

`libid/pdb_test.v` checks names, typed parameters/results, callback prototypes,
identity, truncations and mutated records. `libid/pdb_locations_test.v` checks
machine register mappings, LLP64 widths, supported frame registers, location
gaps and invalid ranges. Pipeline tests separately check ABI placement, local
presentation, callback provenance, and analyst-override precedence.
