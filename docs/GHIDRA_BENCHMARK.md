# Decomp and Ghidra benchmark

## Maintained quality benchmark

The broader benchmark is now in [QUALITY_BENCHMARK.md](QUALITY_BENCHMARK.md),
implemented by `tests/quality/run.py`. It records unassisted discovery before
selecting functions, independent source/emitted-C comparisons, instruction-form
unknowns, exact CFG fixtures, types, readability review, and scale measurements.
Its corpus and explicit skip/error counts are separate from the historical
measurements below. None of the results in this document are retroactively
claimed as results for that new harness or for a newer repository revision.

## Historical nine-function workflow

The benchmark cross-compiles [one freestanding C fixture](../tests/ghidra/corpus.c)
into x86-64 and AArch64 ELF executables. The nine functions cover a linked list,
signed division, byte counting, integer mixing, a jump-table switch, signed
comparison, a floating-point loop, and direct and indirect calls. Two stripped
variants of the optimized x86-64 binary exercise discovery with and without unwind
metadata.

Both tools receive the same reference entry addresses from the unstripped
symbol tables after ordinary program discovery. Decomp runs one read-only
resident session per input. Ghidra runs automatic analysis with one analysis
worker and uses one decompiler instance per input. Wall time includes process
startup, analysis, and getting pseudocode for the requested entries. Ghidra also
creates and discards a temporary project. These timings measure each headless
workflow.

An exact-entry response counts as pseudocode. The benchmark additionally counts
responses containing explicit markers for undecoded instructions or unresolved
transfers. A response at a containing function's entry counts as missing.
Semantic correctness and readability require separate checks.

## Current results

Three fresh processes per tool and input on the same shared Apple M5 Max. Decomp used
`-ownership -no-parallel -prod -cc cc -cflags -fno-lto` with an ownership
compiler at `edda834` built with `-no-prealloc`. Each cell reports exact-entry responses
and median startup-to-output wall time. Marked responses count toward exact-entry
coverage.

| ELF input | Decomp `-prod` | Ghidra 12.2 |
| --- | ---: | ---: |
| x86-64 `-O0`, symbols and DWARF | 9/9 · 0.052 s | 9/9 · 5.217 s |
| x86-64 `-O2`, symbols and DWARF | 9/9 · 0.057 s | 9/9 · 4.694 s |
| x86-64 `-O2`, stripped | 9/9 · 0.050 s | 8/9 · 4.241 s |
| x86-64 `-O2`, stripped and no unwind | 9/9 · 0.055 s | 8/9 · 5.536 s |
| AArch64 `-O2`, symbols and DWARF | 9/9 · 0.079 s · 2 marked | 9/9 · 4.353 s |

## Initial results

Measured on an Apple M5 Max running macOS 27.2. Both Decomp builds used
`v -ownership -prod -cc cc` with V 0.5.2 (675daad). The baseline was
`bab70fc`. The inputs were built with Clang and LLD 23.1.5. Ghidra 12.2 ran
with OpenJDK 25.0.5.0.3. Each cell shows exact-entry responses and median wall
time over three fresh-process runs on the same host.

| ELF input | Decomp baseline | Decomp with switch recovery | Ghidra 12.2 |
| --- | ---: | ---: | ---: |
| x86-64 `-O0`, symbols and DWARF | 9/9 · 0.300 s | 9/9 · 0.378 s | 9/9 · 33.376 s |
| x86-64 `-O2`, symbols and DWARF | 9/9 · 0.276 s | 9/9 · 0.365 s | 9/9 · 39.219 s |
| x86-64 `-O2`, stripped | 9/9 · 0.306 s | 9/9 · 0.485 s | 8/9 · 38.225 s |
| x86-64 `-O2`, stripped and no unwind | 8/9 · 0.398 s | 8/9 · 0.346 s | 8/9 · 31.621 s |
| AArch64 `-O2`, symbols and DWARF | 0/9 · unsupported | 0/9 · unsupported | 9/9 · 42.169 s |

Decomp returned an unresolved-transfer marker for `bench_switch` in all four
x86-64 inputs before the change. Afterward both tools returned zero marked
responses across the corpus. The stripped inputs exposed different discovery
gaps. Ghidra missed the address-taken `bench_increment` in both. Decomp missed
the separate `bench_mix` entry once unwind metadata was removed.

Decomp was faster on all four x86-64 headless workflows. Ghidra had broader
architecture coverage and recovered higher-level types in the inspected output.
For example, Ghidra emitted `double bench_dot(double *x, double *y, uint n)`.
Decomp's signature used a raw integer return value and `void *` parameters.

## Switch recovery

Ghidra recovered the selector and case values of `bench_switch`. The baseline
Decomp output dispatched on loaded machine addresses and kept an indirect
transfer as its default. The updated pipeline uses the selector for a proven
single-level table whose load is in the dispatch block and whose entries agree
with the immutable image. Uncertain tables and the raw `ir --stage lifted` view
retain the runtime transfer. Discovery also keeps the proof marked uncertain
when an unbounded scan reaches its 1,024-entry limit.

The production CLI emitted all seven selector cases for the unoptimized,
optimized, and RIP-relative versions of `bench_switch`. All 12 sampled
executions matched for each version. The whole optimized fixture's self-check
reported zero failures, 68 matched samples, and 52 skips.

## Follow-up

The stripped x86-64 build without unwind data now reports `bench_mix` at its
own entry. Its sole incoming jump has the caller's entry stack depth,
and the target is a returning leaf separated by alignment padding. Decomp
also reports the tail-call edge from `bench_switch`. Twelve bounded
execution comparisons matched for the recovered leaf. Its emitted C matched
the fixture's original `bench_mix` on 4,104 inputs.

With ARM64 support merged, Decomp produces pseudocode for all nine AArch64
entries. The optimized `bench_count` and `bench_dot` responses still contain
unknown-instruction markers. The underlying instruction forms include
`ushll`, `ushll2`, `addv`, and scalar extraction from a vector lane.

The native `compare` command pairs functions across builds using symbols,
exact recovered bytes and relocation-masked signatures. `cfg` exports
function graphs with block instructions, branch directions, and switch
slots as DOT or JSON. `transfer` previews and applies eligible function and
instruction annotations using the same matches, and matches global annotations
by object symbol. It also merges compatible type declarations and field
assertions between projects. `diff` reports changes in mapped bytes, address
ranges, and loader metadata. `diff --projects` also reports changes in project
comments, names, signatures, type assertions, and type header text.
`diff --references` compares recovered code and data references and loader
pointer and import references. `diff --instructions` compares recovered
instruction starts, sizes, and encodings. `diff --data` compares sized object
symbols, loader slots, and optional project-defined global types. Program Diff
compares project bookmarks by address, type, and category. `diff --stack-references`
compares explicit reads and writes with proven entry-stack offsets.
`diff --register-references` compares explicit register reads traced to incoming
ABI argument registers. Other variable references and broader defined-data
recovery remain open.

The **Compare Functions** view uses the native match report and displays
aligned pseudocode or disassembly. On two rebased x86-64 builds, Decomp and
Ghidra decompiled the same `calculate` function entries and showed the
addition changing from 5 to 7. Decomp aligns the unchanged instruction
lines using offsets from the function entry.

The desktop References tab exposes individual recovered sites through the
resident service. On the sectionless x86-64 test fixture, both tools identified
the reads at `0x401000` and `0x401006` of `0x402000`. Ghidra also showed a
reference from its ELF program-header overlay.

The desktop Control Flow tab uses the resident CFG export. On that fixture,
Decomp and Ghidra recovered the taken destination `0x401018`, fall-through
`0x401015`, and call target `0x401020`. Enable **Calls** or use `cfg --calls`
to include resolved call targets in the graph.

The desktop Memory tab shows file-backed bytes and zero-fill from the mapped
image. On the extended ELF fixture, Decomp and Ghidra agreed at the sampled
file-backed addresses, the start and end of zero-fill, and the first unmapped
address at `0x402130`.

The **Memory Sections** browser separates section headers from their mapped
slices. Decomp and Ghidra agreed on the start, length, file backing, and
permissions of `.text`, `.data`, and `.bss` in the sampled x86-64 ELF.
Additional checks covered PE and Mach-O sections, plus a section that crosses
a mapping gap, a RELRO boundary, and a zero-filled tail.

The **Checksums** generator in Memory matches Ghidra's 13 built-in algorithms
in the byte-order view on a nine-byte ELF selection. The fixture matched with
default arithmetic, end-around carry with one's complement, and XOR with
two's complement. Separate Decomp fixtures verified hashing across mapping
gaps and chunk boundaries.

The **Defined Data** browser in Memory shows sized symbols, loader slots, and
project-defined global types. With equivalent explicit definitions on a
synthetic x86-64 ELF, both tools showed the same eight struct bytes and field
offsets, a 48-byte array of 24 elements, and the same code pointer destination.

The **Relocations** browser in Memory exposes load-time records and original
file bytes. On an x86-64 ELF fixture, Decomp and Ghidra matched all 105 RELA
rows by image-relative address, numeric type, original bytes, and symbol.
Separate Decomp fixtures covered packed ELF RELR, PE DIR64, and Mach-O dyld
rebases and chained fixups.

The **Comments** browser in Annotations lists saved function, instruction, and
data comments. On an x86-64 fixture, the two tools returned the same text and
addresses for equivalent explicit comments, including separate function and
instruction comments at one address and multiline Unicode text.

**Scalar Search** in Search Text found the same 108 instruction operands as
Ghidra 12.2 on a synthetic x86-64 ELF. The addresses, operand indices, widths,
and signed and unsigned values agreed for immediates and register-relative
displacements. On a separate x86-64 ELF with equivalent explicit data
definitions, the tools matched all 307 integer and enum leaves by address,
width, and signed and unsigned value. The fixture included nested structures,
a 300-element array, and a typed zero-fill word that yielded no scalar.

**Next/Previous** in Go To matched seven of eight destinations derived from
the Ghidra 12.2 listing on a synthetic x86-64 ELF. These covered instructions,
functions, defined data, and undefined bytes. The remaining undefined-byte
jump landed at `0x20218c` in Decomp, which includes the four mapped alignment
bytes before Ghidra's `.bss` block at `0x202190`.

**Go To** matched all nine sampled destinations from Ghidra 12.2 on that
fixture. The checks covered symbol arithmetic, relative jumps in both
directions, expression precedence, and decimal and hexadecimal file offsets.
A separate Decomp fixture mapped the same file byte at two virtual addresses
and returned both destinations.

Go To symbol patterns matched all eight address sets from Ghidra 12.2's
symbol matcher on a C++ ELF fixture. The queries covered relative and
global-rooted paths, immediate-child matching, recursive namespace matching,
and a single-character wildcard.

The Go To **Ignore case** option matched Ghidra 12.2 on four C++ symbol
queries in both case modes. Native workbench checks verified that **Recent**
recalls the query and case setting and replays relative expressions from the
current location.

Go To **Dynamic labels** matched the three mapped Ghidra 12.2 labels on an
x86-64 ELF with an unnamed function, branch target, and referenced data word.
Ghidra also listed metadata labels in two file overlays. Decomp's dynamic
labels use the loaded virtual address space.

**Search Memory** matched Ghidra 12.2 on four binary queries against an
initialized ELF data mapping. The queries covered short binary groups,
single-bit masks, and alignments of 1, 3, and 8 bytes. All 520 returned
addresses agreed, including results reached through Decomp's continuation.

For grouped hex searches on an x86-64 ELF data fixture, the production
Decomp build and Ghidra 12.2 returned the same addresses and matched bytes
for all seven queries. [Ghidra hex search format](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Formats.htm)

| Hex queries | Identical results | Decomp hits | Ghidra hits |
| --- | ---: | ---: | ---: |
| Group order in big and little endian | 2 of 2 | 2 | 2 |
| Odd-length groups with nibble masks | 2 of 2 | 2 | 2 |
| Whole-byte and mixed wildcards | 3 of 3 | 6 | 6 |

**Search Memory** also matched Ghidra 12.2 on seven numeric fixture queries.
The encoded bytes and match addresses agreed for both byte orders, signed
integer limits, the unsigned 64-bit maximum, negative zero, and rounding
directly to 32-bit float precision.

On the text-search ELF fixture, the production Decomp build and Ghidra 12.2
returned identical addresses and bytes for eight of nine queries.

| Text search queries | Identical results | Decomp hits | Ghidra hits |
| --- | ---: | ---: | ---: |
| ASCII with case, literal backslashes, and escapes | 4 of 4 | 5 | 5 |
| UTF-8, exact and ignoring ASCII case | 1 of 2 | 2 | 1 |
| UTF-16LE and UTF-16BE, including escaped surrogate pairs | 3 of 3 | 3 | 3 |

With **Ignore case** enabled, Decomp found `ÉTAG` for the query `Étag`.
Ghidra 12.2 returned no hit for that query. Both found the exact-case match.

The live **Bytes** and **Mask** preview exposes the same encoded pattern that
Decomp searches. The production build and Ghidra 12.2 produced identical byte
and mask pairs for all 15 sampled inputs. [Ghidra Search Memory controls](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#search_controls)

| Preview format | Identical byte and mask pairs |
| --- | ---: |
| Hex with byte order, padding, and wildcards | 7 of 7 |
| Binary with bit wildcards | 1 of 1 |
| ASCII, UTF-8, UTF-16LE, and UTF-16BE | 4 of 4 |
| Decimal, Float, and Double | 3 of 3 |

**Recent** in Search Memory restores the entered pattern and its format
settings, as does the Ghidra 12.2 search history. Decomp keeps separate
entries when the same pattern and format use different settings or ranges.
In a headless check of Ghidra's history, rerunning the same hex input
with a different byte order replaced the earlier entry.
[Ghidra Search Memory controls](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L95)

The production Decomp build and Ghidra 12.2 agreed on all nine directional
searches on an x86-64 ELF data fixture. Each tool returned the same address
and bytes for seven queries and zero hits for two. The fixture covered
forward and backward searches, cursor exclusion, range boundaries,
alignment, and a match spanning the starting address.
[Ghidra incremental search actions](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L306)

Four directional finds on a 103-match ELF fixture accumulated the same three
distinct addresses in Decomp's native `-prod` UI and Ghidra 12.2's results model.
The sequence included revisiting an earlier hit and finding a hit beyond the
first bulk page. Decomp kept checked rows during Find and displayed a single
row when paging to the bulk results that also contained a directional hit.

On a second x86-64 ELF with two functions and repeated data bytes, Decomp
and Ghidra 12.2 agreed on eight repeat-search queries. Both returned
instruction hits for four queries and data hits for three, with one reaching
the range boundary. Decomp exposes repeats from Code and Memory through
**F3** and **Shift+F3**.
[Ghidra repeat-search shortcuts](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L425)

Ghidra 12.2 binds **S** to open Memory Search and **Enter** to follow a
selected match. In Decomp's native `-prod` UI, **S** opened Search Memory
and focused the byte pattern from both Code and Memory. **Return** in the
pattern field ran the search. **Return** on the selected result opened
`0x202160` in both tools. Decomp's function filter and memory address field
received **S** as text while focused.
[Ghidra search shortcut](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/gui/MemorySearchPlugin.java),
[Ghidra result navigation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/util/table/GhidraTable.java)

Two **Down** presses followed by **Return** opened `0x202161` in Decomp's
native `-prod` results and in Ghidra 12.2's table with selection navigation
disabled. Decomp also verified keyboard scrolling, checkbox toggling with
**Space**, and navigation from the result filter to a hit beyond the first
search page. Keyboard focus stays in Decomp's table until the focused row
is opened, including when single-click opening is enabled.
[Ghidra table navigation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Framework/Docking/src/main/java/docking/widgets/table/GTable.java)

Decomp and Ghidra 12.2 returned identical addresses and bytes for all seven
code-type queries on an x86-64 ELF fixture with decoded instructions, a
four-byte data definition, and undefined bytes. The 20 hits across the queries
included a match starting inside an instruction and a match starting on the
last byte of defined data. The fixture explicitly defined the four-byte object
in Ghidra so both tools searched the same code and data layout.
[Ghidra code-type filters](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L261)

The **Label** and **Code unit** columns agreed with Ghidra 12.2 on exact
labels, unit kinds, and containing unit addresses for 15 byte matches on the
same fixture. The comparison included instruction interiors, all four bytes
of the defined object, and undefined data.
[Ghidra results columns](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L184)

The **Match value** column agreed with Ghidra 12.2 on 13 matched values
from an x86-64 ELF fixture. The comparison decoded displayed text escapes
and parsed floating-point values back to their search precision.

| Match value format | Equivalent values |
| --- | ---: |
| Signed and unsigned decimal | 3 of 3 |
| Float and Double, including signed zero and subnormal values | 4 of 4 |
| ASCII, UTF-8, UTF-16LE, and UTF-16BE | 6 of 6 |

For the sampled binary32 value, Decomp displays `3.14` and Ghidra displays
`3.140000104904175`. Both strings round back to the same 32-bit value.

**Selection only** matched Ghidra 12.2 on five selected ranges in one
mapped data block. The tools returned the same four hits across the
queries and skipped patterns with a byte outside the selection.
[Ghidra selection-only search](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L120)

**Auto-restrict to selection** in the native `-prod` UI and Ghidra 12.2's
search model returned `0x202184` for the selected ELF range. Clearing
**Selection only** restored `0x202180` and `0x202184` in both cases. A fresh
Decomp process respected the disabled preference, and **Search selection**
still applied the selected range on demand.
[Ghidra automatic selection restriction](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#Search_Controls)

**Fill pattern from selection** prefilled `ab 7a bc` from three selected
ELF bytes in Decomp's native `-prod` UI. Ghidra 12.2 documents a
prepopulation preference. The Ghidra check used its program memory reader
and Hex matcher and agreed on the bytes, mask `ffffff`, and only hit at
`0x202184`. The native check also preserved an edited pattern and respected
the saved opt-out after relaunch.
[Ghidra memory search options](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/gui/MemorySearchOptions.java)

With **Match limit** set to 103 on a 602-match ELF fixture, Decomp's native
`-prod` CSV contained the same first 103 addresses and bytes in the same order
as Ghidra 12.2's memory searcher. Decomp stopped after three rows on the
second page, kept the applied limit when the setting was edited, and filtered
only the collected matches. The check supplied the CSV destination directly
and verified that a fresh process used the saved setting.
[Ghidra memory search limit](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/searcher/MemorySearcher.java)

The final request of a capped Decomp search now stops as soon as it accepts
the last permitted hit. On an ELF fixture with a single four-byte match at
the start of a 64 MiB mapped range, every scan returned `0x200120`. Ghidra
12.2 and Decomp's ordinary paging scanned the rest of the range to check for
a second hit. Decomp with **Match limit** set to 1 stopped at the first hit.

| Search with a limit of 1 on the 64 MiB fixture | Median wall time |
| --- | ---: |
| Decomp `-prod` before early stopping | 206 ms |
| Decomp `-prod` ordinary paging | 199 ms |
| Decomp `-prod` with early stopping | 10.7 ms |
| Ghidra 12.2 | 637 ms |

These are medians of five runs after three warmups on the shared Mac. Decomp
timed resident `serve` requests, including JSON round trips. Ghidra timed
matcher creation and the scan after import. The updated Decomp CLI used
`-ownership -no-parallel -prod -cc cc -cflags -fno-lto` with the heap-configured
V 0.5.2 compiler at `edda834`. The native `-prod` UI also verified the final-page
limit signal, all 103 capped CSV rows, and restoration of a saved limit.
[Ghidra scanner implementation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/searcher/MemorySearcher.java)

**Remove selected** was verified in Decomp's native `-prod` UI and against
Ghidra 12.2's memory search results model on a 103-match ELF fixture. Both
started with 103 matches, left 101 after removing the first two, and restored
all 103 on a fresh search. Decomp also kept removed rows hidden when paging.
[Ghidra result deletion](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#L364)

**Select in Memory** in Decomp's native `-prod` UI and **Make Selection**
in Ghidra 12.2's memory search results model agreed on an ELF fixture with
overlapping and separate two-byte matches. Checking three rows selected
five bytes in two ranges. Searching only those ranges returned the same
five addresses and skipped both matching bytes in the gap.
[Ghidra Make Selection](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/gui/MemoryMatchTableModel.java)

Decomp can collapse the search controls and options independently, as in
Ghidra's Search Memory window. On a 103-match fixture, the native `-prod`
UI kept the query and checked rows when hiding the controls. Paging,
directional find, and recent searches remained available in the compact layout.
[Ghidra Search Memory actions](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm)

The native `-prod` UI and Ghidra 12.2's memory search combiner returned
identical addresses and match lengths for five set operations on an ELF
fixture. The two queries produced 600 one-byte matches and 599 two-byte
matches, including 300 shared addresses. Both inputs spanned multiple
Decomp requests. Decomp replayed the applied query across pages while the
new query was being edited and paged the completed result separately.

| Combine action | Matching result rows |
| --- | ---: |
| Union | 899 |
| Intersection | 300 |
| Symmetric difference | 599 |
| Current only | 300 |
| New only | 299 |

[Ghidra memory search combiner](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/combiner/Combiner.java)

**Regex** in Decomp's native `-prod` UI matched Ghidra 12.2 on three
variable-length hits of seven, eight, and nine bytes. The common expression
used a lookbehind, a bounded quantifier, and a dot that matched NUL, newline,
and `0xff`. Both tools returned the same bytes and addresses for the bulk
results, the same next and previous addresses, and the same two aligned
hits. Decomp uses PCRE2 syntax, and Ghidra uses Java regular expressions.
[Ghidra regular-expression format](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Formats.htm#RegularExpressions)

Decomp and Ghidra 12.2 each found one loaded and one non-loaded copy of a
marker on an ELF fixture. The loaded hit was at virtual address `0x202160`
and file offset `0x160`. The other hit was at file offset `0x16a`. Ghidra
reported its loader-created `.search_other` overlay address, and Decomp
reported `file:0x16a`. Decomp searches the gaps in the file backing of
loaded mappings, including padding between sections.
[Ghidra memory regions](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/bytesource/ProgramSearchRegion.java)

**Highlight matches** marks the returned matches in Decomp's native Memory
view. On an ELF fixture, Decomp's `-prod` UI highlighted the same 104 bytes
covered by Ghidra 12.2's 102 overlapping search results. Decomp kept
highlights from the earlier result page and marked a match spanning two
Memory pages. Turning highlighting off and on preserved the results.
Removing the match spanning the page boundary cleared its exclusive byte.
[Ghidra Highlight Search Options](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm)

In **Code**, Decomp's native `-prod` disassembly highlighted the same two
instruction bytes returned by Ghidra 12.2 when searching for `c0 c3`. The
match starts at the second byte of `xor eax, eax` and continues into `ret`.
The native check read the rendered byte styles and verified that toggling
highlights and removing the match cleared the styling.
[Ghidra listing byte highlighter](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/gui/MemoryMatchHighlighter.java)

**Filter results** in the native `-prod` UI and Ghidra 12.2's standard
table filter each narrowed 602 ELF memory matches to the hit at
`0x202453`. This hit was beyond Decomp's first result page. The native
check also opened and removed the filtered hit, then cleared the filter
and verified that the previous page and its navigation controls returned.
[Ghidra memory search results table](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#Results_Table)

The native `-prod` UI and Ghidra 12.2's memory search table model produced
the same order for all 602 ELF matches when sorting by **Bytes** in both
directions. The native check also verified address sorting and confirmed
that filtering kept the sort and restoring search order returned to the
original page.
[Ghidra memory search table model](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/features/base/memsearch/gui/MemoryMatchTableModel.java)

Decomp's native `-prod` **Columns…** control and Ghidra 12.2's table both
hid **Match value** and **Label** and moved **Bytes** ahead of **Address**
while retaining both ELF fixture matches. A second Decomp process restored
the saved order and visibility, and **Reset Columns** restored the defaults.
[Ghidra table controls](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html)

The native `-prod` **Export CSV…** action and Ghidra 12.2 exported the same
two selected ELF match addresses and byte pairs in the same column order
after normalizing address formatting. Decomp's unselected export wrote all
602 matches from the fixture, and **Copy rows** placed the two checked rows
on the clipboard. The check opened the system Save dialog separately and
supplied destination paths for the automated file writes.
[Ghidra table CSV export](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Framework/Docking/src/main/java/docking/widgets/table/GTableToCSV.java)

**Select All** in Decomp's native `-prod` UI and Ghidra 12.2's table
selected the same 602 ELF match addresses and byte pairs in order. After
filtering for `20245`, both selected `0x202451` and `0x202453`. In Decomp,
**Command+C** copied all checked rows and copied the focused row when
no rows were checked. The native pattern field retained its text selection
and copy shortcuts.
[Ghidra table selection and copy actions](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Framework/Docking/src/main/java/docking/widgets/table/GTable.java)

On the 602-match ELF fixture, two byte edits changed three overlapping matches.
Decomp's native `-prod` UI reread the executable on disk. Ghidra 12.2 read the
same edits from program memory. Both returned the same addresses and bytes in
the same order for each action.

| Action | Decomp `-prod` rows | Ghidra 12.2 rows |
| --- | ---: | ---: |
| Refresh | 602 | 602 |
| Unchanged | 599 | 599 |
| Changed | 3 | 3 |
| Increased | 2 | 2 |
| Decreased | 1 | 1 |

Both marked the same three match rows as changed on refresh and kept all 602 rows
when checking for unchanged values on a second read. The native check also
verified that a failed disk read preserved the result rows.
[Ghidra scan actions](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#Scan_Controls)

**Compare to…** in the native `-prod` UI and Ghidra 12.2 scanned the same
602-match ELF fixture against a second ELF rebased from `0x200000` to
`0x600000`. The two tools returned identical source and target addresses
and bytes in all four scan modes, including the three changed matches at
`0x602160`–`0x602162`. In Decomp, **Open Target** opened a second workbench
at `0x602160`, and **Back to Search** retained the source page and checked
row. The native check also verified the exported CSV.
[Ghidra comparison and address rebasing](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#Scan_Controls)

**Filter Options** in Decomp's native `-prod` UI matched Ghidra 12.2's table
filter on seven cases drawn from 602 ELF matches. The cases covered prefix
and exact matching, both case settings, inversion, all and any terms,
and a regular expression with a lookbehind. Decomp also reported an invalid
expression and restored the original result page after clearing the filter.
[Ghidra table filter options](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html)

**Column Filters** in Decomp's native `-prod` UI and Ghidra 12.2's table
returned the same rows for an address-prefix rule and a mixed AND/OR
expression across 602 ELF matches. Decomp also verified that applying
rules preserves the original page, that column rules combine with the
general text filter, and that draft edits leave the applied rules in use.
[Ghidra column filter model](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Framework/Docking/src/main/java/docking/widgets/table/columnfilter/ColumnBasedTableFilter.java)

Decomp's native `-prod` **Presets…** controls saved two named rule sets and
restored both in a fresh process. Applying the restored **Rare endings**
filter selected the same two addresses from 602 ELF matches as Ghidra 12.2's
serialized column filter. The native check also removed the other preset
and confirmed the applied rules still produced the same rows.
[Ghidra saved column filters](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Framework/Docking/src/main/java/docking/widgets/table/columnfilter/ColumnFilterSaveManager.java)

On the same ELF fixture, disabling single-click navigation retained the
current location on a single click in the macOS `-prod` UI and in Ghidra
12.2's results table. A double click opened `0x202161` in both tools.
Re-enabling single-click navigation opened `0x202160` with one click.
Decomp also restored the navigation preference after relaunch and opened
the focused row through **Open Match**.
[Ghidra memory search actions](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/Search/Search_Memory.htm#Actions)

Both tools identified the referenced ASCII string at `0x200120` on the string
fixture. Decomp also recovered the UTF-16LE and longer UTF-8 values at
`0x20015a` and `0x20016e`. Ghidra's automatic analysis showed scalar values at
those two addresses.

On the dynamic ELF symbol fixture, both tools identified the same four sampled
in-image names after accounting for the image base, including two aliases at
one address. Both also showed the named external import. Decomp's export list
matched the externally visible definitions in the ELF dynamic symbol table.

**Debug Memory** in the native `-prod` UI and the Ghidra 12.2 LLDB agent's
memory reader captured identical 16-byte ranges at two stops of a local
Mach-O fixture. Both read at runtime image offset `0x8000` with ASLR enabled.
The first byte changed from `12` to `9a`. The native UI marked that byte on
reread and verified pause and session cleanup. The Ghidra check collected the
agent's bytes through a test trace sink.
[Ghidra dynamic memory reads](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/A4-MachineState.html)

At the revision measured above, program-level merging, reviewed matches,
shared type archives, debugger attachment/history, and broader loader coverage
were open. The subsequent [platform implementation](PLATFORM.md) adds versioned
project snapshot merges, saved match decisions, shared type archives, LLDB attach
and captured-state traces, and raw/Intel HEX/S-record loaders. Those additions
have separate regression tests; the historical timings above do not measure
them. A general editable program database, live collaboration, additional CPU
semantics, and cross-architecture similarity remain open.
[Program Diff](https://ghidra.re/ghidra_docs/api/ghidra/program/util/ProgramDiffFilter.html),
[Version Tracking](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/VersionTracking/src/main/help/help/topics/VersionTrackingPlugin/Version_Tracking_Intro.html),
[Debugger](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/README.html).

## Reproduce

Build Decomp with `make -B all`, which uses `-ownership -prod` by default.
Install Ghidra and its required JDK, and make Clang, LLD, `llvm-nm`, and
`llvm-strip` available on `PATH`. For example, with the Homebrew packages used
in this run:

```sh
export PATH="$(brew --prefix openjdk@25)/bin:$(brew --prefix llvm)/bin:$PATH"
python3 tests/ghidra/compare.py \
  --ghidra "$(brew --prefix ghidra)/libexec/support/analyzeHeadless" \
  --repeats 3
```

Pass `--decomp PATH` for each production build to compare. The script prints a
Markdown table and saves all pseudocode, per-function statuses, logs, and
individual run times under `build/ghidra/`.
