# folio-a2l — Canonical Requirements

This document is the repository-wide canonical requirements specification for `folio-a2l`, organized by subsystem.

## User stories

**US-1.** As an automotive engineer, I want a standalone pure-Python analyzer to parse any ASAP2 A2L file into structured metadata, memory segments, symbols, hierarchies, conversions, layouts, and protocol descriptors, so that downstream reports and terminal views display complete technical detail with zero external parser dependencies.

**US-2.** As an automotive engineer, I want the analyzer to audit A2L integrity and reject hostile inputs safely, so that overlaps, unmapped addresses, broken or orphan references, malformed syntax, and unsafe files are surfaced deterministically without crashing.

**US-3.** As an automotive engineer, I want to export any analyzed A2L file into a standalone offline interactive HTML report with a visual SVG memory map, filterable symbol explorer, parameter detail drawer, hierarchy cross-links, and audit summary, so that I can inspect and share huge calibration files in any browser with zero network access.

**US-4.** As an automotive engineer, I want atomic Markdown, CSV, and JSON exporters with hostile-path and formula-injection protection, so that A2L summaries and symbol tables integrate safely into code reviews, spreadsheets, and CI pipelines without corrupting existing files.

**US-5.** As a `folio` user, I want `folio-a2l` to register cleanly via the duck-typed `folio.plugins` v1 entry-point contract without importing `folio`, `s19_app`, or `textual` at discovery time, so that installing `folio-a2l` adds `.a2l` support safely with fast startup and full fault isolation.

**US-6.** As a `folio` user highlighting an `.a2l` file, I want a compact host-themed Dossier preview featuring a Braille dot-matrix Spatial Memory Atlas, live symbol and audit telemetry, and top calibration curves or maps, so that I can triage any ECU A2L file before even opening the full analyzer screen.

**US-7.** As a `folio` user inspecting an `.a2l` file in depth, I want an interactive host-themed Textual analyzer screen implementing the approved B+C Remix — a compact two-row executive KPI strip, a collapsible ASAP2 structural tree, a filterable center stream with Braille dot-matrix gauges, expanded parameter records, and raw A2L snippets, a right cross-reference dock that folds cleanly on narrow terminals, and a non-blocking slide-down export bar — so that I can explore every ECU symbol, memory segment, conversion, layout, protocol setting, and audit finding without leaving the terminal.

**US-8.** As an embedded calibration engineer working in terminals or CI pipelines, I want a standalone `folio-a2l` command-line tool that summarizes `.a2l` files, exports HTML, Markdown, CSV, or JSON reports atomically, outputs machine-readable JSON summaries, and optionally launches the interactive analyzer screen without importing Textual during headless batch commands.

**US-9.** As a `folio` user exporting A2L reports from the slide-down Export Bar, I want uppercase and lowercase keyboard shortcuts, Left and Right arrow format cycling, mouse-clickable format pills and action controls that keep working even while the output path field is focused, and a prioritized status banner with a path-edit cue, so that selecting a report format and writing files works effortlessly on both Linux and Windows terminals.

**US-10.** As a `folio` user inspecting an ECU A2L file alongside a calibration dump, I want the analyzer to parse both Motorola S-record (`.s19`, `.s28`, `.s37`, `.srec`, `.mot`) and Intel HEX (`.hex`, `.ihex`) firmware images standalone without external libraries, validating checksums and rejecting hostile files, so that I can verify both flash formats reliably on Linux and Windows.

**US-11.** As a calibration engineer inspecting A2L symbols against a firmware dump, I want the analyzer to compute byte-level symbol coverage, detect erased `0xFF` flash regions, and decode raw and physical symbol values using each symbol's endianness and `COMPU_METHOD` without executing untrusted formulas, so that I can read live ECU parameter values directly inside reports and the TUI.

**US-12.** As a `folio` or CLI user analyzing an A2L file alongside an S-record or Intel HEX dump, I want an interactive slide-down Pair Bar in the TUI (auto-suggesting sibling firmware files with keyboard and mouse controls), live decoded values and flash coverage in the KPI strip, Parameter Card, and Cross-Refs dock, and a `--pair` flag on the standalone CLI, so that I can inspect live ECU values without leaving the analyzer.

**US-13.** As a calibration engineer sharing A2L analysis artifacts from an S-record or Intel HEX paired session, I want the offline HTML, Markdown, CSV, and JSON report exporters to include paired firmware coverage summaries and decoded raw and physical symbol values with full XSS and spreadsheet-formula safety, keeping unpaired exports 100% backward compatible with v1.0, so that stakeholders can inspect real ECU calibration values in any format.

**US-14.** As an automotive calibration engineer, I want the A2L parser to preserve ASAM MCD-2 MC bitmasks, bit operations, address extensions, virtual markers, memory layouts, 64-bit segments, multi-module boundaries, and include notices while catching broken lexer syntax, so that real production ECU A2Ls parse accurately without silent drops or false syntax errors.

**US-15.** As an automotive calibration engineer, I want the A2L parser and integrity auditor to compute spec-faithful record-layout byte lengths, flag unresolvable sizes explicitly, and classify memory overlaps by actual hardware bit and write hazard across module and address-extension boundaries, so that packed bitfields and intentional aliases produce zero false alarms while true calibration collisions and memory overflows stand out immediately.

**US-16.** As an automotive calibration engineer, I want every A2L finding to obey a strict 4-tier severity policy with concise ASD-STE100 engineering evidence covering addresses, segments, duplicates, references, orphans, includes, unknown sizes, and uncapped totals, so that I can make informed engineering decisions on production ECU A2Ls.

**US-17.** As an automotive calibration engineer, I want offline HTML, Markdown, CSV, JSON reports, the standalone CLI, the Braille Dossier preview, and the interactive Textual Inspector to surface exact uncapped overlap and parse totals, distinguish actionable conflicts from informational aliases with unclipped classified finding codes and ASD-STE100 finding text, and offer optional strict exit gating for CI pipelines, so that every surface reflects the 4-tier audit policy without false alarms.

## ASAP2 Parser and Integrity Auditor

### R-A2L-001 Header and project metadata extraction

- **Story:** US-1
- **Statement:** When analyzing a valid ASAP2 text file with or without a leading UTF-8 byte order mark, the system shall strip block and line comments outside quoted strings in linear time preserving escaped quotes and token separation, extract the ASAP2 version, project name, header comment, header version, project number, module name, common byte order, deposit mode, alignment rules, and module parameters including system constants, and serialize the report into strict RFC 8259 JSON-compatible Python data without non-finite floats.
- **Pass threshold:** 5/5 BOM-prefixed, plain-UTF8, comment-and-escaped-quote, full-header, and strict-JSON-roundtrip cases
- **Negative control:** a mutant that fails to strip a leading UTF-8 byte order mark or drops system constants from module parameters

### R-A2L-002 Section tree parsing and counts

- **Story:** US-1
- **Statement:** When parsing nested block delimiters outside quoted strings in an ASAP2 file, the system shall construct a hierarchical section tree preserving exact 1-based start and end line numbers without duplicating child body text on ancestor nodes and compute frequency counts across all discovered section kinds.
- **Pass threshold:** 4/4 flat, nested, quoted-delimiter-ignored, and multi-block section tree cases
- **Negative control:** a mutant that omits nested child sections or treats block delimiters inside quoted strings as structural markers

### R-A2L-003 Memory segment extraction and interval-union occupancy

- **Story:** US-14
- **Statement:** When an ASAP2 file declares memory segments with non-negative base, positive size, and end address at most 18446744073709551616, the system shall extract each valid segment sorted by base address, assign every addressed symbol to its enclosing segment and lowercase memory region category, tally per-region counts, and compute clamped interval-union occupied byte count and occupancy percentage bounded within 0 to 100 percent per segment.
- **Pass threshold:** 5/5 single-segment, overlapping-symbols-interval-union, straddling-clamped-100pct, multi-segment-sorted, and invalid-bounds-ignored cases
- **Negative control:** a mutant that sums symbol lengths instead of computing clamped interval-union occupied bytes for overlapping symbols

### R-A2L-004 Characteristic symbol extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines characteristic blocks across scalar, array, curve, map, cuboid, hypercube, and ASCII kinds, the system shall extract each symbol with its ECU address, computed byte length, datatype or deposit, physical limits, unit, conversion name, record layout name, effective byte order, description, axis descriptor summaries with axis conversion references, and bounded raw A2L snippet capped at 24 lines and 4096 characters.
- **Pass threshold:** 6/6 VALUE, CURVE-with-axis, MAP, VAL_BLK, ASCII, and snippet-char-cap cases
- **Negative control:** a mutant that drops axis descriptor summaries or omits the raw A2L snippet character cap

### R-A2L-005 Measurement and axis-points extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines measurement or shared axis-points blocks, the system shall extract each entry with its ECU address, datatype, computed byte length, physical limits, unit, conversion reference, description, and bounded raw A2L snippet capped at 24 lines and 4096 characters.
- **Pass threshold:** 3/3 MEASUREMENT-with-ECU_ADDRESS, MEASUREMENT-with-MATRIX_DIM, and AXIS_PTS cases
- **Negative control:** a mutant that skips shared axis-points blocks or leaves measurement byte length unset

### R-A2L-006 Group and function hierarchy linking

- **Story:** US-1
- **Statement:** When an ASAP2 file declares group or function blocks, the system shall extract root flags, child subgroup or subfunction links, and member characteristic or measurement lists, and attach enclosing group and function names to every referenced symbol.
- **Pass threshold:** 3/3 root-group, nested-subgroup, and function-with-def-in-out-members cases
- **Negative control:** a mutant that omits reverse group or function membership links on symbols

### R-A2L-007 Conversions and record layouts extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines conversion methods, conversion tables, and record layouts, the system shall extract human-readable formula summaries across identical, linear, rational, formula, and lookup conversion types linked with table entries, extract record layout deposit summaries and fields, and record per-definition symbol reference counts including conversion references from characteristic axis descriptors.
- **Pass threshold:** 7/7 IDENTICAL, LINEAR, RAT_FUNC, FORM, TAB_VERB-with-entries, AXIS_DESCR-compu-ref-counted, and RECORD_LAYOUT-with-ref-count cases
- **Negative control:** a mutant that returns zero reference counts for referenced conversion methods or ignores axis conversion references

### R-A2L-008 Protocol and advanced ASAP2 1.7 extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file contains interface data or ASAP2 1.7 structural blocks, the system shall detect A2ML presence, count interface data blocks, extract XCP-on-CAN IDs and decimal baudrate, protocol layer summary, DAQ summary, event entries, and inventory typedef, instance, blob, and transformer definitions.
- **Pass threshold:** 4/4 XCP-CAN-baudrate, DAQ-events, A2ML-present, and ASAP2-1.7-blocks cases
- **Negative control:** a mutant that skips XCP-on-CAN baudrate conversion or leaves advanced block counts at zero

### R-A2L-009 Scoped address overlap detection and bounded classification

- **Story:** US-15
- **Statement:** When two or more distinct non-virtual symbols with positive or segment-mapped addresses share bytes within the same module and address extension, the system shall run a sweep-line scan with exact-span equivalence collapsing and bounded finding buffers, skip same-name duplicate self-overlaps, exempt disjoint bitmask pairs, classify actionable overlaps and informational aliases by severity, count distinct actionable overlapping symbols per enclosing segment, populate actionable-only issue codes plus overlap severity and priority-ordered peer lists capped at 16 per symbol, and emit at most 200 overlap findings prioritized ERROR before WARNING before INFO.
- **Pass threshold:** 7/7 disjoint-bitmask-exempt, cross-module-and-extension-isolated, adjacent-non-overlapping-clean, unlinked-zero-exempt, actionable-segment-count-and-issue-codes-exclude-info, duplicate-name-no-self-overlap, and finding-peer-caps-and-pileup-speed cases
- **Negative control:** a mutant that compares symbols across different modules or address extensions or counts informational alias pairs in segment overlap counts

### R-A2L-010 Virtual, unlinked zero-address, segment-boundary, and unmapped detection

- **Story:** US-16
- **Statement:** When auditing symbol addresses against declared memory segments and memory layouts per module and address extension with bounded ECU calibration offset applied to characteristics and axis points, the system shall keep virtual symbols clean, emit WARNING `UNLINKED_ZERO_ADDR` for unmapped zero addresses, emit ERROR `INVALID_ADDR` for rejected or offset-overflowed addresses without double-counting, emit WARNING `MISSING_ADDR` for omitted measurement addresses and ERROR `MISSING_ADDR` for omitted characteristic or axis addresses, emit a single INFO `NO_MEMORY_SEGMENTS` for a module with zero declared segments and at least one non-virtual addressed symbol, emit WARNING `UNMAPPED_ADDR` with 4096-byte clustered ranges for out-of-segment addresses, emit ERROR `SEGMENT_OVERFLOW` for symbols straddling past a segment end, and emit up to 200 WARNING `SEGMENT_OVERLAP` findings for overlapping segments without distinct mirror offsets.
- **Pass threshold:** 10/10 virtual-clean, unlinked-zero-warning, zero-covered-by-segment-mapped, invalid-addr-and-offset-overflow-error, missing-meas-vs-char-severity, no-memory-segments-single-info-nonempty-only, unmapped-clustered-with-cal-offset, segment-overflow-error, segment-overlap-warning-and-cap, and empty-module-clean cases
- **Negative control:** a mutant that spams UNMAPPED_ADDR on modules with zero declared segments or silently clips straddling symbols without emitting SEGMENT_OVERFLOW

### R-A2L-011 Per-module case-sensitive duplicates and complete reference integrity

- **Story:** US-16
- **Statement:** When auditing symbol names and cross-references within each module, the system shall emit ERROR `DUPLICATE_SYMBOL` for exact case-sensitive duplicates, WARNING `CASE_COLLISION_SYMBOL` for case-only collisions, zero findings for matching names in different modules, ERROR `MISSING_COMPU`, `MISSING_LAYOUT`, `MISSING_COMPU_TAB`, `MISSING_AXIS_REF`, and `MISSING_TYPEDEF` for broken mandatory references resolving axis references across axis points and curve characteristics and exempting `NO_COMPU_METHOD` and empty sentinels, and WARNING `BROKEN_REF` for unresolved group or function members and child subgroups or subfunctions across characteristics, measurements, axis points, instances, blobs, groups, and functions.
- **Pass threshold:** 10/10 exact-duplicate-error, case-collision-warning, cross-module-same-name-clean, missing-compu-and-layout-error, missing-compu-tab-and-status-ref-error, missing-axis-ref-and-curve-axis-valid, missing-typedef-error, instance-and-blob-group-refs-clean, broken-subgroup-and-subfunction-warning, and broken-member-warning cases
- **Negative control:** a mutant that flags case-only symbol collisions as ERROR DUPLICATE_SYMBOL or flags valid INSTANCE group references as BROKEN_REF

### R-A2L-012 Complete module-scoped orphan definitions and deterministic audit ordering

- **Story:** US-16
- **Statement:** When a conversion method, conversion table, or record layout has zero references within its module across symbols, axis descriptors, axis points, conversion table links, typedefs, overwrites, and module common default record layouts, the system shall emit INFO `ORPHAN_COMPU`, `ORPHAN_COMPU_TAB`, or `ORPHAN_LAYOUT` and sort all audit findings deterministically by severity rank, finding code, symbol name, line number, and message.
- **Pass threshold:** 6/6 orphan-compu-info, orphan-layout-info, orphan-compu-tab-info, typedef-and-overwrite-refs-suppress-orphan, s-rec-layout-suppresses-orphan, and deterministic-5-tuple-sort cases
- **Negative control:** a mutant that ignores TYPEDEF or OVERWRITE references during orphan counting or reverses finding sort order

### R-A2L-013 Hostile path rejection

- **Story:** US-2
- **Statement:** If the input path is not a string or string path-like object, contains embedded NUL, C0, C1, or DEL control characters, does not exist, or does not reference a regular file, then the system shall raise `ValueError` or `FileNotFoundError` with a sanitized message without reading file contents.
- **Pass threshold:** 6/6 non-path-type, bytes-path-rejected, embedded-NUL-or-DEL-path, missing-file, directory-path, and non-regular-file cases
- **Negative control:** a mutant that accepts embedded NUL or DEL characters in paths without raising a value error

### R-A2L-014 Hostile file size guard

- **Story:** US-2
- **Statement:** If the configured maximum byte cap is not a positive non-boolean integer or the input file exceeds the configured maximum byte cap defaulting to 67108864 bytes at either stat or bounded read time, then the system shall raise `ValueError` with message `A2L file exceeds size limit of <limit> bytes` for oversize inputs without reading beyond the cap plus one byte.
- **Pass threshold:** 5/5 above-cap-stat-rejected, bounded-read-over-cap-rejected, exact-cap-accepted, bool-cap-rejected, and non-positive-cap-rejected cases
- **Negative control:** a mutant that accepts boolean byte caps or skips the bounded read size limit check

### R-A2L-015 Bounded syntax, binary, and hostile-input audit reporting

- **Story:** US-16
- **Statement:** If an ASAP2 input file exceeds 32 nested block levels, contains unmatched begin blocks, stray end markers, unterminated comments or quoted strings, stray closing comment delimiters, malformed block headers, UTF-16 encoding, or embedded NUL bytes, then the system shall finish without raising parser exceptions, strip synthetic tree truncation sentinels, emit up to 200 ERROR `PARSE_ERROR` findings with 1-based line numbers, and emit one separate INFO `FINDINGS_TRUNCATED` notice on overflow.
- **Pass threshold:** 6/6 deep-nesting-33-plus, unmatched-begin-and-stray-end, unterminated-comment-and-string, stray-comment-close, utf16-and-nul-parse-error, and parse-error-cap-200-separate-truncation cases
- **Negative control:** a mutant that emits the parse-error truncation notice with code PARSE_ERROR instead of INFO FINDINGS_TRUNCATED

### R-A2L-016 Hostile encoding and control-character sanitization

- **Story:** US-2
- **Statement:** If an ASAP2 file contains invalid UTF-8 bytes or 7-bit or 8-bit ANSI escape, C0, C1, DEL control, or Unicode bidirectional override characters inside any extracted display string, identifier, section key, raw snippet, or audit message, then the system shall decode with replacement, normalize carriage returns and tabs safely, and strip escape, control, and bidirectional override sequences from all extracted fields.
- **Pass threshold:** 6/6 invalid-UTF8-bytes, 7bit-CSI-OSC-escape, 8bit-C1-CSI-escape, DEL-and-C0-control, multiline-CRLF-and-tab-preserved, and Unicode-bidi-override cases
- **Negative control:** a mutant that preserves ANSI escape sequences or bidirectional override characters in extracted snippets or descriptions

### R-VAL-001 Binary and UTF-16 input detection

- **Story:** US-14
- **Statement:** If raw input bytes begin with a UTF-16 byte order mark or contain embedded NUL bytes, then the system shall detect the non-UTF-8 binary input, emit an ASD-STE100 parse error with 1-based line 1 stating that ASAP2 requires UTF-8 or ASCII text, and strip all NUL bytes from decoded output text.
- **Pass threshold:** 5/5 utf16-le-bom, utf16-be-bom, utf32-or-embedded-nul-stripped, embedded-nul-byte, and clean-utf8-zero-errors cases
- **Negative control:** a mutant that decodes NUL-bearing binary input without recording a parse error or leaves NUL bytes in decoded text

### R-VAL-002 Strict lexer comment and string termination checks with bounded error cap

- **Story:** US-14
- **Statement:** If ASAP2 source text contains an unterminated double-quoted string or a stray closing block-comment delimiter outside comments and strings, then the system shall record ASD-STE100 parse errors with exact 1-based line numbers capped at the configured error limit, report uncapped error totals through optional error statistics, and finish without raising an exception.
- **Pass threshold:** 5/5 unterminated-string-at-eof, stray-block-comment-close, stray-delimiter-flood-capped-with-stats, valid-escaped-quote-clean, and valid-comment-clean cases
- **Negative control:** a mutant that ignores stray closing block-comment delimiters or fails to cap stray delimiter errors

### R-VAL-003 Multi-line block directives and zero-IO non-leaking include extraction

- **Story:** US-14
- **Statement:** When an ASAP2 file splits a begin or end directive and its section name across consecutive lines or contains an unquoted include directive, the system shall pair the multi-line block without a parse error, strip the include directive from enclosing section body lines without performing filesystem access, sanitize each include target capped at 256 characters, and record each include target with its 1-based line number.
- **Pass threshold:** 6/6 multiline-begin-and-end, multiline-module-name-on-next-line, quoted-include-extracted-no-leak, unquoted-include-extracted-no-leak, include-inside-string-and-token-boundary-ignored, and include-target-sanitized-zero-io cases
- **Negative control:** a mutant that rejects multi-line begin directives or leaks include tokens into the enclosing section body

### R-VAL-004 Per-module metadata, calibration offset, and escape-aware quoted-version safety

- **Story:** US-14
- **Statement:** When an ASAP2 file contains one or more module blocks or quoted strings holding version text with escaped quotes, the system shall extract the ASAP2 version exclusively outside quoted strings, tag every nested section with its enclosing module index and resolved module name, and extract per-module common settings, alignments, and ECU calibration offset.
- **Pass threshold:** 5/5 version-inside-escaped-quote-ignored, two-modules-distinct-tags, multiline-module-name-propagated, per-module-mod-common-and-offset, and legacy-top-level-metadata-preserved cases
- **Negative control:** a mutant that matches ASAP2 version tokens inside quoted strings or drops the second module settings

### R-VAL-005 64-bit memory segments, memory layouts, and address extension extraction

- **Story:** US-14
- **Statement:** When an ASAP2 file declares memory segments or legacy memory layouts with non-negative base, positive size, and end address at most 18446744073709551616, the system shall extract each valid entry sorted by base address with deterministic naming, enclosing module index and name, source kind, and keyword-parsed address extension without bleeding extension integers into offset fields, and record malformed declarations in typed parser diagnostics.
- **Pass threshold:** 6/6 segment-64bit-accepted, overflow-above-64bit-rejected, memory-layout-deterministic-name, address-extension-no-offset-bleed, module-tagged, and malformed-segment-diagnostic cases
- **Negative control:** a mutant that rejects valid 64-bit memory segments above 4 GiB or bleeds ECU_ADDRESS_EXTENSION into segment offset

### R-VAL-006 Symbol attributes, nested bit operations, and invalid-address rejection

- **Story:** US-14
- **Statement:** When an ASAP2 file declares bitmask, inline or nested bit operation, address extension, address type, symbol link with offset, virtual, virtual characteristic, or dependent characteristic attributes on symbols, the system shall preserve each extracted attribute and enclosing module index and name on the symbol record, reject negative, non-integer, or out-of-64-bit-range ECU addresses by setting address to None with address_invalid True, reject non-positive bitmasks, and record typed parser diagnostics for invalid addresses, non-positive bitmasks, and truncated symbol headers.
- **Pass threshold:** 9/9 bitmask-and-inline-bitop, nested-bitop-subblocks, address-extension-extracted, address-type-extracted, symbol-link-and-offset-extracted, dependent-and-virtual-marked, negative-or-overflow-addr-rejected, nonpositive-bitmask-diagnostic, and truncated-symbol-header-diagnostic cases
- **Negative control:** a mutant that discards BIT_MASK values, skips nested BIT_OPERATION child blocks, or passes negative ECU addresses through as integers

### R-VAL-007 Structured record-layout parsing and position-ordered aligned byte sizing

- **Story:** US-15
- **Statement:** When computing the byte length of a characteristic or axis points symbol from a record layout, the system shall order layout components by their position index, validate alignment directives as positive powers of two at most 64 applying layout alignments over enclosing module common alignments with packed default for undeclared alignment classes, and account for reserved, offset, distance, shift, identification, source, interpolation, axis-count, rescale-pair, and inline standard-axis fields.
- **Pass threshold:** 7/7 out-of-order-positions-sorted, layout-alignment-overrides-mod-common, invalid-alignment-rejected-safely, packed-default-for-undeclared-class, reserved-and-metadata-fields-sized, axis-rescale-pair-doubled, and std-axis-inline-header-and-points cases
- **Negative control:** a mutant that walks record layout fields in source line order instead of position order or crashes on zero alignment

### R-VAL-008 Indirect pointer address types, fixed axis counts, and shared axis reference resolution

- **Story:** US-15
- **Statement:** When a characteristic uses a symbol-level or component-level indirect pointer address type, a fixed axis point count in its record layout, or a shared axis reference pointing to an axis points block in the same module, the system shall size whole-symbol indirect pointers to pointer width, size pointer-typed layout components to pointer width in position order, apply valid positive fixed axis point counts over descriptor maxima, and resolve shared COM_AXIS point counts from the same-module referenced axis points definition.
- **Pass threshold:** 6/6 symbol-level-plong-4-bytes, component-level-plong-with-header-sized, pword-pointer-sized-2-bytes, fix-no-axis-pts-precedence, com-axis-resolves-same-module-axis-pts-ref, and res-axis-and-curve-axis-ref-handled cases
- **Negative control:** a mutant that sizes PLONG indirect maps by full element count instead of pointer width or ignores FIX_NO_AXIS_PTS counts

### R-VAL-009 Explicit unknown-size flagging without silent 1-byte fallback

- **Story:** US-15
- **Statement:** If a non-virtual symbol references an undefined record layout, carries an unknown datatype or characteristic kind, or lacks resolvable positive array or axis dimensions required to determine its byte length, then the system shall leave length as None, mark size unknown as True, and populate an ASD-STE100 size reason string without defaulting missing counts to 1, leaving virtual symbols with size unknown False.
- **Pass threshold:** 6/6 undefined-layout-unknown-size, bare-datatype-without-layout-unknown-size, unknown-meas-datatype-unknown-size, val-blk-or-zero-axis-missing-dim-unknown-size, virtual-symbol-not-unknown-size, and valid-scalar-known-size-false cases
- **Negative control:** a mutant that defaults missing VAL_BLK element counts to 1 instead of marking size unknown

### R-VAL-010 Module-scoped conversions, layouts, hierarchies, and ASAP2 1.7 reference metadata extraction

- **Story:** US-14
- **Statement:** When extracting conversions, tables, record layouts, hierarchies, and ASAP2 1.7 structural blocks across one or more modules, the system shall keep module-scoped conversion, table, layout, and hierarchy namespaces isolated without cross-module overwrites, preserve distinct compu_tab_ref and status_string_ref links with table line numbers, detect per-module duplicate definitions in typed diagnostics, capture all typedef, conversion, layout, address, and size references from typedef, structure-component, instance, blob, and overwrite blocks, and preserve strict RFC 8259 JSON serialization.
- **Pass threshold:** 7/7 multi-module-layouts-and-compus-isolated, distinct-compu-tab-and-status-string-ref, duplicate-compu-and-layout-diagnostic, multi-module-hierarchy-maps-isolated, typedef-structure-and-overwrite-refs-captured, instance-and-blob-metadata-captured, and extended-report-strict-json-roundtrip cases
- **Negative control:** a mutant that lets module 1 overwrite module 0 record layouts or drops STATUS_STRING_REF from conversion methods

### R-VAL-011 Byte-order-aware bitmask exemption and bitfield overlap classification

- **Story:** US-15
- **Statement:** When two symbols occupy overlapping byte ranges in the same module and address extension and at least one declares a positive bitmask, the system shall compute bounded scalar byte-address bit footprints up to 8 bytes honoring all four ASAP2 byte orders without large-shift allocation, fail safe on oversized, unknown-endian, or unknown-size masked containers, emit zero findings for disjoint bit footprints, emit INFO `ADDR_BITFIELD_VIEW` for non-competing bitfield views, and emit WARNING `ADDR_OVERLAP_BITFIELD_RW` for writable symbols sharing at least one bit.
- **Pass threshold:** 7/7 disjoint-bitmask-same-addr-clean, four-endian-multibyte-masks, oversized-array-and-unknown-size-failsafe, readonly-parent-plus-bitfield-info, shared-bits-at-most-one-writable-info, writable-parent-plus-writable-bitfield-warning, and two-rw-overlapping-masks-warning cases
- **Negative control:** a mutant that ignores byte order on multi-byte BIT_MASK overlap checks or emits WARNING on disjoint bitmasks

### R-VAL-012 Exhaustive conflict versus informational alias and subview overlap classification

- **Story:** US-15
- **Statement:** When two unmasked symbols overlap in the same module and address extension, the system shall emit INFO `ADDR_OVERLAP_ALIAS` for exact-span shared symbol-link-and-offset aliases, read-only pairs, or characteristic-plus-readonly-measurement mirrors, emit INFO `ADDR_SUBVIEW` for enclosed referenced axis points or enclosed shared base symbol-link struct members, emit WARNING `ADDR_OVERLAP_CAL_EXACT` for exact-span unrelated writable collisions, emit WARNING `ADDR_OVERLAP_PARTIAL_MEAS` for read-only partial measurement overlaps, and emit ERROR `ADDR_OVERLAP_PARTIAL` for non-enclosed or unrelated partial-span overlaps involving a characteristic, axis points, or writable measurement.
- **Pass threshold:** 8/8 char-plus-meas-mirror-info, shared-symbol-link-alias-info, readonly-exact-pair-info, enclosed-axis-or-struct-subview-info, non-enclosed-axis-partial-error, exact-unrelated-rw-cal-warning, partial-readonly-meas-warning, and partial-cal-or-rw-meas-error cases
- **Negative control:** a mutant that downgrades partial-span characteristic overlaps from ERROR to WARNING or classifies non-enclosed axis overlaps as INFO ADDR_SUBVIEW

### R-VAL-013 Include notices, unknown size, inverted limits, and parser diagnostic surfacing

- **Story:** US-16
- **Statement:** When an analyzed ASAP2 file contains unquoted uncommented include directives, non-virtual symbols with unresolvable byte size, finite lower limits exceeding upper limits, or parser diagnostics for duplicate definitions, invalid bitmasks, invalid alignments, or malformed blocks, the system shall emit WARNING `UNRESOLVED_INCLUDE`, WARNING `UNKNOWN_SIZE`, WARNING `INVERTED_LIMITS`, WARNING `DUPLICATE_DEFINITION`, and ERROR `PARSE_ERROR` or `INVALID_BIT_MASK` or `INVALID_ALIGNMENT` findings carrying exact available 1-based line numbers.
- **Pass threshold:** 8/8 unresolved-include-warning, commented-include-ignored, unknown-size-warning-nonvirtual, virtual-no-unknown-size, inverted-limits-and-hex-warning, equal-or-nonfinite-limits-clean, duplicate-definition-warning, and invalid-bitmask-and-alignment-surfaced cases
- **Negative control:** a mutant that omits UNRESOLVED_INCLUDE findings or fails to emit WARNING UNKNOWN_SIZE for non-virtual unresolvable symbols

### R-VAL-014 ASD-STE100 concrete engineering finding messages

- **Story:** US-16
- **Statement:** The system shall format every audit finding message in concise active-voice ASD-STE100 technical English citing exact hex addresses or spans, byte counts, bitmasks, segment bounds, or line numbers needed for an informed engineering decision without vague boilerplate.
- **Pass threshold:** 5/5 overlap-message-cites-spans-and-bytes, bitfield-message-cites-hex-masks, segment-overflow-cites-end-bounds, duplicate-message-cites-prior-line, and include-message-cites-target-and-line cases
- **Negative control:** a mutant that drops hex address ranges from overlap finding messages or omits segment end bounds from SEGMENT_OVERFLOW messages

### R-VAL-015 Separated truncation notices and exact uncapped report totals

- **Story:** US-16
- **Statement:** When overlap findings, segment overlaps, or parse errors exceed their 200-entry display cap, the system shall emit at most one INFO `FINDINGS_TRUNCATED` notice per capped category without reusing `ADDR_OVERLAP_*`, `SEGMENT_OVERLAP`, or `PARSE_ERROR` codes and populate exact uncapped `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, and `alias_overlap_symbols` counts on the report.
- **Pass threshold:** 6/6 overlap-cap-200-plus-separate-info-truncated, uncapped-overlap-and-alias-pair-totals, actionable-vs-alias-symbol-totals, parse-error-cap-200-uncapped-total, segment-overlap-cap-200-plus-truncated, and zero-truncation-notice-under-cap cases
- **Negative control:** a mutant that leaves total_overlap_pairs at zero or emits the overlap truncation notice with code ADDR_OVERLAP_PARTIAL

## Firmware Pairing and Value Decoding

### R-FW-001 Motorola S-record parsing, checksum validation, and segment merging

- **Story:** US-10
- **Statement:** When a Motorola S-record firmware image containing S0, S1, S2, S3, S5, S6, S7, S8, or S9 records is parsed, the system shall strip any leading UTF-8 BOM, validate strict ASCII hex digits without embedded whitespace, verify exact byte counts and one's-complement checksums, reject reserved S4 or unknown record types, extract a sanitized S0 header and execution start address, merge data chunks in non-quadratic linearithmic time into ascending non-overlapping segments with latest-record overlap overwrite and warnings, and emit a warning on S5 or S6 data-record count mismatch.
- **Pass threshold:** 7/7 s1-s2-s3-data-and-merge, s0-header-sanitized-and-bom-stripped, s7-s8-s9-start-address, s5-s6-count-match-and-mismatch-warning, overlap-latest-wins-non-quadratic-and-warns, strict-hex-no-whitespace-and-s4-rejected, and checksum-and-exact-bytecount-validation cases
- **Negative control:** a mutant that accepts an inverted S-record checksum byte without raising an error

### R-FW-002 Intel HEX parsing, extended addressing, and checksum validation

- **Story:** US-10
- **Statement:** When an Intel HEX firmware image containing record types 00, 01, 02, 03, 04, or 05 is parsed, the system shall strip any leading UTF-8 BOM, validate strict ASCII hex digits without embedded whitespace, verify exact byte counts and two's-complement checksums, apply mutually exclusive extended linear and extended segment base addresses including 64 KiB segment wrap, reject unknown record types, capture linear or segment start addresses, merge data chunks with latest-record overlap warnings, warn on post-EOF non-blank trailing content, and emit a warning on missing EOF record.
- **Pass threshold:** 7/7 data-and-eof-records, extended-linear-04-32bit-addressing, extended-segment-02-addressing-wrap-and-mutual-exclusion, start-address-03-and-05, overlap-latest-wins-and-warns, strict-hex-and-unknown-type-or-bad-bytecount-rejected, and missing-eof-or-trailing-content-warning-and-bad-checksum-rejected cases
- **Negative control:** a mutant that drops extended linear address record 04 base shifting so high 32-bit addresses collapse to 16-bit offsets

### R-FW-003 Firmware format auto-detection and unsupported format rejection

- **Story:** US-10
- **Statement:** When a firmware file path is opened for parsing, the system shall identify Motorola S-record or Intel HEX format from known extensions (.s19, .s28, .s37, .srec, .mot, .hex, .ihex) case-insensitively and fall back to sniffing the first non-empty line prefix after optional UTF-8 BOM stripping on unrecognized extensions, rejecting empty files, mismatched format content, or unrecognized binary payloads with a clear sanitized ValueError.
- **Pass threshold:** 5/5 srec-extensions-case-insensitive, ihex-extensions-case-insensitive, content-sniff-fallback-on-custom-extension, empty-or-whitespace-file-rejected, and unrecognized-binary-or-text-rejected cases
- **Negative control:** a mutant that refuses `.hex` files or skips content sniffing on non-standard extensions

### R-FW-004 Hostile firmware input guards and bounded error reporting

- **Story:** US-10
- **Statement:** If a firmware path is non-str, bytes, empty, contains control characters, does not exist, points to a non-regular file before or after open, exceeds the validated positive size cap up to 1 GiB, uses non-bool checksum strictness, decodes more than 64 MiB of cumulative or merged payload bytes, exceeds 65536 disjoint segments, wraps past 32-bit address space, or contains malformed records or checksum failures, then the system shall reject the input cleanly with FileNotFoundError or sanitized ValueError (or skip bad-checksum records with single-line warnings capped at 200 total entries under tolerant mode) without raising unhandled exceptions or leaking control or line-separator sequences.
- **Pass threshold:** 9/9 bad-path-types-and-ctrl-chars, missing-file-fnf, non-regular-file-pre-and-post-open-rejected, invalid-max-bytes-and-non-bool-strict-rejected, oversize-raw-decoded-and-segment-cap-rejected, address-32bit-overflow-rejected, malformed-whitespace-hex-and-truncated-record-rejected, tolerant-checksum-skips-bad-and-caps-at-200-total, and sanitized-u2028-u2029-bounded-header-and-errors cases
- **Negative control:** a mutant that omits the size limit check or accepts boolean `max_bytes` without raising ValueError

### R-FW-005 Sparse firmware lookup, symbol byte coverage, and erased flash detection

- **Story:** US-11
- **Statement:** When an analyzed A2L report is paired with a parsed firmware image, the system shall resolve each symbol's address span via logarithmic sparse segment lookup, classify coverage as MAPPED, PARTIAL, MISSING, or NO_ADDR (including negative or non-int addresses), detect fully mapped all-0xFF spans via zero-copy byte counting, preserve duplicate symbol occurrences alongside first-occurrence lookup, bound hex previews to 16 bytes, compute deterministic finite coverage totals and decoded symbol counts, and leave the input A2L report completely unmutated.
- **Pass threshold:** 7/7 mapped-partial-missing-no-addr-classification, zero-copy-erased-ff-detection-and-policy, duplicate-symbol-lookup-preserved, bounded-16-byte-hex-preview, finite-coverage-pct-and-decoded-counts, sparse-large-segment-lookup-fast, and input-report-unmutated cases
- **Negative control:** a mutant that classifies all-0xFF mapped symbols with `erased_ff=False` or mutates the input report in place

### R-FW-006 Deterministic scalar value decoding with endianness and COMPU_METHOD conversions

- **Story:** US-11
- **Statement:** When a mapped scalar symbol is decoded against a paired firmware image, the system shall unpack all standard ASAP2 integer and IEEE floating-point types using symbol or module MSB_FIRST, BIG_ENDIAN, MSB_LAST, or LITTLE_ENDIAN byte order, apply exact parsed COMPU_METHOD coefficients for IDENTICAL, LINEAR, RAT_FUNC (linear and fractional-linear with zero-denominator and quadratic fallbacks), TAB_VERB (exact, range, and default), TAB_INTP (clamped or default), and TAB_NOINTP safely with finite-only raw and physical outputs, and refuse to evaluate arbitrary FORM expressions.
- **Pass threshold:** 8/8 all-integer-and-float-types-both-endians-and-aliases, exact-coeffs-immune-to-comments-and-24-line-truncation, identical-and-linear-compu, rat-func-linear-fractional-zero-denom-and-quadratic-fallback, tab-verb-exact-range-and-default, tab-intp-and-nointp-lookup-clamp-and-default, form-never-evaluated-safely-falls-back, and non-finite-erased-float-raw-none-guarded cases
- **Negative control:** a mutant that ignores `MSB_FIRST` big-endian decoding or inverts the ASAP2 `RAT_FUNC` scale/offset formula

### R-FW-007 Bounded ASCII string and array or map symbol preview decoding

- **Story:** US-11
- **Statement:** When a mapped ASCII, multi-element MEASUREMENT, CURVE, MAP, VAL_BLK, AXIS_PTS, CUBOID, CUBE_4, or CUBE_5 symbol is decoded against a paired firmware image, the system shall decode NUL-terminated sanitized ASCII strings up to 256 raw bytes (treating all-0xFF ASCII as erased rather than replacement text), resolve inline record-layout axis prefix offsets before decoding up to 8 preview elements through the symbol's COMPU_METHOD, and report exact full-footprint coverage with bounded display text.
- **Pass threshold:** 5/5 ascii-nul-empty-erased-and-sanitized, record-layout-inline-axis-offset-resolved, array-curve-map-and-array-measurement-bounded-to-8-elements, full-span-partial-or-erased-detected-beyond-preview, and unknown-datatype-presence-only-safe cases
- **Negative control:** a mutant that emits more than 8 preview elements for a large MAP or leaves ANSI control characters unsanitized in decoded ASCII strings

### R-FW-008 Optional firmware pairing attachment and strict RFC 8259 JSON serialization

- **Story:** US-11
- **Statement:** When a firmware pairing summary is attached to an A2L report, the system shall return a non-mutating report copy containing the attached firmware summary and serialize every report field including optional firmware cleanly under strict RFC 8259 JSON with null for unpaired reports and finite structured data for paired reports.
- **Pass threshold:** 3/3 attach-returns-non-mutated-copy, paired-to-dict-strict-rfc8259-json-includes-firmware, and unpaired-to-dict-emits-null-firmware-preserving-all-fields cases
- **Negative control:** a mutant that mutates the caller's original report on attach or leaks non-finite float values into JSON serialization

## Report Exporters

### R-EXP-001 Standalone offline 8-section HTML structure

- **Story:** US-3
- **Statement:** When generating an HTML report from an analyzed A2L report, the system shall emit a single self-contained UTF-8 HTML5 document containing dark and light theme toggles, print rules, a sticky navigation table of contents, global search, all eight report sections, and zero external HTTP or HTTPS URLs anywhere in emitted markup, styles, scripts, or inline SVG.
- **Pass threshold:** 4/4 all-8-sections-present, zero-http-or-https-urls, theme-and-print-rules, and valid-closing-html cases
- **Negative control:** a mutant that injects an external CDN stylesheet URL or omits one of the eight report sections

### R-EXP-002 Inline SVG memory segment map

- **Story:** US-3
- **Statement:** When an analyzed A2L report contains any number of memory segments or unmapped address clusters, the system shall render an inline HTML5 SVG proportional memory map with per-box clip paths, strictly positive box widths fitting inside the viewBox, address labels, symbol counts, overlap badges, and click-to-filter segment attributes, rendering a clean empty-state notice on reports with zero segments and zero unmapped clusters.
- **Pass threshold:** 4/4 segments-and-unmapped-svg, overlap-badge-present, many-segments-30-plus-bounded-positive-width, and empty-segments-fallback cases
- **Negative control:** a mutant that omits per-box SVG clip paths or crashes on reports with zero memory segments

### R-EXP-003 HTML markup, embedded JSON, and client-side DOM XSS escaping

- **Story:** US-3
- **Statement:** If an analyzed A2L report contains HTML metacharacters, script closing tags, HTML comment delimiters, or Unicode line separators inside identifiers, descriptions, snippets, or audit messages, then the system shall HTML-escape all server-rendered markup interpolations, Unicode-escape angle brackets and line separators inside strict RFC 8259 embedded JSON payloads, escape all five HTML characters in client-side DOM rendering, and forbid inline event-handler interpolation or A2L-sourced anchor URLs.
- **Pass threshold:** 5/5 script-close-and-comment-unicode-escaped-valid-json, html-angle-brackets-escaped, u2028-u2029-escaped, client-esc-five-chars, and zero-inline-event-handlers cases
- **Negative control:** a mutant that emits raw closing script tags inside the embedded JSON payload or unescaped HTML angle brackets in server-rendered headings

### R-EXP-004 Interactive HTML explorer payload and client-side export completeness

- **Story:** US-3
- **Statement:** When rendering an HTML report, the system shall embed complete structured report data covering segments, unmapped ranges, symbols with axes and raw snippets, groups, functions, conversion methods with lookup entries, record layouts, protocol descriptors, and audit findings together with syntactically valid inline client-side filtering, pagination, cross-link jump, and formula-neutralized CSV or JSON slice export logic.
- **Pass threshold:** 4/4 full-payload-keys-verified, syntax-valid-inline-js, symbol-detail-and-snippets-present, and client-csv-formula-neutralization-present cases
- **Negative control:** a mutant that drops raw snippets or conversion table entries from the embedded HTML report payload

### R-EXP-005 Markdown report export

- **Story:** US-4
- **Statement:** When rendering a Markdown report from an analyzed A2L report, the system shall produce structured UTF-8 Markdown covering ECU identity, common and module parameters, memory segments, symbol kind breakdown, symbol table, group and function hierarchy summary, conversion methods and record layouts with orphan indicators, protocol and ASAP2 1.7 summary, and audit findings with sanitized table cells escaping pipes and trailing backslashes without mutating the input report.
- **Pass threshold:** 4/4 all-sections-present, pipe-and-trailing-backslash-escaped, empty-report-clean, and input-report-not-mutated cases
- **Negative control:** a mutant that leaves unescaped pipe characters inside Markdown table cells or omits the audit findings section

### R-EXP-006 CSV symbol table export with formula neutralization

- **Story:** US-4
- **Statement:** When rendering a CSV symbol table from an analyzed A2L report, the system shall emit RFC 4180 CRLF-terminated UTF-8 rows with the exact sixteen-column header and neutralize spreadsheet formula triggers starting with equals, plus, minus, at, tab, carriage return, or newline including after leading whitespace by prepending a single quote, preserving valid finite signed numeric strings in limit columns.
- **Pass threshold:** 5/5 exact-16-column-header-and-crlf, direct-and-leading-space-formula-neutralized, finite-signed-numeric-limits-preserved, non-finite-and-formula-limits-neutralized, and empty-symbols-header-only cases
- **Negative control:** a mutant that leaves leading equals or space-prefixed formula cells unprefixed or alters valid negative numeric limits in limit columns

### R-EXP-007 Strict JSON report export

- **Story:** US-4
- **Statement:** When rendering a JSON report from an analyzed A2L report, the system shall coerce any non-finite floats to finite values through canonical dictionary serialization, disallow non-finite tokens with strict RFC 8259 encoding, and emit indented UTF-8 JSON round-tripping identically through standard JSON parsing.
- **Pass threshold:** 3/3 valid-json-roundtrip, non-finite-coerced-and-strict-rfc8259, and all-top-level-keys-present cases
- **Negative control:** a mutant that omits the audit findings key or skips finite-safe report serialization

### R-EXP-008 Atomic file write safety

- **Story:** US-4
- **Statement:** When writing any exported report to disk, the system shall validate and UTF-8 encode content before creating a bounded-prefix sibling temporary file in the destination directory, close the temporary handle prior to atomic replacement or error cleanup, and leave any existing destination file uncorrupted with zero leftover temporary files on write failure.
- **Pass threshold:** 4/4 atomic-create-no-temp-leftover, overwrite-existing-atomically, long-filename-temp-prefix-safe, and write-failure-preserves-existing-and-cleans-temp cases
- **Negative control:** a mutant that leaves temporary files behind after failure or truncates the existing destination file directly before write completion

### R-EXP-009 Hostile output path and format rejection

- **Story:** US-4
- **Statement:** If an export output path is not a string or string path-like object, is empty, ends with a path separator or dot segment, contains embedded NUL, C0, C1, or DEL control characters, points to an existing directory, symbolic link, or non-regular file, or has a missing or non-directory parent, or the requested format is non-string or unsupported, then the system shall raise `ValueError` or `FileNotFoundError` with exact supported format text `html, md, csv, json` for bad formats without modifying the filesystem.
- **Pass threshold:** 8/8 bad-type-or-bytes-path, control-char-path, trailing-slash-or-dot-leaf, directory-or-symlink-target, missing-parent-dir, file-as-parent-dir, non-string-format, and unsupported-format-exact-message cases
- **Negative control:** a mutant that overwrites a symbolic link target or omits the supported format list in the error message

### R-EXP-010 Unified export dispatcher

- **Story:** US-4
- **Statement:** When dispatching a report export by format name accepting `html`, `md`, `markdown`, `csv`, or `json` case-insensitively, the system shall validate the format and output path before rendering, invoke the corresponding exporter atomically without circular import errors, and return the resolved output path and exact written byte count.
- **Pass threshold:** 5/5 html-dispatch, md-and-markdown-dispatch, csv-dispatch, json-dispatch, and case-insensitive-dispatch cases
- **Negative control:** a mutant that rejects uppercase format names or returns zero instead of the exact written byte count

### R-EXP-011 Paired firmware coverage and decoded values across Markdown, CSV, and JSON exports

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is exported to Markdown, CSV, or JSON, the system shall include a GFM-escaped Paired Firmware Summary section (stripping Unicode line separators and handling empty or malformed firmware fields safely) and FW Status, Value, and Raw Hex symbol columns in Markdown, emit 19-column CSV (including header-only output on empty symbol lists) with formula-neutralized trailing `fw_status`, `raw_hex`, and `physical_value` columns using duplicate-safe symbol index lookup, serialize strict RFC 8259 JSON containing the complete firmware payload, leave the input report unmutated, and keep unpaired Markdown and 16-column CSV outputs byte-identical to v1.0.
- **Pass threshold:** 6/6 md-paired-summary-and-symbol-columns-escaped-u2028-safe, csv-paired-19-cols-formula-neutralized-duplicate-and-empty-safe, json-paired-strict-rfc8259-includes-firmware, duck-typed-and-empty-firmware-safe, unpaired-md-and-16col-csv-unchanged-and-atomic-dispatch, and input-report-unmutated cases
- **Negative control:** a mutant that omits the trailing `fw_status`, `raw_hex`, and `physical_value` CSV columns on paired reports or skips formula neutralization on decoded `physical_value`

### R-EXP-012 Paired firmware KPI banner, Symbol Explorer values, and Detail Drawer in offline HTML report

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is rendered into the standalone offline HTML report, the system shall embed a strict RFC 8259 Unicode-escaped firmware object inside the report JSON (normalizing empty or duck-typed firmware safely), render an HTML-escaped Paired Firmware KPI banner in Executive Overview using theme CSS variables, display duplicate-safe and prototype-safe decoded firmware values and closed-allowlist status pills in the interactive Symbol Explorer table, 19-column formula-neutralized filtered CSV download slice, and Symbol Detail Drawer without polluting downloaded JSON with internal index keys, emit zero template external URLs or inline event handlers with valid client JavaScript syntax, and keep unpaired HTML output free of firmware banners or extra symbol columns.
- **Pass threshold:** 6/6 html-paired-overview-banner-and-embedded-payload-normalized, html-paired-symbol-table-drawer-duplicate-index0-and-prototype-safe, html-paired-js-valid-syntax-no-origidx-json-leak-and-19col-csv-slice, html-paired-xss-allowlist-pills-and-zero-cdn-or-inline-handlers, html-unpaired-unchanged-8-cols-no-fw-banner, and input-report-unmutated cases
- **Negative control:** a mutant that drops the embedded `firmware` payload or omits HTML escaping on paired firmware metadata in the overview banner

### R-VAL-016 Classified overlap totals and severity styling in offline HTML reports

- **Story:** US-17
- **Statement:** When rendering an offline HTML report from an analyzed or synthetic A2L report, the system shall embed normalized severity and code counts plus exact uncapped overlap, alias, parse-error, symbol, and truncation totals in the report metadata payload, display actionable overlap counts separately from informational alias counts in overview cards, sidebar badges, and server-and-client-rendered audit summaries, style error-tier, warning-tier, and informational findings distinctly across symbol tables, drawers, and audit views without coloring informational aliases as alerts, scope SVG unmapped overlap badges strictly to matching unmapped actionable symbols without leaking mapped or cross-module overlaps, format and escape symbol bitmask, extension, overlap-severity, and unknown-size details safely without boolean coercion or DOM injection, and preserve zero external URLs and complete HTML and JSON escaping.
- **Pass threshold:** 8/8 uncapped-meta-payload-totals, kpi-toc-and-actionable-vs-alias-display, client-js-severity-styling-no-red-alias, svg-scoped-unmapped-badge-excludes-mapped-and-aliases, drawer-v12-metadata-escaped-no-bool-hex, audit-summary-server-and-empty-state, client-csv-and-ovl-filter-safe, and xss-and-offline-invariants-preserved cases
- **Negative control:** a mutant that colors informational alias codes with alert pill styling or leaks mapped cross-module overlaps onto clean unmapped SVG clusters

### R-VAL-017 Uncapped audit totals and actionable conflict reporting in text and JSON exporters

- **Story:** US-17
- **Statement:** When rendering Markdown, CSV, or JSON reports from an analyzed or synthetic A2L report, the system shall display exact uncapped overlap pair, alias pair, overlap symbol, alias symbol, parse-error, and severity counts plus sanitized single-line ASD-STE100 finding messages free of Unicode line separators and accurate truncation status in Markdown without emitting empty tables or mutating the input report, preserve the exact 16-column formula-neutralized CSV symbol table excluding informational alias codes and boolean addresses, and emit strict RFC 8259 JSON retaining all uncapped report totals and extended symbol fields.
- **Pass threshold:** 7/7 markdown-uncapped-totals-and-severity-summary, markdown-truncation-callout-including-segment-cap, markdown-cell-escaping-u2028-and-readonly, markdown-empty-rows-with-nonzero-totals, csv-exact-16-columns-actionable-only-no-bool-hex, json-uncapped-totals-strict-rfc8259, and synthetic-legacy-overlap-fallback cases
- **Negative control:** a mutant that omits uncapped overlap and alias totals from the Markdown audit summary or leaks informational alias codes into the CSV issues column

### R-VAL-020 Shared classified audit-metric aggregation without circular imports

- **Story:** US-17
- **Statement:** When aggregating audit metrics across exporters and the standalone CLI from any analyzed or synthetic A2L report, the system shall strip control, bidi, and Unicode line-separator characters from metric keys, guard against malformed collections, non-finding entries, and boolean or negative attributes, compute normalized severity counts, sorted code counts, exact uncapped overlap, alias, and parse-error totals, disjoint actionable versus alias symbol counts recognizing legacy issue-code overlaps, unmapped and orphan counts, and truncation state through one shared read-only helper without importing the audit engine or Textual and without mutating the input report.
- **Pass threshold:** 7/7 live-analyzed-report-exact-metrics, synthetic-legacy-overlap-and-issue-code-fallback, alias-only-zero-actionable-conflicts, truncated-report-flag-and-totals, hostile-iterables-nonfindings-bool-negative-safe, u2028-u2029-stripped-from-keys, and zero-circular-or-textual-imports cases
- **Negative control:** a mutant that misclassifies informational alias codes as actionable overlaps or leaves Unicode line separators in metric keys

## Plugin Seam and Dossier Preview

### R-PLG-001 Duck-typed plugin metadata and factory contract

- **Story:** US-5
- **Statement:** When the plugin factory creates a plugin instance, the system shall return an object exposing API version 1, plugin identifier `a2l`, label `A2L Analyzer`, extension tuple containing `.a2l`, and the three required plugin hook methods without importing `folio`, `s19_app`, or `textual`.
- **Pass threshold:** 4/4 metadata-values, hook-callables, zero-textual-import-in-subprocess, and zero-host-import cases
- **Negative control:** a mutant that returns an API version other than 1 or imports `textual` at package import time

### R-PLG-002 Pure lexical A2L path matching and single-fetch coercion

- **Story:** US-5
- **Statement:** When checking or coercing a candidate path for the A2L plugin, the system shall verify the runtime type via strict `Path` subclass check, invoke `os.fspath` at most once returning an exact built-in string without embedded NUL, C0, C1, DEL, trailing path separator, or bidirectional override characters whose suffix matches `.a2l` case-insensitively, return a fresh canonical `Path` or strict boolean `True` on match, and perform zero filesystem access.
- **Pass threshold:** 7/7 lowercase-a2l, uppercase-A2L, non-a2l-rejected, forged-class-property-rejected, stateful-double-fspath-coerced-once, control-or-trailing-sep-rejected, and zero-fs-io cases
- **Negative control:** a mutant that uses `isinstance` allowing forged class properties or invokes `os.fspath` twice across matching and loading

### R-PLG-003 Lazy screen launch gating

- **Story:** US-5
- **Statement:** When the plugin screen launch hook receives an unsupported or malformed path or the optional screen module is absent, the system shall return `None` without importing `textual` on unsupported paths and without mutating the host palette mapping.
- **Pass threshold:** 4/4 unsupported-returns-none-no-textual, malformed-path-returns-none, absent-screen-module-returns-none, and host-palette-unmutated cases
- **Negative control:** a mutant that imports `textual` before checking path support or mutates the caller palette mapping

### R-PLG-004 Read-only host palette resolution and safe color validation

- **Story:** US-6
- **Statement:** When resolving rendering colors from any host palette input, the system shall accept only the twelve known palette keys carrying exact six-digit `#RRGGBB` hex or Rich-validated safe named color tokens matching `\A...\Z` without trailing newlines or style modifiers, fall back to Corgi defaults on non-mapping, missing, raising, or hostile entries, and never mutate the caller palette mapping.
- **Pass threshold:** 6/6 full-host-palette-honored, partial-or-empty-defaults-filled, 3-digit-hex-and-newline-rejected, style-injection-rejected, non-mapping-or-raising-safe, and read-only-mapping-proxy-safe cases
- **Negative control:** a mutant that accepts 3-digit hex tokens crashing Rich or accepts trailing newlines in color strings

### R-PLG-005 Braille dot-matrix bar rendering

- **Story:** US-6
- **Statement:** When rendering a proportional Braille dot-matrix bar at a requested cell width, the system shall clamp non-boolean integer width within 1 to 512 cells, sanitize color tokens safely, and produce a single non-wrapping Rich text run whose exact cell width equals the clamped width using Braille density glyphs and handling zero, negative, overflowing, or non-finite values safely.
- **Pass threshold:** 6/6 zero-fill, half-fill-exact-width, full-fill, overflow-and-max-width-clamped, nan-or-zero-max-safe, and hostile-color-sanitized cases
- **Negative control:** a mutant that returns a bar exceeding the requested cell width or crashes on zero maximum or invalid color strings

### R-PLG-006 Braille spatial memory atlas rendering

- **Story:** US-6
- **Statement:** When rendering the spatial memory-address atlas for an analyzed A2L report at wide or compact widths clamped within 20 to 512 cells, the system shall emit three vertically aligned non-wrapping Rich lines bounded strictly within the clamped width displaying up to 24 visible zones with dynamic overflow reservation, Braille occupancy density, overlap and unmapped markers, and active-cursor windowing preserving the cursor pin, emitting a single bounded empty-state line on reports with zero segments and zero unmapped zones.
- **Pass threshold:** 6/6 wide-atlas-bounded, compact-20-and-28-bounded, many-zones-100-overflow-and-segment-cap, overlap-and-unmapped-markers, active-cursor-windowed-pin, and empty-atlas-fallback cases
- **Negative control:** a mutant that overflows the clamped width at 20 cells or drops the active cursor pin when more than 24 zones exist

### R-PLG-007 Compact Option-B Dossier preview rendering

- **Story:** US-6
- **Statement:** When rendering the Dossier preview for a valid local `.a2l` file at a width clamped within 20 to 512 cells, the system shall return a single non-wrapping Rich text renderable with crop overflow of at most 36 lines and at most 256 segments per line with every line bounded to the clamped width, stripping Unicode line and paragraph separators and never parsing untrusted markup, containing the A2L identity header, compact Braille Spatial Memory Atlas, live symbol and audit telemetry, top curves or maps summary, and responsive action chips without mutating the host palette.
- **Pass threshold:** 6/6 header-and-telemetry, braille-atlas-included, top-curves-maps-included, narrow-20-and-28-stacked-chips-bounded, wide-56-and-36-line-cap-enforced, and u2028-u2029-and-markup-safe cases
- **Negative control:** a mutant that exceeds the 36-line Dossier cap, omits the Braille Spatial Memory Atlas, or splits extra lines on Unicode line separators

### R-PLG-008 Fault-isolated Dossier error and unsupported-path handling

- **Story:** US-6
- **Statement:** If the Dossier preview hook receives an unsupported or invalid path, a missing or unreadable `.a2l` file, or an oversize `.a2l` file, then the system shall return `None` for unsupported paths and return a compact sanitized non-wrapping Rich error notice bounded to the clamped width without raising exceptions for unreadable or oversize `.a2l` files.
- **Pass threshold:** 4/4 unsupported-returns-none, missing-a2l-returns-notice, oversize-a2l-returns-notice, and control-and-u2028-in-error-sanitized cases
- **Negative control:** a mutant that lets `FileNotFoundError` or oversize `ValueError` escape unhandled from Dossier rendering

### R-VAL-021 Scoped actionable-only Braille Spatial Memory Atlas markers

- **Story:** US-17
- **Statement:** When rendering the Braille Spatial Memory Atlas for an analyzed or synthetic A2L report, the system shall guard against malformed or null collection entries, scope unmapped overlap markers strictly to unmapped symbols with actionable overlaps matching module name and address extension for scoped cluster metadata, omit red overlap markers for clean disjoint bitfields and informational alias-only symbols, and preserve 3-row bounded output within the clamped cell width.
- **Pass threshold:** 5/5 cross-module-mapped-overlap-not-leaked, alias-only-unmapped-no-alert-marker, disjoint-bitfield-segment-no-alert-marker, legacy-and-null-safe-unmapped-fallback, and width-bounded-at-20-and-60 cases
- **Negative control:** a mutant that leaks mapped cross-module overlaps onto clean unmapped atlas zones or displays overlap markers for alias-only symbols

### R-VAL-022 Actionable conflict versus informational alias telemetry in Braille Dossier previews

- **Story:** US-17
- **Statement:** When rendering the compact Dossier preview for a local A2L file, the system shall aggregate uncapped actionable overlap, informational alias, unmapped, and orphan counts including orphan conversion tables through the shared audit metric helper with safe collection guards, adapt audit telemetry formatting to terminal width so all four counts stay visible without alert styling on alias-only or clean bitfield reports, color symbol addresses by actionable overlap severity only, and preserve line-count, width, palette, and fault-isolation bounds without importing Textual.
- **Pass threshold:** 6/6 actionable-overlaps-alert-and-uncapped, alias-only-zero-overlaps-neutral-dim, disjoint-bitfield-zero-noise-clean, orphan-compu-tab-and-width-40-unclipped, symbol-line-severity-color-no-false-alert, and bounds-and-zero-textual-preserved cases
- **Negative control:** a mutant that counts only legacy exact ADDR_OVERLAP findings in Dossier telemetry or styles alias-only symbols with alert color

## Interactive Terminal Analyzer

### R-UI-001 Compact two-row executive KPI strip and modal chrome

- **Story:** US-7
- **Statement:** When the analyzer screen or header renderer formats top-level A2L telemetry for an analyzed report, the system shall render a single-line modal header reserving right-side budget for action hints and a two-row executive KPI strip capping project and protocol labels bounded strictly within the clamped cell width using resolved host palette colors without hardcoded black or white, displaying ASAP2 version, project and module names, byte order, segment, symbol, hierarchy, conversion, and layout counts, overlap and unmapped audit badges, finite parse duration, and XCP protocol summary without parsing untrusted markup.
- **Pass threshold:** 5/5 header-reserves-hints-and-two-row-kpi-content, width-bounded-at-120-and-150-long-names, untrusted-markup-and-u2028-safe, all-three-host-palettes-no-bw, and empty-or-nonfinite-report-safe cases
- **Negative control:** a mutant that omits the second health KPI row or pushes right-side hints off-screen on a long filename at 120 columns

### R-UI-002 Collapsible ASAP2 structural tree navigation

- **Story:** US-7
- **Statement:** When building or navigating the ASAP2 structural tree from an analyzed report, the system shall construct root project and module branches together with domain sections for memory segments, symbols, groups, functions, conversion methods, record layouts, XCP protocol, ASAP2 1.7 advanced blocks, and audit findings using index-disambiguated unique keys and non-expandable empty branches, allowing branch expand and collapse toggles and section selection that routes the center view and scopes symbol lists to the selected segment, group, or function.
- **Pass threshold:** 5/5 tree-built-from-domain-lists-unique-keys, branch-expand-collapse-toggle, section-routing-switches-center-view, segment-group-or-function-scoping, and width-and-height-bounded-entries cases
- **Negative control:** a mutant that freezes branch collapse state or ignores selected tree section routing

### R-UI-003 Overview and audit Braille dot-matrix gauges

- **Story:** US-7
- **Statement:** When rendering the Overview or Integrity Audit center view for an analyzed report, the system shall display the Braille spatial memory atlas and proportional Braille dot-matrix bars for memory segment density, symbol kind composition, and audit finding categories with viewport-windowed lines bounded strictly within clamped width and height using resolved host palette colors.
- **Pass threshold:** 4/4 overview-atlas-and-segment-braille-bars, composition-braille-bars, audit-category-braille-bars, and narrow-width-and-height-bounded cases
- **Negative control:** a mutant that omits Braille dot-matrix bars from the Overview or Audit views

### R-UI-004 Filterable symbol stream, expanded parameter record, and raw A2L snippet

- **Story:** US-7
- **Statement:** When displaying the Symbols view in the center pane, the system shall support cycling category filters across all, curves and maps, measurements, axes, and audited issues plus case-insensitive substring search across symbol names, descriptions, and units with viewport-windowed slicing proportional to viewport height around the clamped cursor, rendering the active symbol's expanded parameter record and sanitized raw A2L snippet strictly within viewport width without executing markup.
- **Pass threshold:** 5/5 category-filter-cycling, case-insensitive-search, expanded-parameter-record-fields, sanitized-raw-snippet-and-windowed-large-list, and empty-filter-match-fallback cases
- **Negative control:** a mutant that ignores the active search query or omits the expanded parameter record and raw snippet

### R-UI-005 Responsive right cross-reference dock folding below 132 columns

- **Story:** US-7
- **Statement:** When the analyzer screen mounts or resizes across wide and narrow terminal viewports, the system shall display the right cross-reference dock showing the active symbol's conversion method, record layout, segment occupancy Braille bar, capped parent groups, functions, overlap peers, and audit tags at widths of 132 columns or greater, and hide the right dock at widths below 132 columns so the tree and center pane remain unclipped at 120x34.
- **Pass threshold:** 4/4 wide-150x44-shows-crossrefs, narrow-120x34-hides-dock, dynamic-resize-toggles-dock, and active-symbol-crossref-content-capped cases
- **Negative control:** a mutant that keeps the right dock visible at 120 columns or omits conversion and layout cross-references at 150 columns

### R-UI-006 Non-blocking slide-down export bar and safe atomic export

- **Story:** US-9
- **Statement:** When the user toggles the export shortcut in lowercase or uppercase inside the analyzer screen, the system shall reveal a non-blocking slide-down export bar with an editable target path input and case-insensitive non-colliding format and write controls supporting HTML, Markdown, CSV, and JSON atomic exports without destroying navigation state, refusing exports cleanly on an unloaded report, displaying sanitized confirmation or error status without raising exceptions, returning True on dismissal after any successful export and False otherwise.
- **Pass threshold:** 6/6 toggle-hidden-and-visible-lower-and-upper, export-html-md-csv-json-atomic-and-dismiss-true, preserves-selection-state, bad-output-path-and-unloaded-report-sanitized-error, editable-path-input-suppresses-shortcuts, and escape-closes-bar-before-screen cases
- **Negative control:** a mutant that drops uppercase export bindings or returns False on dismissal after a successful export

### R-UI-007 Full host palette parity and fault-isolated A2L loading

- **Story:** US-7
- **Statement:** When the analyzer screen is instantiated via the plugin hook, standalone runner, or direct construction with any host palette including Corgi, Darkside, or Light Ledger, the system shall validate and apply all surface, input placeholder, border, and foreground colors from the resolved host palette without mutating caller mappings or hardcoding literal black or white, and display a sanitized dismissible error state without raising exceptions on missing, malformed, unreadable, or oversize A2L inputs.
- **Pass threshold:** 5/5 plugin-open-screen-returns-modal-screen, corgi-darkside-ledger-surface-parity, host-palette-unmutated, missing-malformed-or-oversize-a2l-error-state, and keyboard-dismiss-returns-false-when-unmodified cases
- **Negative control:** a mutant that mutates the caller palette mapping or crashes on mount for a missing, malformed, or oversize A2L input

### R-UI-008 Keyboard navigation across real focusable panes, search, and secondary views

- **Story:** US-7
- **Statement:** When the user drives the analyzer screen via keyboard bindings, the system shall support cursor movement, real Textual focus switching with visible focus delta between the tree and center panes, section views for conversions, record layouts, and XCP or ASAP2 1.7 protocol blocks, live search input toggling that suppresses single-character shortcuts during text entry, and prioritized Escape handling closing search then export bar then dismissing the screen.
- **Pass threshold:** 5/5 cursor-navigation-jk-arrows, real-tab-focus-switch-with-visual-delta, compu-layout-protocol-views, search-input-suppresses-shortcuts-and-esc-closes-first, and quit-key-dismisses cases
- **Negative control:** a mutant that fails to switch views for conversions, layouts, or protocol sections or lets single-character shortcuts hijack typing inside the search input

### R-UI-009 Mouse-clickable export controls and arrow format cycling

- **Story:** US-9
- **Statement:** When the slide-down export bar is open or the modal header is clicked, the system shall cycle export formats on Left and Right arrow keys outside text inputs, preserve custom user output directories and stems across format switches by updating only the extension, and resolve primary-button mouse clicks on the trailing header action cluster and bounded export bar controls including during active output path input focus without spoofing from untrusted header text or out-of-bounds coordinates.
- **Pass threshold:** 7/7 arrow-right-and-left-cycle-formats, arrow-ignored-inside-path-input, custom-path-dir-and-stem-preserved-on-format-switch, mouse-clicks-export-pills-and-write-during-input-focus, primary-button-only-click-dispatch, header-trailing-cluster-resists-untrusted-filename-spoofing, and invalid-or-out-of-bounds-hit-coords-safe cases
- **Negative control:** a mutant that ignores Left and Right arrow format cycling or matches untrusted filename text before the trailing header action cluster

### R-UI-010 Prioritized export status banner and path-edit mode display

- **Story:** US-9
- **Statement:** When rendering line two of the slide-down export bar across narrow and wide viewports, the system shall place sanitized OK or ERR status messages ahead of long target paths so confirmation and error reasons remain visible, display a clear path-edit indicator during active path input focus, and bound both lines strictly within the clamped cell width without hardcoded black or white or markup parsing.
- **Pass threshold:** 4/4 long-path-preserves-ok-and-err-status, path-edit-mode-cue-shown-on-focus, idle-hint-and-target-bounded, and untrusted-status-and-path-sanitized cases
- **Negative control:** a mutant that places long target paths ahead of the OK or ERR status message causing status truncation at 90 columns

### R-UI-011 Sibling firmware auto-discovery and non-blocking slide-down pair bar

- **Story:** US-12
- **Statement:** When the user toggles the pair shortcut in lowercase or uppercase or clicks the trailing header pair button at supported widths, the system shall reveal a non-blocking slide-down pair bar (mutually exclusive with the export bar without stranding focus on hidden inputs), auto-populate an empty path field with the highest-priority regular non-symlink sibling firmware file discovered within a bounded directory scan (returning None on invalid or missing inputs), support Enter, keyboard apply or unpair, and primary-button mouse clicks on disjoint pair controls including during active path input focus, prioritize sanitized OK or ERR feedback ahead of long paths with an EDIT PATH focus cue, handle preloaded paired reports and unloaded A2L error states cleanly, and preserve navigation and search focus state without crashing on invalid files or rapid dismiss.
- **Pass threshold:** 7/7 sibling-discovery-priority-symlink-safe-and-bounded-scan, toggle-pair-bar-lower-upper-and-header-click-spoof-safe, mutual-exclusion-focus-safe-with-export-bar-and-escape-order, apply-s19-and-hex-via-keys-enter-and-mouse-during-focus, unpair-including-preloaded-report-preserving-selection, invalid-missing-or-unloaded-a2l-sanitized-error-no-crash, and primary-button-only-and-path-edit-status-priority cases
- **Negative control:** a mutant that drops the pair bar toggle binding or accepts non-primary mouse clicks on pair bar controls

### R-UI-012 Live paired firmware coverage and decoded values in KPI strip, Parameter Card, and Cross-Refs

- **Story:** US-12
- **Statement:** When a firmware image is paired inside the analyzer screen, the system shall display paired format and coverage metrics in the KPI strip (visible even at 80 columns), render the active symbol's budget-capped decoded value, firmware status, byte coverage, and bounded raw hex in both the Parameter Card and right Cross-Refs dock using identity-safe duplicate-symbol index lookup across all three host themes within clamped viewport bounds, and keep unpaired rendering identical to the unpaired layout.
- **Pass threshold:** 5/5 kpi-strip-shows-paired-format-and-coverage-at-80-and-120, param-card-renders-capped-value-status-and-raw-hex, crossrefs-renders-firmware-value-above-crowded-sections-within-48-line-cap, duplicate-symbol-identity-resolves-exact-occurrence-value, and unpaired-rendering-unchanged-and-bounded-three-themes cases
- **Negative control:** a mutant that omits decoded firmware value lines from the Parameter Card when a symbol value is provided

### R-VAL-023 Uncapped actionable KPI strip, severity-accurate Audit tree branch, and unclipped Audit view

- **Story:** US-17
- **Statement:** When rendering the executive KPI strip, ASAP2 structural tree Audit branch, or Integrity Audit center view for an analyzed or synthetic A2L report, the system shall compute uncapped actionable overlap, informational alias, unmapped, and orphan counts through the shared metric helper without counting informational aliases or segment overlaps as actionable address overlaps, style INFO-only Audit tree entries in neutral dim rather than warning amber and survive null findings, widen audit finding code columns to at least 25 cells on standard widths with highest-severity-rank bar coloring so 20-to-25-character classified overlap codes render unclipped, surface compact width-aware uncapped totals and truncation status without falsely reporting clean on empty rows with non-zero totals, and stay bounded within clamped width and height using resolved host palette colors.
- **Pass threshold:** 8/8 kpi-actionable-vs-alias-no-false-alert, kpi-uncapped-overlap-and-orphan-tab, kpi-segment-overlap-not-counted-as-addr-ovl, tree-audit-branch-dim-on-info-and-null-safe, audit-view-25char-codes-unclipped-wide, audit-view-uncapped-totals-truncation-and-empty-rows, audit-view-narrow-width-height-bounded, and all-three-palettes-no-hardcoded-bw cases
- **Negative control:** a mutant that counts ADDR_OVERLAP_ALIAS in the KPI overlap alert badge or clips 20-to-25-character overlap codes below 25 cells in the Audit view

### R-VAL-024 Severity-accurate symbol filtering, parameter cards, and right cross-reference dock

- **Story:** US-17
- **Statement:** When filtering symbols or rendering symbol rows, expanded parameter cards, and the right cross-reference dock, the system shall exclude empty and informational alias codes from the issues category filter and conflict tags using canonical error versus warning severity including dual-severity missing addresses, distinguish actionable conflict peers from neutral dim informational alias peers even on mixed-peer or unmapped-alias symbols without falsely marking zero-peer overlaps clean, resolve multi-module conversion, layout, and segment cross-references preferring matching module and extension, surface sanitized zero-padded hex bitmask and address extension, module name, non-direct address type, and unknown-size details on a dedicated parameter-card metadata row, and preserve width, height, and host palette bounds.
- **Pass threshold:** 7/7 issues-filter-excludes-alias-and-empty-codes, symbol-stream-severity-and-alias-markers, param-card-dedicated-v12-meta-and-dual-severity, param-card-alias-view-dim-not-alert, right-dock-mixed-and-unmapped-alias-peers-dim, right-dock-multimodule-compu-layout-segment-match, and bounds-and-markup-safety-preserved cases
- **Negative control:** a mutant that renders informational alias peers with alert styling in the right cross-reference dock or includes alias-only symbols in the issues filter

### R-VAL-025 Live Textual Inspector parity and address-aware audit-to-symbol synchronization

- **Story:** US-17
- **Statement:** When the interactive Textual analyzer screen mounts and navigates Audit and Symbols views on multi-module, alias-only, or colliding A2L files at 120x34 and 150x44 viewports, the system shall display unclipped classified finding codes, neutral dim Audit tree entries on INFO-only reports, and actionable-versus-alias KPI telemetry live, synchronize the active symbol and right cross-reference dock to the matching module symbol by non-boolean name, address, and line over valid findings on Audit selection, and preserve zero exceptions, keyboard focus switching, and host palette parity.
- **Pass threshold:** 5/5 live-audit-25char-codes-unclipped, live-alias-only-kpi-and-tree-zero-alert, live-multimodule-audit-syncs-exact-symbol-and-dock, live-120x34-and-150x44-bounds-and-fold, and live-palette-parity-unmutated cases
- **Negative control:** a mutant that ignores address and line during multi-module Audit symbol lookup or clips classified overlap codes in the live Audit pane

## Standalone CLI

### R-CLI-001 Standalone CLI default summary and lazy Textual isolation

- **Story:** US-8
- **Statement:** When the standalone command-line entry point runs on a valid local A2L file without format or interactive flags, the system shall analyze the file, print a concise sanitized UTF-8 summary to standard output, exit with status code 0, and never import Textual, host, or sibling packages.
- **Pass threshold:** 4/4 valid-a2l-summary-stdout, exit-code-zero, sanitized-untrusted-metadata, and zero-textual-import-subprocess cases
- **Negative control:** a mutant that imports Textual at CLI module load time or exits non-zero on a valid A2L file

### R-CLI-002 Standalone CLI atomic report export for all four formats

- **Story:** US-8
- **Statement:** When the standalone command-line entry point receives a format option selecting HTML, Markdown, CSV, or JSON with an explicit or safe derived default output path bounded against long stems and invalid inputs, the system shall write the report atomically to the target path, print a sanitized confirmation including written byte count, and exit with status code 0.
- **Pass threshold:** 6/6 export-html-explicit-out, export-md-explicit-out, export-csv-explicit-out, export-json-explicit-out, default-out-path-derivation-and-long-stem-cap, and conflicting-out-without-format-exit-2 cases
- **Negative control:** a mutant that fails to create the requested export file or silently ignores an output path supplied without a format option

### R-CLI-003 Standalone CLI strict JSON summary output with uncapped audit telemetry and bounded size limit

- **Story:** US-17
- **Statement:** When the standalone command-line entry point receives the JSON summary flag or a positive bounded byte size limit up to 1 GiB, the system shall emit strict RFC 8259 JSON summary metrics carrying all required core counts, fixed severity count keys, code counts, kind counts, and exact non-negative uncapped overlap, alias, parse-error, and overlap-symbol totals without NaN or Infinity tokens and enforce the byte size limit during A2L loading.
- **Pass threshold:** 5/5 json-summary-valid-rfc8259-and-uncapped-keys, json-summary-capped-report-exact-totals, json-summary-hostile-nonfinite-coerced-nonneg, max-bytes-enforced-on-oversize, and invalid-or-overflow-max-bytes-exit-2 cases
- **Negative control:** a mutant that omits uncapped overlap or alias total keys from JSON summary output or lets a huge byte limit cause an unhandled overflow error

### R-CLI-004 Standalone CLI error sanitization and optional TUI launch delegation

- **Story:** US-8
- **Statement:** If the standalone command-line entry point receives invalid or conflicting flags, a missing, unreadable, oversize, or non-regular A2L file, an invalid output path, or the interactive TUI launch flag with a theme name, then the system shall always return an integer exit code with sanitized diagnostic text and zero raw Python tracebacks, returning exit code 2 on invalid or conflicting options, returning exit code 1 on runtime or missing-TUI failures prior to importing Textual on bad input paths, and lazily running the standalone TUI application with the selected theme palette on valid interactive launch.
- **Pass threshold:** 6/6 missing-file-exit-1-no-traceback, invalid-out-path-exit-1, control-chars-sanitized-in-stderr, tui-validates-input-before-textual-and-runs-with-theme, tui-conflict-flags-exit-2, and invalid-cli-arg-returns-int-2-sanitized cases
- **Negative control:** a mutant that returns exit code 0 on a missing input file, lets argparse raise unhandled SystemExit, or imports Textual before validating the TUI input path

### R-CLI-006 Standalone CLI firmware pairing across summary, JSON summary, export, and TUI modes

- **Story:** US-12
- **Statement:** When the standalone CLI is invoked with a `--pair` firmware file argument, the system shall validate and load the S-record or Intel HEX image within the `--max-bytes` cap before lazily importing any TUI dependency, attach the paired firmware summary for terminal summary output, JSON summary output (adding the pinned firmware metrics object exclusively on paired runs), report exports, and interactive TUI launch (forwarding `firmware_path` exclusively on paired invocations so unpaired TUI delegation remains unchanged), and exit with status 1 and a sanitized single-line stderr message on missing, oversize, or malformed firmware inputs.
- **Pass threshold:** 6/6 cli-pair-summary-shows-firmware-coverage, cli-pair-json-summary-pinned-schema-and-unpaired-unchanged, cli-pair-format-export-attaches-firmware, cli-pair-tui-validates-before-textual-and-forwards-firmware-only-when-paired, cli-pair-invalid-or-corrupt-exits-1-sanitized-stderr, and cli-pair-headless-imports-zero-textual cases
- **Negative control:** a mutant that ignores `--pair` in the CLI or imports `textual` before validating a missing `--pair` path in `--tui` mode

### R-VAL-018 Standalone CLI summary parity with classified overlaps and uncapped totals

- **Story:** US-17
- **Statement:** When formatting or printing the standalone CLI summary for an analyzed or synthetic A2L report, the system shall report exact uncapped actionable overlap counts distinctly from informational alias counts alongside normalized severity counts, unmapped counts, orphan counts including orphan conversion tables, and truncated parse-error totals in sanitized single-line UTF-8 output free of Unicode line separators without importing Textual or host packages.
- **Pass threshold:** 5/5 cli-summary-actionable-vs-alias-counts, cli-summary-uncapped-truncated-totals, cli-summary-orphan-tab-counted, cli-summary-legacy-overlap-fallback, and cli-summary-sanitized-u2028-no-textual cases
- **Negative control:** a mutant that counts only exact legacy ADDR_OVERLAP findings in the CLI summary audit line or merges informational aliases into actionable overlap counts

### R-VAL-019 Optional strict audit exit gating in standalone CLI

- **Story:** US-17
- **Statement:** When the standalone command-line entry point runs with the optional strict audit flag on a readable A2L file, the system shall emit the requested summary, JSON summary, or exported report file first, return exit code 0 on reports holding only clean or informational findings, return exit code 3 with a sanitized single-line ASD-STE100 error diagnostic citing exact error and warning counts on reports holding at least one error or warning finding, and reject strict mode combined with the interactive TUI flag with exit code 2 without importing Textual.
- **Pass threshold:** 7/7 default-non-strict-exits-0-with-errors, strict-clean-and-info-only-exits-0, strict-warning-exits-3-after-summary, strict-error-exits-3-after-export-written, strict-json-summary-stdout-valid-exit-3, strict-stderr-sanitized-exact-counts, and strict-plus-tui-conflict-exit-2-no-textual cases
- **Negative control:** a mutant that exits 0 under strict mode when warnings or errors exist or exits non-zero under strict mode for INFO-only alias findings
