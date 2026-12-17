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

- **Story:** US-1
- **Statement:** When an ASAP2 file declares memory segments with non-negative base, positive size, and end address at most 4294967296, the system shall extract each valid segment sorted by base address, assign every addressed symbol to its enclosing segment and lowercase memory region category, tally per-region counts, and compute clamped interval-union occupied byte count and occupancy percentage bounded within 0 to 100 percent per segment.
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

### R-A2L-009 Address overlap detection

- **Story:** US-2
- **Statement:** When two or more distinct symbols occupy overlapping strictly positive address byte intervals, the system shall detect overlaps via sweep-line scan, emit up to 200 `ADDR_OVERLAP` warning findings plus a truncation notice on overflow, count distinct overlapping symbols per enclosing segment, populate `ADDR_OVERLAP` on affected symbol issue codes, and cap recorded overlap peers per symbol at 16.
- **Pass threshold:** 5/5 identical-address, partial-span-overlap, non-overlapping-adjacent, zero-address-exempt, and peer-and-finding-cap cases
- **Negative control:** a mutant that treats adjacent non-overlapping address spans as overlaps or skips populating overlap peer lists

### R-A2L-010 Unmapped and missing address detection

- **Story:** US-2
- **Statement:** When an addressed symbol falls outside every declared memory segment or a symbol lacks an ECU address, the system shall emit `UNMAPPED_ADDR` or `MISSING_ADDR` warning findings respectively, populate the corresponding code on symbol issue codes, and merge unmapped symbol spans within a 4096-byte gap into ordered unmapped address clusters.
- **Pass threshold:** 4/4 out-of-segment-clustered, zero-segments-all-unmapped, in-segment-clean, and missing-address cases
- **Negative control:** a mutant that omits unmapped clusters or fails to emit missing-address warnings

### R-A2L-011 Duplicate symbol and broken reference detection

- **Story:** US-2
- **Statement:** When an ASAP2 file defines duplicate symbol names case-insensitively or references undefined symbols in groups or functions or undefined non-sentinel conversion methods or record layouts, the system shall emit `DUPLICATE_SYMBOL`, `MISSING_COMPU`, or `MISSING_LAYOUT` error findings and `BROKEN_REF` warning findings, exempting `NO_COMPU_METHOD` and empty references and recording symbol-level codes on affected symbols.
- **Pass threshold:** 5/5 duplicate-case-insensitive, broken-group-ref, missing-compu, NO_COMPU_METHOD-exempt, and missing-layout cases
- **Negative control:** a mutant that flags `NO_COMPU_METHOD` as missing or skips case-insensitive duplicate detection

### R-A2L-012 Orphan definitions and deterministic audit ordering

- **Story:** US-2
- **Statement:** When a conversion method or record layout is referenced by zero symbols and zero axis descriptors, the system shall emit `ORPHAN_COMPU` or `ORPHAN_LAYOUT` info findings and sort all audit findings deterministically by severity rank, finding code, symbol name, line number, and message.
- **Pass threshold:** 3/3 orphan-compu, orphan-layout, and deterministic-5-tuple-sort cases
- **Negative control:** a mutant that reverses finding sort order or omits orphan conversion findings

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

### R-A2L-015 Hostile nesting depth and malformed syntax handling

- **Story:** US-2
- **Statement:** If an ASAP2 file exceeds 32 nested block levels or contains unmatched begin blocks, stray end markers, or unterminated block comments, then the system shall finish without raising recursion or parser exceptions and emit up to 200 `PARSE_ERROR` error findings carrying 1-based line numbers plus a truncation notice on overflow.
- **Pass threshold:** 5/5 deep-nesting-33-plus, unmatched-begin-with-line, stray-end-with-line, unterminated-comment-with-line, and parse-error-cap-200 cases
- **Negative control:** a mutant that drops 1-based line numbers from parse error findings or leaves parse errors uncapped beyond 200

### R-A2L-016 Hostile encoding and control-character sanitization

- **Story:** US-2
- **Statement:** If an ASAP2 file contains invalid UTF-8 bytes or 7-bit or 8-bit ANSI escape, C0, C1, DEL control, or Unicode bidirectional override characters inside any extracted display string, identifier, section key, raw snippet, or audit message, then the system shall decode with replacement, normalize carriage returns and tabs safely, and strip escape, control, and bidirectional override sequences from all extracted fields.
- **Pass threshold:** 6/6 invalid-UTF8-bytes, 7bit-CSI-OSC-escape, 8bit-C1-CSI-escape, DEL-and-C0-control, multiline-CRLF-and-tab-preserved, and Unicode-bidi-override cases
- **Negative control:** a mutant that preserves ANSI escape sequences or bidirectional override characters in extracted snippets or descriptions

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

### R-CLI-003 Standalone CLI strict JSON summary output and bounded size limit option

- **Story:** US-8
- **Statement:** When the standalone command-line entry point receives the JSON summary flag or a positive bounded byte size limit up to 1 GiB, the system shall emit strict RFC 8259 JSON summary metrics carrying fixed severity count keys and sanitized finite values to standard output without NaN or Infinity tokens and enforce the byte size limit during A2L loading.
- **Pass threshold:** 4/4 json-summary-valid-rfc8259, json-summary-required-and-severity-keys, max-bytes-enforced-on-oversize, and invalid-or-overflow-max-bytes-exit-2 cases
- **Negative control:** a mutant that omits required metric keys from JSON summary output or lets a huge byte limit cause an unhandled overflow error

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
