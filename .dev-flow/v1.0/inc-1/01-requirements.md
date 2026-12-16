# Requirements, folio-a2l, increment 1

## User stories

**US-1.** As an automotive engineer, I want a standalone pure-Python analyzer to parse any ASAP2 A2L file into structured metadata, memory segments, symbols, hierarchies, conversions, layouts, and protocol descriptors, so that downstream reports and terminal views display complete technical detail with zero external parser dependencies.

**US-2.** As an automotive engineer, I want the analyzer to audit A2L integrity and reject hostile inputs safely, so that overlaps, unmapped addresses, broken or orphan references, malformed syntax, and unsafe files are surfaced deterministically without crashing.

## Requirements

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

## Slice

| Function | File | Requirements |
|---|---|---|
| sanitize_text | src/folio_a2l/model.py | R-A2L-013, R-A2L-016 |
| validate_input_path | src/folio_a2l/model.py | R-A2L-013, R-A2L-014 |
| A2LReport.to_dict | src/folio_a2l/model.py | R-A2L-001 |
| strip_a2l_comments | src/folio_a2l/parser.py | R-A2L-001, R-A2L-015 |
| build_section_tree | src/folio_a2l/parser.py | R-A2L-002, R-A2L-015 |
| flatten_sections | src/folio_a2l/parser.py | R-A2L-002 |
| extract_metadata | src/folio_a2l/parser.py | R-A2L-001, R-A2L-016 |
| extract_memory_segments | src/folio_a2l/parser.py | R-A2L-003 |
| extract_compu_and_layouts | src/folio_a2l/parser.py | R-A2L-007 |
| extract_symbols | src/folio_a2l/parser.py | R-A2L-004, R-A2L-005 |
| extract_hierarchy | src/folio_a2l/parser.py | R-A2L-006 |
| extract_protocol | src/folio_a2l/parser.py | R-A2L-008 |
| audit_a2l_data | src/folio_a2l/audit.py | R-A2L-003, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012 |
| analyze_a2l | src/folio_a2l/audit.py | R-A2L-001, R-A2L-002, R-A2L-003, R-A2L-004, R-A2L-005, R-A2L-006, R-A2L-007, R-A2L-008, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-013, R-A2L-014, R-A2L-015, R-A2L-016 |
