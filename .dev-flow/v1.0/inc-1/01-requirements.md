# Requirements, folio-a2l, increment 1

## User stories

**US-1.** As an automotive engineer, I want a standalone pure-Python analyzer to parse any ASAP2 A2L file into structured metadata, memory segments, symbols, hierarchies, conversions, layouts, and protocol descriptors, so that downstream reports and terminal views display complete technical detail with zero external parser dependencies.

**US-2.** As an automotive engineer, I want the analyzer to audit A2L integrity and reject hostile inputs safely, so that overlaps, unmapped addresses, broken or orphan references, malformed syntax, and unsafe files are surfaced deterministically without crashing.

## Requirements

### R-A2L-001 Header and project metadata extraction

- **Story:** US-1
- **Statement:** When analyzing a valid ASAP2 text file with or without a leading UTF-8 byte order mark, the system shall strip block and line comments outside quoted strings and extract the ASAP2 version, project name, header comment, header version, project number, module name, common byte order, deposit mode, alignment rules, and module parameters including system constants.
- **Pass threshold:** 4/4 BOM-prefixed, plain-UTF8, comment-containing, and full-header cases
- **Negative control:** a mutant that fails to strip a leading UTF-8 byte order mark or drops system constants from module parameters

### R-A2L-002 Section tree parsing and counts

- **Story:** US-1
- **Statement:** When parsing nested block delimiters in an ASAP2 file, the system shall construct a hierarchical section tree preserving exact 1-based start and end line numbers and compute frequency counts across all discovered section kinds.
- **Pass threshold:** 3/3 flat, nested, and multi-block section tree cases
- **Negative control:** a mutant that omits nested child sections or records zero-based line numbers

### R-A2L-003 Memory segment extraction and interval-union occupancy

- **Story:** US-1
- **Statement:** When an ASAP2 file declares memory segments, the system shall extract each valid segment with non-negative base and positive size sorted by base address, assign every addressed symbol to its enclosing segment, and compute exact interval-union occupied byte count and occupancy percentage per segment.
- **Pass threshold:** 4/4 single-segment, overlapping-symbols-interval-union, multi-segment-sorted, and invalid-size-ignored cases
- **Negative control:** a mutant that sums symbol lengths instead of computing interval-union occupied bytes for overlapping symbols

### R-A2L-004 Characteristic symbol extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines characteristic blocks across scalar, array, curve, map, cuboid, hypercube, and ASCII kinds, the system shall extract each symbol with its ECU address, computed byte length, datatype or deposit, physical limits, unit, conversion name, record layout name, effective byte order, description, axis descriptor summaries, and bounded raw A2L snippet capped at 24 lines.
- **Pass threshold:** 5/5 VALUE, CURVE-with-axis, MAP, VAL_BLK, and ASCII characteristic cases
- **Negative control:** a mutant that drops axis descriptor summaries or omits the raw A2L snippet

### R-A2L-005 Measurement and axis-points extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines measurement or shared axis-points blocks, the system shall extract each entry with its ECU address, datatype, computed byte length, physical limits, unit, conversion reference, description, and bounded raw A2L snippet.
- **Pass threshold:** 3/3 MEASUREMENT-with-ECU_ADDRESS, MEASUREMENT-with-MATRIX_DIM, and AXIS_PTS cases
- **Negative control:** a mutant that skips shared axis-points blocks or leaves measurement byte length unset

### R-A2L-006 Group and function hierarchy linking

- **Story:** US-1
- **Statement:** When an ASAP2 file declares group or function blocks, the system shall extract root flags, child subgroup or subfunction links, and member characteristic or measurement lists, and attach enclosing group and function names to every referenced symbol.
- **Pass threshold:** 3/3 root-group, nested-subgroup, and function-with-def-in-out-members cases
- **Negative control:** a mutant that omits reverse group or function membership links on symbols

### R-A2L-007 Conversions and record layouts extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file defines conversion methods, conversion tables, and record layouts, the system shall extract human-readable formula summaries across identical, linear, rational, formula, and lookup conversion types linked with table entries, extract record layout deposit summaries and fields, and record per-definition symbol reference counts.
- **Pass threshold:** 6/6 IDENTICAL, LINEAR, RAT_FUNC, FORM, TAB_VERB-with-entries, and RECORD_LAYOUT-with-ref-count cases
- **Negative control:** a mutant that returns zero reference counts for referenced conversion methods or omits lookup table entries

### R-A2L-008 Protocol and advanced ASAP2 1.7 extraction

- **Story:** US-1
- **Statement:** When an ASAP2 file contains interface data or ASAP2 1.7 structural blocks, the system shall detect A2ML presence, count interface data blocks, extract XCP-on-CAN IDs and decimal baudrate, protocol layer summary, DAQ summary, event entries, and inventory typedef, instance, blob, and transformer definitions.
- **Pass threshold:** 4/4 XCP-CAN-baudrate, DAQ-events, A2ML-present, and ASAP2-1.7-blocks cases
- **Negative control:** a mutant that skips XCP-on-CAN baudrate conversion or leaves advanced block counts at zero

### R-A2L-009 Address overlap detection

- **Story:** US-2
- **Statement:** When two or more distinct symbols occupy overlapping positive address byte intervals, the system shall emit `ADDR_OVERLAP` warning findings naming the overlapping byte span and peer symbol, increment enclosing segment overlap counts, and record peer names on each affected symbol.
- **Pass threshold:** 3/3 identical-address, partial-span-overlap, and non-overlapping-adjacent cases
- **Negative control:** a mutant that treats adjacent non-overlapping address spans as overlaps or suppresses overlap findings

### R-A2L-010 Unmapped and missing address detection

- **Story:** US-2
- **Statement:** When an addressed symbol falls outside every declared memory segment or a symbol lacks an ECU address, the system shall emit `UNMAPPED_ADDR` or `MISSING_ADDR` warning findings respectively and group unmapped symbols into contiguous unmapped address clusters.
- **Pass threshold:** 3/3 out-of-segment-clustered, in-segment-clean, and missing-address cases
- **Negative control:** a mutant that omits unmapped clusters or fails to emit missing-address warnings

### R-A2L-011 Duplicate symbol and broken reference detection

- **Story:** US-2
- **Statement:** When an ASAP2 file defines duplicate symbol names case-insensitively or references undefined symbols in groups or functions or undefined conversion methods or record layouts, the system shall emit `DUPLICATE_SYMBOL`, `BROKEN_REF`, `MISSING_COMPU`, or `MISSING_LAYOUT` findings identifying the offending symbol and target.
- **Pass threshold:** 4/4 duplicate-case-insensitive, broken-group-ref, missing-compu, and missing-layout cases
- **Negative control:** a mutant that skips case-insensitive duplicate detection or ignores undefined conversion references

### R-A2L-012 Orphan definitions and deterministic audit ordering

- **Story:** US-2
- **Statement:** When a conversion method or record layout is referenced by zero symbols, the system shall emit `ORPHAN_COMPU` or `ORPHAN_LAYOUT` info findings and sort all audit findings deterministically by severity rank, finding code, and symbol name.
- **Pass threshold:** 3/3 orphan-compu, orphan-layout, and severity-code-symbol-sort cases
- **Negative control:** a mutant that reverses finding sort order or omits orphan conversion findings

### R-A2L-013 Hostile path rejection

- **Story:** US-2
- **Statement:** If the input path is not a path-like object, contains embedded NUL or control characters, does not exist, or points to a directory, then the system shall raise `ValueError` or `FileNotFoundError` with a sanitized message without reading file contents.
- **Pass threshold:** 4/4 non-path-type, embedded-NUL-path, missing-file, and directory-path cases
- **Negative control:** a mutant that accepts embedded NUL characters in paths without raising a value error

### R-A2L-014 Hostile file size guard

- **Story:** US-2
- **Statement:** If the input file size exceeds the configured maximum byte cap defaulting to 67108864 bytes, then the system shall raise `ValueError` with message `A2L file exceeds size limit of <limit> bytes` before reading file content.
- **Pass threshold:** 3/3 above-cap-rejected, exact-cap-accepted, and non-positive-cap-rejected cases
- **Negative control:** a mutant that skips the pre-read file size check and reads oversize files

### R-A2L-015 Hostile nesting depth and malformed syntax handling

- **Story:** US-2
- **Statement:** If an ASAP2 file exceeds 32 nested block levels or contains unmatched begin blocks, stray end markers, or unterminated block comments, then the system shall finish without raising recursion or parser exceptions and emit `PARSE_ERROR` error findings.
- **Pass threshold:** 4/4 deep-nesting-33-plus, unmatched-begin, stray-end, and unterminated-comment cases
- **Negative control:** a mutant that drops parse error findings for unmatched begin blocks or fails on nesting deeper than 32 levels

### R-A2L-016 Hostile encoding and control-character sanitization

- **Story:** US-2
- **Statement:** If an ASAP2 file contains invalid UTF-8 bytes or ANSI escape, C0 or C1 control, or Unicode bidirectional override characters inside extracted display text, then the system shall decode with replacement and strip escape, control, and bidirectional override sequences from all extracted display metadata fields.
- **Pass threshold:** 4/4 invalid-UTF8-bytes, ANSI-CSI-escape, C0-control-byte, and Unicode-bidi-override cases
- **Negative control:** a mutant that preserves ANSI escape sequences or bidirectional override characters in extracted descriptions

## Slice

| Function | File | Requirements |
|---|---|---|
| sanitize_text | src/folio_a2l/model.py | R-A2L-013, R-A2L-016 |
| validate_input_path | src/folio_a2l/model.py | R-A2L-013, R-A2L-014 |
| A2LReport.to_dict | src/folio_a2l/model.py | R-A2L-001 |
| strip_a2l_comments | src/folio_a2l/parser.py | R-A2L-001, R-A2L-015 |
| build_section_tree | src/folio_a2l/parser.py | R-A2L-002, R-A2L-015 |
| extract_memory_segments | src/folio_a2l/parser.py | R-A2L-003 |
| extract_compu_and_layouts | src/folio_a2l/parser.py | R-A2L-007 |
| extract_symbols | src/folio_a2l/parser.py | R-A2L-004, R-A2L-005 |
| extract_hierarchy | src/folio_a2l/parser.py | R-A2L-006 |
| extract_protocol | src/folio_a2l/parser.py | R-A2L-008 |
| audit_a2l_data | src/folio_a2l/audit.py | R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012 |
| analyze_a2l | src/folio_a2l/audit.py | R-A2L-001, R-A2L-002, R-A2L-003, R-A2L-004, R-A2L-005, R-A2L-006, R-A2L-007, R-A2L-008, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-013, R-A2L-014, R-A2L-015, R-A2L-016 |
