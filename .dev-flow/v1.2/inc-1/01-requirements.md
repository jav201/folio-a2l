# Requirements, folio-a2l v1.2, increment 1

## User stories

**US-14.** As an automotive calibration engineer, I want the A2L parser to preserve ASAM MCD-2 MC bitmasks, bit operations, address extensions, virtual markers, memory layouts, 64-bit segments, multi-module boundaries, and include notices while catching broken lexer syntax, so that real production ECU A2Ls parse accurately without silent drops or false syntax errors.

**US-15.** As an automotive calibration engineer, I want the A2L parser to compute spec-faithful record-layout byte lengths and flag unresolvable sizes explicitly, so that downstream overlap and segment audits never trigger false collisions or miss real memory overflows.

## Requirements

### R-A2L-003 Memory segment extraction and interval-union occupancy

- **Story:** US-14
- **Statement:** When an ASAP2 file declares memory segments with non-negative base, positive size, and end address at most 18446744073709551616, the system shall extract each valid segment sorted by base address, assign every addressed symbol to its enclosing segment and lowercase memory region category, tally per-region counts, and compute clamped interval-union occupied byte count and occupancy percentage bounded within 0 to 100 percent per segment.
- **Pass threshold:** 5/5 single-segment, overlapping-symbols-interval-union, straddling-clamped-100pct, multi-segment-sorted, and invalid-bounds-ignored cases
- **Negative control:** a mutant that sums symbol lengths instead of computing clamped interval-union occupied bytes for overlapping symbols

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

## Slice

| Function | File | Requirements |
|---|---|---|
| A2LReport.to_dict | src/folio_a2l/model.py | R-VAL-010 |
| detect_binary_or_utf16 | src/folio_a2l/parser.py | R-VAL-001 |
| strip_a2l_comments | src/folio_a2l/parser.py | R-VAL-002 |
| build_section_tree | src/folio_a2l/parser.py | R-VAL-003, R-VAL-004 |
| extract_includes | src/folio_a2l/parser.py | R-VAL-003 |
| flatten_sections | src/folio_a2l/parser.py | R-VAL-004 |
| extract_metadata | src/folio_a2l/parser.py | R-VAL-004 |
| extract_memory_segments | src/folio_a2l/parser.py | R-A2L-003, R-VAL-005 |
| extract_compu_and_layouts | src/folio_a2l/parser.py | R-VAL-007, R-VAL-010 |
| compute_symbol_byte_length | src/folio_a2l/parser.py | R-VAL-007, R-VAL-008, R-VAL-009 |
| extract_symbols | src/folio_a2l/parser.py | R-VAL-006, R-VAL-007, R-VAL-008, R-VAL-009 |
| extract_hierarchy | src/folio_a2l/parser.py | R-VAL-010 |
| extract_protocol | src/folio_a2l/parser.py | R-VAL-010 |
