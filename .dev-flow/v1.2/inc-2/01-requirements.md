# Requirements, folio-a2l v1.2, increment 2

## User stories

**US-15.** As an automotive calibration engineer, I want the A2L integrity auditor to classify memory overlaps by actual hardware bit and write hazard across module and address-extension boundaries, so that packed bitfields and intentional aliases produce zero false alarms while true calibration collisions stand out immediately.

**US-16.** As an automotive calibration engineer, I want every A2L finding to obey a strict 4-tier severity policy with concise ASD-STE100 engineering evidence covering addresses, segments, duplicates, references, orphans, includes, unknown sizes, and uncapped totals, so that I can make informed engineering decisions on production ECU A2Ls.

## Requirements

### R-A2L-009 Scoped address overlap detection and classification

- **Story:** US-15
- **Statement:** When two or more non-virtual symbols with positive or segment-mapped addresses share bytes within the same module and address extension, the system shall run a sweep-line scan, exempt disjoint bitmask pairs, classify actionable overlaps and informational aliases by severity, count distinct actionable overlapping symbols per enclosing segment, populate overlap severity and peer lists capped at 16 per symbol, and cap emitted overlap findings at 200.
- **Pass threshold:** 6/6 disjoint-bitmask-exempt, cross-module-and-extension-isolated, adjacent-non-overlapping-clean, unlinked-zero-exempt, actionable-segment-count-excludes-info, and finding-and-peer-caps cases
- **Negative control:** a mutant that compares symbols across different modules or address extensions or counts informational alias pairs in segment overlap counts

### R-A2L-010 Virtual, unlinked zero-address, segment-boundary, and unmapped detection

- **Story:** US-16
- **Statement:** When auditing symbol addresses against declared memory segments and memory layouts per module with ECU calibration offset applied, the system shall keep virtual symbols clean, emit WARNING `UNLINKED_ZERO_ADDR` for unmapped zero addresses, emit ERROR `INVALID_ADDR` for rejected addresses, emit WARNING `MISSING_ADDR` for omitted measurement addresses and ERROR `MISSING_ADDR` for omitted characteristic or axis addresses, emit a single INFO `NO_MEMORY_SEGMENTS` for a module with zero declared segments, emit WARNING `UNMAPPED_ADDR` with 4096-byte clustered ranges for out-of-segment addresses, emit ERROR `SEGMENT_OVERFLOW` for symbols straddling past a segment end, and emit WARNING `SEGMENT_OVERLAP` for overlapping segments without distinct mirror offsets.
- **Pass threshold:** 9/9 virtual-clean, unlinked-zero-warning, zero-covered-by-segment-mapped, invalid-addr-error, missing-meas-vs-char-severity, no-memory-segments-single-info, unmapped-clustered-with-cal-offset, segment-overflow-error, and segment-overlap-warning cases
- **Negative control:** a mutant that spams UNMAPPED_ADDR on modules with zero declared segments or silently clips straddling symbols without emitting SEGMENT_OVERFLOW

### R-A2L-011 Per-module case-sensitive duplicates and complete reference integrity

- **Story:** US-16
- **Statement:** When auditing symbol names and cross-references within each module, the system shall emit ERROR `DUPLICATE_SYMBOL` for exact case-sensitive duplicates, WARNING `CASE_COLLISION_SYMBOL` for case-only collisions, zero findings for matching names in different modules, ERROR `MISSING_COMPU`, `MISSING_LAYOUT`, `MISSING_COMPU_TAB`, `MISSING_AXIS_REF`, and `MISSING_TYPEDEF` for broken mandatory references exempting `NO_COMPU_METHOD` and empty sentinels, and WARNING `BROKEN_REF` for unresolved group or function members across characteristics, measurements, axis points, instances, blobs, subgroups, and subfunctions.
- **Pass threshold:** 9/9 exact-duplicate-error, case-collision-warning, cross-module-same-name-clean, missing-compu-and-layout-error, missing-compu-tab-and-status-ref-error, missing-axis-ref-error, missing-typedef-error, instance-and-blob-group-refs-clean, and broken-subgroup-and-member-warning cases
- **Negative control:** a mutant that flags case-only symbol collisions as ERROR DUPLICATE_SYMBOL or flags valid INSTANCE group references as BROKEN_REF

### R-A2L-012 Complete module-scoped orphan definitions and deterministic audit ordering

- **Story:** US-16
- **Statement:** When a conversion method, conversion table, or record layout has zero references within its module across symbols, axis descriptors, axis points, conversion table links, typedefs, overwrites, and module common default record layouts, the system shall emit INFO `ORPHAN_COMPU`, `ORPHAN_COMPU_TAB`, or `ORPHAN_LAYOUT` and sort all audit findings deterministically by severity rank, finding code, symbol name, line number, and message.
- **Pass threshold:** 6/6 orphan-compu-info, orphan-layout-info, orphan-compu-tab-info, typedef-and-overwrite-refs-suppress-orphan, s-rec-layout-suppresses-orphan, and deterministic-5-tuple-sort cases
- **Negative control:** a mutant that ignores TYPEDEF or OVERWRITE references during orphan counting or reverses finding sort order

### R-A2L-015 Bounded syntax, binary, and hostile-input audit reporting

- **Story:** US-16
- **Statement:** If an ASAP2 input file exceeds 32 nested block levels, contains unmatched begin blocks, stray end markers, unterminated comments or quoted strings, stray closing comment delimiters, UTF-16 encoding, or embedded NUL bytes, then the system shall finish without raising parser exceptions and emit up to 200 ERROR `PARSE_ERROR` findings with 1-based line numbers plus a separate INFO `FINDINGS_TRUNCATED` notice on overflow.
- **Pass threshold:** 6/6 deep-nesting-33-plus, unmatched-begin-and-stray-end, unterminated-comment-and-string, stray-comment-close, utf16-and-nul-parse-error, and parse-error-cap-200-separate-truncation cases
- **Negative control:** a mutant that emits the parse-error truncation notice with code PARSE_ERROR instead of INFO FINDINGS_TRUNCATED

### R-VAL-011 Byte-order-aware bitmask exemption and bitfield overlap classification

- **Story:** US-15
- **Statement:** When two symbols occupy overlapping byte ranges in the same module and address extension and at least one declares a positive bitmask, the system shall compute each masked symbol's byte-address bit footprint honoring effective byte order, emit zero findings for disjoint bit footprints, emit INFO `ADDR_BITFIELD_VIEW` for a parent unmasked container enclosing a child bitfield with at most one writable symbol, and emit WARNING `ADDR_OVERLAP_BITFIELD_RW` for writable characteristics sharing at least one bit.
- **Pass threshold:** 5/5 disjoint-bitmask-same-addr-clean, big-vs-little-endian-multibyte-mask, readonly-parent-plus-bitfield-info, writable-parent-plus-writable-bitfield-warning, and two-rw-overlapping-masks-warning cases
- **Negative control:** a mutant that ignores byte order on multi-byte BIT_MASK overlap checks or emits WARNING on disjoint bitmasks

### R-VAL-012 Actionable conflict versus informational alias and subview overlap classification

- **Story:** US-15
- **Statement:** When two unmasked symbols overlap in the same module and address extension, the system shall emit INFO `ADDR_OVERLAP_ALIAS` for exact-span characteristic-plus-measurement mirrors, shared symbol-link-and-offset aliases, or read-only measurement unions, emit INFO `ADDR_SUBVIEW` for an enclosing characteristic and its referenced axis points or shared base symbol-link struct member, emit WARNING `ADDR_OVERLAP_CAL_EXACT` for exact-span unrelated writable characteristics, emit WARNING `ADDR_OVERLAP_PARTIAL_MEAS` for read-only partial measurement overlaps, and emit ERROR `ADDR_OVERLAP_PARTIAL` for partial-span overlaps involving a characteristic, axis points, or writable measurement.
- **Pass threshold:** 7/7 char-plus-meas-mirror-info, shared-symbol-link-alias-info, referenced-axis-or-struct-subview-info, exact-unrelated-rw-cal-warning, partial-readonly-meas-warning, partial-rw-meas-error, and partial-cal-or-axis-error cases
- **Negative control:** a mutant that downgrades partial-span characteristic overlaps from ERROR to WARNING or upgrades characteristic-plus-measurement mirrors to WARNING

### R-VAL-013 Include notices, unknown size, inverted limits, and parser diagnostic surfacing

- **Story:** US-16
- **Statement:** When an analyzed ASAP2 file contains unquoted include directives, non-virtual symbols with unresolvable byte size, finite lower limits exceeding upper limits, or parser diagnostics for duplicate definitions, invalid bitmasks, invalid alignments, or malformed blocks, the system shall emit WARNING `UNRESOLVED_INCLUDE`, WARNING `UNKNOWN_SIZE`, WARNING `INVERTED_LIMITS`, WARNING `DUPLICATE_DEFINITION`, and ERROR `PARSE_ERROR` or `INVALID_BIT_MASK` or `INVALID_ALIGNMENT` findings carrying 1-based line numbers.
- **Pass threshold:** 7/7 unresolved-include-warning, unknown-size-warning-nonvirtual, virtual-no-unknown-size, inverted-limits-warning, equal-or-nonfinite-limits-clean, duplicate-definition-warning, and invalid-bitmask-and-alignment-surfaced cases
- **Negative control:** a mutant that omits UNRESOLVED_INCLUDE findings or fails to emit WARNING UNKNOWN_SIZE for non-virtual unresolvable symbols

### R-VAL-014 ASD-STE100 concrete engineering finding messages

- **Story:** US-16
- **Statement:** The system shall format every audit finding message in concise active-voice ASD-STE100 technical English citing exact hex addresses or spans, byte counts, bitmasks, segment bounds, or line numbers needed for an informed engineering decision without vague boilerplate.
- **Pass threshold:** 5/5 overlap-message-cites-spans-and-bytes, bitfield-message-cites-hex-masks, segment-overflow-cites-end-bounds, duplicate-message-cites-prior-line, and include-message-cites-target-and-line cases
- **Negative control:** a mutant that drops hex address ranges from overlap finding messages or omits segment end bounds from SEGMENT_OVERFLOW messages

### R-VAL-015 Separated truncation notices and exact uncapped report totals

- **Story:** US-16
- **Statement:** When overlap findings or parse errors exceed their 200-entry display cap, the system shall emit at most one INFO `FINDINGS_TRUNCATED` notice per capped category without reusing `ADDR_OVERLAP_*` or `PARSE_ERROR` codes and populate exact uncapped `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, and `alias_overlap_symbols` counts on the report.
- **Pass threshold:** 5/5 overlap-cap-200-plus-separate-info-truncated, uncapped-overlap-and-alias-pair-totals, actionable-vs-alias-symbol-totals, parse-error-cap-200-uncapped-total, and zero-truncation-notice-under-cap cases
- **Negative control:** a mutant that leaves total_overlap_pairs at zero or emits the overlap truncation notice with code ADDR_OVERLAP_PARTIAL

## Slice

| Function | File | Requirements |
|---|---|---|
| _bitmask_byte_bits | src/folio_a2l/audit.py | R-VAL-011 |
| _classify_overlap_pair | src/folio_a2l/audit.py | R-A2L-009, R-VAL-011, R-VAL-012, R-VAL-014 |
| _detect_overlaps | src/folio_a2l/audit.py | R-A2L-009, R-VAL-011, R-VAL-012, R-VAL-014, R-VAL-015 |
| audit_a2l_data | src/folio_a2l/audit.py | R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-015, R-VAL-011, R-VAL-012, R-VAL-013, R-VAL-014, R-VAL-015 |
| analyze_a2l | src/folio_a2l/audit.py | R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-015, R-VAL-013, R-VAL-014, R-VAL-015 |
