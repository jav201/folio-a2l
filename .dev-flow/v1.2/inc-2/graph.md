# folio-a2l v1.2 inc-2 graph

## Nodes

_bitmask_byte_bits
req: R-VAL-011
in: int address; int byte_length; str endian; int bit_mask
out: dict[int, int] | None byte_bits
func: maps a positive scalar BIT_MASK (byte_length in 1..8 and bit_mask.bit_length() <= 8*byte_length) onto concrete ECU byte addresses honoring MSB_LAST/LITTLE_ENDIAN, MSB_FIRST/BIG_ENDIAN, MSB_FIRST_MSW_LAST, and MSB_LAST_MSW_FIRST, returning None as a fail-safe full-span marker on oversized arrays, overflowing masks, or unknown byte orders without large-shift allocation
module: src/folio_a2l/audit.py
examples: (T-1) `address=0x1000, byte_length=2, endian="MSB_LAST", bit_mask=0x00FF` -> `{0x1000: 0xFF}`; (T-2) `address=0x1000, byte_length=4, endian="MSB_FIRST_MSW_LAST", bit_mask=0x12345678` -> `{0x1000: 0x56, 0x1001: 0x78, 0x1002: 0x12, 0x1003: 0x34}`; (T-3) `byte_length=1000000000, bit_mask=1` -> `None`

_classify_overlap_pair
req: R-A2L-009, R-VAL-011, R-VAL-012, R-VAL-014
in: dict[str, Any] a; dict[str, Any] b; str seg_name
out: tuple[str, str, str] | None classified
func: exhaustively classifies two same-scope overlapping symbols, returning None for same-name duplicates or disjoint BIT_MASK footprints, or `(severity, code, ste100_message)` across ADDR_BITFIELD_VIEW, ADDR_OVERLAP_BITFIELD_RW, ADDR_OVERLAP_ALIAS, ADDR_SUBVIEW (requiring strict enclosure), ADDR_OVERLAP_CAL_EXACT, ADDR_OVERLAP_PARTIAL_MEAS, and ADDR_OVERLAP_PARTIAL with concrete hex spans, byte counts, and masks
module: src/folio_a2l/audit.py
examples: (T-4) two UBYTE symbols at `0x1000` with `bit_mask=0x01` and `bit_mask=0x02` -> `None`; (T-5) writable CURVE `[0x810000..0x810010)` overlapping VALUE `[0x810008..0x81000C)` -> `("ERROR", "ADDR_OVERLAP_PARTIAL", ...)` containing `"0x00810000"` and `"4 B"`; (T-6) non-enclosed referenced AXIS_PTS partially crossing CURVE -> `("ERROR", "ADDR_OVERLAP_PARTIAL", ...)`

_detect_overlaps
req: R-A2L-009, R-VAL-011, R-VAL-012, R-VAL-014, R-VAL-015
in: list[dict[str, Any]] spans
out: tuple[dict[int, int], dict[int, str], dict[int, tuple[str, ...]], list[AuditFinding], dict[str, int]] overlap_result
func: groups non-virtual spans by `(module_index, address_extension)`, collapses exact-span equivalence classes in O(N) and counts staggered unmasked overlaps in O(N log N) with three bounded 200-entry severity buffers, tracks actionable overlap counts separately from INFO aliases, prioritizes ERROR before WARNING before INFO up to 200 findings plus one INFO FINDINGS_TRUNCATED on overflow, and records exact uncapped stats
module: src/folio_a2l/audit.py
examples: (T-7) 32 disjoint 1-bit flags at `0x40001000` -> `findings == []`, `stats["total_overlap_pairs"] == 0`; (T-8) 5000 writable symbols piled at `0x80001000` -> completes in < 1s with 200 findings plus 1 `INFO` `FINDINGS_TRUNCATED` and `stats["total_overlap_pairs"] == 12497500`

audit_a2l_data
req: R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-015, R-VAL-011, R-VAL-012, R-VAL-013, R-VAL-014, R-VAL-015
in: list[dict[str, Any]] raw_symbols; list[dict[str, Any]] seg_defs; list[HierarchyNode] groups; list[HierarchyNode] functions; dict[str, list[str]] sym_groups; dict[str, list[str]] sym_funcs; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw; list[tuple[int | None, str]] parse_errors; dict[str, dict[str, Any]] | None compu_tabs_raw = None; dict[tuple[int, str], dict[str, Any]] | None scoped_compu = None; dict[tuple[int, str], dict[str, Any]] | None scoped_tabs = None; dict[tuple[int, str], dict[str, Any]] | None scoped_layouts = None; dict[tuple[int, str], list[str]] | None scoped_sym_groups = None; dict[tuple[int, str], list[str]] | None scoped_sym_funcs = None; list[dict[str, Any]] | None modules_meta = None; ProtocolReport | None protocol = None; list[tuple[int, str]] | None includes = None; list[ParserDiagnostic] | None parser_diagnostics = None; int | None parse_error_total = None; dict[str, int] | None audit_stats = None
out: tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]] audited
func: audits `(module_index, address_extension)` segments (NO_MEMORY_SEGMENTS on non-empty 0-segment modules, UNMAPPED_ADDR with bounded ECU_CALIBRATION_OFFSET, SEGMENT_OVERFLOW, bounded SEGMENT_OVERLAP), virtual and UNLINKED_ZERO_ADDR rules, deduplicated INVALID_ADDR, scoped classified overlaps, per-module case-sensitive DUPLICATE_SYMBOL and CASE_COLLISION_SYMBOL, complete mandatory and hierarchy references including CURVE_AXIS_REF and SUB_GROUP/SUB_FUNCTION, module-scoped orphans across TYPEDEF/OVERWRITE/S_REC_LAYOUT, UNRESOLVED_INCLUDE, UNKNOWN_SIZE, INVERTED_LIMITS, and unified 200-capped PARSE_ERROR with separate INFO FINDINGS_TRUNCATED sorted deterministically
module: src/folio_a2l/audit.py
examples: (T-9) module with 0 segments and 5 addressed symbols -> 1 `INFO` `NO_MEMORY_SEGMENTS`, 0 `UNMAPPED_ADDR`, `unmapped_ranges == []`; (T-10) symbol `[0x8100F0..0x810110)` in segment `[0x810000..0x810100)` -> `ERROR` `SEGMENT_OVERFLOW` citing `0x00810100` and `16 B`

analyze_a2l
req: R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-015, R-VAL-013, R-VAL-014, R-VAL-015
in: str | os.PathLike[str] path; int max_bytes = DEFAULT_MAX_A2L_BYTES
out: A2LReport report
func: validates input path, reads bounded raw bytes, runs detect_binary_or_utf16, strips UTF-8 BOM and normalizes newlines, runs comment stripping with error_stats, extract_includes on comment-stripped text, build_section_tree with error_stats, module-scoped metadata/segment/compu/layout/symbol/hierarchy/protocol extraction with typed diagnostics, and audit_a2l_data, returning a sanitized strict-JSON-safe A2LReport carrying exact uncapped overlap, alias, and parse error totals
module: src/folio_a2l/audit.py
examples: (T-11) UTF-16 BOM A2L file -> `PARSE_ERROR` at line 1 without exception; (T-12) production A2L with 32 disjoint BIT_MASK flags, 1 `/include "defs.a2l"`, 1 commented `/* /include "x.a2l" */`, and 1 partial writable overlap -> `actionable_overlap_symbols == 2`, `total_overlap_pairs == 1`, 1 `UNRESOLVED_INCLUDE` WARNING, and 1 `ADDR_OVERLAP_PARTIAL` ERROR
