# Cases, audit

## Scoped address overlap detection and bounded classification

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-009/1 | T-7: 32 disjoint 1-bit `BIT_MASK` flags at `0x40001000` in one module and extension yield zero overlap findings, `total_overlap_pairs == 0`, `actionable_overlap_symbols == 0`, and `seg.overlap_count == 0` | tests/test_v12_inc2_audit.py::test_r_a2l_009_1_disjoint_bitmask_32_flags_clean | full |
| R-A2L-009/2 | Writable symbols at `0x80001000` in separate modules or distinct `ECU_ADDRESS_EXTENSION` values emit zero overlaps while same-module same-extension peers at `0x80002000` emit `WARNING` `ADDR_OVERLAP_CAL_EXACT` | tests/test_v12_inc2_audit.py::test_r_a2l_009_2_cross_module_and_extension_isolated | full |
| R-A2L-009/3 | Half-open adjacent spans `[0x80001000..0x80001004)` and `[0x80001004..0x80001008)` in the same module and extension emit zero overlap findings and zero segment overlap count | tests/test_v12_inc2_audit.py::test_r_a2l_009_3_adjacent_non_overlapping_clean | full |
| R-A2L-009/4 | Two unmapped non-virtual symbols at `0x0` emit `WARNING` `UNLINKED_ZERO_ADDR` with zero overlaps, whereas two writable symbols at `0x0` inside a segment covering `0x0` emit an overlap finding | tests/test_v12_inc2_audit.py::test_r_a2l_009_4_unlinked_zero_exempt_vs_mapped_zero | full |
| R-A2L-009/5 | Segment holding one `INFO` alias pair and one `ERROR` partial pair sets `seg.overlap_count == 2`, keeps `INFO` codes out of `issue_codes`, orders `ERROR` before `INFO` in `overlap_with`, and splits actionable vs alias symbol totals | tests/test_v12_inc2_audit.py::test_r_a2l_009_5_actionable_segment_count_and_issue_codes_exclude_info | full |
| R-A2L-009/6 | Same-name duplicate symbol declared twice at `0x80001000` in the same module emits `ERROR` `DUPLICATE_SYMBOL` and zero self-overlap findings | tests/test_v12_inc2_audit.py::test_r_a2l_009_6_duplicate_name_no_self_overlap | full |
| R-A2L-009/7 | T-8: 5,000 writable symbols piled at `0x80001000` complete under 1 s with 200 findings, 1 `INFO` `FINDINGS_TRUNCATED`, `total_overlap_pairs == 12497500`, `len(overlap_with) == 16`, and 250 `INFO` aliases plus 2 `ERROR` overlaps retain both `ERROR` findings in the 200 cap | tests/test_v12_inc2_audit.py::test_r_a2l_009_7_finding_peer_caps_priority_and_pileup_speed | full |

## Virtual, unlinked zero-address, segment-boundary, and unmapped detection

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-010/1 | Virtual `CHARACTERISTIC` (`VIRTUAL_CHARACTERISTIC`, `DEPENDENT_CHARACTERISTIC`, `VIRTUAL`) and virtual `MEASUREMENT` at `0x0` or outside segments emit zero address, unmapped, overflow, or overlap findings | tests/test_v12_inc2_audit.py::test_r_a2l_010_1_virtual_symbols_clean | full |
| R-A2L-010/2 | Non-virtual `CHARACTERISTIC` and `MEASUREMENT` at `0x0` when no segment covers `0x0` emit `WARNING` `UNLINKED_ZERO_ADDR` with zero `UNMAPPED_ADDR` and empty `unmapped_ranges` | tests/test_v12_inc2_audit.py::test_r_a2l_010_2_unlinked_zero_addr_warning | full |
| R-A2L-010/3 | Non-virtual symbol at `0x0` inside a segment covering `[0x0..0x1000)` maps cleanly to that segment with zero `UNLINKED_ZERO_ADDR` or `UNMAPPED_ADDR` | tests/test_v12_inc2_audit.py::test_r_a2l_010_3_zero_covered_by_segment_mapped | full |
| R-A2L-010/4 | Parser-rejected negative or 64-bit-overflow ECU address emits one deduplicated `ERROR` `INVALID_ADDR`, and `ECU_CALIBRATION_OFFSET` underflow or `>= 2^64` overflow emits `ERROR` `INVALID_ADDR` | tests/test_v12_inc2_audit.py::test_r_a2l_010_4_invalid_addr_and_cal_offset_overflow_error | full |
| R-A2L-010/5 | Omitted optional `ECU_ADDRESS` on `MEASUREMENT` emits `WARNING` `MISSING_ADDR`, whereas missing non-invalid address on `CHARACTERISTIC` or `AXIS_PTS` emits `ERROR` `MISSING_ADDR` | tests/test_v12_inc2_audit.py::test_r_a2l_010_5_missing_addr_meas_warning_vs_char_axis_error | full |
| R-A2L-010/6 | T-9: Module with zero segments and five addressed symbols emits exactly one `INFO` `NO_MEMORY_SEGMENTS`, zero `UNMAPPED_ADDR`, and empty `unmapped_ranges`, while a sibling module with segments still audits `UNMAPPED_ADDR` | tests/test_v12_inc2_audit.py::test_r_a2l_010_6_no_memory_segments_single_info_nonempty_only | full |
| R-A2L-010/7 | Module `ECU_CALIBRATION_OFFSET` maps shifted `CHARACTERISTIC` and `AXIS_PTS` into segment while preserving declared `address`, leaves `MEASUREMENT` unshifted as `UNMAPPED_ADDR`, and clusters out-of-segment addresses with 4096-byte gap | tests/test_v12_inc2_audit.py::test_r_a2l_010_7_unmapped_clustered_with_cal_offset | full |
| R-A2L-010/8 | T-10: Symbol `[0x008100F0..0x00810110)` in segment `[0x00810000..0x00810100)` emits `ERROR` `SEGMENT_OVERFLOW` with clamped occupancy, while symbol ending exactly at `0x00810100` stays clean | tests/test_v12_inc2_audit.py::test_r_a2l_010_8_segment_overflow_error | full |
| R-A2L-010/9 | Overlapping segments in same module and extension emit `WARNING` `SEGMENT_OVERLAP`, distinct non-None mirror offsets and cross-module or cross-extension segments stay clean, and 22 overlapping segments cap at 200 plus 1 `INFO` `FINDINGS_TRUNCATED` | tests/test_v12_inc2_audit.py::test_r_a2l_010_9_segment_overlap_warning_mirror_and_cap | full |
| R-A2L-010/10 | Module with zero segments and either zero symbols or only virtual symbols emits zero `NO_MEMORY_SEGMENTS` and zero `UNMAPPED_ADDR` findings | tests/test_v12_inc2_audit.py::test_r_a2l_010_10_empty_and_virtual_only_module_clean | full |

## Per-module case-sensitive duplicates and complete reference integrity

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-011/1 | Identical symbol name declared twice in the same module at distinct addresses emits `ERROR` `DUPLICATE_SYMBOL` and zero `CASE_COLLISION_SYMBOL` | tests/test_v12_inc2_audit.py::test_r_a2l_011_1_exact_duplicate_symbol_error | full |
| R-A2L-011/2 | Case-only symbol collision `EngineRpm` vs `enginerpm` in the same module emits `WARNING` `CASE_COLLISION_SYMBOL` and zero `DUPLICATE_SYMBOL` | tests/test_v12_inc2_audit.py::test_r_a2l_011_2_case_collision_symbol_warning | full |
| R-A2L-011/3 | Exact same symbol name and case-variant declared across separate modules emit zero `DUPLICATE_SYMBOL` and zero `CASE_COLLISION_SYMBOL` findings | tests/test_v12_inc2_audit.py::test_r_a2l_011_3_cross_module_same_name_clean | full |
| R-A2L-011/4 | Missing `COMPU_METHOD` across symbol, `AXIS_DESCR`, `TYPEDEF`, `OVERWRITE`, or cross-module emits `ERROR` `MISSING_COMPU` while `NO_COMPU_METHOD` stays clean; missing `RECORD_LAYOUT` across symbol, `TYPEDEF`, and `S_REC_LAYOUT` emits `ERROR` `MISSING_LAYOUT` | tests/test_v12_inc2_audit.py::test_r_a2l_011_4_missing_compu_and_layout_error | full |
| R-A2L-011/5 | Undefined `COMPU_TAB_REF` and undefined `STATUS_STRING_REF` on `COMPU_METHOD` each emit `ERROR` `MISSING_COMPU_TAB`, while valid same-module table references stay clean | tests/test_v12_inc2_audit.py::test_r_a2l_011_5_missing_compu_tab_and_status_ref_error | full |
| R-A2L-011/6 | Undefined `AXIS_PTS_REF` and `CURVE_AXIS_REF` emit `ERROR` `MISSING_AXIS_REF`, while references to same-module `AXIS_PTS` and `CURVE` `CHARACTERISTIC` resolve cleanly | tests/test_v12_inc2_audit.py::test_r_a2l_011_6_missing_axis_ref_and_curve_axis_valid | full |
| R-A2L-011/7 | Undefined `TYPEDEF_*` referenced by `INSTANCE` or `STRUCTURE_COMPONENT` emits `ERROR` `MISSING_TYPEDEF`, while same-module defined typedefs stay clean | tests/test_v12_inc2_audit.py::test_r_a2l_011_7_missing_typedef_error | full |
| R-A2L-011/8 | `GROUP` and `FUNCTION` member lists referencing valid same-module `CHARACTERISTIC`, `MEASUREMENT`, `AXIS_PTS`, `INSTANCE`, and `BLOB` names emit zero `BROKEN_REF` | tests/test_v12_inc2_audit.py::test_r_a2l_011_8_instance_and_blob_group_refs_clean | full |
| R-A2L-011/9 | Unresolved `SUB_GROUP` and `SUB_FUNCTION` child names emit `WARNING` `BROKEN_REF`, while valid same-module child groups and functions resolve cleanly | tests/test_v12_inc2_audit.py::test_r_a2l_011_9_broken_subgroup_and_subfunction_warning | full |
| R-A2L-011/10 | Unresolved `GROUP` and `FUNCTION` member names and cross-module member references emit `WARNING` `BROKEN_REF` | tests/test_v12_inc2_audit.py::test_r_a2l_011_10_broken_member_warning | full |

## Module-scoped orphan definitions and deterministic audit ordering

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-012/1 | Unused `COMPU_METHOD` or one referenced only in another module emits `INFO` `ORPHAN_COMPU` with `unused is True` and `ref_count == 0`, while same-module referenced method has zero orphan finding | tests/test_v12_inc2_audit.py::test_r_a2l_012_1_orphan_compu_info_module_scoped | full |
| R-A2L-012/2 | Unused `RECORD_LAYOUT` emits `INFO` `ORPHAN_LAYOUT` with `unused is True` and `ref_count == 0`, while same-module used layout stays clean | tests/test_v12_inc2_audit.py::test_r_a2l_012_2_orphan_layout_info_module_scoped | full |
| R-A2L-012/3 | Unused `COMPU_TAB`, `COMPU_VTAB`, and `COMPU_VTAB_RANGE` emit `INFO` `ORPHAN_COMPU_TAB`, while tabs linked by `COMPU_TAB_REF` or `STATUS_STRING_REF` in same module stay clean | tests/test_v12_inc2_audit.py::test_r_a2l_012_3_orphan_compu_tab_info_module_scoped | full |
| R-A2L-012/4 | `COMPU_METHOD` and `RECORD_LAYOUT` referenced exclusively by `TYPEDEF_*` or `OVERWRITE` blocks suppress `ORPHAN_COMPU` and `ORPHAN_LAYOUT` with `unused is False` | tests/test_v12_inc2_audit.py::test_r_a2l_012_4_typedef_and_overwrite_refs_suppress_orphan | full |
| R-A2L-012/5 | `RECORD_LAYOUT` referenced exclusively by same-module `MOD_COMMON` `S_REC_LAYOUT` suppresses `ORPHAN_LAYOUT` with `unused is False`, without suppressing another module | tests/test_v12_inc2_audit.py::test_r_a2l_012_5_s_rec_layout_suppresses_orphan | full |
| R-A2L-012/6 | Mixed `ERROR`, `WARNING`, and `INFO` findings across shuffled forward and reversed inputs sort identically by `(SEVERITY_RANK, code, symbol, line or 0, message)` | tests/test_v12_inc2_audit.py::test_r_a2l_012_6_deterministic_5_tuple_sort | full |

## Bounded syntax, binary, and hostile-input audit reporting

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-015/1 | ASAP2 input nested 35 levels deep finishes without raising and emits `ERROR` `PARSE_ERROR` with a positive 1-based line number | tests/test_v12_inc2_audit.py::test_r_a2l_015_1_deep_nesting_33_plus_parse_error | full |
| R-A2L-015/2 | Unmatched `/begin`, stray `/end`, and truncated block header finish without raising and emit `ERROR` `PARSE_ERROR` findings with exact 1-based line numbers | tests/test_v12_inc2_audit.py::test_r_a2l_015_2_unmatched_begin_stray_end_and_malformed_header | full |
| R-A2L-015/3 | Unterminated block comment and unterminated double-quoted string finish without raising and emit `ERROR` `PARSE_ERROR` at exact opening 1-based line numbers | tests/test_v12_inc2_audit.py::test_r_a2l_015_3_unterminated_comment_and_string | full |
| R-A2L-015/4 | Stray closing comment delimiter outside comments and strings finishes without raising and emits `ERROR` `PARSE_ERROR` at exact 1-based line number | tests/test_v12_inc2_audit.py::test_r_a2l_015_4_stray_comment_close | full |
| R-A2L-015/5 | T-11: UTF-16 BOM input and UTF-8 input with embedded NUL bytes finish without raising, emit `ERROR` `PARSE_ERROR` at line 1, and leak zero NUL bytes downstream | tests/test_v12_inc2_audit.py::test_r_a2l_015_5_utf16_and_nul_parse_error | full |
| R-A2L-015/6 | 250 syntax errors and synthetic `line=None` truncation sentinels emit exactly 200 `ERROR` `PARSE_ERROR` findings with sentinels stripped plus 1 separate `INFO` `FINDINGS_TRUNCATED` | tests/test_v12_inc2_audit.py::test_r_a2l_015_6_parse_error_cap_200_separate_truncation | full |

## Byte-order-aware bitmask exemption and bitfield overlap classification

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-011/1 | T-1 and T-4: `_bitmask_byte_bits(0x1000, 2, "MSB_LAST", 0x00FF) == {0x1000: 0xFF}` and two writable symbols at `0x40001000` with `BIT_MASK` `0x01` and `0x02` emit zero findings | tests/test_v12_inc2_audit.py::test_r_val_011_1_disjoint_bitmask_same_addr_clean | full |
| R-VAL-011/2 | T-2: All four ASAP2 byte orders (`MSB_LAST`, `MSB_FIRST`, `MSB_FIRST_MSW_LAST`, `MSB_LAST_MSW_FIRST`) map exact memory byte masks and prove endian-aware disjointness vs collision end to end | tests/test_v12_inc2_audit.py::test_r_val_011_2_four_endian_multibyte_masks | full |
| R-VAL-011/3 | T-3: `_bitmask_byte_bits` returns `None` immediately for `byte_length=1000000000`, `byte_length=9`, overflowing mask, odd MSW length, and unknown endian; oversized or unknown-endian masked containers fail safe without false exemption | tests/test_v12_inc2_audit.py::test_r_val_011_3_oversized_array_and_unknown_size_failsafe | full |
| R-VAL-011/4 | Unmasked read-only parent `MEASUREMENT` enclosing a masked bitfield child (read-only or writable) emits `INFO` `ADDR_BITFIELD_VIEW` with zero actionable overlap pairs | tests/test_v12_inc2_audit.py::test_r_val_011_4_readonly_parent_plus_bitfield_info | full |
| R-VAL-011/5 | Two masked symbols sharing at least one bit where both are read-only or only one is writable emit `INFO` `ADDR_BITFIELD_VIEW` with zero actionable overlap pairs | tests/test_v12_inc2_audit.py::test_r_val_011_5_shared_bits_at_most_one_writable_info | full |
| R-VAL-011/6 | Unmasked writable parent enclosing a writable bitfield emits `WARNING` `ADDR_OVERLAP_BITFIELD_RW`, whereas non-enclosed partial overlap with a masked symbol falls through to `ERROR` `ADDR_OVERLAP_PARTIAL` | tests/test_v12_inc2_audit.py::test_r_val_011_6_writable_parent_plus_writable_bitfield_warning | full |
| R-VAL-011/7 | Two writable symbols with overlapping `BIT_MASK` (`0x0F` and `0x06`) at the same address emit `WARNING` `ADDR_OVERLAP_BITFIELD_RW` with actionable counts | tests/test_v12_inc2_audit.py::test_r_val_011_7_two_rw_overlapping_masks_warning | full |

## Conflict versus informational alias and subview overlap classification

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-012/1 | Exact-span writable `CHARACTERISTIC` (or `AXIS_PTS`) plus read-only `MEASUREMENT` mirror emits `INFO` `ADDR_OVERLAP_ALIAS` and zero actionable pairs | tests/test_v12_inc2_audit.py::test_r_val_012_1_char_plus_meas_mirror_info | full |
| R-VAL-012/2 | Exact-span writable symbols sharing matching `SYMBOL_LINK` and offset emit `INFO` `ADDR_OVERLAP_ALIAS`, while mismatched `SYMBOL_LINK` offsets emit `WARNING` `ADDR_OVERLAP_CAL_EXACT` | tests/test_v12_inc2_audit.py::test_r_val_012_2_shared_symbol_link_alias_info | full |
| R-VAL-012/3 | Exact-span read-only `MEASUREMENT` pair and read-only `CHARACTERISTIC` pair without `SYMBOL_LINK` emit `INFO` `ADDR_OVERLAP_ALIAS` and zero actionable pairs | tests/test_v12_inc2_audit.py::test_r_val_012_3_readonly_exact_pair_info | full |
| R-VAL-012/4 | Strictly enclosed referenced `AXIS_PTS` inside parent `CURVE` and strictly enclosed `SYMBOL_LINK` struct or array member inside parent emit `INFO` `ADDR_SUBVIEW` | tests/test_v12_inc2_audit.py::test_r_val_012_4_enclosed_axis_or_struct_subview_info | full |
| R-VAL-012/5 | T-6: Non-enclosed referenced `AXIS_PTS` partially crossing its referencing `CURVE` emits `ERROR` `ADDR_OVERLAP_PARTIAL` and never `INFO` `ADDR_SUBVIEW` | tests/test_v12_inc2_audit.py::test_r_val_012_5_non_enclosed_axis_partial_error | full |
| R-VAL-012/6 | Exact-span unrelated writable `CHARACTERISTIC` pair, `CHARACTERISTIC` plus `READ_WRITE` `MEASUREMENT`, and unrelated RW plus RO `CHARACTERISTIC` pair emit `WARNING` `ADDR_OVERLAP_CAL_EXACT` | tests/test_v12_inc2_audit.py::test_r_val_012_6_exact_unrelated_rw_cal_warning | full |
| R-VAL-012/7 | Partial-span overlap strictly between two read-only `MEASUREMENT` symbols emits `WARNING` `ADDR_OVERLAP_PARTIAL_MEAS` | tests/test_v12_inc2_audit.py::test_r_val_012_7_partial_readonly_meas_warning | full |
| R-VAL-012/8 | T-5: Unrelated partial overlaps involving a `CHARACTERISTIC`, `AXIS_PTS`, or `READ_WRITE` `MEASUREMENT` emit `ERROR` `ADDR_OVERLAP_PARTIAL` | tests/test_v12_inc2_audit.py::test_r_val_012_8_partial_cal_or_rw_meas_error | full |

## Include notices, unknown size, inverted limits, and parser diagnostic surfacing

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-013/1 | Quoted and unquoted `/include` directives for non-existent paths emit `WARNING` `UNRESOLVED_INCLUDE` with exact 1-based line numbers and zero filesystem reads | tests/test_v12_inc2_audit.py::test_r_val_013_1_unresolved_include_warning | full |
| R-VAL-013/2 | T-12: Block-commented, line-commented, and string-quoted `/include` directives are ignored while one live `/include "real.a2l"` emits exactly one `WARNING` `UNRESOLVED_INCLUDE` | tests/test_v12_inc2_audit.py::test_r_val_013_2_commented_include_ignored | full |
| R-VAL-013/3 | Non-virtual symbol with unresolvable byte size sets `size_unknown is True` and emits `WARNING` `UNKNOWN_SIZE` at its 1-based line number | tests/test_v12_inc2_audit.py::test_r_val_013_3_unknown_size_warning_nonvirtual | full |
| R-VAL-013/4 | Virtual `CHARACTERISTIC` without a valid `RECORD_LAYOUT` keeps `size_unknown is False` and emits zero `UNKNOWN_SIZE` findings | tests/test_v12_inc2_audit.py::test_r_val_013_4_virtual_no_unknown_size | full |
| R-VAL-013/5 | Symbols with finite decimal `100.5 > 10.0` or hex `0x100 > 0x10` inverted limits emit `WARNING` `INVERTED_LIMITS` at exact 1-based line numbers | tests/test_v12_inc2_audit.py::test_r_val_013_5_inverted_limits_and_hex_warning | full |
| R-VAL-013/6 | Symbols with equal, ordered, non-numeric, or non-finite (`nan`, `inf`, `-inf`) limits emit zero `INVERTED_LIMITS` findings without raising | tests/test_v12_inc2_audit.py::test_r_val_013_6_equal_or_nonfinite_limits_clean | full |
| R-VAL-013/7 | Duplicate `COMPU_METHOD`, `COMPU_VTAB`, and `RECORD_LAYOUT` in the same module emit `WARNING` `DUPLICATE_DEFINITION` with exact 1-based line numbers while cross-module duplicates stay clean | tests/test_v12_inc2_audit.py::test_r_val_013_7_duplicate_definition_warning | full |
| R-VAL-013/8 | `BIT_MASK 0`, non-power-of-two or `> 64` `ALIGNMENT_LONG`, and malformed blocks surface `ERROR` `INVALID_BIT_MASK`, `INVALID_ALIGNMENT`, and `PARSE_ERROR` with 1-based line numbers | tests/test_v12_inc2_audit.py::test_r_val_013_8_invalid_bitmask_and_alignment_surfaced | full |

## Concrete engineering finding messages

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-014/1 | T-5: Partial overlap between `CURVE` `[0x00810000..0x00810010)` and `VALUE` `[0x00810008..0x0081000C)` formats message citing exact hex spans and `4 B` shared byte count | tests/test_v12_inc2_audit.py::test_r_val_014_1_overlap_message_cites_spans_and_bytes | full |
| R-VAL-014/2 | Bitfield conflict and bitfield view messages cite exact hex bitmasks and symbol address | tests/test_v12_inc2_audit.py::test_r_val_014_2_bitfield_message_cites_hex_masks | full |
| R-VAL-014/3 | T-10: `SEGMENT_OVERFLOW` for `[0x008100F0..0x00810110)` in segment ending at `0x00810100` cites segment name, end bound `0x00810100`, and `16 B` overflow | tests/test_v12_inc2_audit.py::test_r_val_014_3_segment_overflow_cites_end_bounds | full |
| R-VAL-014/4 | `DUPLICATE_SYMBOL` and `CASE_COLLISION_SYMBOL` messages cite the exact prior 1-based declaration line number | tests/test_v12_inc2_audit.py::test_r_val_014_4_duplicate_message_cites_prior_line | full |
| R-VAL-014/5 | `UNRESOLVED_INCLUDE` message cites the exact sanitized include target path and 1-based line number | tests/test_v12_inc2_audit.py::test_r_val_014_5_include_message_cites_target_and_line | full |

## Separated truncation notices and exact uncapped report totals

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-015/1 | 25 writable symbols piled at `0x80001000` (300 pairs) emit exactly 200 overlap findings, 1 separate `INFO` `FINDINGS_TRUNCATED` notice, and `total_overlap_pairs == 300` | tests/test_v12_inc2_audit.py::test_r_val_015_1_overlap_cap_200_plus_separate_info_truncated | full |
| R-VAL-015/2 | 15 writable symbols (105 actionable pairs) plus 16 read-only symbols (120 alias pairs) emit 200 findings plus 1 `INFO` `FINDINGS_TRUNCATED` and report exact `total_overlap_pairs == 105` and `total_alias_pairs == 120` | tests/test_v12_inc2_audit.py::test_r_val_015_2_uncapped_overlap_and_alias_pair_totals | full |
| R-VAL-015/3 | Mixed graph with actionable-only, actionable-plus-alias, alias-only, and clean symbols reports disjoint exact `actionable_overlap_symbols == 3` and `alias_overlap_symbols == 3` | tests/test_v12_inc2_audit.py::test_r_val_015_3_actionable_vs_alias_symbol_totals | full |
| R-VAL-015/4 | 245 syntax errors emit exactly 200 `ERROR` `PARSE_ERROR` findings, 1 `INFO` `FINDINGS_TRUNCATED` notice, and `total_parse_errors == 245` | tests/test_v12_inc2_audit.py::test_r_val_015_4_parse_error_cap_200_uncapped_total | full |
| R-VAL-015/5 | 22 overlapping segments (231 pairs) emit exactly 200 `WARNING` `SEGMENT_OVERLAP` findings and 1 `INFO` `FINDINGS_TRUNCATED` notice | tests/test_v12_inc2_audit.py::test_r_val_015_5_segment_overlap_cap_200_plus_truncated | full |
| R-VAL-015/6 | Small A2L with 5 overlap pairs, 3 segment overlaps, and 2 parse errors emits zero `FINDINGS_TRUNCATED` notices while keeping exact uncapped report totals | tests/test_v12_inc2_audit.py::test_r_val_015_6_zero_truncation_notice_under_cap | full |
