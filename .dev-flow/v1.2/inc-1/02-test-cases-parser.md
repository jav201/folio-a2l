# Cases, parser

## Memory segments and interval-union occupancy

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-003/1 | Single valid 64-bit FLASH segment at `0x100000000` size 256 with two 32-byte symbols yields `occupied_bytes == 64`, 25 percent occupancy, lowercase region `flash`, and `region_counts["flash"] == 2` | tests/test_v12_inc1_parser.py::test_seg_single_64bit_occupancy_and_region | full |
| R-A2L-003/2 | Overlapping and nested symbol spans in a 64-bit segment yield exact clamped interval-union `occupied_bytes` strictly below naive summed symbol lengths | tests/test_v12_inc1_parser.py::test_seg_overlapping_symbols_interval_union | full |
| R-A2L-003/3 | Symbols straddling segment end clamp `occupied_bytes` to at most segment size and `occupancy_pct` to 50 percent and 100 percent within 0 to 100 | tests/test_v12_inc1_parser.py::test_seg_straddling_clamped_100pct | full |
| R-A2L-003/4 | Unsorted 32-bit and 64-bit segments across ROM, RAM, EEPROM, FLASH, and NOT_IN_ECU plus unmapped symbol sort ascending by base and tally lowercase `region_counts` | tests/test_v12_inc1_parser.py::test_seg_multi_sorted_and_region_counts | full |
| R-A2L-003/5 | Segment ending at exact 64-bit limit `1 << 64` is accepted while negative base, zero size, negative size, and end above `1 << 64` are ignored | tests/test_v12_inc1_parser.py::test_seg_invalid_bounds_ignored_64bit_limit | full |

## Binary and UTF-16 input detection

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-001/1 | T-2: UTF-16 LE BOM input records line-1 parse error stating ASAP2 requires UTF-8 or ASCII text and strips BOM and all NUL bytes from decoded output | tests/test_v12_inc1_parser.py::test_detect_utf16_le_bom | full |
| R-VAL-001/2 | UTF-16 BE BOM input records line-1 parse error stating ASAP2 requires UTF-8 or ASCII text and strips BOM and all NUL bytes from decoded output | tests/test_v12_inc1_parser.py::test_detect_utf16_be_bom | full |
| R-VAL-001/3 | T-3: UTF-32-like byte stream `b"\xff\xfe\x00\x00A\x00\x00\x00"` records line-1 error and strips every NUL byte while preserving `A` | tests/test_v12_inc1_parser.py::test_detect_utf32_like_nuls_stripped | full |
| R-VAL-001/4 | Raw UTF-8 bytes with embedded NUL byte record line-1 error and strip embedded NUL bytes from decoded text | tests/test_v12_inc1_parser.py::test_detect_embedded_nul_byte | full |
| R-VAL-001/5 | T-4: Clean UTF-8 input `b"ASAP2_VERSION 1 71\n"` decodes faithfully with zero parse errors | tests/test_v12_inc1_parser.py::test_detect_clean_utf8_zero_errors | full |

## Strict lexer comment and string termination checks

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-002/1 | T-5: Unterminated double-quoted string at EOF (single-line and multi-line) records exact opening 1-based line error without raising | tests/test_v12_inc1_parser.py::test_lexer_unterminated_string_at_eof | full |
| R-VAL-002/2 | Stray closing block-comment delimiter outside comments and strings records exact 1-based line error without raising | tests/test_v12_inc1_parser.py::test_lexer_stray_block_comment_close | full |
| R-VAL-002/3 | T-6: Flood of 250 stray closing delimiters with `max_errors=200` caps returned errors at 200 and reports `error_stats == {"total": 250, "omitted": 50}` | tests/test_v12_inc1_parser.py::test_lexer_stray_delimiter_flood_capped_with_stats | full |
| R-VAL-002/4 | Valid double-quoted strings containing escaped quotes and closing-comment tokens produce zero errors and preserve string literals | tests/test_v12_inc1_parser.py::test_lexer_valid_escaped_quote_clean | full |
| R-VAL-002/5 | Valid block comments and line comments containing closing delimiters produce zero errors and preserve newline count | tests/test_v12_inc1_parser.py::test_lexer_valid_comment_clean | full |

## Multi-line block directives and zero-IO include extraction

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-003/1 | T-7: Multi-line `/begin` and `/end` directives split across newlines and blank lines pair cleanly with zero errors while invalid pending directive targets emit parse errors | tests/test_v12_inc1_parser.py::test_tree_multiline_begin_and_end | full |
| R-VAL-003/2 | T-7: `/begin MODULE` with module identifier on the following line resolves `module_name` and tags module and child nodes | tests/test_v12_inc1_parser.py::test_tree_multiline_module_name_on_next_line | full |
| R-VAL-003/3 | T-7 and T-8: Quoted `/include "sub/common.a2l"` is stripped from enclosing section body lines and recorded with its 1-based line number | tests/test_v12_inc1_parser.py::test_include_quoted_extracted_no_leak | full |
| R-VAL-003/4 | T-8: Unquoted `/include bare.a2l` is stripped from enclosing section body lines and recorded with its 1-based line number | tests/test_v12_inc1_parser.py::test_include_unquoted_extracted_no_leak | full |
| R-VAL-003/5 | T-8: Quoted includes, multi-line string includes, `foo/include`, `/included`, and bare `/include` at EOL or EOF are ignored without error while valid token boundaries match | tests/test_v12_inc1_parser.py::test_include_string_and_token_boundary_ignored | full |
| R-VAL-003/6 | Hostile `/include` path with ANSI escapes, C0 controls, bidi marks, and over 256 characters is sanitized and capped at 256 chars with zero filesystem calls | tests/test_v12_inc1_parser.py::test_include_target_sanitized_zero_io | full |

## Per-module metadata and escape-aware version safety

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-004/1 | T-10: Quoted strings with escaped quotes holding `ASAP2_VERSION 9 99` are ignored while real top-level `ASAP2_VERSION 1 71` and escaped-backslash boundary match | tests/test_v12_inc1_parser.py::test_metadata_version_inside_escaped_quote_ignored | full |
| R-VAL-004/2 | T-9: Two modules `M0` and `M1` tag their own descendants with distinct `module_index` 0 and 1 and `module_name`, while sections outside modules carry `-1` | tests/test_v12_inc1_parser.py::test_sections_two_modules_distinct_tags | full |
| R-VAL-004/3 | T-9: Multi-line `MODULE` header name propagates to all nested children through both `build_section_tree` and manual-tree `flatten_sections` | tests/test_v12_inc1_parser.py::test_flatten_multiline_module_name_propagated | full |
| R-VAL-004/4 | T-10: Two modules keep separate `MOD_COMMON` settings, `MOD_PAR` metadata, and integer `ecu_calibration_offset` (`0` default in M0, `0x1000` in M1) | tests/test_v12_inc1_parser.py::test_metadata_per_module_mod_common_and_offset | full |
| R-VAL-004/5 | Legacy top-level metadata keys (`asap2_version`, `project_name`, `project_comment`, `header_comment`, `header_version`, `project_no`, `module_name`, `mod_common`, `mod_par`) remain preserved | tests/test_v12_inc1_parser.py::test_metadata_legacy_top_level_preserved | full |

## 64-bit memory segments, memory layouts, and address extensions

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-005/1 | T-11: 64-bit `MEMORY_SEGMENT` above 4 GiB and at exact `1 << 64` end address are accepted and sorted ascending by base | tests/test_v12_inc1_parser.py::test_memseg_64bit_accepted | full |
| R-VAL-005/2 | `MEMORY_SEGMENT` overflowing `1 << 64` is rejected and recorded as a `MALFORMED_BLOCK` diagnostic | tests/test_v12_inc1_parser.py::test_memseg_overflow_above_64bit_rejected | full |
| R-VAL-005/3 | T-11: Legacy `MEMORY_LAYOUT` blocks map `PRG_CODE` and `PRG_DATA` to `FLASH`, `PRG_RESERVED` to `RAM`, other to `UNKNOWN` with deterministic `f"{prg}_0x{base:X}"` naming and `source == "MEMORY_LAYOUT"` | tests/test_v12_inc1_parser.py::test_memseg_memory_layout_deterministic_name | full |
| R-VAL-005/4 | T-11: `ECU_ADDRESS_EXTENSION 3` after `-1 -1` sets `address_extension == 3` with `offset is None`, and explicit offset plus `ADDRESS_EXTENSION` both parse cleanly | tests/test_v12_inc1_parser.py::test_memseg_address_extension_no_offset_bleed | full |
| R-VAL-005/5 | Segments and memory layouts declared in two modules each carry their enclosing `module_index` and `module_name` | tests/test_v12_inc1_parser.py::test_memseg_module_tagged | full |
| R-VAL-005/6 | T-11: Truncated `MEMORY_SEGMENT`, truncated `MEMORY_LAYOUT`, zero-size, and negative-base blocks are omitted and append `MALFORMED_BLOCK` diagnostics | tests/test_v12_inc1_parser.py::test_memseg_malformed_diagnostic | full |

## Symbol attributes, nested bit operations, and invalid-address rejection

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-006/1 | `BIT_MASK 0x0C` and inline `BIT_OPERATION RIGHT_SHIFT 2` are preserved on `CHARACTERISTIC` and `MEASUREMENT` symbols | tests/test_v12_inc1_parser.py::test_sym_bitmask_and_inline_bitop | full |
| R-VAL-006/2 | T-16: Nested `/begin BIT_OPERATION` sub-blocks `RIGHT_SHIFT`, `SIGN_EXTEND`, and `LEFT_SHIFT` produce exact `bit_operation` strings | tests/test_v12_inc1_parser.py::test_sym_nested_bitop_subblocks | full |
| R-VAL-006/3 | T-16: `ECU_ADDRESS_EXTENSION` integer is preserved on `CHARACTERISTIC`, `MEASUREMENT`, and `AXIS_PTS`, defaulting to `0` when omitted | tests/test_v12_inc1_parser.py::test_sym_address_extension_extracted | full |
| R-VAL-006/4 | `ADDRESS_TYPE` values (`PLONG`, `PWORD`, `DIRECT`) are preserved on symbols, defaulting to `"DIRECT"` when omitted | tests/test_v12_inc1_parser.py::test_sym_address_type_extracted | full |
| R-VAL-006/5 | T-16: `SYMBOL_LINK "s.x" 4` extracts `symbol_link == "s.x"` and `symbol_link_offset == 4`, zero offset yields `0`, and omitted link yields `None` | tests/test_v12_inc1_parser.py::test_sym_symbol_link_and_offset_extracted | full |
| R-VAL-006/6 | T-16: `VIRTUAL`, `VIRTUAL_CHARACTERISTIC`, and `DEPENDENT_CHARACTERISTIC` mark `virtual is True` while ordinary symbols remain `False` | tests/test_v12_inc1_parser.py::test_sym_dependent_and_virtual_marked | full |
| R-VAL-006/7 | T-17: Negative, non-integer, and `>= 1 << 64` ECU addresses set `address=None`, `address_invalid=True`, and emit `INVALID_ADDR`, while omitted optional measurement address leaves `address_invalid=False` | tests/test_v12_inc1_parser.py::test_sym_negative_or_overflow_addr_rejected | full |
| R-VAL-006/8 | `BIT_MASK 0` and `BIT_MASK -4` set `bit_mask=None` and emit `INVALID_BIT_MASK` diagnostics | tests/test_v12_inc1_parser.py::test_sym_nonpositive_bitmask_diagnostic | full |
| R-VAL-006/9 | Truncated `CHARACTERISTIC`, `MEASUREMENT`, and `AXIS_PTS` headers emit `MALFORMED_BLOCK` diagnostics and valid symbols retain `module_index` and `module_name` | tests/test_v12_inc1_parser.py::test_sym_truncated_header_diagnostic | full |

## Structured record-layout parsing and position-ordered aligned sizing

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-007/1 | T-13: Out-of-order `FNC_VALUES 3 ULONG`, `AXIS_PTS_X 2 UWORD`, `NO_AXIS_PTS_X 1 UBYTE` with `ALIGNMENT_WORD 2`, `ALIGNMENT_LONG 4` on 2-pt `STD_AXIS` CURVE yields `(16, False, "")` | tests/test_v12_inc1_parser.py::test_sizing_out_of_order_positions_sorted | full |
| R-VAL-007/2 | `RECORD_LAYOUT` alignment overrides `MOD_COMMON` alignment in both directions while `MOD_COMMON` alignment applies when layout omits that class | tests/test_v12_inc1_parser.py::test_sizing_layout_alignment_overrides_mod_common | full |
| R-VAL-007/3 | Invalid alignments (`0`, `3`, `-2`, `128`) emit `INVALID_ALIGNMENT` diagnostics, are omitted safely, and never cause a crash during byte sizing | tests/test_v12_inc1_parser.py::test_sizing_invalid_alignment_rejected_safely | full |
| R-VAL-007/4 | Undeclared alignment class defaults to packed 1-byte stride (`UBYTE` + `ULONG` yields 5 bytes, not 8) | tests/test_v12_inc1_parser.py::test_sizing_packed_default_for_undeclared_class | full |
| R-VAL-007/5 | `RESERVED`, `OFFSET_X`, `DIST_OP_X`, `SHIFT_OP_X`, `IDENTIFICATION`, `SRC_ADDR_X`, `RIP_ADDR_W`, `NO_AXIS_PTS_X`, and `NO_RESCALE_X` contribute exact byte spans in position order | tests/test_v12_inc1_parser.py::test_sizing_reserved_and_metadata_fields | full |
| R-VAL-007/6 | `AXIS_RESCALE_X` arity-5 doubles rescale pairs for direct storage and honors pointer `AddrType` at argument index 4 | tests/test_v12_inc1_parser.py::test_sizing_axis_rescale_pair_doubled | full |
| R-VAL-007/7 | 2D MAP with inline `STD_AXIS` X and Y counts, headers, axis vectors, and value grid computes exact combined byte length | tests/test_v12_inc1_parser.py::test_sizing_std_axis_inline_header_and_points | full |

## Indirect pointers, fixed axis counts, and shared axis references

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-008/1 | Whole-symbol `ADDRESS_TYPE PLONG` on a multi-element MAP sizes to 4 bytes (and `PBYTE` 1, `PLONGLONG` 8) rather than full element span | tests/test_v12_inc1_parser.py::test_sizing_symbol_level_plong_4_bytes | full |
| R-VAL-008/2 | T-14: Component-level `NO_AXIS_PTS_X 1 UWORD` plus `FNC_VALUES 2 UWORD ROW_DIR PLONG` sizes to `(6, False, "")` regardless of axis count | tests/test_v12_inc1_parser.py::test_sizing_component_level_plong_with_header | full |
| R-VAL-008/3 | Symbol-level and component-level `PWORD` indirect address types size to 2 bytes | tests/test_v12_inc1_parser.py::test_sizing_pword_pointer_2_bytes | full |
| R-VAL-008/4 | Positive `FIX_NO_AXIS_PTS_X` takes precedence over descriptor `max_pts` while non-positive `FIX_NO_AXIS_PTS_X 0` emits `MALFORMED_BLOCK` | tests/test_v12_inc1_parser.py::test_sizing_fix_no_axis_pts_precedence | full |
| R-VAL-008/5 | `COM_AXIS` with `AXIS_PTS_REF` resolves point count from the same-module `AXIS_PTS` block (including forward references) and populates `axis_refs` | tests/test_v12_inc1_parser.py::test_sizing_com_axis_resolves_same_module_ref | full |
| R-VAL-008/6 | `RES_AXIS` retains descriptor curve point count for `FNC_VALUES` and uses referenced `AXIS_PTS` for inline rescale pairs, while `CURVE_AXIS_REF` records `axis_refs` and sizes cleanly | tests/test_v12_inc1_parser.py::test_sizing_res_axis_and_curve_axis_ref | full |

## Explicit unknown-size flagging without silent fallback

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-009/1 | Non-virtual `CHARACTERISTIC` referencing an undefined record layout returns `length=None`, `size_unknown=True`, and non-empty `size_reason` | tests/test_v12_inc1_parser.py::test_unknown_size_undefined_layout | full |
| R-VAL-009/2 | Non-virtual `CHARACTERISTIC` naming bare datatype `ULONG` without a `RECORD_LAYOUT` definition returns `length=None`, `size_unknown=True`, and non-empty `size_reason` | tests/test_v12_inc1_parser.py::test_unknown_size_bare_datatype_without_layout | full |
| R-VAL-009/3 | Unknown `MEASUREMENT` datatype and unknown `CHARACTERISTIC` kind return `length=None`, `size_unknown=True`, non-empty `size_reason`, and `MALFORMED_BLOCK` diagnostics | tests/test_v12_inc1_parser.py::test_unknown_size_unknown_datatype_and_kind | full |
| R-VAL-009/4 | T-15: `VAL_BLK` missing `NUMBER` and `MATRIX_DIM`, 0-point `CURVE` or `MAP` axis, `ASCII` missing length, and 0-point `AXIS_PTS` return `length=None`, `size_unknown=True`, and non-empty `size_reason` | tests/test_v12_inc1_parser.py::test_unknown_size_val_blk_and_zero_axis_missing_dim | full |
| R-VAL-009/5 | Virtual `MEASUREMENT`, `VIRTUAL_CHARACTERISTIC`, and `DEPENDENT_CHARACTERISTIC` return `length=None`, `size_unknown=False`, and empty `size_reason` | tests/test_v12_inc1_parser.py::test_unknown_size_virtual_symbol_false | full |
| R-VAL-009/6 | Valid scalar `VALUE`, `MEASUREMENT`, dimensioned `VAL_BLK`, and sized `ASCII` return exact byte lengths with `size_unknown=False` and empty `size_reason` | tests/test_v12_inc1_parser.py::test_unknown_size_valid_symbols_known_false | full |

## Module-scoped definitions, hierarchies, ASAP2 1.7 metadata, and JSON

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VAL-010/1 | T-12: Two modules defining `RL_COMMON`, `CM_COMMON`, and `VT_SHARED` stay isolated in `scoped_out` and `extract_symbols` while flat dicts retain module 0 entries | tests/test_v12_inc1_parser.py::test_scoped_multi_module_layouts_and_compus_isolated | full |
| R-VAL-010/2 | T-12: `COMPU_METHOD` with both `COMPU_TAB_REF T1` and `STATUS_STRING_REF S1` preserves both links distinctly alongside status-only method and table line numbers | tests/test_v12_inc1_parser.py::test_scoped_distinct_compu_tab_and_status_string_ref | full |
| R-VAL-010/3 | Duplicate `COMPU_VTAB`, `COMPU_METHOD`, and `RECORD_LAYOUT` in the same module keep first-seen definition and emit `DUPLICATE_DEFINITION` diagnostics | tests/test_v12_inc1_parser.py::test_scoped_duplicate_compu_and_layout_diagnostic | full |
| R-VAL-010/4 | T-18: Two modules with groups and functions referencing `K_Gain` tag each `HierarchyNode` with module metadata and keep `scoped_maps_out` isolated per module | tests/test_v12_inc1_parser.py::test_scoped_multi_module_hierarchy_maps_isolated | full |
| R-VAL-010/5 | T-19: `TYPEDEF_STRUCTURE` captures all `STRUCTURE_COMPONENT` `typedef_refs`, typedef blocks capture `compu_refs` and `layout_refs`, and `OVERWRITE` parses `CONVERSION` without putting `AxisNumber` in `description` | tests/test_v12_inc1_parser.py::test_protocol_typedef_structure_and_overwrite_refs | full |
| R-VAL-010/6 | T-19: `INSTANCE` and `BLOB` capture module metadata, `typedef_ref`, `typedef_refs`, bounded 64-bit `address`, and non-negative `size`, rejecting negative or overflow values to `None` | tests/test_v12_inc1_parser.py::test_protocol_instance_and_blob_metadata | full |
| R-VAL-010/7 | T-1: Extended `A2LReport.to_dict()` round-trips strictly through `json.dumps(..., allow_nan=False)` preserving all new fields and uncapped totals, and `ParserDiagnostic` is frozen with slots | tests/test_v12_inc1_parser.py::test_report_extended_to_dict_strict_json_roundtrip | full |
