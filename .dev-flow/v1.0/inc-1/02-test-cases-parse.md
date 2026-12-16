# Test cases, folio-a2l, increment 1, parse

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-001/1 | T-13 BOM-prefixed ASAP2 1.71 file analyzed via `analyze_a2l` and `extract_metadata` | `tests/test_parse.py::test_metadata_bom_prefixed_file` | full |
| R-A2L-001/2 | Plain UTF-8 ASAP2 file without BOM analyzed via `analyze_a2l` | `tests/test_parse.py::test_metadata_plain_utf8_file` | full |
| R-A2L-001/3 | T-8 `strip_a2l_comments` with block and line comments, escaped quotes `\"`, quoted comment markers, and multiline block comment | `tests/test_parse.py::test_strip_comments_and_escaped_quotes` | full |
| R-A2L-001/4 | T-13 full `HEADER`, `MOD_COMMON` settings, and `MOD_PAR` with `SYSTEM_CONSTANT` entries | `tests/test_parse.py::test_metadata_full_header_mod_common_and_mod_par` | full |
| R-A2L-001/5 | T-7 `A2LReport.to_dict()` strict `json.dumps(..., allow_nan=False)` roundtrip on analyzed report with hostile `NaN` and `Inf` tokens | `tests/test_parse.py::test_report_to_dict_strict_json_roundtrip` | full |
| R-A2L-002/1 | Flat single top-level block with exact 1-based start and end lines and section count | `tests/test_parse.py::test_section_tree_flat_block` | full |
| R-A2L-002/2 | T-12 nested section tree without ancestor body duplication and pre-order `flatten_sections` | `tests/test_parse.py::test_section_tree_nested_no_duplication_and_flatten` | full |
| R-A2L-002/3 | T-10 block delimiters inside quoted strings ignored as structural markers | `tests/test_parse.py::test_section_tree_ignores_quoted_delimiters` | full |
| R-A2L-002/4 | Multi-block ASAP2 file frequency counts across repeated section kinds | `tests/test_parse.py::test_section_tree_multi_block_counts` | full |
| R-A2L-004/1 | `VALUE` scalar characteristic with address, byte length, limits, unit, conversion, layout, and effective byte order | `tests/test_parse.py::test_characteristic_value_scalar` | full |
| R-A2L-004/2 | T-16 `CURVE` characteristic at `0x810300` with `AXIS_DESCR` summary and `axis_compu_refs` | `tests/test_parse.py::test_characteristic_curve_with_axis_descr` | full |
| R-A2L-004/3 | `MAP` characteristic with two `AXIS_DESCR` blocks plus `CUBOID` and `CUBE_4` kinds | `tests/test_parse.py::test_characteristic_map_cuboid_and_hypercube` | full |
| R-A2L-004/4 | `VAL_BLK` array characteristic with `NUMBER 8` and `UWORD` layout | `tests/test_parse.py::test_characteristic_val_blk_array` | full |
| R-A2L-004/5 | `ASCII` characteristic with `NUMBER 16` and `UBYTE` layout | `tests/test_parse.py::test_characteristic_ascii_string` | full |
| R-A2L-004/6 | Oversize `CHARACTERISTIC` raw snippet with 5000-char line and 40-line block capped at 24 lines and 4096 chars | `tests/test_parse.py::test_characteristic_snippet_line_and_char_caps` | full |
| R-A2L-005/1 | `MEASUREMENT` with `ECU_ADDRESS`, `UWORD` length, conversion, limits, unit, description, and bounded snippet | `tests/test_parse.py::test_measurement_with_ecu_address` | full |
| R-A2L-005/2 | T-17 `MEASUREMENT` `UWORD` with `MATRIX_DIM 4 2` computing 16-byte length | `tests/test_parse.py::test_measurement_with_matrix_dim` | full |
| R-A2L-005/3 | Shared `AXIS_PTS` block with address, computed length, conversion, limits, unit, description, and bounded snippet | `tests/test_parse.py::test_shared_axis_pts_extraction` | full |
| R-A2L-006/1 | T-18 root `GROUP` with `ROOT`, member lists, and reverse group links attached to symbols | `tests/test_parse.py::test_hierarchy_root_group_and_reverse_links` | full |
| R-A2L-006/2 | Nested `SUB_GROUP` link from root group to child group and child symbol attachment | `tests/test_parse.py::test_hierarchy_nested_subgroup` | full |
| R-A2L-006/3 | T-18 `FUNCTION` with `SUB_FUNCTION`, `DEF_CHARACTERISTIC`, `REF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, and reverse links | `tests/test_parse.py::test_hierarchy_function_with_def_in_out_members` | full |
| R-A2L-007/1 | `IDENTICAL` `COMPU_METHOD` formula summary, format, unit, and positive `ref_count` | `tests/test_parse.py::test_compu_method_identical` | full |
| R-A2L-007/2 | T-15 `LINEAR` `COMPU_METHOD` with `COEFFS_LINEAR 2.5 -10` formula summary and `ref_count` | `tests/test_parse.py::test_compu_method_linear` | full |
| R-A2L-007/3 | `RAT_FUNC` `COMPU_METHOD` with `COEFFS 0 4 0 0 0 1` formula summary and `ref_count` | `tests/test_parse.py::test_compu_method_rat_func` | full |
| R-A2L-007/4 | `FORM` `COMPU_METHOD` with `FORMULA` expression summary and `ref_count` | `tests/test_parse.py::test_compu_method_form` | full |
| R-A2L-007/5 | T-15 `TAB_VERB` `COMPU_METHOD` linked to `COMPU_VTAB` `VT_MODE` enum entries | `tests/test_parse.py::test_compu_method_tab_verb_with_entries` | full |
| R-A2L-007/6 | `COMPU_METHOD` referenced exclusively by `CHARACTERISTIC` `AXIS_DESCR` counted in `ref_count` | `tests/test_parse.py::test_compu_method_axis_descr_ref_counted` | full |
| R-A2L-007/7 | `RECORD_LAYOUT` deposit summary, fields, bounded snippet, and symbol `ref_count` | `tests/test_parse.py::test_record_layout_with_ref_count` | full |
| R-A2L-008/1 | T-19 `XCP_ON_CAN` IDs, `BAUDRATE 0x7A120` decimal conversion, and `PROTOCOL_LAYER` summary | `tests/test_parse.py::test_protocol_xcp_can_baudrate_and_layer` | full |
| R-A2L-008/2 | T-19 `DAQ` summary and 2 `EVENT` entries extracted from `IF_DATA` | `tests/test_parse.py::test_protocol_daq_and_events` | full |
| R-A2L-008/3 | `A2ML` presence detection and `IF_DATA` block count | `tests/test_parse.py::test_protocol_a2ml_presence_and_if_data_count` | full |
| R-A2L-008/4 | T-19 ASAP2 1.7 `TYPEDEF_*`, `INSTANCE`, `BLOB`, and `TRANSFORMER` counts and `advanced_items` | `tests/test_parse.py::test_protocol_asap2_17_advanced_blocks` | full |
| R-A2L-013/1 | Non-path types rejected with `ValueError` | `tests/test_parse.py::test_hostile_path_non_path_type_rejected` | full |
| R-A2L-013/2 | T-4 `bytes` path and `PathLike` returning `bytes` rejected with `ValueError` | `tests/test_parse.py::test_hostile_path_bytes_rejected` | full |
| R-A2L-013/3 | T-3 paths with embedded NUL, DEL, C0, or C1 control characters rejected with sanitized `ValueError` | `tests/test_parse.py::test_hostile_path_control_chars_rejected` | full |
| R-A2L-013/4 | Missing file path rejected with `FileNotFoundError` | `tests/test_parse.py::test_hostile_path_missing_file_rejected` | full |
| R-A2L-013/5 | Directory path rejected with `ValueError` | `tests/test_parse.py::test_hostile_path_directory_rejected` | full |
| R-A2L-013/6 | Non-regular file rejected with `ValueError` without reading contents | `tests/test_parse.py::test_hostile_path_non_regular_file_rejected` | full |
| R-A2L-014/1 | T-5 200-byte file with `max_bytes=100` rejected at stat time with exact limit message | `tests/test_parse.py::test_size_guard_above_cap_stat_rejected` | full |
| R-A2L-014/2 | File exceeding `max_bytes` after stat rejected by bounded read without reading beyond `max_bytes + 1` bytes | `tests/test_parse.py::test_size_guard_bounded_read_over_cap_rejected` | full |
| R-A2L-014/3 | Valid A2L file whose byte size equals `max_bytes` exactly is accepted | `tests/test_parse.py::test_size_guard_exact_cap_accepted` | full |
| R-A2L-014/4 | T-6 boolean `max_bytes` rejected with `ValueError` | `tests/test_parse.py::test_size_guard_bool_cap_rejected` | full |
| R-A2L-014/5 | Non-positive and non-integer `max_bytes` rejected with `ValueError` | `tests/test_parse.py::test_size_guard_non_positive_cap_rejected` | full |
| R-A2L-015/1 | T-11 35-level nested `/begin` finishes without `RecursionError` and emits `PARSE_ERROR` with 1-based line | `tests/test_parse.py::test_malformed_deep_nesting_35_levels` | full |
| R-A2L-015/2 | Unmatched `/begin` block emits `PARSE_ERROR` carrying exact 1-based line number | `tests/test_parse.py::test_malformed_unmatched_begin_with_line` | full |
| R-A2L-015/3 | Stray `/end` marker emits `PARSE_ERROR` carrying exact 1-based line number | `tests/test_parse.py::test_malformed_stray_end_with_line` | full |
| R-A2L-015/4 | T-9 unterminated block comment emits `PARSE_ERROR` carrying exact 1-based line number | `tests/test_parse.py::test_malformed_unterminated_comment_with_line` | full |
| R-A2L-015/5 | 250 stray `/end` markers capped at `MAX_PARSE_ERRORS` with truncation notice | `tests/test_parse.py::test_malformed_parse_error_cap_200` | full |
| R-A2L-016/1 | Invalid UTF-8 bytes decoded with replacement character without crashing | `tests/test_parse.py::test_sanitize_invalid_utf8_bytes` | full |
| R-A2L-016/2 | 7-bit ANSI CSI and OSC escape sequences stripped from `sanitize_text` and extracted fields | `tests/test_parse.py::test_sanitize_7bit_csi_and_osc_escapes` | full |
| R-A2L-016/3 | T-1 8-bit C1 CSI escape sequences stripped from `sanitize_text` and extracted fields | `tests/test_parse.py::test_sanitize_8bit_c1_csi_escapes` | full |
| R-A2L-016/4 | DEL and C0 control characters stripped from `sanitize_text` and extracted fields | `tests/test_parse.py::test_sanitize_del_and_c0_controls` | full |
| R-A2L-016/5 | T-2 multiline CRLF/CR normalized to LF and tabs expanded to spaces | `tests/test_parse.py::test_sanitize_multiline_crlf_and_tab_normalization` | full |
| R-A2L-016/6 | T-1 Unicode bidirectional override marks stripped from `sanitize_text` and extracted fields | `tests/test_parse.py::test_sanitize_unicode_bidi_overrides` | full |
