# Test Cases — firmware

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-FW-001/1 | T-501/T-505: S1 (16-bit), S2 (24-bit), and S3 (32-bit) records merged into ascending contiguous segments | tests/test_firmware.py::test_fw001_s1_s2_s3_data_and_merge | full |
| R-FW-001/2 | T-505: UTF-8 BOM stripped and S0 ASCII header sanitized (ANSI/ctrl/U+2028/U+2029 stripped, capped <= 256) | tests/test_firmware.py::test_fw001_s0_header_sanitized_and_bom_stripped | full |
| R-FW-001/3 | T-505: S7 (32-bit), S8 (24-bit), and S9 (16-bit) execution start addresses extracted (None when absent) | tests/test_firmware.py::test_fw001_s7_s8_s9_start_address | full |
| R-FW-001/4 | S5 (16-bit) and S6 (24-bit) data-record count match (zero warnings) vs mismatch warning | tests/test_firmware.py::test_fw001_s5_s6_count_match_and_mismatch_warning | full |
| R-FW-001/5 | Overlapping forward, descending, and 10,000-record adversarial S3 chunks: latest-record wins, warns, non-quadratic | tests/test_firmware.py::test_fw001_overlap_latest_wins_non_quadratic_and_warns | full |
| R-FW-001/6 | T-505: Embedded whitespace in S-record hex, reserved S4, unknown record type, and non-S lines rejected | tests/test_firmware.py::test_fw001_strict_hex_no_whitespace_and_s4_rejected | full |
| R-FW-001/7 | Negative control: inverted/corrupted S-record checksum and wrong exact byte counts on S1..S9 rejected | tests/test_firmware.py::test_fw001_checksum_and_exact_bytecount_validation | full |
| R-FW-002/1 | T-505: UTF-8 BOM stripped, Intel HEX 00 data records merged into ascending segments, and 01 EOF accepted | tests/test_firmware.py::test_fw002_data_and_eof_records | full |
| R-FW-002/2 | T-505 negative control: Extended Linear Address 04 shifts high 32-bit base addresses (0x00810000, 0x80021234) | tests/test_firmware.py::test_fw002_extended_linear_04_32bit_addressing | full |
| R-FW-002/3 | Extended Segment Address 02 shifting (<< 4), 64 KiB segment offset wraparound, and 02/04 mutual exclusion | tests/test_firmware.py::test_fw002_extended_segment_02_addressing_wrap_and_mutual_exclusion | full |
| R-FW-002/4 | Start Segment Address 03 ((CS << 4) + IP) and Start Linear Address 05 (32-bit EIP) extracted | tests/test_firmware.py::test_fw002_start_address_03_and_05 | full |
| R-FW-002/5 | Overlapping forward and descending Intel HEX 00 data records: latest-record wins with overlap warning | tests/test_firmware.py::test_fw002_overlap_latest_wins_and_warns | full |
| R-FW-002/6 | Embedded whitespace in IHEX hex, unknown type 06, wrong byte counts (00..05), and non-colon lines rejected | tests/test_firmware.py::test_fw002_strict_hex_and_unknown_type_or_bad_bytecount_rejected | full |
| R-FW-002/7 | Missing 01 EOF warning, post-EOF non-blank trailing content warning, blank post-EOF clean, bad checksum rejected | tests/test_firmware.py::test_fw002_missing_eof_or_trailing_content_warning_and_bad_checksum_rejected | full |
| R-FW-003/1 | All S-record extensions (.s19, .s28, .s37, .srec, .mot) detected case-insensitively as fmt == "srec" | tests/test_firmware.py::test_fw003_srec_extensions_case_insensitive | full |
| R-FW-003/2 | All Intel HEX extensions (.hex, .ihex) detected case-insensitively as fmt == "ihex" | tests/test_firmware.py::test_fw003_ihex_extensions_case_insensitive | full |
| R-FW-003/3 | Unrecognized extensions (.fw, .cal, .bin, extensionless) content-sniff S-record and IHEX with/without BOM | tests/test_firmware.py::test_fw003_content_sniff_fallback_on_custom_extension | full |
| R-FW-003/4 | Empty, whitespace-only, and BOM-only files rejected with ValueError | tests/test_firmware.py::test_fw003_empty_or_whitespace_file_rejected | full |
| R-FW-003/5 | Random binary payloads, plain text, and extension/content mismatches rejected with ValueError | tests/test_firmware.py::test_fw003_unrecognized_binary_or_text_rejected | full |
| R-FW-004/1 | bytes/bytearray/int/None/empty/control-char/bytes-PathLike paths rejected with ValueError; zero rich/textual/folio/s19_app imports | tests/test_firmware.py::test_fw004_bad_path_types_and_ctrl_chars | full |
| R-FW-004/2 | Non-existent firmware path raises FileNotFoundError with sanitized path message | tests/test_firmware.py::test_fw004_missing_file_fnf | full |
| R-FW-004/3 | Directory, POSIX FIFO, and post-open fstat non-regular/oversize TOCTOU swaps rejected with ValueError | tests/test_firmware.py::test_fw004_non_regular_file_pre_and_post_open_rejected | full |
| R-FW-004/4 | Negative control: invalid max_bytes (0, -1, bool, float, > 1 GiB) and non-bool strict_checksum rejected | tests/test_firmware.py::test_fw004_invalid_max_bytes_and_non_bool_strict_rejected | full |
| R-FW-004/5 | Negative control: raw > max_bytes, cumulative/merged decoded > MAX_FIRMWARE_DECODED_BYTES (monkeypatched cap), and > 65536 disjoint segments rejected | tests/test_firmware.py::test_fw004_oversize_raw_decoded_and_segment_cap_rejected | partial |
| R-FW-004/6 | T-501: 32-bit address overflow rejected in FirmwareSegment, S3 records, and IHEX 04+00 records; invalid segment bounds rejected | tests/test_firmware.py::test_fw004_address_32bit_overflow_rejected | full |
| R-FW-004/7 | Truncated records, odd-length hex, non-hex characters, and embedded whitespace rejected cleanly with ValueError | tests/test_firmware.py::test_fw004_malformed_whitespace_hex_and_truncated_record_rejected | full |
| R-FW-004/8 | Tolerant checksum mode skips bad records, increments checksum_errors, retains valid bytes, and caps warnings <= 200 | tests/test_firmware.py::test_fw004_tolerant_checksum_skips_bad_and_caps_at_200_total | full |
| R-FW-004/9 | ANSI/C0/C1/DEL/bidi/U+2028/U+2029 stripped and lengths bounded on headers, warnings, and error messages | tests/test_firmware.py::test_fw004_sanitized_u2028_u2029_bounded_header_and_errors | full |
| R-FW-005/1 | T-502: MAPPED, PARTIAL, MISSING, NO_ADDR (None/-1/bool/1<<32), length=None fallback, and invalid read_bytes/is_erased_ff args | tests/test_firmware.py::test_fw005_mapped_partial_missing_no_addr_classification | full |
| R-FW-005/2 | T-502 negative control: zero-copy is_erased_ff detects all-0xFF spans vs partial-FF/unmapped and applies erased policy | tests/test_firmware.py::test_fw005_zero_copy_erased_ff_detection_and_policy | full |
| R-FW-005/3 | T-504: Duplicate symbol names preserve first-occurrence in symbol_values and index-keyed lookup via duplicate_symbol_values / value_for | tests/test_firmware.py::test_fw005_duplicate_symbol_lookup_preserved | full |
| R-FW-005/4 | Raw hex preview uppercase space-separated and bounded to 16 bytes with trailing ellipsis when truncated | tests/test_firmware.py::test_fw005_bounded_16_byte_hex_preview | full |
| R-FW-005/5 | T-504: Deterministic finite coverage_pct (rounded to 2 decimals, 0.0 when no addressable symbols) and decoded_symbols count | tests/test_firmware.py::test_fw005_finite_coverage_pct_and_decoded_counts | full |
| R-FW-005/6 | 5,000 disjoint segments with 2,000 logarithmic lookups and pairing complete accurately within performance bound | tests/test_firmware.py::test_fw005_sparse_large_segment_lookup_fast | full |
| R-FW-005/7 | Negative control: pair_report_with_firmware leaves input A2LReport completely unmutated | tests/test_firmware.py::test_fw005_input_report_unmutated | full |
| R-FW-006/1 | T-506 negative control: all 11 ASAP2 integer/IEEE float types under MSB_FIRST/BIG_ENDIAN, MSB_LAST/LITTLE_ENDIAN, and mod_common fallback | tests/test_firmware.py::test_fw006_all_integer_and_float_types_both_endians_and_aliases | full |
| R-FW-006/2 | T-508/T-510/T-511: exact CompuMethodReport.coeffs via analyze_a2l immune to /* COEFFS */ comments and > 24 comment lines, plus synthetic fallback | tests/test_firmware.py::test_fw006_exact_coeffs_immune_to_comments_and_24_line_truncation | full |
| R-FW-006/3 | IDENTICAL, NO_COMPU_METHOD, missing COMPU_METHOD, and LINEAR (COEFFS_LINEAR) conversions decoded accurately | tests/test_firmware.py::test_fw006_identical_and_linear_compu | full |
| R-FW-006/4 | T-503/T-506 negative control: RAT_FUNC linear, fractional-linear (e != 0), zero-denominator guard, and quadratic safe fallback | tests/test_firmware.py::test_fw006_rat_func_linear_fractional_zero_denom_and_quadratic_fallback | full |
| R-FW-006/5 | TAB_VERB exact match (COMPU_VTAB), range match (COMPU_VTAB_RANGE), and DEFAULT_VALUE fallback | tests/test_firmware.py::test_fw006_tab_verb_exact_range_and_default | full |
| R-FW-006/6 | TAB_INTP exact/interpolated/clamped/default and TAB_NOINTP exact/miss/default conversions | tests/test_firmware.py::test_fw006_tab_intp_and_nointp_lookup_clamp_and_default | full |
| R-FW-006/7 | FORM COMPU_METHOD containing code-execution payload is never evaluated and falls back safely to raw value | tests/test_firmware.py::test_fw006_form_never_evaluated_safely_falls_back | full |
| R-FW-006/8 | T-506: erased FLOAT16/32/64 and NaN/+Inf/-Inf set raw_value=None and physical_value=None; erased ints decode with [ERASED 0xFF] | tests/test_firmware.py::test_fw006_non_finite_erased_float_raw_none_guarded | full |
| R-FW-007/1 | ASCII NUL-terminated, NUL-empty (""), all-0xFF erased (None), ANSI/ctrl/U+2028/U+2029 sanitized, and 256-byte capped | tests/test_firmware.py::test_fw007_ascii_nul_empty_erased_and_sanitized | full |
| R-FW-007/2 | T-506: RECORD_LAYOUT inline NO_AXIS_PTS_X/Y and STD_AXIS AXIS_PTS_X/Y prefix offsets skipped for CURVE, MAP, and AXIS_PTS | tests/test_firmware.py::test_fw007_record_layout_inline_axis_offset_resolved | full |
| R-FW-007/3 | T-506 negative control: CURVE, MAP, VAL_BLK, CUBOID, and multi-element MEASUREMENT previews bounded to <= 8 sample_values | tests/test_firmware.py::test_fw007_array_curve_map_and_array_measurement_bounded_to_8_elements | full |
| R-FW-007/4 | Full-span PARTIAL and non-erased bytes beyond the 8-element preview window accurately reflected in status and erased_ff | tests/test_firmware.py::test_fw007_full_span_partial_or_erased_detected_beyond_preview | full |
| R-FW-007/5 | Unknown or empty datatype handled safely as presence-only with raw_hex and raw_value=None | tests/test_firmware.py::test_fw007_unknown_datatype_presence_only_safe | full |
| R-FW-008/1 | T-507 negative control: attach_firmware returns shallow copy with firmware summary while leaving original report unmutated | tests/test_firmware.py::test_fw008_attach_returns_non_mutated_copy | full |
| R-FW-008/2 | T-509 negative control: paired A2LReport.to_dict() includes finite firmware dict passing strict json.dumps(..., allow_nan=False) | tests/test_firmware.py::test_fw008_paired_to_dict_strict_rfc8259_json_includes_firmware | full |
| R-FW-008/3 | T-509: unpaired A2LReport().to_dict() emits "firmware": None preserving all dataclass fields under strict JSON | tests/test_firmware.py::test_fw008_unpaired_to_dict_emits_null_firmware_preserving_all_fields | full |
