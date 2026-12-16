# Test cases — render

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PLG-004/1 | Full custom Darkside/Ledger 6-digit hex and safe Rich named host palette honored verbatim without mutating caller dict | test_resolve_palette_full_host_honored_and_unmutated | full |
| R-PLG-004/2 | Partial or empty host palette fills missing keys from defaults, drops unknown keys, and returns a fresh mutable dict | test_resolve_palette_partial_and_empty_defaults_filled | full |
| R-PLG-004/3 | T-201 3-digit hex (`#F80`), 8-digit hex (`#11223344`), trailing newlines (`#FF0000\n`, `red\n`), non-ASCII, and unknown color names rejected to defaults | test_resolve_palette_rejects_short_hex_newlines_and_invalid_names | full |
| R-PLG-004/4 | Rich style modifiers (`bold red`, `#FF0000 on #000000`, `link https://example.com`) and `str` subclasses rejected to defaults | test_resolve_palette_rejects_style_injection_and_str_subclass | full |
| R-PLG-004/5 | Non-mapping inputs (`None`, `123`, list) and hostile custom `Mapping` with raising `.get()`, raising `.items()`, and huge `__len__` handled safely | test_resolve_palette_non_mapping_and_hostile_mapping_safe | full |
| R-PLG-004/6 | T-201 read-only `MappingProxyType` host palette resolved without mutation error and `DEFAULT_PALETTE` is an immutable `MappingProxyType` | test_resolve_palette_read_only_mapping_proxy_safe | full |
| R-PLG-004/7 | T-204 `kind_color` maps CURVE/MAP/CUBOID/CUBE_4/CUBE_5, MEASUREMENT, AXIS_PTS, ASCII, and unknown kinds to resolved palette tokens without hardcoded white/black | test_kind_color_uses_resolved_palette_without_hardcoded_bw | full |
| R-PLG-005/1 | Zero fill (`0/100`) renders exact-width track-only Braille bar (`⣀`) with `no_wrap=True` and `overflow="crop"` | test_braille_bar_zero_fill | full |
| R-PLG-005/2 | T-207 half fill (`50/100`) at even and odd widths renders exact-width proportional Braille bar (`⣿`, `⡇`, `⣀`) with applied colors | test_braille_bar_half_fill_exact_width_and_subcolumns | full |
| R-PLG-005/3 | Full fill (`100/100`) renders exact-width solid Braille bar (`⣿`) | test_braille_bar_full_fill | full |
| R-PLG-005/4 | Overflow (`250/100`), negative (`-10/100`), and width bounds (`0`, `-5`, `True`, non-int, `999`) clamp safely within 1..512 cells | test_braille_bar_overflow_negative_and_width_clamping | full |
| R-PLG-005/5 | T-208 non-finite values (`nan`, `inf`, `-inf`), non-numeric inputs, and `maximum <= 0` render exact-width safe track bar without raising | test_braille_bar_non_finite_and_non_positive_max_safe | full |
| R-PLG-005/6 | T-208 hostile color tokens (`bold red`, `#F80`, `#FF0000\n`, `str` subclass) sanitized so Rich `Console` renders with zero `ColorParseError` | test_braille_bar_hostile_colors_sanitized_and_renderable | full |
| R-PLG-005/7 | T-202 `clip_text` strips `\u2028`, `\u2029`, `\r`, `\n`, ANSI escapes, and bidi controls and truncates ASCII and wide CJK glyphs strictly to `cell_len <= width` with `…` | test_clip_text_sanitizes_separators_and_clips_by_cell_width | full |
| R-PLG-006/1 | Wide atlas (`width=100, compact=False`) emits 3 prefixed non-wrapping lines bounded `<= 100` with vertically aligned `│` dividers across all 3 rows | test_braille_atlas_wide_bounded_and_aligned | full |
| R-PLG-006/2 | Narrow compact atlas (`width=20` and `width=28`, `compact=True`, plus clamped `<20`, `bool`, `>512`) emits 3 non-wrapping lines strictly `<= clamped_width` with zero wrap | test_braille_atlas_compact_narrow_and_width_clamping | full |
| R-PLG-006/3 | High zone counts (40 and 100 segments) cap visible zones `<= 24`, emit accurate `+{hidden}` overflow slot, stay `<= width`, and keep Rich segments per line `<= 256` | test_braille_atlas_many_zones_overflow_and_segment_cap | full |
| R-PLG-006/4 | Declared overlaps (`▲`), unmapped ranges (`?`), overlap counts scoped to unmapped ranges, zone ordering by address, and narrow marker priority (`◆` > `▲` > `?`) | test_braille_atlas_overlap_unmapped_markers_and_ordering | full |
| R-PLG-006/5 | T-209 active-cursor windowing on 40 segments with `active_address` in segment 35 (plus 0, 39, zero-size, out-of-range, `None`) preserves `◆` pin within `width` | test_braille_atlas_active_cursor_windowed_pin | full |
| R-PLG-006/6 | T-210 empty report returns 1 bounded non-wrapping empty-state line `<= width`, and untrusted segment names with separators or Rich markup render safely | test_braille_atlas_empty_fallback_and_untrusted_names_safe | full |
| R-PLG-007/7 | T-203 `panel_rule` renders non-wrapping themed header rule with optional right text bounded within clamped width 1..512 and sanitized against markup/separators | test_panel_rule_bounded_themed_and_sanitized | partial |
| R-PLG-007/8 | T-205 `format_addr` formats non-negative non-bool ints as uppercase `0x` hex (expanding `>= 2**32`) and returns `"   (none) "` for invalid inputs | test_format_addr_valid_64bit_and_invalid_inputs | partial |
| R-PLG-007/9 | T-206 `format_bytes` formats non-negative non-bool ints into B/K/M/G units and returns `"0B"` for negative, `bool`, `None`, or non-int inputs | test_format_bytes_units_and_invalid_inputs | partial |
