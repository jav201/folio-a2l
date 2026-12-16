# Test cases — HTML exporter (inc-2)

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-EXP-001/1 | Rich 8-section A2L report with sticky TOC and search (T-117) | `tests/test_export_html.py::test_html_has_all_eight_sections_toc_and_search` | full |
| R-EXP-001/2 | Rich offline report containing zero external URLs or CDN tags (T-116) | `tests/test_export_html.py::test_html_contains_zero_http_or_https_urls` | full |
| R-EXP-001/3 | Rich report with dark/light `data-theme` rules and `@media print` stylesheet | `tests/test_export_html.py::test_html_includes_theme_toggle_and_print_css` | full |
| R-EXP-001/4 | Rich report UTF-8 HTML5 framing, closing tag, and read-only report preservation (T-117) | `tests/test_export_html.py::test_html_valid_utf8_framing_and_does_not_mutate_report` | full |
| R-EXP-001/5 | Atomic HTML export returning resolved path and exact byte count with zero leftover temps (T-118) | `tests/test_export_html.py::test_export_html_report_atomic_write_and_byte_count` | full |
| R-EXP-001/6 | Hostile output paths (symlink, directory, control char, missing parent) rejected without writes | `tests/test_export_html.py::test_export_html_report_rejects_bad_output_paths` | full |
| R-EXP-002/1 | Report with declared memory segments and unmapped address cluster | `tests/test_export_html.py::test_svg_renders_segments_unmapped_clip_paths_and_hooks` | full |
| R-EXP-002/2 | Report with overlapping segment (`overlap_count > 0`) vs zero-overlap control | `tests/test_export_html.py::test_svg_renders_overlap_badge_only_when_overlaps_exist` | full |
| R-EXP-002/3 | Stress report with 35 segments (varying sizes and zero-size fallback) inside 1040 viewBox (T-114) | `tests/test_export_html.py::test_svg_35_segments_bounded_positive_widths_and_clip_paths` | full |
| R-EXP-002/4 | Empty report with zero segments and zero unmapped clusters (T-115) | `tests/test_export_html.py::test_svg_empty_report_returns_clean_notice_without_svg` | full |
| R-EXP-003/1 | Hostile report containing `<!-- </script><img src=x onerror=alert(1)>` across fields (T-116) | `tests/test_export_html.py::test_xss_script_close_and_comment_escaped_in_valid_json` | full |
| R-EXP-003/2 | Hostile report with HTML angle brackets and quotes in server-rendered headings and SVG labels | `tests/test_export_html.py::test_xss_html_angle_brackets_escaped_in_server_markup` | full |
| R-EXP-003/3 | Hostile report containing Unicode line separators `\u2028` and `\u2029` | `tests/test_export_html.py::test_xss_unicode_line_separators_escaped_in_scripts` | full |
| R-EXP-003/4 | Client-side `esc` function invoked on all five HTML metacharacters `& < > " '` | `tests/test_export_html.py::test_xss_client_esc_escapes_all_five_html_chars` | full |
| R-EXP-003/5 | Clean and hostile reports audited for inline `on*=` attributes and A2L-sourced `<a href>` (T-116) | `tests/test_export_html.py::test_xss_zero_inline_event_handlers_and_safe_anchors` | full |
| R-EXP-004/1 | Rich report verifying all embedded JSON payload sections and metadata | `tests/test_export_html.py::test_payload_contains_all_required_report_keys` | full |
| R-EXP-004/2 | Inline executable `<script>` syntax validated via `node --check` on rich and hostile reports | `tests/test_export_html.py::test_inline_js_passes_node_syntax_check` | full |
| R-EXP-004/3 | Report with symbol axes, raw snippets, and conversion method lookup `tab_entries` | `tests/test_export_html.py::test_payload_preserves_symbol_axes_snippets_and_tab_entries` | full |
| R-EXP-004/4 | Inline client-side CSV and JSON slice export formula neutralization and CRLF formatting | `tests/test_export_html.py::test_inline_js_includes_csv_formula_neutralization_and_exports` | partial |
