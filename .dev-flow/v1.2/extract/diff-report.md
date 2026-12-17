# Code-Wire extractor report

- Marks found: 45
- Graph nodes parsed: 45
- Real calls between marked nodes: 57
- Findings: 3 (3 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 0
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Default value mismatch | 3 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `A2LInspectorScreen._refresh_all` | `A2LInspectorScreen._sync_active_symbol` | src/folio_a2l/screen.py:976 |
| `A2LInspectorScreen._refresh_all` | `build_kpi_strip` | src/folio_a2l/screen.py:947 |
| `A2LInspectorScreen._refresh_all` | `build_tree_entries` | src/folio_a2l/screen.py:974 |
| `A2LInspectorScreen._refresh_all` | `render_center_view` | src/folio_a2l/screen.py:992 |
| `A2LInspectorScreen._refresh_all` | `render_right_crossrefs` | src/folio_a2l/screen.py:1014 |
| `A2LInspectorScreen._sync_active_symbol` | `filter_symbols` | src/folio_a2l/screen.py:696 |
| `_build_payload` | `A2LReport.to_dict` | src/folio_a2l/export_html.py:425 |
| `_build_payload` | `summarize_audit_metrics` | src/folio_a2l/export_html.py:424 |
| `_classify_overlap_pair` | `_bitmask_byte_bits` | src/folio_a2l/audit.py:423, src/folio_a2l/audit.py:429 |
| `_detect_overlaps` | `_bitmask_byte_bits` | src/folio_a2l/audit.py:714 |
| `_detect_overlaps` | `_classify_overlap_pair` | src/folio_a2l/audit.py:1091 |
| `_render_audit_view` | `summarize_audit_metrics` | src/folio_a2l/widgets.py:206, src/folio_a2l/widgets.py:228 |
| `_render_symbols_view` | `filter_symbols` | src/folio_a2l/widgets.py:1428 |
| `_render_symbols_view` | `render_param_card` | src/folio_a2l/widgets.py:1476, src/folio_a2l/widgets.py:1553 |
| `_render_telemetry_lines` | `summarize_audit_metrics` | src/folio_a2l/dossier.py:484, src/folio_a2l/dossier.py:506 |
| `analyze_a2l` | `audit_a2l_data` | src/folio_a2l/audit.py:5304 |
| `analyze_a2l` | `build_section_tree` | src/folio_a2l/audit.py:5247 |
| `analyze_a2l` | `detect_binary_or_utf16` | src/folio_a2l/audit.py:5227 |
| `analyze_a2l` | `extract_compu_and_layouts` | src/folio_a2l/audit.py:5261 |
| `analyze_a2l` | `extract_hierarchy` | src/folio_a2l/audit.py:5280 |
| `analyze_a2l` | `extract_includes` | src/folio_a2l/audit.py:5244 |
| `analyze_a2l` | `extract_memory_segments` | src/folio_a2l/audit.py:5258 |
| `analyze_a2l` | `extract_metadata` | src/folio_a2l/audit.py:5252 |
| `analyze_a2l` | `extract_protocol` | src/folio_a2l/audit.py:5283 |
| `analyze_a2l` | `extract_symbols` | src/folio_a2l/audit.py:5267 |
| `analyze_a2l` | `flatten_sections` | src/folio_a2l/audit.py:5250 |
| `analyze_a2l` | `strip_a2l_comments` | src/folio_a2l/audit.py:5241 |
| `audit_a2l_data` | `_bitmask_byte_bits` | src/folio_a2l/audit.py:714 |
| `audit_a2l_data` | `_classify_overlap_pair` | src/folio_a2l/audit.py:1091 |
| `build_json_summary` | `summarize_audit_metrics` | src/folio_a2l/cli.py:423 |
| `build_kpi_strip` | `summarize_audit_metrics` | src/folio_a2l/widgets.py:206, src/folio_a2l/widgets.py:228 |
| `build_tree_entries` | `summarize_audit_metrics` | src/folio_a2l/widgets.py:206, src/folio_a2l/widgets.py:228 |
| `extract_metadata` | `strip_a2l_comments` | src/folio_a2l/parser.py:1146 |
| `extract_symbols` | `compute_symbol_byte_length` | src/folio_a2l/parser.py:3179, src/folio_a2l/parser.py:3420, src/folio_a2l/parser.py:3577 |
| `format_cli_summary` | `summarize_audit_metrics` | src/folio_a2l/cli.py:356 |
| `main` | `_build_parser` | src/folio_a2l/cli.py:605 |
| `main` | `analyze_a2l` | src/folio_a2l/cli.py:656 |
| `main` | `build_json_summary` | src/folio_a2l/cli.py:659 |
| `main` | `format_cli_summary` | src/folio_a2l/cli.py:675 |
| `main` | `render_csv_symbols` | src/folio_a2l/export_text.py:1237 |
| `main` | `render_html_report` | src/folio_a2l/export_html.py:2140 |
| `main` | `render_json_report` | src/folio_a2l/export_text.py:1243 |
| `main` | `render_markdown_report` | src/folio_a2l/export_text.py:1231 |
| `main` | `summarize_audit_metrics` | src/folio_a2l/cli.py:678 |
| `render_braille_atlas` | `_build_atlas_zones` | src/folio_a2l/render.py:507 |
| `render_center_view` | `_render_audit_view` | src/folio_a2l/widgets.py:2046 |
| `render_center_view` | `_render_symbols_view` | src/folio_a2l/widgets.py:2027 |
| `render_center_view` | `render_braille_atlas` | src/folio_a2l/widgets.py:1254 |
| `render_dossier_for_path` | `_format_symbol_line` | src/folio_a2l/dossier.py:810 |
| `render_dossier_for_path` | `_render_telemetry_lines` | src/folio_a2l/dossier.py:800 |
| `render_dossier_for_path` | `analyze_a2l` | src/folio_a2l/dossier.py:759 |
| `render_dossier_for_path` | `render_braille_atlas` | src/folio_a2l/dossier.py:789 |
| `render_html_report` | `_build_payload` | src/folio_a2l/export_html.py:1776 |
| `render_html_report` | `build_memory_svg` | src/folio_a2l/export_html.py:1774 |
| `render_html_report` | `summarize_audit_metrics` | src/folio_a2l/export_html.py:1771 |
| `render_json_report` | `A2LReport.to_dict` | src/folio_a2l/export_text.py:1224 |
| `render_markdown_report` | `summarize_audit_metrics` | src/folio_a2l/export_text.py:524 |

Top-level sites (no marked node above them):

- `A2LInspectorScreen._refresh_all`: src/folio_a2l/screen.py:1037, src/folio_a2l/screen.py:1045, src/folio_a2l/screen.py:1081, src/folio_a2l/screen.py:1094, src/folio_a2l/screen.py:1115, src/folio_a2l/screen.py:1119, src/folio_a2l/screen.py:1136, src/folio_a2l/screen.py:1145, src/folio_a2l/screen.py:1160, src/folio_a2l/screen.py:1182, src/folio_a2l/screen.py:1270, src/folio_a2l/screen.py:1280, src/folio_a2l/screen.py:535, src/folio_a2l/screen.py:539, src/folio_a2l/screen.py:655, src/folio_a2l/screen.py:849
- `A2LInspectorScreen._sync_active_symbol`: src/folio_a2l/screen.py:1080, src/folio_a2l/screen.py:1093, src/folio_a2l/screen.py:1135, src/folio_a2l/screen.py:1144, src/folio_a2l/screen.py:1181, src/folio_a2l/screen.py:1269, src/folio_a2l/screen.py:791
- `analyze_a2l`: src/folio_a2l/screen.py:574
- `build_tree_entries`: src/folio_a2l/screen.py:1110, src/folio_a2l/screen.py:523
- `render_dossier_for_path`: src/folio_a2l/__init__.py:64

## Default value mismatch

- `src/folio_a2l/parser.py:475` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
- `src/folio_a2l/parser.py:794` — `max_depth`: graph default `32` vs code default `MAX_SECTION_DEPTH`
- `src/folio_a2l/parser.py:794` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
