# Code-Wire extractor report

- Marks found: 30
- Graph nodes parsed: 30
- Real calls between marked nodes: 37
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
| `_build_payload` | `A2LReport.to_dict` | src/folio_a2l/export_html.py:425 |
| `_build_payload` | `summarize_audit_metrics` | src/folio_a2l/export_html.py:424 |
| `_classify_overlap_pair` | `_bitmask_byte_bits` | src/folio_a2l/audit.py:423, src/folio_a2l/audit.py:429 |
| `_detect_overlaps` | `_bitmask_byte_bits` | src/folio_a2l/audit.py:714 |
| `_detect_overlaps` | `_classify_overlap_pair` | src/folio_a2l/audit.py:1091 |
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
| `render_html_report` | `_build_payload` | src/folio_a2l/export_html.py:1776 |
| `render_html_report` | `build_memory_svg` | src/folio_a2l/export_html.py:1774 |
| `render_html_report` | `summarize_audit_metrics` | src/folio_a2l/export_html.py:1771 |
| `render_json_report` | `A2LReport.to_dict` | src/folio_a2l/export_text.py:1224 |
| `render_markdown_report` | `summarize_audit_metrics` | src/folio_a2l/export_text.py:524 |

Top-level sites (no marked node above them):

- `analyze_a2l`: src/folio_a2l/dossier.py:627, src/folio_a2l/screen.py:552

## Default value mismatch

- `src/folio_a2l/parser.py:475` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
- `src/folio_a2l/parser.py:794` — `max_depth`: graph default `32` vs code default `MAX_SECTION_DEPTH`
- `src/folio_a2l/parser.py:794` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
