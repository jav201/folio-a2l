# Code-Wire extractor report

- Marks found: 18
- Graph nodes parsed: 18
- Real calls between marked nodes: 19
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
| `extract_metadata` | `strip_a2l_comments` | src/folio_a2l/parser.py:1146 |
| `extract_symbols` | `compute_symbol_byte_length` | src/folio_a2l/parser.py:3179, src/folio_a2l/parser.py:3420, src/folio_a2l/parser.py:3577 |

Top-level sites (no marked node above them):

- `A2LReport.to_dict`: src/folio_a2l/export_html.py:352, src/folio_a2l/export_text.py:846
- `analyze_a2l`: src/folio_a2l/cli.py:652, src/folio_a2l/dossier.py:627, src/folio_a2l/screen.py:552

## Default value mismatch

- `src/folio_a2l/parser.py:475` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
- `src/folio_a2l/parser.py:794` — `max_depth`: graph default `32` vs code default `MAX_SECTION_DEPTH`
- `src/folio_a2l/parser.py:794` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
