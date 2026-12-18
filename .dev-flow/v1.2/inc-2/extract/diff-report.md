# Code-Wire extractor report

- Marks found: 13
- Graph nodes parsed: 13
- Real calls between marked nodes: 2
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
| `extract_metadata` | `strip_a2l_comments` | src/folio_a2l/parser.py:1146 |
| `extract_symbols` | `compute_symbol_byte_length` | src/folio_a2l/parser.py:3179, src/folio_a2l/parser.py:3420, src/folio_a2l/parser.py:3577 |

Top-level sites (no marked node above them):

- `A2LReport.to_dict`: src/folio_a2l/export_html.py:352, src/folio_a2l/export_text.py:846
- `build_section_tree`: src/folio_a2l/audit.py:858
- `extract_compu_and_layouts`: src/folio_a2l/audit.py:866
- `extract_hierarchy`: src/folio_a2l/audit.py:876
- `extract_memory_segments`: src/folio_a2l/audit.py:865
- `extract_metadata`: src/folio_a2l/audit.py:861
- `extract_protocol`: src/folio_a2l/audit.py:877
- `extract_symbols`: src/folio_a2l/audit.py:869
- `flatten_sections`: src/folio_a2l/audit.py:859
- `strip_a2l_comments`: src/folio_a2l/audit.py:857

## Default value mismatch

- `src/folio_a2l/parser.py:475` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
- `src/folio_a2l/parser.py:794` — `max_depth`: graph default `32` vs code default `MAX_SECTION_DEPTH`
- `src/folio_a2l/parser.py:794` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
