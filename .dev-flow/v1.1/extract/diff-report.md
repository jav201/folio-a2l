# Code-Wire extractor report

- Marks found: 25
- Graph nodes parsed: 33
- Real calls between marked nodes: 13
- Findings: 21 (20 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 0
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 8 |
| Input in graph, not a parameter in code | 1 |
| Parameter in code, not an input in graph | 9 |
| Default value mismatch | 1 |
| Output type mismatch | 1 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `attach_firmware` | `pair_report_with_firmware` | src/folio_a2l/firmware.py:1951 |
| `export_report` | `render_csv_symbols` | src/folio_a2l/export_text.py:1045 |
| `export_report` | `render_html_report` | src/folio_a2l/export_html.py:2250 |
| `export_report` | `render_json_report` | src/folio_a2l/export_text.py:1051 |
| `export_report` | `render_markdown_report` | src/folio_a2l/export_text.py:1039 |
| `main` | `attach_firmware` | src/folio_a2l/cli.py:728 |
| `main` | `audit_a2l_data` | src/folio_a2l/audit.py:905 |
| `main` | `build_json_summary` | src/folio_a2l/cli.py:731 |
| `main` | `export_report` | src/folio_a2l/cli.py:742 |
| `main` | `extract_compu_and_layouts` | src/folio_a2l/audit.py:884 |
| `main` | `format_cli_summary` | src/folio_a2l/cli.py:750 |
| `main` | `parse_firmware_file` | src/folio_a2l/cli.py:690, src/folio_a2l/cli.py:727 |
| `render_center_view` | `render_param_card` | src/folio_a2l/widgets.py:1506, src/folio_a2l/widgets.py:1584 |

Top-level sites (no marked node above them):

- `attach_firmware`: src/folio_a2l/screen.py:1570
- `build_kpi_strip`: src/folio_a2l/screen.py:1246
- `discover_sibling_firmware`: src/folio_a2l/screen.py:1111
- `export_bar_hit_action`: src/folio_a2l/screen.py:1015
- `export_report`: src/folio_a2l/screen.py:1644
- `header_hit_action`: src/folio_a2l/screen.py:1003
- `pair_bar_hit_action`: src/folio_a2l/screen.py:1037
- `parse_firmware_file`: src/folio_a2l/screen.py:1569
- `render_center_view`: src/folio_a2l/screen.py:1296
- `render_export_bar`: src/folio_a2l/screen.py:949
- `render_modal_header`: src/folio_a2l/screen.py:1173
- `render_pair_bar`: src/folio_a2l/screen.py:973
- `render_right_crossrefs`: src/folio_a2l/screen.py:1319
- `render_status_footer`: src/folio_a2l/screen.py:1149

## Graph node without mark (no code yet)

- `src/folio_a2l/screen.py` — `A2LInspectorScreen`
- `src/folio_a2l/firmware.py` — `FirmwareSegment`
- `src/folio_a2l/firmware.py` — `FirmwareImage`
- `src/folio_a2l/firmware.py` — `SymbolValueReport`
- `src/folio_a2l/firmware.py` — `FirmwarePairingSummary`
- `src/folio_a2l/model.py` — `CompuMethodReport`
- `src/folio_a2l/model.py` — `A2LReport`
- `src/folio_a2l/screen.py` — `A2LStandaloneApp`

## Input in graph, not a parameter in code

- `src/folio_a2l/audit.py:282` — graph input `parsed` not a parameter of `audit_a2l_data`

## Parameter in code, not an input in graph

- `src/folio_a2l/audit.py:282` — parameter `raw_symbols: list[dict[str, Any]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `seg_defs: list[dict[str, Any]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `groups: list[HierarchyNode]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `functions: list[HierarchyNode]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `sym_groups: dict[str, list[str]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `sym_funcs: dict[str, list[str]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `compu_methods_raw: dict[str, dict[str, Any]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `record_layouts_raw: dict[str, dict[str, Any]]` not in graph
- `src/folio_a2l/audit.py:282` — parameter `parse_errors: list[tuple[int | None, str]]` not in graph

## Default value mismatch

- `src/folio_a2l/firmware.py:929` — `max_bytes`: graph default `67108864` vs code default `DEFAULT_MAX_FIRMWARE_BYTES`

## Output type mismatch

- `src/folio_a2l/audit.py:282` — graph `A2LReport` vs code `tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]]`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 2 replaced by a later graph: `header_hit_action`, `A2LInspectorScreen`
