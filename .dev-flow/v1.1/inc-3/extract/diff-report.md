# Code-Wire extractor report

- Marks found: 8
- Graph nodes parsed: 15
- Real calls between marked nodes: 1
- Findings: 19 (19 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 0
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 7 |
| Input in graph, not a parameter in code | 1 |
| Parameter in code, not an input in graph | 9 |
| Default value mismatch | 1 |
| Output type mismatch | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `attach_firmware` | `pair_report_with_firmware` | src/folio_a2l/firmware.py:1951 |

Top-level sites (no marked node above them):

- `audit_a2l_data`: src/folio_a2l/audit.py:905
- `export_bar_hit_action`: src/folio_a2l/screen.py:831
- `extract_compu_and_layouts`: src/folio_a2l/audit.py:884
- `header_hit_action`: src/folio_a2l/screen.py:821
- `render_export_bar`: src/folio_a2l/screen.py:791

## Graph node without mark (no code yet)

- `src/folio_a2l/screen.py` — `A2LInspectorScreen`
- `src/folio_a2l/firmware.py` — `FirmwareSegment`
- `src/folio_a2l/firmware.py` — `FirmwareImage`
- `src/folio_a2l/firmware.py` — `SymbolValueReport`
- `src/folio_a2l/firmware.py` — `FirmwarePairingSummary`
- `src/folio_a2l/model.py` — `CompuMethodReport`
- `src/folio_a2l/model.py` — `A2LReport`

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
