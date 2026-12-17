# Code-Wire extractor report

- Marks found: 3
- Graph nodes parsed: 4
- Real calls between marked nodes: 0
- Findings: 1 (1 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 0
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

Top-level sites (no marked node above them):

- `export_bar_hit_action`: src/folio_a2l/screen.py:831
- `header_hit_action`: src/folio_a2l/screen.py:821
- `render_export_bar`: src/folio_a2l/screen.py:791

## Graph node without mark (no code yet)

- `src/folio_a2l/screen.py` — `A2LInspectorScreen`
