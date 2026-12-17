# folio-a2l v1.1 inc-1 graph

## Nodes

header_hit_action
req: R-UI-009
in: str line_plain; int col_x
out: str | None action
func: resolves a mouse click column on the modal header line using cell_len offsets to `"export"` for `[E Export]`, `"close"` for `[Esc Close]`, or None for invalid or out-of-range coordinates
module: src/folio_a2l/widgets.py
examples: (T-401) `header_hit_action(hdr_plain, cell_len(hdr_plain[:hdr_plain.index("[E Export]")]) + 1)` -> `"export"`; `header_hit_action(hdr_plain, -1)` -> `None`

export_bar_hit_action
req: R-UI-009
in: str line_plain; int col_x
out: tuple[str, str] | None action
func: resolves a mouse click column on line 0 of the Export Bar using cell_len offsets (including pill padding) to `("fmt", "html"|"md"|"csv"|"json")`, `("write", "")`, `("path", "")`, `("close", "")`, or None on invalid or out-of-range coordinates
module: src/folio_a2l/widgets.py
examples: (T-402) `export_bar_hit_action(line0, cell_len(line0[:line0.index("[M] MD")]) + 2)` -> `("fmt", "md")`; `export_bar_hit_action(line0, True)` -> `None`

render_export_bar
req: R-UI-006, R-UI-010
in: str selected_fmt; str target_path; str status_msg; str status_kind; int width; Mapping[str, str] | None pal; bool path_editing = False
out: list[Text] lines
func: clamps width, normalizes format/status_kind, renders 2 non-wrapping lines with clickable format/action pills on line 1 and prioritized OK/ERR status badge ahead of long target paths (or EDIT PATH cue when path_editing=True) on line 2
module: src/folio_a2l/widgets.py
examples: (T-403) `render_export_bar("html", "C:\\long\\" + "x"*90 + ".html", "Exported HTML (349.7K) -> out.html", "ok", 90, pal)` -> 2 lines each `cell_len <= 90` with `"OK"` and `"Exported HTML (349.7K) -> out.html"` intact

A2LInspectorScreen
req: R-UI-006, R-UI-009, R-UI-010
in: object path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None
out: A2LInspectorScreen screen
func: extends A2LInspectorScreen with case-insensitive export bindings (e/E, h/H, m/M, c/C, x/X, w/W, p/P), Input-guarded left/right arrow format cycling, mouse-clickable header and export bar controls active even while path input has focus, and live EDIT PATH focus indicator
module: src/folio_a2l/screen.py
examples: (T-404) Pilot run pressing `E`, `M`, `right`, `W` writes CSV atomically and sets dismiss result `True`; clicking `#a2l-export-path` then clicking `[X] JSON` and `[W] Write` writes JSON atomically
