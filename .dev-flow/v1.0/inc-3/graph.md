# folio-a2l v1.0 inc-3 graph

## Nodes

resolve_palette
req: R-PLG-004
in: Mapping[str, str] | None pal
out: dict[str, str] resolved
func: merges validated CSS hex or Rich-parseable safe color tokens from host pal onto a fresh copy of DEFAULT_PALETTE, ignoring invalid or hostile entries without raising or mutating pal
module: src/folio_a2l/render.py
examples: (T-201) `resolve_palette(MappingProxyType({"accent": "#4D9FFF", "warn": "\x1b[31m"}))` -> `resolved["accent"] == "#4D9FFF"`, `resolved["warn"] == "#FFB000"`

clip_text
req: R-PLG-005, R-PLG-006, R-PLG-007
in: str text; int width
out: str clipped
func: sanitizes single-line text and truncates strictly by terminal cell width (rich.cells.cell_len), appending `…` when truncated and width >= 1
module: src/folio_a2l/render.py
examples: (T-202) `clip_text("ASAM.C.CURVE.STD_AXIS", 10)` -> `"ASAM.C.CU…"` with `cell_len == 10`

panel_rule
req: R-PLG-007
in: str title; int width; Mapping[str, str] pal; str right = ""
out: Text rule_line
func: builds a single non-wrapping Rich Text horizontal section header rule bounded strictly to at most width cells
module: src/folio_a2l/render.py
examples: (T-203) `panel_rule("ATLAS", 30, DEFAULT_PALETTE)` -> `cell_len(rule_line.plain) <= 30` and `"ATLAS"` in `rule_line.plain`

render_braille_bar
req: R-PLG-005
in: float value; float maximum; int width; str filled_color; str track_color
out: Text bar
func: renders a proportional 2-subcolumn Braille dot-matrix bar (`⣿`/`⡇`/`⣀`) with exact cell_len equal to clamped positive width, safely clamping zero, negative, overflowing, and non-finite inputs
module: src/folio_a2l/render.py
examples: (T-204) `render_braille_bar(50, 100, 10, "#FF8A3D", "#3A3A3A")` -> `cell_len == 10` containing `"⣿"` and `"⣀"`; (T-205) `render_braille_bar(float("nan"), 0, 8, "#FF8A3D", "#3A3A3A")` -> `cell_len == 8`

render_braille_atlas
req: R-PLG-006
in: A2LReport report; int width; Mapping[str, str] pal; int | None active_address = None; bool compact = False
out: list[Text] atlas_lines
func: builds 3 non-wrapping Rich Text lines (labels, Braille density, `?`/`▲`/`◆` markers) across ordered memory segments and unmapped clusters strictly bounded to width cells (omitting prefix when compact or width < 60, collapsing overflow zones cleanly on narrow widths), or 1 empty-state line when zero zones exist
module: src/folio_a2l/render.py
examples: (T-206) report with 2 segments + 1 unmapped cluster at width 28 compact=True -> 3 lines each `cell_len <= 28`; (T-207) empty report -> 1 line bounded `<= width`

is_supported_a2l_path
req: R-PLG-002
in: object path
out: bool supported
func: pure lexical zero-I/O check returning strict bool True only for Path instances (surviving hostile subclass fspath errors) without embedded NUL or control chars whose lowercased suffix is `.a2l`
module: src/folio_a2l/dossier.py
examples: (T-208) `is_supported_a2l_path(Path("ecu.A2L"))` -> `True`; (T-209) `is_supported_a2l_path(Path("fw.s19"))` -> `False`; (T-210) `is_supported_a2l_path("ecu.a2l")` -> `False`

render_dossier_for_path
req: R-PLG-004, R-PLG-006, R-PLG-007, R-PLG-008
in: object path; int width; Mapping[str, str] | None pal; int max_bytes = 67108864
out: Text | None dossier
func: returns None for unsupported paths, analyzes valid `.a2l` files into a compact Option-B Braille Spatial Memory Atlas + telemetry + top curves/maps + action chips Rich Text(no_wrap=True) capped at 36 lines and width cells without mutating pal, and returns a sanitized Rich error notice on missing, unreadable, or oversize files without raising
module: src/folio_a2l/dossier.py
examples: (T-211) valid `.a2l` at width 44 -> `Text` with `<= 36` lines, every line `cell_len <= 44`, containing Braille atlas and `I Inspect A2L`; (T-212) missing `nope.a2l` -> sanitized `Text` notice without raising; (T-213) `Path("notes.txt")` -> `None`

A2LFolioPlugin.matches
req: R-PLG-001, R-PLG-002
in: A2LFolioPlugin self; Path path
out: bool matched
func: delegates directly to is_supported_a2l_path with zero filesystem I/O
module: src/folio_a2l/__init__.py
examples: (T-214) `A2LFolioPlugin().matches(Path("demo.a2l"))` -> `True`

A2LFolioPlugin.render_dossier
req: R-PLG-001, R-PLG-007, R-PLG-008
in: A2LFolioPlugin self; Path path; int width; Mapping[str, str] pal
out: Text | None dossier
func: delegates directly to render_dossier_for_path without mutating pal
module: src/folio_a2l/__init__.py
examples: (T-215) `A2LFolioPlugin().render_dossier(Path("fw.bin"), 48, {})` -> `None`

A2LFolioPlugin.open_screen
req: R-PLG-001, R-PLG-003
in: A2LFolioPlugin self; Path path; Mapping[str, str] pal
out: Any screen_or_none
func: lexically gates via is_supported_a2l_path returning None immediately without importing textual on unsupported paths, and lazily imports A2LInspectorScreen from `.screen` for supported paths passing a fresh resolved palette without mutating pal
module: src/folio_a2l/__init__.py
examples: (T-216) `A2LFolioPlugin().open_screen(Path("fw.bin"), MappingProxyType({}))` -> `None` and `"textual" not in sys.modules`

create_plugin
req: R-PLG-001
in: None
out: A2LFolioPlugin plugin
func: entry-point factory registered under `folio.plugins` returning a fresh A2LFolioPlugin(api_version=1, id="a2l", label="A2L Analyzer", extensions=(".a2l",)) without importing folio, s19_app, or textual
module: src/folio_a2l/__init__.py
examples: (T-217) `p = create_plugin()` -> `(p.api_version, p.id, p.label, p.extensions) == (1, "a2l", "A2L Analyzer", (".a2l",))`
