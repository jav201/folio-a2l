# folio-a2l v1.0 inc-3 graph

## Nodes

resolve_palette
req: R-PLG-004
in: Mapping[str, str] | None pal
out: dict[str, str] resolved
func: iterates the 12 fixed DEFAULT_PALETTE keys from host pal (if Mapping, per-key try/except), accepting only exact 6-digit `#RRGGBB` hex or safe named Rich-validated color tokens matching `\A...\Z` without newlines or style modifiers, returning a fresh dict without mutating pal
module: src/folio_a2l/render.py
examples: (T-201) `resolve_palette(MappingProxyType({"accent": "#4D9FFF", "warn": "#F80", "alert": "#FF0000\n"}))` -> `resolved["accent"] == "#4D9FFF"`, `resolved["warn"] == "#FFB000"`, `resolved["alert"] == "#FF5C5C"`

clip_text
req: R-PLG-005, R-PLG-006, R-PLG-007
in: object text; int width
out: str clipped
func: clamps non-bool int width within 0..512, sanitizes single-line text stripping Unicode line/paragraph separators, and truncates strictly by terminal cell width (rich.cells.cell_len) appending `…` when truncated
module: src/folio_a2l/render.py
examples: (T-202) `clip_text("ASAM\u2028CURVE.STD_AXIS", 10)` -> `cell_len <= 10` and `"\u2028" not in clipped`

panel_rule
req: R-PLG-007
in: str title; int width; Mapping[str, str] | None pal; str right = ""
out: Text rule_line
func: builds a single non-wrapping Rich Text horizontal section header rule using resolved palette colors bounded strictly to at most clamped width (1..512) cells
module: src/folio_a2l/render.py
examples: (T-203) `panel_rule("ATLAS", 30, DEFAULT_PALETTE)` -> `cell_len(rule_line.plain) <= 30` and `"ATLAS"` in `rule_line.plain`

kind_color
req: R-PLG-004, R-PLG-007
in: object kind; Mapping[str, str] | None pal
out: str color
func: maps an ASAP2 symbol kind string to a resolved palette token without mutating pal or hardcoding literal white/black
module: src/folio_a2l/render.py
examples: (T-204) `kind_color("CURVE", DEFAULT_PALETTE)` -> `"#FF8A3D"`; `kind_color("MEASUREMENT", DEFAULT_PALETTE)` -> `"#5CB8E4"`

format_addr
req: R-PLG-007
in: object addr
out: str text
func: formats a non-negative non-bool int address as `0x{addr:08X}` or returns `"   (none) "` for None or invalid values
module: src/folio_a2l/render.py
examples: (T-205) `format_addr(0x810300)` -> `"0x00810300"`; `format_addr(None)` -> `"   (none) "`

format_bytes
req: R-PLG-007
in: object size
out: str text
func: formats a non-negative non-bool byte count into compact B/K/M/G units or `"0B"` for negative or invalid values
module: src/folio_a2l/render.py
examples: (T-206) `format_bytes(65536)` -> `"64.0K"`; `format_bytes(-5)` -> `"0B"`

render_braille_bar
req: R-PLG-005
in: float value; float maximum; int width; str filled_color; str track_color
out: Text bar
func: clamps non-bool int width to 1..512, validates color tokens safely, and renders a proportional 2-subcolumn Braille dot-matrix bar (`⣿`/`⡇`/`⣀`) with exact cell_len equal to clamped width handling zero, negative, overflowing, and non-finite inputs
module: src/folio_a2l/render.py
examples: (T-207) `render_braille_bar(50, 100, 10, "#FF8A3D", "#3A3A3A")` -> `cell_len == 10` containing `"⣿"` and `"⣀"`; (T-208) `render_braille_bar(float("nan"), 0, 8, "bold red", "#F80")` -> `cell_len == 8`

render_braille_atlas
req: R-PLG-006
in: A2LReport report; int width; Mapping[str, str] | None pal; int | None active_address = None; bool compact = False
out: list[Text] atlas_lines
func: clamps width to 20..512, builds 3 vertically aligned non-wrapping Rich Text lines bounded strictly within clamped width across up to 24 visible ordered zones (reserving dynamic `+N` overflow width and windowing around active_address so `◆` is never dropped), or 1 bounded empty-state line when zero zones exist
module: src/folio_a2l/render.py
examples: (T-209) report with 40 segments and active_address in segment 35 at width 28 compact=True -> 3 lines each `cell_len <= 28` and `"◆"` present; (T-210) empty report -> 1 line bounded `<= width`

coerce_supported_a2l_path
req: R-PLG-002
in: object path
out: Path | None canonical
func: pure lexical zero-I/O guard verifying `issubclass(type(path), Path)`, invoking `os.fspath(path)` at most once returning exact `str` without NUL/control/bidi/trailing-separator chars whose suffix matches `.a2l` case-insensitively, returning fresh `Path(raw)` or None
module: src/folio_a2l/dossier.py
examples: (T-211) `coerce_supported_a2l_path(Path("ecu.A2L"))` -> `Path("ecu.A2L")`; (T-212) forged `__class__` object or `Path("dir.a2l/")` -> `None`

is_supported_a2l_path
req: R-PLG-002
in: object path
out: bool supported
func: returns strict bool `coerce_supported_a2l_path(path) is not None` with zero filesystem I/O
module: src/folio_a2l/dossier.py
examples: (T-213) `is_supported_a2l_path(Path("ecu.A2L"))` -> `True`; `is_supported_a2l_path(Path("fw.s19"))` -> `False`

render_dossier_for_path
req: R-PLG-004, R-PLG-006, R-PLG-007, R-PLG-008
in: object path; int width; Mapping[str, str] | None pal; int max_bytes = 67108864
out: Text | None dossier
func: coerces path once via coerce_supported_a2l_path (returning None on unsupported), clamps width to 20..512, analyzes the canonical Path into a compact Option-B Braille Atlas + telemetry + top curves/maps + responsive stacked/inline action chips Rich Text(no_wrap=True, overflow="crop") of at most 36 lines and 256 segments/line without mutating pal, or returns a sanitized bounded error notice on OSError/ValueError
module: src/folio_a2l/dossier.py
examples: (T-214) valid `.a2l` at width 24 and 48 -> `Text` with `<= 36` lines, every line `cell_len <= w`, Braille atlas and `I Inspect A2L` present; (T-215) missing `nope.a2l` -> sanitized `Text` notice without raising; (T-216) `Path("notes.txt")` -> `None`

A2LFolioPlugin.matches
req: R-PLG-001, R-PLG-002
in: A2LFolioPlugin self; Path path
out: bool matched
func: delegates directly to is_supported_a2l_path with zero filesystem I/O
module: src/folio_a2l/__init__.py
examples: (T-217) `A2LFolioPlugin().matches(Path("demo.a2l"))` -> `True`

A2LFolioPlugin.render_dossier
req: R-PLG-001, R-PLG-007, R-PLG-008
in: A2LFolioPlugin self; Path path; int width; Mapping[str, str] pal
out: Text | None dossier
func: delegates directly to render_dossier_for_path without mutating pal
module: src/folio_a2l/__init__.py
examples: (T-218) `A2LFolioPlugin().render_dossier(Path("fw.bin"), 48, {})` -> `None`

A2LFolioPlugin.open_screen
req: R-PLG-001, R-PLG-003
in: A2LFolioPlugin self; Path path; Mapping[str, str] pal
out: Any screen_or_none
func: coerces path once via coerce_supported_a2l_path returning None without importing textual on unsupported paths, lazily imports A2LInspectorScreen from `.screen` (returning None cleanly on ModuleNotFoundError if absent), and passes canonical Path plus fresh resolved palette without mutating pal
module: src/folio_a2l/__init__.py
examples: (T-219) `A2LFolioPlugin().open_screen(Path("fw.bin"), MappingProxyType({}))` -> `None` and `"textual" not in sys.modules`

create_plugin
req: R-PLG-001
in: None
out: A2LFolioPlugin plugin
func: entry-point factory registered under `folio.plugins` returning a fresh A2LFolioPlugin(api_version=1, id="a2l", label="A2L Analyzer", extensions=(".a2l",)) without importing folio, s19_app, or textual
module: src/folio_a2l/__init__.py
examples: (T-220) `p = create_plugin()` -> `(p.api_version, p.id, p.label, p.extensions) == (1, "a2l", "A2L Analyzer", (".a2l",))`
