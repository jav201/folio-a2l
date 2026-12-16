# Shared Interfaces — folio-a2l inc-3

## Architectural & Lazy-Import Invariants
- **Zero `folio` or `s19_app` imports** anywhere in `render.py`, `dossier.py`, or `__init__.py`.
- **Zero `textual` imports** at import time in `render.py`, `dossier.py`, or `__init__.py` (or when calling `create_plugin()`, `matches()`, `render_dossier()`, or `open_screen()` on unsupported paths). Only `rich.text.Text` / `rich.cells.cell_len` are used.
- **Read-only host palette:** `pal` passed by `folio` is often a `MappingProxyType`; NEVER mutate `pal`.
- **Cell-width strictness:** Use `rich.cells.cell_len` for width truncation and padding so wide/Unicode glyphs (e.g. `▲`, `◆`, `⣿`, `…`) never overflow `width` cells.

## Public Constants & Helpers (`src/folio_a2l/render.py`)
- `DEFAULT_PALETTE: MappingProxyType[str, str]` — Corgi defaults:
  - `ground: "#0D0D0D"`, `panel: "#1A1A1A"`, `elevated: "#242424"`, `ink: "#F2F2F2"`, `dim: "#A0A0A0"`, `accent: "#FF8A3D"`, `source: "#5CB8E4"`, `ready: "#7BC96F"`, `warn: "#FFB000"`, `alert: "#FF5C5C"`, `track: "#3A3A3A"`, `selected: "#2D2118"`.
- `resolve_palette(pal: Mapping[str, str] | None) -> dict[str, str]`
  - Returns a fresh mutable copy of `DEFAULT_PALETTE`, overriding only known keys (or validated keys) whose value is a `str` matching a safe color token (`^#[0-9A-Fa-f]{6}$` or `^#[0-9A-Fa-f]{3}$` or safe alphanumeric/underscore CSS color name `^[a-zA-Z][a-zA-Z0-9_]{1,23}$` validated by `rich.color.Color.parse`), ignoring invalid/hostile values (e.g. ANSI escapes, Rich markup injections, non-strings) without raising or mutating `pal`.
- `clip_text(text: str, width: int) -> str`
  - Sanitizes single-line text via `sanitize_text` and clips to at most `max(0, width)` terminal cells (`rich.cells.cell_len`), appending `"…"` if truncated and `width >= 1`.
- `panel_rule(title: str, width: int, pal: Mapping[str, str], *, right: str = "") -> Text`
  - Returns a single `Text(no_wrap=True)` rule (`── TITLE ──── right ──`) bounded strictly `<= max(1, width)` cells.
- `kind_color(kind: str, pal: Mapping[str, str]) -> str`
- `format_addr(addr: int | None) -> str` (`0x{addr:08X}` or `   (none) `)
- `format_bytes(size: int) -> str` (`1.2M` / `64.0K` / `512B`)
- `render_braille_bar(value: float, maximum: float, width: int, filled_color: str, track_color: str) -> Text`
  - Clamps `width = max(1, int(width))` (non-bool int; fallback 1).
  - Handles `NaN`/`Inf`/`<= 0` safely (`frac` clamped to `[0.0, 1.0]`).
  - Uses 2-subcolumn Braille glyphs: `units = round(width * 2 * frac)`, `full, rem = divmod(units, 2)`, `"⣿" * full` + (`"⡇"` if `rem`) + `"⣀" * (width - full - int(bool(rem)))`, returning `Text(no_wrap=True)` with exact `cell_len == width`.
- `render_braille_atlas(report: A2LReport, width: int, pal: Mapping[str, str], *, active_address: int | None = None, compact: bool = False) -> list[Text]`
  - Returns 1 clean empty-state `Text(no_wrap=True)` line bounded `<= width` when `report.segments` and `report.unmapped_ranges` are both empty.
  - Otherwise builds ordered address zones (unmapped clusters + declared `MEMORY_SEGMENT`s, capping displayed zones cleanly at narrow widths so every zone gets `>= 3` cells, showing `+N` overflow summary if zones exceed cell budget!), and emits **3 non-wrapping `Text` lines** (`row 1` zone labels, `row 2` Braille density `⣿⣷⣀`, `row 3` markers `?` unmapped / `▲N` overlap / `◆` active cursor pin).
  - When `compact=True` (or `width < 60`), omits the 11-cell left prefix (`ADDR ATLAS `, `DENSITY    `, `MARKERS    `).
  - Every returned `Text` line satisfies `cell_len(line.plain) <= max(20, width)`.

## Public Constants & Functions (`src/folio_a2l/dossier.py`)
- `SUPPORTED_A2L_EXTENSIONS: tuple[str, ...] = (".a2l",)`
- `MAX_DOSSIER_LINES: int = 36`
- `MIN_DOSSIER_WIDTH: int = 20`
- `is_supported_a2l_path(path: object) -> bool`
  - Pure lexical check with **ZERO filesystem I/O**.
  - Rejects non-`Path` objects (using C-level `isinstance(path, Path)` / `issubclass(type(path), Path)`), catches any exception from `os.fspath(path)` on hostile subclasses, rejects non-`str` fspath, rejects embedded NUL/C0/C1/DEL control chars, and returns strict `bool`: `True` iff lowercased suffix is in `SUPPORTED_A2L_EXTENSIONS` and filename stem is non-empty (not bare `".a2l"`? Actually allow `foo.a2l` and `.a2l`? Wait: `Path(".a2l").suffix == ""` in Python `pathlib`! Checking `Path(raw_str).suffix.lower() in SUPPORTED_A2L_EXTENSIONS` naturally requires a non-empty stem before `.a2l`!).
- `render_dossier_for_path(path: object, width: int, pal: Mapping[str, str] | None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> Text | None`
  - Returns `None` immediately when `not is_supported_a2l_path(path)`.
  - Resolves safe width (`w = max(MIN_DOSSIER_WIDTH, width)` if `isinstance(width, int) and not isinstance(width, bool)` else `48`) and read-only `resolved_pal = resolve_palette(pal)`.
  - Calls `analyze_a2l(path, max_bytes=max_bytes)`; catches `(OSError, ValueError)` and returns a compact sanitized non-wrapping Rich `Text` error/oversize notice bounded `<= w` cells and `<= MAX_DOSSIER_LINES` lines (never raising!).
  - Renders Option-B Dossier preview:
    1. Header pill `A2L` + sanitized filename
    2. Subtitle: `ASAP2 <ver> · <project> · <byte_order> · <ms>ms`
    3. `SPATIAL MEMORY ATLAS` rule + 3-row compact Braille Atlas (`render_braille_atlas(..., compact=True)`)
    4. `LIVE TELEMETRY & AUDIT` rule + `CHAR / MEAS / AXIS / CM/RL` counts + `▲ overlaps · ? unmapped · ○ orphans`
    5. `TOP CURVES / MAPS` (or `TOP SYMBOLS` if no curves/maps exist) up to 5 entries
    6. Action hint chips: `I Inspect A2L` + `E Export HTML/MD`
  - Joins lines with `"\n"` into one `Text(no_wrap=True)` strictly `<= MAX_DOSSIER_LINES` (36) lines and every line `cell_len <= w`.

## Plugin Entry Point (`src/folio_a2l/__init__.py`)
- `PLUGIN_API_VERSION: int = 1`
- `PLUGIN_ID: str = "a2l"`
- `PLUGIN_LABEL: str = "A2L Analyzer"`
- `PLUGIN_EXTENSIONS: tuple[str, ...] = SUPPORTED_A2L_EXTENSIONS`
- `class A2LFolioPlugin`:
  - Class attributes: `api_version = 1`, `id = "a2l"`, `label = "A2L Analyzer"`, `extensions = (".a2l",)`
  - `matches(self, path: Path) -> bool`: delegates to `is_supported_a2l_path(path)`
  - `render_dossier(self, path: Path, width: int, pal: Mapping[str, str]) -> Text | None`: delegates to `render_dossier_for_path(path, width, pal)`
  - `open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`: gates lexically via `is_supported_a2l_path(path)` returning `None` immediately on unsupported paths (zero `textual` import!); for supported paths, lazily imports `A2LInspectorScreen` from `.screen` (catching `ModuleNotFoundError` cleanly -> `None` until `inc-4` lands) and returns `A2LInspectorScreen(path=path, pal=resolve_palette(pal))` without mutating `pal`.
- `create_plugin() -> A2LFolioPlugin`
- Clean core re-exports (`A2LReport`, `analyze_a2l`, `export_report`) with zero `textual` import.

## File Ownership Groups (for E4)
- Group A (`plg-render`): `src/folio_a2l/render.py`
- Group B (`plg-seam`): `src/folio_a2l/dossier.py`, `src/folio_a2l/__init__.py`
