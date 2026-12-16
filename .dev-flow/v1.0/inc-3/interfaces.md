# Shared Interfaces — folio-a2l inc-3

## Architectural & Security Invariants (F-1..F-6)
- **Zero `folio` or `s19_app` imports** anywhere in `render.py`, `dossier.py`, or `__init__.py`.
- **Zero `textual` imports** at import time in `render.py`, `dossier.py`, or `__init__.py` (or when calling `create_plugin()`, `matches()`, `render_dossier()`, or `open_screen()` on unsupported paths). Only `rich.text.Text`, `rich.color.Color`, and `rich.cells.cell_len` are used.
- **Never use `Text.from_markup` on untrusted A2L or error text**; always build via `Text(plain, style=...)` and `Text.append(...)` so `[bold]` / Rich markup inside A2L data is rendered literally.
- **No hardcoded colors outside `resolved_pal`:** Never hardcode `"white"` or `"black"` — use `pal["ink"]`, `pal["ground"]`, `pal["dim"]`, etc., so Darkside, Corgi, and light Ledger themes all maintain full contrast parity.
- **Width & DoS bounds:**
  - `MIN_DOSSIER_WIDTH: int = 20`
  - `MAX_RENDER_WIDTH: int = 512`
  - `MAX_DOSSIER_LINES: int = 36`
  - `MAX_ATLAS_ZONES: int = 24` (keeps Rich segments per line strictly `<= 256`, matching host `MAX_DOSSIER_SEGMENTS_PER_LINE`)
- **Single-line Unicode separator hygiene:** `clip_text` and all renderers strip `\u2028` and `\u2029` (in addition to `sanitize_text`) so `text.plain.splitlines()` never splits extra lines.
- **Upstream `unmapped_ranges` dict schema** (from `inc-1` `audit.py`): `{"start": int, "end": int, "count": int, "sample": list[str]}` (read defensively via `.get(...)`).

## Public Constants & Helpers (`src/folio_a2l/render.py`)
- `DEFAULT_PALETTE: MappingProxyType[str, str]` — exact 12 `folio` Corgi tokens:
  - `ground: "#0D0D0D"`, `panel: "#1A1A1A"`, `elevated: "#242424"`, `ink: "#F2F2F2"`, `dim: "#A0A0A0"`, `accent: "#FF8A3D"`, `source: "#5CB8E4"`, `ready: "#7BC96F"`, `warn: "#FFB000"`, `alert: "#FF5C5C"`, `track: "#3A3A3A"`, `selected: "#2D2118"`.
- `resolve_palette(pal: Mapping[str, str] | None) -> dict[str, str]`
  - Returns a fresh mutable copy of `DEFAULT_PALETTE`.
  - If `not isinstance(pal, Mapping)`, returns defaults immediately.
  - Iterates STRICTLY over the 12 fixed keys of `DEFAULT_PALETTE` (immune to huge-dict DoS and raising `.items()`), fetching each via `try: raw = pal.get(k)` (catching `Exception`).
  - Accepts `raw` ONLY when `type(raw) is str` AND it matches strict full-string regex `\A(?:#[0-9A-Fa-f]{6}|[a-zA-Z][a-zA-Z0-9_]{1,23})\Z` (rejecting 3-digit `#RGB`, trailing `\n`, spaces, Rich style modifiers like `"bold red"` or `"link https://..."`) AND `rich.color.Color.parse(raw)` succeeds without raising!
  - Never mutates `pal`.
- `clip_text(text: object, width: int) -> str`
  - Clamps non-bool int `width` to `[0, MAX_RENDER_WIDTH]` (non-int/bool -> `0`).
  - Sanitizes via `sanitize_text(text)` and strips `\u2028`, `\u2029`, `\r`, `\n`.
  - Truncates strictly by terminal cell width (`rich.cells.cell_len`), appending `"…"` if truncated and `width >= 1`, guaranteeing `cell_len(out) <= width`.
- `panel_rule(title: str, width: int, pal: Mapping[str, str] | None, *, right: str = "") -> Text`
  - Calls `p = resolve_palette(pal)` and clamps width to `[1, MAX_RENDER_WIDTH]`.
  - Builds `── TITLE ──── right ──` as `Text(no_wrap=True, overflow="crop")` bounded strictly `<= width` cells.
- `kind_color(kind: object, pal: Mapping[str, str] | None) -> str`
  - Calls `p = resolve_palette(pal)`. Maps `CURVE`/`MAP`/`CUBOID`/`CUBE_4`/`CUBE_5` -> `p["accent"]`, `MEASUREMENT` -> `p["source"]`, `AXIS_PTS` -> `p["warn"]`, `ASCII` -> `p["ready"]`, else `p["ink"]`.
- `format_addr(addr: object) -> str`
  - Accepts non-bool `int` with `addr >= 0`: returns `f"0x{addr:08X}"` (expanding hex digits cleanly for `>= 2**32`); otherwise returns `"   (none) "`.
- `format_bytes(size: object) -> str`
  - Accepts non-bool `int` with `size >= 0`: returns `f"{size / (1024**3):.1f}G"` (`>= 1 GiB`), `f"{size / (1024**2):.1f}M"` (`>= 1 MiB`), `f"{size / 1024:.1f}K"` (`>= 1 KiB`), else `f"{size}B"`. Negative or non-int returns `"0B"`.
- `render_braille_bar(value: float, maximum: float, width: int, filled_color: str, track_color: str) -> Text`
  - Clamps non-bool int `width` to `[1, MAX_RENDER_WIDTH]` (fallback `1`).
  - Validates `filled_color` / `track_color` with the exact same safe color validator (falling back to `DEFAULT_PALETTE["accent"]` / `DEFAULT_PALETTE["track"]`).
  - Handles `NaN`/`Inf`/non-numeric/`maximum <= 0` safely (`frac` clamped to `[0.0, 1.0]`).
  - Emits `Text(no_wrap=True, overflow="crop")` with exact `cell_len == w` using `"⣿"`, `"⡇"`, `"⣀"`.
- `render_braille_atlas(report: A2LReport, width: int, pal: Mapping[str, str] | None, *, active_address: int | None = None, compact: bool = False) -> list[Text]`
  - Calls `p = resolve_palette(pal)`; clamps `w` to `[MIN_DOSSIER_WIDTH, MAX_RENDER_WIDTH]` (non-int/bool -> `48`).
  - Returns `[Text(clip_text("No declared memory segments or addresses.", w), style=p["dim"], no_wrap=True, overflow="crop")]` when `segments` and `unmapped_ranges` are both empty.
  - Builds ordered address zones (unmapped clusters + declared `MEMORY_SEGMENT`s sorted by `base`), computing overlap counts per unmapped cluster in O(S + U log S) via `bisect_left`.
  - Prefix is omitted when `compact=True` or `w < 60` (`prefix_w = 0`, else `11`).
  - Computes visible zone budget `max_visible = min(MAX_ATLAS_ZONES, max(1, (usable + 1) // 4))`; when `len(zones) > max_visible`, dynamically reserves exact width for overflow slot `+{hidden}` (minimum 4 cells), recalculates `k`, and **windows around the zone containing `active_address`** (`base <= active_address < max(base + 1, end)`) so the active `◆` pin is ALWAYS visible!
  - Pads every zone across all 3 rows (`labels`, `Braille density`, `markers`) to exact `zone_w` cells (`cell_len`) for crisp vertical alignment; inside narrow `zone_w` cells, prioritizes `◆` > `▲` > `?` within `zone_w` so zero row overflows `w`.
  - Guarantees every returned `Text` has `no_wrap=True`, `overflow="crop"`, and `cell_len(line.plain) <= w`.

## Public Constants & Functions (`src/folio_a2l/dossier.py`)
- `SUPPORTED_A2L_EXTENSIONS: tuple[str, ...] = (".a2l",)`
- `MAX_DOSSIER_LINES: int = 36`
- `MIN_DOSSIER_WIDTH: int = 20`
- `coerce_supported_a2l_path(path: object) -> Path | None`
  - Pure lexical zero-I/O validator & single-fetch coercer:
    1. C-level strict check: `if not issubclass(type(path), Path): return None` (immune to forged `@property def __class__`).
    2. Calls `os.fspath(path)` **AT MOST ONCE** inside `try/except Exception`.
    3. Requires `type(raw) is str` (rejects `bytes` and hostile `str` subclasses) and non-empty.
    4. Rejects embedded NUL/C0/C1/DEL (`0x00..0x1f`, `0x7f..0x9f`), Unicode line/bidi chars (`\u061c`, `\u200e`, `\u200f`, `\u2028`, `\u2029`, `\u202a..\u202e`, `\u2066..\u2069`), and trailing `/` or `\` separators.
    5. Constructs fresh canonical `canon = Path(raw)` and checks `canon.suffix.lower() in SUPPORTED_A2L_EXTENSIONS` (which naturally requires non-empty stem before `.a2l`).
    6. Returns `canon` on match, else `None`.
- `is_supported_a2l_path(path: object) -> bool`: returns `coerce_supported_a2l_path(path) is not None` (strict `bool`).
- `render_dossier_for_path(path: object, width: int, pal: Mapping[str, str] | None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> Text | None`
  - Calls `canon = coerce_supported_a2l_path(path)`; returns `None` if `canon is None` (single fetch!).
  - Clamps width to `[MIN_DOSSIER_WIDTH, MAX_RENDER_WIDTH]` (non-int/bool -> `48`) and resolves read-only `p = resolve_palette(pal)`.
  - Calls `analyze_a2l(canon, max_bytes=max_bytes)`; catches `(OSError, ValueError)` and returns a compact sanitized `Text` notice (`no_wrap=True, overflow="crop"`, every line `cell_len <= w`, `\u2028`/`\u2029` stripped).
  - Renders Option-B Dossier preview (A2L header, subtitle, compact Braille Spatial Memory Atlas, Live Telemetry & Audit, Top Curves/Maps up to 5 entries, and Action chips — stacking `[I Inspect A2L]` and `[E Export HTML/MD]` onto 2 lines when `w < 34` so narrow 20..28 widths never overflow!).
  - Joins lines via `Text("\n", no_wrap=True, overflow="crop").join(lines[:MAX_DOSSIER_LINES])`, guaranteeing `<= 36` lines and every line `cell_len <= w`.

## Plugin Entry Point (`src/folio_a2l/__init__.py`)
- `PLUGIN_API_VERSION: int = 1`
- `PLUGIN_ID: str = "a2l"`
- `PLUGIN_LABEL: str = "A2L Analyzer"`
- `PLUGIN_EXTENSIONS: tuple[str, ...] = SUPPORTED_A2L_EXTENSIONS`
- `A2LFolioPlugin`:
  - `matches(self, path: Path) -> bool`: delegates to `is_supported_a2l_path(path)`
  - `render_dossier(self, path: Path, width: int, pal: Mapping[str, str]) -> Text | None`: delegates to `render_dossier_for_path(path, width, pal)`
  - `open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`: calls `canon = coerce_supported_a2l_path(path)` (single fetch!); returns `None` immediately WITHOUT importing `textual` if `canon is None`; otherwise lazily imports `A2LInspectorScreen` from `.screen` (returning `None` cleanly on `ModuleNotFoundError` before `inc-4` lands) and returns `A2LInspectorScreen(path=canon, pal=resolve_palette(pal))` without mutating `pal`.
- `create_plugin() -> A2LFolioPlugin`
- Clean core re-exports (`A2LReport`, `analyze_a2l`, `export_report`) with zero `textual` import.

## File Ownership Groups (for E4)
- Group A (`plg-render`): `src/folio_a2l/render.py`
- Group B (`plg-seam`): `src/folio_a2l/dossier.py`, `src/folio_a2l/__init__.py`
