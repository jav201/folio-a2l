# Shared Interfaces — folio-a2l inc-4

## Architectural & Security Invariants
- **Zero imports of host (`folio`) or sibling packages** anywhere in `widgets.py`, `screen.py`, or `cli.py`.
- **Zero `textual` imports** in `widgets.py` and `cli.py` at module import time (or during headless CLI commands `summary`, `--format`, `--json-summary`). Only `screen.py` imports `textual`; `cli.py` imports `A2LStandaloneApp` lazily ONLY when `--tui` is passed.
- **Zero `Text.from_markup` on untrusted data** anywhere in `widgets.py`, `screen.py`, or `cli.py`; all Rich renderables are constructed via `Text(plain, style=...)` and `Text.append(...)` so `[bold red]` in A2L metadata/symbols/errors renders literally.
- **Zero hardcoded `"white"` or `"black"` colors** anywhere in `widgets.py`, `screen.py`, or `cli.py` (including CSS and Python styles!). All surface, border, and foreground colors come strictly from `resolve_palette(pal)`.
- **Explicit `encoding="utf-8"`** on all text-mode I/O; CLI safely reconfigures `stdout`/`stderr` to UTF-8 (`errors="replace"`) when supported.
- **Single-line Unicode hygiene:** Every single-line rendered `Text` strips `\r`, `\n`, `\u2028`, `\u2029` (via `clip_text` / `sanitize_text`), sets `no_wrap=True, overflow="crop"`, and keeps `cell_len(line.plain) <= width` in O(L) linear time.
- **Pure `.a2l`-only in v1:** No S19/HEX pairing controls or chips in header, KPI strip, or cross-refs dock.
- **Public-repo hygiene:** Zero mentions of private/internal repository names in public source files or docstrings.

## Public Constants & Pure View Builders (`src/folio_a2l/widgets.py`)
- `RIGHT_DOCK_MIN_WIDTH: int = 132` — terminal width threshold at or above which the right Cross-Refs dock is visible (hidden `< 132`, including `120x34`).
- `SYMBOL_FILTERS: tuple[str, ...] = ("ALL", "CURVE/MAP", "MEASUREMENT", "AXIS_PTS", "ISSUES")`
- `SECTION_IDS: tuple[str, ...] = ("overview", "symbols", "compu", "layouts", "protocol", "audit")`
- `EXPORT_FORMAT_SPECS: tuple[tuple[str, str, str, str], ...]` — `("H", "html", "HTML Report", "Offline · 8 sections")`, `("M", "md", "Markdown", "Git / PR friendly")`, `("C", "csv", "Symbols CSV", "Spreadsheet / Pandas")`, `("J", "json", "Full JSON", "RFC 8259 / CI")`.
- `@dataclass(frozen=True, slots=True) class TreeEntry`:
  - `key: str` (unique node ID, e.g. `"sec:overview"`, `"sec:groups"`, `"grp:<name>"`, `"fn:<name>"`, `"seg:<name>"`, `"sec:compu"`, `"sec:layouts"`, `"sec:protocol"`, `"sec:audit"`)
  - `section: str` (one of `SECTION_IDS`)
  - `label: str` (sanitized single-line display text)
  - `depth: int` (`0..3`)
  - `expandable: bool`
  - `expanded: bool`
  - `color_token: str` (palette key name from `DEFAULT_PALETTE`, e.g. `"accent"`, `"source"`, `"warn"`, `"ready"`, `"ink"`, `"dim"`)
  - `scope_kind: str = ""` (`""`, `"group"`, `"function"`, `"segment"`)
  - `scope_name: str = ""`
- `render_modal_header(report: A2LReport | None, filename: str, width: int, pal: Mapping[str, str] | None, *, export_open: bool = False) -> Text`
  - Single non-wrapping `Text(no_wrap=True, overflow="crop")` bounded `cell_len <= clamped_w` (`[20, MAX_RENDER_WIDTH]`).
  - Renders ` A2L ANALYZER ` badge (`bold {ground} on {accent}`), sanitized filename, ASAP2 version + project/module (if `report` present), and right key hints `[E Export] [Esc Close]` (highlighting `[E Export]` when `export_open=True`).
- `build_kpi_strip(report: A2LReport, width: int, pal: Mapping[str, str] | None) -> list[Text]`
  - Returns exact 2-row executive KPI strip (`len == 2`), each `Text(no_wrap=True, overflow="crop")` bounded `cell_len <= clamped_w` (`[20, MAX_RENDER_WIDTH]`):
    - Row 1: `ASAP2 {ver}` badge, `{project}/{module}`, `{byte_order}`, `{len(segments)} Segs`, `{len(symbols)} Syms`, `{len(groups)} Grp/{len(functions)} Fn`, `{len(compu_methods)} CM/{len(record_layouts)} RL`.
    - Row 2: `Health:` `▲{ovl} OVL` badge, `?{unm} UNMAP` badge, `○{orphans} orphans`, XCP/CAN baud or `No XCP`, `{parse_ms:.0f}ms`.
- `build_tree_entries(report: A2LReport, expanded_branches: set[str] | frozenset[str]) -> list[TreeEntry]`
  - Builds collapsible ASAP2 structural tree purely from `A2LReport` domain lists:
    - `root:project` (`PROJECT {project_name}`), `root:module` (`MODULE {module_name}`)
    - `sec:overview` (`MEMORY_SEGMENT ({len(segments)})`, expandable -> up to 24 `seg:<name>` children)
    - `sec:symbols` (`SYMBOLS ({len(symbols)})`, routes to all symbols)
    - `sec:groups` (`GROUP ({len(groups)})`, expandable -> up to 32 `grp:<name>` children showing symbol count & `[ROOT]` tag, each scoping Symbols view to that group!)
    - `sec:functions` (`FUNCTION ({len(functions)})`, expandable -> up to 32 `fn:<name>` children scoping Symbols view to that function!)
    - `sec:compu` (`COMPU_METHOD ({len(compu_methods)})`)
    - `sec:layouts` (`RECORD_LAYOUT ({len(record_layouts)})`)
    - `sec:protocol` (`IF_DATA XCP ({if_data_count}) · 1.7 ({adv_count})`)
    - `sec:audit` (`! AUDIT ({len(findings)})`)
- `render_asap2_tree(entries: Sequence[TreeEntry], selected_idx: int, width: int, height: int, pal: Mapping[str, str] | None, *, focused: bool = False) -> list[Text]`
  - Renders `panel_rule("ASAP2 TREE", w, pal)` + scrollable viewport of `entries` highlighting `selected_idx` with `pal["selected"]` background and `▸`/`▾` glyphs; every line `no_wrap=True, overflow="crop"`, `cell_len <= w`.
- `filter_symbols(report: A2LReport, category: str = "ALL", query: str = "", *, scope_kind: str = "", scope_name: str = "") -> list[SymbolReport]`
  - Deterministic filter: optional `scope_kind`/`scope_name` (`"group"` checks `scope_name in s.groups`; `"function"` checks `scope_name in s.functions`; `"segment"` checks `s.segment_name == scope_name`), then category (`"CURVE/MAP"` -> `CURVE`/`MAP`/`CUBOID`/`CUBE_4`/`CUBE_5`; `"MEASUREMENT"` -> `s.section == "MEASUREMENT"`; `"AXIS_PTS"` -> `s.section == "AXIS_PTS"`; `"ISSUES"` -> `bool(s.issue_codes)`; else all), then case-insensitive substring `query.strip().lower()` across `name`, `description`, `unit`, `kind`, `compu_method`, `record_layout`, `segment_name`, and formatted hex address.
- `render_param_card(sym: SymbolReport, width: int, pal: Mapping[str, str] | None, *, max_snippet_lines: int = 8) -> list[Text]`
  - Renders expanded parameter record (name, kind badge, address, length/datatype, unit, limits, COMPU_METHOD, RECORD_LAYOUT, segment, axes, groups/functions, overlap/issue badges) + sanitized raw A2L snippet lines (via `sanitize_text` + `clip_text`, zero markup parsing), every line `no_wrap=True, overflow="crop"`, `cell_len <= w`.
- `render_center_view(report: A2LReport, section: str, width: int, height: int, pal: Mapping[str, str] | None, *, sym_filter: str = "ALL", search_query: str = "", scope_kind: str = "", scope_name: str = "", cursor_idx: int = 0, active_sym: SymbolReport | None = None, focused: bool = False) -> tuple[list[Text], int]`
  - Returns `(lines, item_count)` where every line is `Text(no_wrap=True, overflow="crop")` with `cell_len <= w`:
    - `"overview"`: Braille Spatial Memory Atlas (`render_braille_atlas(..., active_address=..., compact=(w < 60))`), `§1 MEMORY SEGMENT DOSSIER` with **Option B Braille dot-matrix bars** (`render_braille_bar`), `§2 SYMBOL COMPOSITION` with **Braille dot-matrix bars**, `§3 PROTOCOL & SYSTEM CONSTANTS`.
    - `"symbols"`: Scrollable filtered symbol stream + `EXPANDED PARAMETER RECORD` (`render_param_card`) with raw A2L snippet, or clean empty-filter notice when zero symbols match.
    - `"compu"`: Scrollable `COMPU_METHOD` list + selected conversion detail (type, format, unit, formula summary, ref count, orphan badge, `COMPU_VTAB` entries preview, raw snippet).
    - `"layouts"`: Scrollable `RECORD_LAYOUT` list + selected layout detail (deposit, byte order, ref count, orphan badge, fields, raw snippet).
    - `"protocol"`: `IF_DATA XCP` parameters, DAQ summary, Events list, `MOD_PAR` system constants, and ASAP2 1.7 advanced blocks (`TYPEDEF`, `INSTANCE`, `BLOB`, `TRANSFORMER`).
    - `"audit"`: Severity & finding-code distribution rendered with **Braille dot-matrix bars** (`render_braille_bar`) + scrollable `AuditFinding` stream.
- `render_right_crossrefs(report: A2LReport, active_sym: SymbolReport | None, width: int, pal: Mapping[str, str] | None) -> list[Text]`
  - Renders `CROSS-REFS` panel for the active symbol (or report summary when `active_sym is None`): active symbol name/address/kind, matched `COMPU_METHOD` formula & unit, matched `RECORD_LAYOUT` deposit & byte order, matched `MEMORY_SEGMENT` with **Braille occupancy bar**, parent `GROUP`s / `FUNCTION`s, overlap peers & audit codes, and quick shortcut legend (`[E] Slide Export Bar`). Every line `no_wrap=True, overflow="crop"`, `cell_len <= w`.
- `render_export_bar(selected_fmt: str, target_path: str, status_msg: str, status_kind: str, width: int, pal: Mapping[str, str] | None) -> list[Text]`
  - Renders 2-line Option-B non-blocking Slide-Down Export Bar:
    - Line 1: Format pills `[H] HTML`, `[M] MD`, `[C] CSV`, `[J] JSON` (highlighting `selected_fmt`), plus `[Enter Write]` `[Esc Close]`.
    - Line 2: Sanitized target path preview + inline status message (`ok` -> `ready`, `error` -> `alert`, `idle` -> `dim`), strictly bounded `<= w`.
- `render_status_footer(section: str, focused_pane: str, sym_filter: str, search_query: str, export_open: bool, width: int, pal: Mapping[str, str] | None) -> Text`
  - Single non-wrapping footer line with active pane/section indicator and keybinding hints (`[Tab] Pane  [j/k] Move  [Enter] Toggle  [f] Filter  [/] Search  [E] Export  [Esc] Close`), strictly bounded `<= w`.

## Textual Screen & Standalone App (`src/folio_a2l/screen.py`)
- `A2LInspectorScreen(ModalScreen[bool])`:
  - `__init__(self, path: Path, pal: Mapping[str, str] | None = None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES, report: A2LReport | None = None) -> None`
  - Resolves `self._pal = resolve_palette(pal)` without mutating `pal`.
  - Never hardcodes dark-only colors or `"white"`/`"black"` in CSS or Python; applies all `self._pal` tokens programmatically in `on_mount()` to the screen, header, KPI strip, tree pane, center pane, right dock, export bar, search bar, and footer.
  - On mount: uses provided `report` or calls `analyze_a2l(self._path, max_bytes=self._max_bytes)` catching `(OSError, ValueError)` -> populates sanitized `self._load_error` and displays a dismissible error banner cleanly without crashing!
  - Responsive dock: `_apply_responsive_layout(width: int)` toggles right dock `display = (width >= RIGHT_DOCK_MIN_WIDTH)` on mount and `on_resize`.
  - Bindings & actions:
    - `escape` -> closes search bar if open, else closes slide-down export bar if open, else `dismiss(False)`.
    - `q` -> `dismiss(False)` (ignored while an `Input` widget has focus).
    - `j`/`down`, `k`/`up` -> move cursor in active pane (`tree` or `center`).
    - `tab` -> toggle focus between `tree` and `center` panes.
    - `enter`/`space` -> expand/collapse branch when focused on an expandable tree node, or focus center pane / trigger export when export bar is open.
    - `1`..`6` -> jump directly to `overview`, `symbols`, `compu`, `layouts`, `protocol`, `audit`.
    - `f` -> cycle `SYMBOL_FILTERS` (`ALL` -> `CURVE/MAP` -> `MEASUREMENT` -> `AXIS_PTS` -> `ISSUES`).
    - `/` -> toggle live Search `Input` bar (live-updates `self._search_query` and jumps to `symbols` view if on overview).
    - `e` -> toggle Option-B non-blocking Slide-Down Export Bar (`display` toggle without resetting tree/symbol cursor!).
    - While Export Bar is open (and path input not focused): `h`/`m`/`c`/`j` (or export action buttons) switch format (`html`/`md`/`csv`/`json`) and update default output path; `action_run_export(fmt: str | None = None, out_path: Path | None = None)` runs `export_report(self._report, fmt, target)` inside `try/except (OSError, ValueError)` and updates sanitized inline confirmation or error status without crashing!
- `A2LStandaloneApp(App[None])`:
  - `__init__(self, path: Path, pal: Mapping[str, str] | None = None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES, report: A2LReport | None = None) -> None`
  - Pushes `A2LInspectorScreen` on mount and calls `self.exit()` when the modal dismisses.

## Standalone CLI (`src/folio_a2l/cli.py`)
- `BUILTIN_THEMES: MappingProxyType[str, MappingProxyType[str, str]]` — exact 12-token `corgi`, `darkside`, and `ledger` palettes.
- `theme_palette_for_name(name: str) -> dict[str, str]` — returns a fresh resolved copy for `"corgi"`, `"darkside"`, or `"ledger"` (case-insensitive; raises `ValueError` on unknown theme name).
- `default_export_path(input_path: Path, fmt: str) -> Path` — derives `<dir>/<stem>_report.html`, `<dir>/<stem>_report.md`, `<dir>/<stem>_symbols.csv`, or `<dir>/<stem>_report.json` (validating `fmt` against `EXPORT_FORMATS`).
- `format_cli_summary(report: A2LReport) -> str` — builds concise multi-line sanitized UTF-8 summary text (filename, ASAP2 version, project/module, segments, symbols, groups/functions, COMPU/RL, audit counts, XCP summary).
- `build_json_summary(report: A2LReport) -> dict[str, Any]` — returns strict RFC 8259 JSON-safe summary dict with keys `filename`, `asap2_version`, `project_name`, `module_name`, `size_bytes`, `line_count`, `segment_count`, `symbol_count`, `group_count`, `function_count`, `compu_method_count`, `record_layout_count`, `finding_count`, `severity_counts`, `code_counts`, `kind_counts`, `has_xcp`.
- `main(argv: Sequence[str] | None = None) -> int`:
  - CLI options: `file` (positional path), `--format {html,md,csv,json}`, `--out PATH`, `--json-summary`, `--tui`, `--theme {corgi,darkside,ledger}` (default `corgi`), `--max-bytes INT` (default `DEFAULT_MAX_A2L_BYTES`).
  - Reconfigures `stdout`/`stderr` UTF-8 safely if available.
  - Validates `--max-bytes` (> 0 int) cleanly; rejects incompatible combinations (e.g., `--tui` with `--json-summary`) via argparse error (exit 2).
  - Never imports `textual` or `.screen` unless `--tui` is passed!
  - Catches `(OSError, ValueError)` from `analyze_a2l` / `export_report`, prints `sanitize_text(...)` diagnostic to stderr, and returns `1`.

## File Ownership Groups (for E4)
- Group A (`ui-tui`): `src/folio_a2l/widgets.py`, `src/folio_a2l/screen.py`
- Group B (`ui-cli`): `src/folio_a2l/cli.py`
