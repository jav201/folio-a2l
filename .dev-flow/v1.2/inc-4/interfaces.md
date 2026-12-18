# Shared Interfaces — folio-a2l v1.2, increment 4

Increment 4 owns `src/folio_a2l/render.py`, `src/folio_a2l/dossier.py`, `src/folio_a2l/widgets.py`, and `src/folio_a2l/screen.py` (4 source files). It wires the shared read-only `summarize_audit_metrics`, `ACTIONABLE_OVERLAP_CODES`, and `ALIAS_OVERLAP_CODES` contracts from `folio_a2l.export_text` into the Braille Spatial Memory Atlas, compact Dossier preview, Textual Inspector widgets, and live `A2LInspectorScreen`, eliminating false red overlap alarms on clean disjoint bitfields and `INFO` aliases, widening Audit view code columns to `>= 25` cells so classified overlap codes never clip, and synchronizing multi-module Audit findings to exact symbols by name, address, and line.

## Group ownership (inc-4)

- Group `ui_dossier`: owns `src/folio_a2l/render.py`, `src/folio_a2l/dossier.py`, `src/folio_a2l/widgets.py`, `src/folio_a2l/screen.py` (4 source files).
- No other source files may be modified in `inc-4`.
- Zero `textual`, `folio`, or `s19_app` imports in `render.py`, `dossier.py`, or `widgets.py`; zero `folio` or `s19_app` imports in `screen.py`; zero hardcoded literal `"black"` / `"white"` / `#000000` / `#ffffff` styles anywhere; never mutate caller palette mappings.

## Pinned Severity & Filtering Helpers (`src/folio_a2l/widgets.py`)

- `_ERROR_ISSUE_CODES: frozenset[str]` (exact parity with `inc-2`/`inc-3`):
  `frozenset({"PARSE_ERROR", "INVALID_ADDR", "INVALID_BIT_MASK", "INVALID_ALIGNMENT", "SEGMENT_OVERFLOW", "DUPLICATE_SYMBOL", "MISSING_COMPU", "MISSING_LAYOUT", "MISSING_COMPU_TAB", "MISSING_AXIS_REF", "MISSING_TYPEDEF", "ADDR_OVERLAP_PARTIAL", "ADDR_OVERLAP"})`
- `_is_error_issue_code(code: str, sym: SymbolReport | None = None) -> bool`:
  - Normalizes `norm = _clean(code).strip().upper()`.
  - If `norm == "MISSING_ADDR"`: returns `False` when `sym is not None and _clean(getattr(sym, "section", "")).strip().upper() == "MEASUREMENT"`, else `True`.
  - Otherwise returns `norm in _ERROR_ISSUE_CODES`.
- `_actionable_issue_codes(sym: SymbolReport) -> tuple[str, ...]`:
  - Iterates `getattr(sym, "issue_codes", None)` via `_safe_seq` (never iterates strings char-by-char).
  - Keeps only non-empty cleaned codes (`tok = _clean(c).strip()`) where `tok` is non-empty and `tok.upper() not in ALIAS_OVERLAP_CODES`.
- `_is_valid_finding(item: object) -> bool` (exact parity with `export_text._is_valid_finding`):
  `item is not None and (hasattr(item, "severity") or hasattr(item, "code"))`
- `_SEVERITY_RANK: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}`

## Shared Functions

### `src/folio_a2l/render.py`

1. `_build_atlas_zones(report: A2LReport) -> list[_AtlasZone]`
   - Safely iterates `segments`, `unmapped_ranges`, and `symbols` via a safe sequence helper (excluding `str`/`bytes`/`Mapping`/non-iterables) and skips `None` entries inside `segments` and `symbols`.
   - Collects unmapped actionable overlap addresses strictly from non-`None` symbols where `getattr(sym, "segment_name", "") in ("", "(unmapped)")`, `isinstance(addr, int) and not isinstance(addr, bool)`, and non-bool `int` `overlap_count > 0` (excluding mapped symbols, alias-only `INFO` symbols, and clean disjoint bitfields).
   - Partitions those unmapped addresses by `(_clean_single_line(getattr(sym, "module_name", "")).strip(), _safe_nonneg_int(getattr(sym, "address_extension", 0)))`.
   - For each `Mapping` entry in `unmapped_ranges`, wraps all `in` / `.get()` reads inside `try ... except Exception: continue`; uses scoped addresses when `"module_name"` or `"address_extension"` is present in `entry`, falling back to all unmapped actionable addresses for legacy synthetic dicts lacking both keys.
   - Declared segments read non-bool non-negative `seg.overlap_count`, so segments with only disjoint bitfields or `INFO` aliases have `overlap_count == 0` and emit zero `▲` alert markers.

2. `render_braille_atlas(report: A2LReport, width: int, pal: Mapping[str, str] | None, *, active_address: int | None = None, compact: bool = False) -> list[Text]`
   - Preserves exact 3-row bounded output within `clamped_width` (`20..512`), prioritized `◆ > ▲ > ?` markers, and clean single-line empty-state fallback.

### `src/folio_a2l/dossier.py`

3. `_render_telemetry_lines(report: A2LReport, width: int, pal: dict[str, str]) -> list[Text]`
   - Aggregates counts via `metrics = summarize_audit_metrics(report)` from `.export_text` (no circular import, no `textual` import) and guards inventory lists (`symbols`, `compu_methods`, `record_layouts`, `section_counts`) via safe-sequence + non-bool non-negative int coercion.
   - Uses `ovl_count = metrics["total_overlap_pairs"]` (falling back to `metrics["actionable_overlap_symbols"]` only when `total_overlap_pairs == 0 and actionable_overlap_symbols > 0`, ensuring synthetic symbol-only reports still surface actionable conflicts while alias-only / disjoint-bitfield reports stay `0`).
   - Reads `alias_count = metrics["total_alias_pairs"]`, `unm_count = metrics["unmapped_count"]`, and `orphan_count = metrics["orphan_count"]` (including `ORPHAN_COMPU_TAB`).
   - Styles `ovl_count > 0` with `f"bold {pal['alert']}"`, and `ovl_count == 0` with neutral `pal["dim"]` (never `pal["alert"]` on alias-only or clean bitfield reports!).
   - Adaptive width-fit audit telemetry row:
     - When `alias_count == 0`: preserves existing tiers (`▲ {o} overlaps · ? {u} unmapped · ○ {r} orphan` -> `▲ {o} ovl · ? {u} unm · ○ {r} orph` -> `▲{o} ovl ?{u} unm ○{r}`), choosing the longest candidate whose `cell_len <= width`.
     - When `alias_count > 0`: displays `alias_count` in neutral `pal["dim"]`, picking the longest candidate whose `cell_len <= width`:
       1. `▲ {o} ovl · ≈ {a} alias · ? {u} unm · ○ {r} orph`
       2. `▲{o} ovl · ≈{a} alias · ?{u} unm · ○{r}`
       3. `▲{o} ovl ≈{a} al ?{u} u ○{r}`
       4. `▲{o} ≈{a} ?{u} ○{r}`
       so all 4 counts remain visible unclipped across `width = 20..512` (including `width = 40` with multi-digit counts).

4. `_format_symbol_line(sym: SymbolReport, width: int, pal: dict[str, str]) -> Text`
   - Colors the symbol address by actionable overlap severity only:
     - `_safe_nonneg_int(sym.overlap_count) > 0`: `pal["warn"]` if sanitized `overlap_severity.strip().upper() == "WARNING"`, else `pal["alert"]` (`ERROR` or legacy unspecified severity).
     - `_safe_nonneg_int(sym.overlap_count) == 0` (including `INFO` alias-only and clean disjoint bitfields): `pal["dim"]`.

5. `render_dossier_for_path(path: object, width: int, pal: Mapping[str, str] | None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> Text | None`
   - Preserves single-fetch path validation, `<= 36` lines, `<= clamped_width` cells, read-only palette, fault-isolated error notice, and zero `textual` imports.

### `src/folio_a2l/widgets.py`

6. `build_kpi_strip(report: A2LReport, width: int, pal: Mapping[str, str] | None) -> list[Text]`
   - Aggregates audit telemetry via `metrics = summarize_audit_metrics(report)` from `.export_text`.
   - `ovl_count = metrics["total_overlap_pairs"]` (falling back to `metrics["actionable_overlap_symbols"]` only when `total_overlap_pairs == 0 and actionable_overlap_symbols > 0`, and **never** matching `ADDR_OVERLAP_ALIAS` or `SEGMENT_OVERLAP` via substring `"OVERLAP"`!).
   - `alias_count = metrics["total_alias_pairs"]`, `unm_count = metrics["unmapped_count"]`, `orphan_count = metrics["orphan_count"]` (including `ORPHAN_COMPU_TAB`).
   - Row 2 renders `▲{ovl_count} OVL` (`bold {p['alert']}` if `ovl_count > 0` else `{p['ready']}`), optional `≈{alias_count} alias` in neutral `{p['dim']}` when `alias_count > 0`, `?{unm_count} UNMAP` (`bold {p['warn']}` if `unm_count > 0` else `{p['ready']}`), `○{orphan_count} orphans`, XCP summary, and finite `ms` — strictly bounded to `w` cells with resolved host palette colors only.

7. `build_tree_entries(report: A2LReport, expanded_branches: set[str] | frozenset[str] | None) -> list[TreeEntry]`
   - Uses `metrics = summarize_audit_metrics(report)` and `_safe_seq` (skipping `None` items in `segments`/`groups`/`functions`/`symbols`/etc.).
   - Audit branch uses `finding_count = metrics["finding_count"]`, `has_err = metrics["severity_counts"].get("ERROR", 0) > 0`, `has_warn = metrics["severity_counts"].get("WARNING", 0) > 0`, `audit_token = "alert" if has_err else ("warn" if has_warn else ("dim" if finding_count > 0 else "ready"))`, and `label = f"! AUDIT ({finding_count})"` (never crashes on `None` in `findings` and never paints `INFO`/alias-only reports amber!).

8. `filter_symbols(report: A2LReport, category: str = "ALL", query: str = "", *, scope_kind: str = "", scope_name: str = "") -> list[SymbolReport]`
   - Under `category == "ISSUES"`: retains a symbol iff `_safe_nonneg_int(sym.overlap_count) > 0` OR `bool(_actionable_issue_codes(sym))` (excluding empty strings, control-only tokens, and `ALIAS_OVERLAP_CODES` even on synthetic reports).

9. `render_param_card(sym: SymbolReport, width: int, pal: Mapping[str, str] | None, *, max_snippet_lines: int = 8) -> list[Text]`
   - Renders v1.2 metadata on its own dedicated `_Line(w)` (`meta_parts`, omitted when empty so legacy symbols add zero lines) to avoid clipping behind `Axes`/`Link`/`Disp`:
     - `Mod: <module_name>` when sanitized `module_name` is non-empty.
     - `Mask: 0x{bm:04X}` when `bit_mask` is a positive non-bool `int`.
     - `Ext: 0x{ext:02X}` when `address_extension` is a positive non-bool `int`.
     - `AddrType: <addr_type>` when sanitized `address_type` is non-empty and `.upper() != "DIRECT"`.
     - `Size: unknown ({reason})` when `bool(sym.size_unknown)` and sanitized `size_reason` is non-empty, else `Size: unknown` when `bool(sym.size_unknown)`.
   - Issues & overlaps line: uses `actionable_codes = _actionable_issue_codes(sym)`, `ovl_n = _safe_nonneg_int(sym.overlap_count)`, `ovl_sev = _clean(getattr(sym, "overlap_severity", "")).strip().upper()`, and `peers = _safe_seq(getattr(sym, "overlap_with", None))`:
     - If `actionable_codes` or `ovl_n > 0`: renders `Issues:` with each code/tag colored by severity (`bold {p['alert']}` if any `_is_error_issue_code(c, sym)` else `bold {p['warn']}`), overlap badge `▲{ovl_n} overlap(s)` colored `bold {p['warn']}` if `ovl_sev == "WARNING"` else `bold {p['alert']}`, plus neutral dim ` · ≈{len(peers)} alias (INFO)` if `ovl_n == 0 and ovl_sev == "INFO"`!
     - Else if `ovl_sev == "INFO"`: renders neutral dim ` Alias: ≈ {len(peers)} peer(s) (INFO)` (or ` Alias: INFO dual view` if `len(peers) == 0`) with zero alert styling.

10. `_render_symbols_view(report: A2LReport, w: int, h: int, p: dict[str, str], sym_filter: str, search_query: str, scope_kind: str, scope_name: str, cursor_idx: int, active_sym: SymbolReport | None, focused: bool) -> tuple[list[Text], int]`
    - Row badge marker:
      - Actionable overlap (`_safe_nonneg_int(sym.overlap_count) > 0`): ` ▲` in `bold {p['warn']}` if normalized `overlap_severity == "WARNING"`, else `bold {p['alert']}`.
      - Actionable non-overlap issues (`actionable = _actionable_issue_codes(sym)`): ` !` in `bold {p['alert']}` if any `_is_error_issue_code(c, sym)` else `bold {p['warn']}`.
      - Alias-only (`overlap_count == 0`, `not actionable`, normalized `overlap_severity == "INFO"`): neutral dim ` ≈` in `{p['dim']}`.

11. `_render_audit_view(report: A2LReport, w: int, h: int, p: dict[str, str], cursor_idx: int, focused: bool) -> tuple[list[Text], int]`
    - Computes `metrics = summarize_audit_metrics(report)` and filters valid findings via `_safe_seq` + `_is_valid_finding` (`total = len(valid_findings)`).
    - Renders the 3 severity Braille bars (`ERROR`, `WARNING`, `INFO`) from `metrics["severity_counts"]`.
    - Tracks `code_sev[code]` by **minimum `_SEVERITY_RANK`** (`ERROR` > `WARNING` > `INFO`, never first-seen!) so mixed-severity codes like `MISSING_ADDR` use highest severity color.
    - Top-4 finding-code Braille bars widen the code column: `code_w = 26 if w >= 64 else (20 if w >= 50 else 12)` and adaptive `bar_w = max(6, min(18, w - code_w - 8))` so all 20-to-25-character classified codes (`ADDR_OVERLAP_PARTIAL_MEAS` = 25 chars) render unclipped at `w >= 64`.
    - Uncapped totals line (emitted BEFORE `if total == 0:` when `has_totals or metrics["has_truncation"]` AND (`len(lines) < h - 2` or `(total == 0 and len(lines) < h - 1)`)):
      - Full text: ` Totals: {ovl_p} ovl ({ovl_s} sym) · {alias_p} alias ({alias_s} sym) · {parse_e} parse` (+ ` · capped` when `has_truncation`).
      - Compact fallback when `cell_len(full) > w`: ` Totals: {ovl_p} ovl · {alias_p} alias · {parse_e} parse` (+ ` · capped` when `has_truncation`), keeping `capped` visible even at `w = 60..64`!
    - Empty rows (`total == 0`): if any of the 5 uncapped totals > 0 or `has_truncation`, emits `" No individual audit finding rows recorded."` in `p["dim"]` (NEVER green `"Clean A2L"`); else emits `" Clean A2L — zero integrity audit findings."` in `p["ready"]`.
    - Findings list rows read finding attributes via `getattr`, widen code column to `row_code_w = 26 if w >= 64 else (20 if w >= 52 else 12)`, strictly bounded to `w` cells and `h` lines.

12. `render_center_view(report: A2LReport, section: str, width: int, height: int, pal: Mapping[str, str] | None, *, sym_filter: str = "ALL", search_query: str = "", scope_kind: str = "", scope_name: str = "", cursor_idx: int = 0, active_sym: SymbolReport | None = None, focused: bool = False) -> tuple[list[Text], int]`
    - Dispatches to updated `_render_symbols_view`, `_render_audit_view`, and `_render_overview_view` (whose Braille Atlas automatically reflects scoped actionable-only `render_braille_atlas`).

13. `render_right_crossrefs(report: A2LReport, active_sym: SymbolReport | None, width: int, pal: Mapping[str, str] | None) -> list[Text]`
    - Multi-module lookup parity: resolves `COMPU_METHOD`, `RECORD_LAYOUT`, and `MEMORY_SEGMENT` via `_safe_seq` (skipping `None`), preferring exact same-module (`getattr(item, "module_name", "") == sym_mod`, plus matching `address_extension` for segments) with name-only fallback.
    - `AUDIT & OVERLAPS` section:
      - `actionable_issues = _actionable_issue_codes(active_sym)`, `peers = tuple(p for p in _safe_seq(getattr(active_sym, "overlap_with", None)) if _clean(p).strip())`, `ovl_cnt = _safe_nonneg_int(getattr(active_sym, "overlap_count", 0))`, `ovl_sev = _clean(getattr(active_sym, "overlap_severity", "")).strip().upper()`.
      - Clean branch: `if not actionable_issues and not peers and ovl_cnt == 0 and ovl_sev != "INFO":` -> `" Clean (0 issues)"` (`p["ready"]`).
      - Alias header: if `not actionable_issues and ovl_cnt == 0 and ovl_sev == "INFO"` -> `" Alias view (INFO · 0 conflicts)"` (`p["dim"]`).
      - Actionable tags: if `actionable_issues`, renders `Tags:` colored `bold {p['alert']}` if any `_is_error_issue_code(c, active_sym)` else `bold {p['warn']}`.
      - Zero-peer actionable fallback: if `ovl_cnt > 0 and not peers and not actionable_issues`: renders `f" ▲ {ovl_cnt} overlap(s)"` in `bold {p['warn']}` if `ovl_sev == "WARNING"` else `bold {p['alert']}`.
      - Per-peer rendering (`for idx, peer in enumerate(peers[:_MAX_CROSSREF_ITEMS])`):
        - `idx < ovl_cnt` -> actionable conflict peer: `" ▲ "` in `bold {p['warn']}` if `ovl_sev == "WARNING"` else `bold {p['alert']}` + peer in `p["ink"]`.
        - `idx >= ovl_cnt` -> informational alias peer: `" ≈ "` in `p["dim"]` + peer in `p["dim"]` (never bold red `" ▲ "` — works identically for alias-only, alias+`UNMAPPED_ADDR`, and mixed actionable+alias symbols!).

### `src/folio_a2l/screen.py`

14. `A2LInspectorScreen._sync_active_symbol(self) -> None`
    - Filters `report.findings` via `_safe_seq` + `_is_valid_finding` (exact parity with `_render_audit_view` and `build_tree_entries`) and `report.symbols` via non-`None` `_safe_seq`.
    - Coerces finding `address` (`f_addr = raw_addr if isinstance(raw_addr, int) and not isinstance(raw_addr, bool) else None`) and `line` (`f_line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0 else None`).
    - Resolves `self._active_sym` by 4-tier precedence (comparing only non-bool `int` `s.address` and `s.line_start`):
      1. Exact `(s.name == sym_name and (f_addr is None or s_addr == f_addr) and (f_line is None or s_line == f_line))` (when at least one of `f_addr`/`f_line` is known)
      2. `(s.name == sym_name and f_addr is not None and s_addr == f_addr)`
      3. `(s.name == sym_name and f_line is not None and s_line == f_line)`
      4. Name-only fallback `(s.name == sym_name)`

15. `A2LInspectorScreen._refresh_all(self) -> None`
    - Wires updated `build_kpi_strip`, `build_tree_entries`, `render_center_view`, and `render_right_crossrefs` live across `120x34` (dock folded) and `150x44` (dock visible) viewports across all host palettes without mutating caller mappings.
