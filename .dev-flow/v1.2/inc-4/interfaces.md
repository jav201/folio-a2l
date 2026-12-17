# Shared Interfaces — folio-a2l v1.2, increment 4

Increment 4 owns `src/folio_a2l/render.py`, `src/folio_a2l/dossier.py`, `src/folio_a2l/widgets.py`, and `src/folio_a2l/screen.py` (4 source files). It wires the shared read-only `summarize_audit_metrics`, `ACTIONABLE_OVERLAP_CODES`, and `ALIAS_OVERLAP_CODES` contracts from `folio_a2l.export_text` into the Braille Spatial Memory Atlas, compact Dossier preview, Textual Inspector widgets, and live `A2LInspectorScreen`, eliminating false red overlap alarms on clean disjoint bitfields and `INFO` aliases, widening Audit view code columns to `>= 25` cells so classified overlap codes never clip, and synchronizing multi-module Audit findings to exact symbols by name, address, and line.

## Group ownership (inc-4)

- Group `ui_dossier`: owns `src/folio_a2l/render.py`, `src/folio_a2l/dossier.py`, `src/folio_a2l/widgets.py`, `src/folio_a2l/screen.py` (4 source files).
- No other source files may be modified in `inc-4`.
- Zero `textual`, `folio`, or `s19_app` imports in `render.py`, `dossier.py`, or `widgets.py`; zero `folio` or `s19_app` imports in `screen.py`; zero hardcoded literal `"black"` / `"white"` / `#000000` / `#ffffff` styles anywhere; never mutate caller palette mappings.

## Shared Functions

### `src/folio_a2l/render.py`

1. `_build_atlas_zones(report: A2LReport) -> list[_AtlasZone]`
   - Safely iterates `segments`, `unmapped_ranges`, and `symbols` (ignoring `None`/non-sequence malformed values without raising).
   - Collects unmapped actionable overlap addresses strictly from symbols where `segment_name in ("", "(unmapped)")`, `isinstance(address, int) and not isinstance(address, bool)`, and non-bool `int` `overlap_count > 0` (excluding mapped symbols, alias-only `INFO` symbols, and clean disjoint bitfields).
   - Partitions those unmapped addresses by `(_clean_single_line(module_name).strip(), _safe_nonneg_int(address_extension))` whenever an `unmapped_ranges` mapping carries `"module_name"` or `"address_extension"`, falling back to all unmapped actionable addresses on legacy synthetic dicts lacking both keys.
   - Declared segments read non-bool non-negative `seg.overlap_count`, so segments with only disjoint bitfields or `INFO` aliases have `overlap_count == 0` and emit zero `▲` alert markers.

2. `render_braille_atlas(report: A2LReport, width: int, pal: Mapping[str, str] | None, *, active_address: int | None = None, compact: bool = False) -> list[Text]`
   - Preserves exact 3-row bounded output within `clamped_width` (`20..512`), prioritized `◆ > ▲ > ?` markers, and clean single-line empty-state fallback.

### `src/folio_a2l/dossier.py`

3. `_render_telemetry_lines(report: A2LReport, width: int, pal: dict[str, str]) -> list[Text]`
   - Aggregates counts via `metrics = summarize_audit_metrics(report)` from `.export_text` (no circular import, no `textual` import).
   - Uses `ovl_count = metrics["total_overlap_pairs"]` (uncapped actionable overlaps; falls back to `metrics["actionable_overlap_symbols"]` only when `total_overlap_pairs == 0 and actionable_overlap_symbols > 0`, ensuring synthetic symbol-only reports still surface actionable conflicts while alias-only / disjoint-bitfield reports stay `0`).
   - Reads `alias_count = metrics["total_alias_pairs"]`, `unm_count = metrics["unmapped_count"]`, and `orphan_count = metrics["orphan_count"]` (including `ORPHAN_COMPU_TAB`).
   - Styles `ovl_count > 0` with `f"bold {pal['alert']}"`, and `ovl_count == 0` with neutral `pal["dim"]` (never `pal["alert"]` on alias-only or clean bitfield reports!).
   - Displays `alias_count` in neutral `pal["dim"]` distinctly from actionable overlaps when `alias_count > 0` (e.g., at `width >= 40`: `▲ {ovl_count} ovl · ≈ {alias_count} alias · ? {unm_count} unm · ○ {orphan_count} orph`, keeping `▲ {ovl_count} overlaps · ? {unm_count} unmapped · ○ {orphan_count} orphan` when `alias_count == 0`; compact forms at `width >= 26` and `< 26` bounded strictly within `width` cells).

4. `_format_symbol_line(sym: SymbolReport, width: int, pal: dict[str, str]) -> Text`
   - Colors the symbol address by actionable overlap severity only:
     - `_safe_nonneg_int(sym.overlap_count) > 0`: `pal["warn"]` if `overlap_severity.strip().upper() == "WARNING"`, else `pal["alert"]` (`ERROR` or legacy unspecified severity).
     - `_safe_nonneg_int(sym.overlap_count) == 0` (including `INFO` alias-only and clean disjoint bitfields): `pal["dim"]`.

5. `render_dossier_for_path(path: object, width: int, pal: Mapping[str, str] | None, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> Text | None`
   - Preserves single-fetch path validation, `<= 36` lines, `<= clamped_width` cells, read-only palette, fault-isolated error notice, and zero `textual` imports.

### `src/folio_a2l/widgets.py`

6. `build_kpi_strip(report: A2LReport, width: int, pal: Mapping[str, str] | None) -> list[Text]`
   - Aggregates audit telemetry via `metrics = summarize_audit_metrics(report)` from `.export_text`.
   - `ovl_count = metrics["total_overlap_pairs"]` (falling back to `metrics["actionable_overlap_symbols"]` only when `total_overlap_pairs == 0 and actionable_overlap_symbols > 0`, and **never** matching `ADDR_OVERLAP_ALIAS` or `SEGMENT_OVERLAP` via substring `"OVERLAP"`!).
   - `alias_count = metrics["total_alias_pairs"]`, `unm_count = metrics["unmapped_count"]`, `orphan_count = metrics["orphan_count"]` (including `ORPHAN_COMPU_TAB`).
   - Row 2 renders `▲{ovl_count} OVL` (`bold {p['alert']}` if `ovl_count > 0` else `{p['ready']}`), optional `≈{alias_count} alias` in neutral `{p['dim']}` when `alias_count > 0`, `?{unm_count} UNMAP` (`bold {p['warn']}` if `unm_count > 0` else `{p['ready']}`), `○{orphan_count} orphans`, XCP summary, and finite `ms` — strictly bounded to `w` cells with resolved host palette colors only.

7. `filter_symbols(report: A2LReport, category: str = "ALL", query: str = "", *, scope_kind: str = "", scope_name: str = "") -> list[SymbolReport]`
   - Under `category == "ISSUES"`: retains a symbol iff `_safe_nonneg_int(sym.overlap_count) > 0` OR any sanitized code in `sym.issue_codes` is NOT in `ALIAS_OVERLAP_CODES` (excluding alias-only symbols even on synthetic reports carrying alias codes in `issue_codes`).

8. `render_param_card(sym: SymbolReport, width: int, pal: Mapping[str, str] | None, *, max_snippet_lines: int = 8) -> list[Text]`
   - Surfaces sanitized v1.2 metadata on `extra_parts`:
     - `Mod: <module_name>` when non-empty.
     - `Mask: 0x<hex>` when `bit_mask` is a positive non-bool `int`.
     - `Ext: 0x<hex>` when `address_extension` is a positive non-bool `int`.
     - `AddrType: <address_type>` when non-empty and `!= "DIRECT"`.
     - `Size: unknown (<size_reason>)` when `bool(sym.size_unknown)` is True.
   - Issues & overlaps line: filters out `ALIAS_OVERLAP_CODES` from actionable codes; colors ERROR-tier codes (and ERROR overlaps) with `bold {p['alert']}`, WARNING-tier codes/overlaps with `bold {p['warn']}` (never painting WARNING-only overlaps bold red); when actionable codes and `overlap_count` are both empty/zero and normalized `overlap_severity == "INFO"`, renders neutral dim ` Alias: ≈ <N> peer(s) (INFO)` (or ` Alias: INFO dual view`) instead of alert styling.

9. `_render_symbols_view(report: A2LReport, w: int, h: int, p: dict[str, str], sym_filter: str, search_query: str, scope_kind: str, scope_name: str, cursor_idx: int, active_sym: SymbolReport | None, focused: bool) -> tuple[list[Text], int]`
   - Row badge marker:
     - Actionable overlap (`overlap_count > 0`): ` ▲` in `bold {p['warn']}` if `overlap_severity == "WARNING"`, else `bold {p['alert']}`.
     - Actionable non-overlap issues (excluding `ALIAS_OVERLAP_CODES`): ` !` in `bold {p['warn']}` (or `bold {p['alert']}` for ERROR-tier codes).
     - Alias-only (`overlap_count == 0`, no actionable issues, `overlap_severity == "INFO"`): neutral dim ` ≈` in `{p['dim']}`.

10. `_render_audit_view(report: A2LReport, w: int, h: int, p: dict[str, str], cursor_idx: int, focused: bool) -> tuple[list[Text], int]`
    - Computes `metrics = summarize_audit_metrics(report)` and skips non-finding items safely (`total = len(valid_findings)`).
    - Renders severity Braille bars (`ERROR`, `WARNING`, `INFO`) and top-4 finding-code Braille bars with widened code column: `code_w = 26 if w >= 64 else (20 if w >= 50 else 12)` and adaptive `bar_w = max(6, min(18, w - code_w - 8))` so all 20-to-25-character classified codes (`ADDR_OVERLAP_PARTIAL_MEAS` = 25 chars, `ADDR_OVERLAP_BITFIELD_RW` = 24 chars, `ADDR_OVERLAP_CAL_EXACT` = 22 chars, `ADDR_OVERLAP_PARTIAL` = 20 chars) fit unclipped at standard widths (`w >= 64`).
    - When `h` permits and (`metrics["has_truncation"]` or `metrics["total_overlap_pairs"] > 0` or `metrics["total_alias_pairs"] > 0` or `metrics["total_parse_errors"] > 0`), emits a concise single-line uncapped totals & truncation summary (`Totals: <P> ovl (<S> sym) · <AP> alias (<AS> sym) · <PE> parse` + ` · capped` when `has_truncation` is True).
    - Findings list rows widen the finding code column to `row_code_w = 26 if w >= 64 else (20 if w >= 52 else 12)` so every 20-to-25-character code renders completely unclipped in both the bar chart and findings rows, strictly bounded to `w` cells and `h` lines.

11. `render_center_view(report: A2LReport, section: str, width: int, height: int, pal: Mapping[str, str] | None, *, sym_filter: str = "ALL", search_query: str = "", scope_kind: str = "", scope_name: str = "", cursor_idx: int = 0, active_sym: SymbolReport | None = None, focused: bool = False) -> tuple[list[Text], int]`
    - Dispatches to updated `_render_symbols_view`, `_render_audit_view`, and `_render_overview_view` (whose Braille Atlas automatically reflects scoped actionable-only `render_braille_atlas`).

12. `render_right_crossrefs(report: A2LReport, active_sym: SymbolReport | None, width: int, pal: Mapping[str, str] | None) -> list[Text]`
    - `AUDIT & OVERLAPS` section separates actionable conflicts from informational aliases:
      - Filters `ALIAS_OVERLAP_CODES` out of `actionable_issues`.
      - When `not actionable_issues and ovl_cnt == 0 and ovl_sev == "INFO"`: displays neutral dim `" Alias view (INFO · 0 conflicts)"` and lists capped peers (`<= 6` + `"+N more"`) with dim `" ≈ "` glyph (NEVER bold red `" ▲ "`!).
      - When `ovl_cnt > 0`: uses `" ▲ "` in `bold {p['warn']}` for `WARNING` severity or `bold {p['alert']}` for `ERROR`/legacy severity; colors `Tags:` by highest severity (`alert` vs `warn`).
      - Clean symbols (`not actionable_issues and not peers`): preserves `" Clean (0 issues)"` in `p["ready"]`.

### `src/folio_a2l/screen.py`

13. `A2LInspectorScreen._sync_active_symbol(self) -> None`
    - When `self._active_section == "audit"` and valid findings exist: selects the finding at clamped `self._section_cursors["audit"]` and resolves `self._active_sym` with multi-module precision:
      1. Exact match `(s.name == sym_name and (finding.address is None or s.address == finding.address) and (finding.line is None or s.line_start == finding.line))`
      2. Name + address match `(s.name == sym_name and finding.address is not None and s.address == finding.address)`
      3. Name + line match `(s.name == sym_name and finding.line is not None and s.line_start == finding.line)`
      4. Name-only fallback `(s.name == sym_name)`
    - Guards safely against non-finding entries or empty `symbol` names (never raises).

14. `A2LInspectorScreen._refresh_all(self) -> None`
    - Wires updated `build_kpi_strip`, `render_center_view`, and `render_right_crossrefs` live across `120x34` (dock folded) and `150x44` (dock visible) viewports across all host palettes without mutating caller mappings.
