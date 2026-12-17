# Shared Interfaces — folio-a2l v1.2, increment 3

Increment 3 owns `src/folio_a2l/export_text.py`, `src/folio_a2l/export_html.py`, and `src/folio_a2l/cli.py` (3 source files). It consumes the audited `A2LReport`, `SymbolReport`, `MemorySegmentReport`, and `AuditFinding` structures pinned in `inc-1` and `inc-2`, introduces one shared read-only metric aggregator in `export_text.py` (reused by `export_html.py`, `cli.py`, and downstream `inc-4`), preserves all existing exporter security and format contracts, and adds optional `--strict` CI exit gating to the standalone CLI.

## Group ownership (inc-3)

- Group `export_cli`: owns `src/folio_a2l/export_text.py`, `src/folio_a2l/export_html.py`, `src/folio_a2l/cli.py` (3 source files).
- No other source files may be modified in `inc-3`.

## Canonical Overlap Code Sets (`src/folio_a2l/export_text.py`)

- `ACTIONABLE_OVERLAP_CODES: frozenset[str]`:
  `frozenset({"ADDR_OVERLAP_PARTIAL", "ADDR_OVERLAP_BITFIELD_RW", "ADDR_OVERLAP_CAL_EXACT", "ADDR_OVERLAP_PARTIAL_MEAS", "ADDR_OVERLAP"})`
- `ALIAS_OVERLAP_CODES: frozenset[str]`:
  `frozenset({"ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW"})`

## Shared Functions

### `src/folio_a2l/export_text.py`

1. `summarize_audit_metrics(report: A2LReport) -> dict[str, Any]`
   - Pure read-only aggregator (imports zero symbols from `audit.py` or `textual`; never mutates `report`).
   - Returns a dictionary with exact keys:
     - `"severity_counts"`: `dict[str, int]` with guaranteed `"ERROR"`, `"WARNING"`, `"INFO"` keys (plus any custom non-empty severity tokens sanitized to single-line text).
     - `"code_counts"`: `dict[str, int]` sorted lexicographically by sanitized non-empty finding code.
     - `"emitted_overlap_findings"`: `int` — sum of `code_counts[c]` for `c in ACTIONABLE_OVERLAP_CODES`.
     - `"emitted_alias_findings"`: `int` — sum of `code_counts[c]` for `c in ALIAS_OVERLAP_CODES`.
     - `"emitted_parse_errors"`: `int` — `code_counts.get("PARSE_ERROR", 0)`.
     - `"total_overlap_pairs"`: `int` — `max(_safe_nonneg_int(report.total_overlap_pairs), emitted_overlap_findings)`.
     - `"total_alias_pairs"`: `int` — `max(_safe_nonneg_int(report.total_alias_pairs), emitted_alias_findings)`.
     - `"total_parse_errors"`: `int` — `max(_safe_nonneg_int(report.total_parse_errors), emitted_parse_errors)`.
     - `"actionable_overlap_symbols"`: `int` — `max(_safe_nonneg_int(report.actionable_overlap_symbols), count of symbols with overlap_count > 0 or overlap_severity.upper() in {"ERROR", "WARNING"})`.
     - `"alias_overlap_symbols"`: `int` — `max(_safe_nonneg_int(report.alias_overlap_symbols), count of symbols with overlap_count == 0 and overlap_severity.upper() == "INFO")`.
     - `"unmapped_count"`: `int` — `code_counts.get("UNMAPPED_ADDR", 0)`, falling back to sum of non-negative `entry["count"]` over `report.unmapped_ranges` when zero.
     - `"orphan_count"`: `int` — `code_counts.get("ORPHAN_COMPU", 0) + code_counts.get("ORPHAN_LAYOUT", 0) + code_counts.get("ORPHAN_COMPU_TAB", 0)`, falling back to unused `compu_methods` + unused `record_layouts` count when zero.
     - `"has_truncation"`: `bool` — `True` iff `"FINDINGS_TRUNCATED" in code_counts` or any of `total_overlap_pairs > emitted_overlap_findings`, `total_alias_pairs > emitted_alias_findings`, `total_parse_errors > emitted_parse_errors`.
   - Raises `ValueError("A2L report must not be None")` if `report is None`.
   - Rejects/clamps bool, negative, NaN, Inf, and non-numeric fields safely to `0`.

2. `_append_audit_findings(lines: list[str], report: A2LReport) -> None`
   - Uses `summarize_audit_metrics(report)`.
   - When `report.findings` is empty and all uncapped totals are zero, preserves `"No integrity audit findings."`.
   - Otherwise emits severity summary line (`Summary: <E> ERROR, <W> WARNING, <I> INFO`), an uncapped totals line (`Totals: <P> actionable overlap pair(s) (<S> symbol(s)) | <AP> informational alias pair(s) (<AS> symbol(s)) | <PE> parse error(s)`), a clear truncation note when `has_truncation` is True, and the escaped GFM table (`Severity | Code | Symbol | Address | Line | Message`) preserving full sanitized ASD-STE100 messages.

3. `render_markdown_report(report: A2LReport) -> str`
   - Preserves all 9 sections, GFM cell escaping (`\\` and `\|`), and strict read-only handling of `report`.

4. `render_csv_symbols(report: A2LReport) -> str`
   - Preserves exact 16-column `CSV_HEADERS`, RFC 4180 CRLF line endings, formula neutralization, and finite signed numeric limits; `issues` column emits `";".join(sym.issue_codes)` (actionable codes only from `inc-2`).

5. `render_json_report(report: A2LReport) -> str`
   - Serializes `report.to_dict()` with strict RFC 8259 `allow_nan=False`, preserving all 5 uncapped `A2LReport` totals and extended `SymbolReport`/`MemorySegmentReport` fields.

### `src/folio_a2l/export_html.py`

6. `_build_payload(report: A2LReport, sev_counts: Counter[str], code_counts: Counter[str]) -> dict[str, Any]`
   - Preserves exact 3-argument signature and top-level payload keys.
   - Adds uncapped non-negative totals from `summarize_audit_metrics(report)` to `payload["meta"]`: `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`, `has_truncation`.

7. `build_memory_svg(report: A2LReport) -> str`
   - Preserves zero-URL inline HTML5 SVG, per-box clip paths, positive bounded box widths, and click-to-filter attributes.
   - Counts only actionable overlaps (`sym.overlap_count > 0` for unmapped clusters and `seg.overlap_count` for segments), so alias-only (`INFO`) symbols produce zero red `▲` badges.

8. `render_html_report(report: A2LReport) -> str`
   - Preserves standalone offline zero-CDN 8-section HTML5 structure, strict HTML + Unicode-escaped JSON + 5-char client DOM escaping, and zero inline `on*=` attributes.
   - Overview KPI card 5 (`Address Overlaps`) displays uncapped `total_overlap_pairs` (alert color only when `> 0`, ready/neutral when `0`) with subtext `"{actionable_overlap_symbols} conflict sym(s) · {total_alias_pairs} alias pair(s)"`.
   - Overview KPI card 6 (`Unmapped Addrs`) displays `unmapped_count` with subtext `"No MEMORY_SEGMENT declared"` when `NO_MEMORY_SEGMENTS` is present and `unmapped_count == 0`, else `"Outside MEMORY_SEGMENT"`.
   - §8 Integrity Audit renders an uncapped summary & truncation notice banner above `#auditChips`.
   - Client-side JS:
     - `issuePillClass(code, sym)` classifies `ERROR` codes -> `"p-alert"`, `INFO` codes (`ADDR_OVERLAP_ALIAS`, `ADDR_BITFIELD_VIEW`, `ADDR_SUBVIEW`, `ORPHAN_*`, `NO_MEMORY_SEGMENTS`, `FINDINGS_TRUNCATED`) -> `"p-dim"`, `MISSING_ADDR` -> `"p-warn"` for `MEASUREMENT` else `"p-alert"`, and all other `WARNING` codes -> `"p-warn"`. Never colors informational aliases red.
     - `renderAudit()` derives chip styling (`alert` / `warn` / neutral) from the highest actual severity of findings carrying each code (with legacy `ADDR_OVERLAP` -> `alert`), styles finding rows strictly from `f.severity` (with legacy `ADDR_OVERLAP` -> `p-alert`), and updates `#auditSummary` with exact uncapped counts and truncation notice.
     - `renderDetailDrawer(sym)` displays escaped v1.2 metadata (`module_name`, `address_extension`, `bit_mask`, `bit_operation`, `address_type`, `overlap_severity`, `size_unknown`/`size_reason`) and shows `<span class="pill p-dim">ALIAS VIEW</span>` when `issues.length === 0 && sym.overlap_severity === "INFO"`.

### `src/folio_a2l/cli.py`

9. Constant `STRICT_AUDIT_EXIT_CODE: int = 3` (exported in `__all__`).

10. `format_cli_summary(report: A2LReport) -> str`
    - Uses `summarize_audit_metrics(report)`.
    - Emits the 5-line sanitized UTF-8 summary with `Audit:` line displaying exact severity counts, uncapped actionable `overlaps: <P>`, separate `aliases: <AP>`, `unmapped: <U>`, and `orphans: <O>` (including `ORPHAN_COMPU_TAB`), plus ` | truncated (parse: <PE>)` suffix when `has_truncation` is True and parse errors were capped (or ` | truncated` when overlap/alias/segment findings were capped).

11. `build_json_summary(report: A2LReport) -> dict[str, Any]`
    - Uses `summarize_audit_metrics(report)`.
    - Preserves all 17 existing keys and adds the 5 uncapped non-negative integer keys: `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols` (22 keys total, strict RFC 8259 safe).

12. `_build_parser() -> _SanitizingArgumentParser`
    - Adds optional `--strict` boolean flag (`action="store_true"`): exit with code 3 when at least one `ERROR` or `WARNING` audit finding is present.

13. `main(argv: Sequence[str] | None = None) -> int`
    - Rejects `--strict` combined with `--tui` via `parser.error("--strict cannot be combined with --tui")` -> returns exit code `2` before importing Textual.
    - Default (without `--strict`): preserves exit code `0` on any readable A2L file across default summary, `--json-summary`, and `--format`.
    - Under `--strict`: completes the requested output (default summary, `--json-summary`, or `--format` atomic export) first; then checks `severity_counts["ERROR"]` and `severity_counts["WARNING"]` — returns `0` if both are `0` (including `INFO`-only reports), or emits sanitized single-line ASD-STE100 stderr diagnostic `folio-a2l: error: Strict audit failed: <E> ERROR and <W> WARNING finding(s) found.` and returns `3`.

## Handoff Note for `inc-4`

- `inc-4` (`dossier.py`, `render.py`, `widgets.py`, `screen.py`) should import `summarize_audit_metrics` (and `ACTIONABLE_OVERLAP_CODES` / `ALIAS_OVERLAP_CODES`) from `folio_a2l.export_text` so Dossier and Textual Inspector share the exact same single source of truth for actionable overlaps vs informational aliases with zero circular imports and zero `textual` coupling.
