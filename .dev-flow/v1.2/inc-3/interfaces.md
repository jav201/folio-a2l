# Shared Interfaces — folio-a2l v1.2, increment 3

Increment 3 owns `src/folio_a2l/export_text.py`, `src/folio_a2l/export_html.py`, and `src/folio_a2l/cli.py` (3 source files). It consumes the audited `A2LReport`, `SymbolReport`, `MemorySegmentReport`, and `AuditFinding` structures pinned in `inc-1` and `inc-2`, introduces one shared read-only metric aggregator in `export_text.py` (reused by `export_html.py`, `cli.py`, and downstream `inc-4`), preserves all existing exporter security and format contracts, and adds optional `--strict` CI exit gating to the standalone CLI.

## Group ownership (inc-3)

- Group `export_cli`: owns `src/folio_a2l/export_text.py`, `src/folio_a2l/export_html.py`, `src/folio_a2l/cli.py` (3 source files).
- No other source files may be modified in `inc-3`.

## Canonical Overlap Code Sets & Exports (`src/folio_a2l/export_text.py`)

- Exported in `export_text.__all__` (added to existing symbols):
  - `"ACTIONABLE_OVERLAP_CODES"`
  - `"ALIAS_OVERLAP_CODES"`
  - `"summarize_audit_metrics"`
- `ACTIONABLE_OVERLAP_CODES: frozenset[str]`:
  `frozenset({"ADDR_OVERLAP_PARTIAL", "ADDR_OVERLAP_BITFIELD_RW", "ADDR_OVERLAP_CAL_EXACT", "ADDR_OVERLAP_PARTIAL_MEAS", "ADDR_OVERLAP"})`
- `ALIAS_OVERLAP_CODES: frozenset[str]`:
  `frozenset({"ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW"})`
- Single-line sanitization (`_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")`):
  - Metric keys strip `[\r\n\u2028\u2029]` after `sanitize_text(..., multiline=False)`.
  - `_md_inline` replaces `\r\n`, `\r`, `\n`, `\u2028`, `\u2029` with `" "` before `sanitize_text(..., multiline=False)`, and `_md_cell` escapes `\\` then `\|` so no Unicode line separator can break a GFM table row.

## Shared Functions

### `src/folio_a2l/export_text.py`

1. `summarize_audit_metrics(report: A2LReport) -> dict[str, Any]`
   - Pure read-only aggregator (imports zero symbols from `audit.py` or `textual`; never mutates `report`).
   - Raises `ValueError("A2L report must not be None")` if `report is None`.
   - Reads report collections (`findings`, `symbols`, `unmapped_ranges`, `compu_methods`, `record_layouts`) via a safe sequence helper accepting `Iterable` excluding `(str, bytes, bytearray, Mapping)` (returning `()` on `None` or non-iterables).
   - Skips items in `findings` that are `None` or lack both `"severity"` and `"code"` attributes (checked via `hasattr(item, "severity") or hasattr(item, "code")`).
   - Clamps non-negative integers via `_safe_nonneg_int` (rejecting `bool`, negative, `NaN`, `Inf`, and non-numeric values to `0`).
   - Returns a dictionary with exact keys:
     - `"severity_counts"`: `dict[str, int]` with guaranteed `"ERROR"`, `"WARNING"`, `"INFO"` keys (normalizing case-insensitively after single-line strip; non-empty custom tokens sanitized without `[\r\n\u2028\u2029]`; empty -> `"INFO"`).
     - `"code_counts"`: `dict[str, int]` sorted lexicographically by sanitized single-line non-empty finding code.
     - `"finding_count"`: `int` — exact count of valid findings counted (`sum(severity_counts.values())`).
     - `"emitted_overlap_findings"`: `int` — sum of `code_counts[c]` for `c in ACTIONABLE_OVERLAP_CODES`.
     - `"emitted_alias_findings"`: `int` — sum of `code_counts[c]` for `c in ALIAS_OVERLAP_CODES`.
     - `"emitted_parse_errors"`: `int` — `code_counts.get("PARSE_ERROR", 0)`.
     - `"total_overlap_pairs"`: `int` — `max(_safe_nonneg_int(report.total_overlap_pairs), emitted_overlap_findings)`.
     - `"total_alias_pairs"`: `int` — `max(_safe_nonneg_int(report.total_alias_pairs), emitted_alias_findings)`.
     - `"total_parse_errors"`: `int` — `max(_safe_nonneg_int(report.total_parse_errors), emitted_parse_errors)`.
     - `"actionable_overlap_symbols"`: `int` — `max(_safe_nonneg_int(report.actionable_overlap_symbols), sym_actionable)` where a symbol is actionable iff `_safe_nonneg_int(sym.overlap_count) > 0` OR sanitized `sym.overlap_severity.strip().upper() in {"ERROR", "WARNING"}` OR any sanitized code in `sym.issue_codes` is in `ACTIONABLE_OVERLAP_CODES`.
     - `"alias_overlap_symbols"`: `int` — `max(_safe_nonneg_int(report.alias_overlap_symbols), sym_alias)` where `sym_alias` counts symbols strictly disjoint from `sym_actionable` (`not is_actionable and sym_sev == "INFO"`).
     - `"unmapped_count"`: `int` — `code_counts.get("UNMAPPED_ADDR", 0)`, falling back to sum of `_safe_nonneg_int(entry.get("count", 0))` over `Mapping` entries in `unmapped_ranges` when zero.
     - `"orphan_count"`: `int` — `code_counts.get("ORPHAN_COMPU", 0) + code_counts.get("ORPHAN_LAYOUT", 0) + code_counts.get("ORPHAN_COMPU_TAB", 0)`, falling back to count of `compu_methods` + `record_layouts` with truthy `unused` when zero.
     - `"has_truncation"`: `bool` — `True` iff `"FINDINGS_TRUNCATED" in code_counts` or any of `total_overlap_pairs > emitted_overlap_findings`, `total_alias_pairs > emitted_alias_findings`, `total_parse_errors > emitted_parse_errors`.

2. `_append_audit_findings(lines: list[str], report: A2LReport) -> None`
   - Uses `summarize_audit_metrics(report)`.
   - Fast-path: when `valid_findings` is empty AND all five uncapped totals (`total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`) are `0`, emits `"No integrity audit findings."`.
   - Otherwise emits:
     - `Summary: <E> ERROR, <W> WARNING, <I> INFO`
     - `Totals: <P> actionable overlap pair(s) (<S> symbol(s)) | <AP> informational alias pair(s) (<AS> symbol(s)) | <PE> parse error(s)`
     - When `has_truncation` is `True`: a concise truncation notice stating that finding rows were capped at display limits and citing uncapped totals (accurate for overlap, alias, parse-error, and `SEGMENT_OVERLAP` truncation alike without printing misleading `0/0` ratios).
     - If `valid_findings` is non-empty: the GFM-escaped table (`Severity | Code | Symbol | Address | Line | Message`) preserving full sanitized single-line ASD-STE100 messages. If `valid_findings` is empty while uncapped totals are non-zero: emits `"No individual audit finding rows recorded."` without emitting an empty header-only GFM table.

3. `render_markdown_report(report: A2LReport) -> str`
   - Preserves all 9 sections, GFM cell escaping (`\\` and `\|` plus `\u2028`/`\u2029` replacement), and strict read-only handling of `report`.

4. `render_csv_symbols(report: A2LReport) -> str`
   - Preserves exact 16-column `CSV_HEADERS`, RFC 4180 CRLF line endings, formula neutralization, and finite signed numeric limits.
   - Filters `ALIAS_OVERLAP_CODES` out of `sym.issue_codes` before joining with `";"` (preserving all actionable and custom non-alias codes).
   - Guards `isinstance(sym.address, int) and not isinstance(sym.address, bool)` and `isinstance(sym.length, int) and not isinstance(sym.length, bool)` so booleans never format as `0x00000001` or `"True"`.

5. `render_json_report(report: A2LReport) -> str`
   - Serializes `report.to_dict()` with strict RFC 8259 `allow_nan=False`, preserving all 5 uncapped `A2LReport` totals and extended `SymbolReport`/`MemorySegmentReport` fields.

### `src/folio_a2l/export_html.py`

6. `_build_payload(report: A2LReport, sev_counts: Counter[str], code_counts: Counter[str]) -> dict[str, Any]`
   - Preserves exact 3-argument signature and top-level payload keys.
   - Adds uncapped non-negative totals from `summarize_audit_metrics(report)` to `payload["meta"]`: `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`, `has_truncation`.

7. `build_memory_svg(report: A2LReport) -> str`
   - Preserves zero-URL inline HTML5 SVG, per-box clip paths, positive bounded box widths, and click-to-filter attributes.
   - Collects unmapped actionable overlap addresses strictly from symbols where `sym.segment_name in ("", "(unmapped)")`, `isinstance(sym.address, int) and not isinstance(sym.address, bool)`, and `_safe_nonneg_int(sym.overlap_count) > 0`.
   - Partitions those unmapped addresses by `(sanitize_text(sym.module_name), _safe_nonneg_int(sym.address_extension))` whenever an `unmapped_ranges` dict carries `"module_name"` or `"address_extension"` (falling back to all unmapped actionable symbols for legacy synthetic dicts lacking both keys), so mapped or cross-module/cross-extension overlaps never leak red `▲` badges onto clean or alias-only unmapped clusters.
   - Coerces all segment and unmapped numeric fields (`base`, `end`, `size`, `tag_count`, `overlap_count`, `start`, `count`) safely rejecting `bool`/non-numeric/non-finite inputs.

8. `render_html_report(report: A2LReport) -> str`
   - Computes `metrics = summarize_audit_metrics(report)` and passes `Counter(metrics["severity_counts"])` and `Counter(metrics["code_counts"])` to `_build_payload`.
   - Coerces all server-side numeric fields (`size_bytes`, `line_count`, `kind_counts` values, `if_data_count`) safely via `_safe_nonneg_int` with `report.protocol is None` fallback.
   - Preserves standalone offline zero-CDN 8-section HTML5 structure, strict HTML + Unicode-escaped JSON + 5-char client DOM escaping, and zero inline `on*=` attributes.
   - Sidebar §8 TOC badge uses `toc-badge alert` when `ERROR > 0`, `toc-badge warn` when `WARNING > 0`, and neutral `toc-badge` when only `INFO` or `0` findings exist.
   - Overview KPI card 5 (`Address Overlaps`) displays uncapped `total_overlap_pairs` (`color:var(--alert)` when `> 0`, `color:var(--ready)` when `0`) with subtext `"{actionable_overlap_symbols} conflict sym(s) · {total_alias_pairs} alias pair(s)"`.
   - Overview KPI card 6 (`Unmapped Addrs`) displays `unmapped_count` (`color:var(--warn)` when `> 0`, `color:var(--ready)` when `0`) with subtext `"No MEMORY_SEGMENT declared"` when `"NO_MEMORY_SEGMENTS" in code_counts` and `unmapped_count == 0`, else `"Outside MEMORY_SEGMENT"`.
   - §8 Integrity Audit renders `<div id="auditSummary" class="muted mono" ...>` **server-side** with exact severity counts, uncapped overlap/alias/parse totals, and truncation notice (when `has_truncation` is `True`).
   - Client-side JS:
     - `fmtHex(v)` and `fmtCsvHex(v)` reject `typeof v === "boolean" || v === ""` (returning `"—"` / `""`), and any v1.2 hex formatter (`bit_mask`, `address_extension`) rejects booleans/empty/non-finite inputs and escapes any string fallback via `esc(...)`.
     - Pinned `ERROR_ISSUE_CODES`: `PARSE_ERROR`, `INVALID_ADDR`, `INVALID_BIT_MASK`, `INVALID_ALIGNMENT`, `SEGMENT_OVERFLOW`, `DUPLICATE_SYMBOL`, `MISSING_COMPU`, `MISSING_LAYOUT`, `MISSING_COMPU_TAB`, `MISSING_AXIS_REF`, `MISSING_TYPEDEF`, `ADDR_OVERLAP_PARTIAL`, plus legacy `ADDR_OVERLAP`.
     - Pinned `INFO_ISSUE_CODES`: `ADDR_OVERLAP_ALIAS`, `ADDR_BITFIELD_VIEW`, `ADDR_SUBVIEW`, `ORPHAN_COMPU`, `ORPHAN_LAYOUT`, `ORPHAN_COMPU_TAB`, `NO_MEMORY_SEGMENTS`, `FINDINGS_TRUNCATED`.
     - Pinned `ALIAS_OVERLAP_CODES`: `ADDR_OVERLAP_ALIAS`, `ADDR_BITFIELD_VIEW`, `ADDR_SUBVIEW`.
     - `issuePillClass(code, sym)`: returns `"p-warn"` for `MISSING_ADDR` when `sym && sym.section === "MEASUREMENT"` else `"p-alert"`; `"p-alert"` for `ERROR_ISSUE_CODES`; `"p-dim"` for `INFO_ISSUE_CODES`; `"p-warn"` for all other codes (`WARNING` tier).
     - `renderSymbols()` uses `issuePillClass(c, s)` for every flag pill (never coloring `ADDR_OVERLAP_ALIAS` or `WARNING` overlaps red), renders `<span class="pill p-dim">ALIAS</span>` when actionable flags are empty and normalized `overlap_severity === "INFO"`, else `<span class="pill p-ready">OK</span>`.
     - `getFilteredSymbols()` uses `!(Number(s.overlap_count) > 0)` for `symOvlOnly`, and checks non-alias `issue_codes` for `symIssuesOnly`; `buildCsvSlice()` excludes `ALIAS_OVERLAP_CODES` from the `issues` column.
     - `renderDetailDrawer(sym)` uses `issuePillClass(c, sym)`, shows `<span class="pill p-dim">ALIAS VIEW</span>` when `issues.length === 0 && normalizedOverlapSev === "INFO"` else `<span class="pill p-ready">CLEAN</span>`, uses a strict whitelist for any severity pill class, and escapes all v1.2 metadata (`module_name`, `address_extension`, `bit_mask`, `bit_operation`, `address_type`, `overlap_severity`, `size_unknown`/`size_reason`) via `esc(...)`.
     - `renderAudit()` normalizes `String(f.severity || "").trim().toUpperCase()`, updates `#auditSummary` **before** the `if (!list.length) return;` early return with `esc(...)`, derives chip classes (`alert` / `warn` / `""`) from highest finding severity per code (with legacy `ADDR_OVERLAP` -> `alert`), and styles finding rows from normalized severity (with legacy `ADDR_OVERLAP` -> `p-alert`).

### `src/folio_a2l/cli.py`

9. Constant `STRICT_AUDIT_EXIT_CODE: int = 3` (exported in `__all__`).

10. `format_cli_summary(report: A2LReport) -> str`
    - Uses `summarize_audit_metrics(report)` and safe sequence helpers for segment/symbol/group/function/compu/layout counts.
    - Emits the 5-line sanitized UTF-8 summary with `Audit:` line displaying `finding_count`, normalized severity counts, uncapped actionable `overlaps: <P>`, separate `aliases: <AP>`, `unmapped: <U>`, `orphans: <O>` (including `ORPHAN_COMPU_TAB`), plus truncation indicator (` | truncated (parse: <PE>)` when parse errors were capped, or ` | truncated` when overlap/alias/segment findings were capped).

11. `build_json_summary(report: A2LReport) -> dict[str, Any]`
    - Uses `summarize_audit_metrics(report)` and safe sequence helpers.
    - Preserves all 17 existing keys (with `finding_count` equal to `metrics["finding_count"]`) and adds the 5 uncapped non-negative integer keys: `total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols` (22 keys total, strict RFC 8259 safe, zero `[\r\n\u2028\u2029]` in any key or string value).

12. `_build_parser() -> _SanitizingArgumentParser`
    - Adds optional `--strict` boolean flag (`action="store_true"`): exit with code 3 when at least one `ERROR` or `WARNING` audit finding is present.

13. `main(argv: Sequence[str] | None = None) -> int`
    - Rejects `--strict` combined with `--tui` via `parser.error("--strict cannot be combined with --tui")` -> returns exit code `2` before importing Textual.
    - Default (without `--strict`): preserves exit code `0` on any readable A2L file across default summary, `--json-summary`, and `--format`.
    - Under `--strict`: completes the requested output (default summary, pure-JSON `--json-summary` on stdout, or `--format` atomic export) first; then checks `severity_counts["ERROR"]` and `severity_counts["WARNING"]` — returns `0` if both are `0` (including `INFO`-only reports), or emits sanitized single-line ASD-STE100 stderr diagnostic `folio-a2l: error: Strict audit failed: <E> ERROR and <W> WARNING finding(s) found.` and returns `3`.

## Handoff Note for `inc-4`

- `inc-4` (`dossier.py`, `render.py`, `widgets.py`, `screen.py`) should import `summarize_audit_metrics`, `ACTIONABLE_OVERLAP_CODES`, and `ALIAS_OVERLAP_CODES` from `folio_a2l.export_text` so Dossier and Textual Inspector share the exact same single source of truth for actionable overlaps vs informational aliases with zero circular imports and zero `textual` coupling.
