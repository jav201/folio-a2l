# folio-a2l v1.2 inc-3 graph

## Nodes

summarize_audit_metrics
req: R-VAL-016, R-VAL-017, R-VAL-018, R-CLI-003, R-VAL-020
in: A2LReport report
out: dict[str, Any] metrics
func: validates report collections safely (excluding str/bytes/Mapping/non-iterables and skipping non-finding items), strips control/bidi/U+2028/U+2029 characters from metric keys, computes normalized severity counts, sorted code counts, valid finding count, exact uncapped actionable overlap pair, informational alias pair, and parse-error totals (with fallback to classified finding counts including legacy ADDR_OVERLAP), strictly disjoint actionable versus alias symbol counts recognizing legacy issue-code overlaps, unmapped and orphan counts including ORPHAN_COMPU_TAB, and truncation status in read-only mode without importing audit or textual
module: src/folio_a2l/export_text.py
examples: (T-1) analyzed report with 250 overlaps (200 emitted + FINDINGS_TRUNCATED) and 12 aliases -> `total_overlap_pairs == 250`, `total_alias_pairs == 12`, `has_truncation is True`; (T-2) hostile synthetic report with `findings=[None, AuditFinding("WARNING", "CODE\u2028X", "S", 0, 1, "m")]` and `total_overlap_pairs=True` -> skips `None`, strips `\u2028` from key, clamps bool to `0`

_append_audit_findings
req: R-VAL-017, R-VAL-020
in: list[str] lines; A2LReport report
out: None result
func: appends the Markdown Integrity Audit Findings section using summarize_audit_metrics, fast-pathing to clean text only when valid findings and all five uncapped totals are zero, otherwise emitting severity counts, uncapped actionable overlap and informational alias totals, accurate truncation callout for overlap/alias/parse/segment caps, and GFM-escaped single-line ASD-STE100 finding rows (or no-rows notice when valid findings are empty)
module: src/folio_a2l/export_text.py
examples: (T-3) report with 2 actionable overlap pairs, 3 alias pairs, and 0 parse errors -> emits `Summary:` line, `Totals:` line citing `2` and `3`, and escaped finding rows; (T-4) report with 0 finding rows and `total_overlap_pairs=5` -> emits totals and no-rows notice without an empty table

render_markdown_report
req: R-VAL-017
in: A2LReport report
out: str markdown_doc
func: renders a complete read-only UTF-8 Markdown report across all nine sections replacing CR/LF/U+2028/U+2029 inside inline cells and escaping backslashes and pipes plus uncapped integrity audit totals without mutating the input report
module: src/folio_a2l/export_text.py
examples: (T-5) report with pipe, backslash, and `\u2028` in finding message -> emits single-line escaped `\|` and `\\` cells with zero broken table rows without mutating `report`

render_csv_symbols
req: R-VAL-017
in: A2LReport report
out: str csv_doc
func: renders RFC 4180 CRLF-terminated UTF-8 CSV with the exact 16-column header and formula neutralization while preserving finite signed numeric limits, filtering ALIAS_OVERLAP_CODES out of the issues column, and rejecting bool values on address and length
module: src/folio_a2l/export_text.py
examples: (T-6) synthetic report with `issue_codes=("ADDR_OVERLAP_ALIAS", "ADDR_OVERLAP_PARTIAL")` and `address=True` -> 16-column CSV emits `ADDR_OVERLAP_PARTIAL` only in `issues` and empty `address`

render_json_report
req: R-VAL-017
in: A2LReport report
out: str json_doc
func: serializes the full A2LReport into strict RFC 8259 indented UTF-8 JSON disallowing NaN/Infinity and retaining all five uncapped audit total fields and extended symbol/segment fields
module: src/folio_a2l/export_text.py
examples: (T-7) report with `total_overlap_pairs=250`, `total_alias_pairs=5`, `parse_ms=float("nan")` -> strict JSON with `parse_ms == 0.0` and exact uncapped counts

_build_payload
req: R-VAL-016, R-VAL-020
in: A2LReport report; Counter[str] sev_counts; Counter[str] code_counts
out: dict[str, Any] payload
func: builds the read-only JSON-safe HTML explorer payload preserving all top-level keys and embedding exact uncapped overlap, alias, parse-error, overlap-symbol totals, and truncation state inside meta via summarize_audit_metrics
module: src/folio_a2l/export_html.py
examples: (T-8) capped report -> `payload["meta"]["total_overlap_pairs"] == 250` and `payload["meta"]["has_truncation"] is True`

build_memory_svg
req: R-VAL-016
in: A2LReport report
out: str svg_html
func: generates an offline zero-URL inline HTML5 SVG proportional memory segment and unmapped-cluster map with per-box clip paths, positive bounded box widths, safe non-bool numeric coercion, and unmapped actionable overlap badges scoped strictly to matching unmapped symbols by `(module_name, address_extension)` so mapped, cross-module, and alias-only symbols never leak red badges
module: src/folio_a2l/export_html.py
examples: (T-9) multi-module report where Module M0 has mapped overlap at `0x20000000` and Module M1 has alias-only unmapped cluster at `0x20000000` -> M1 unmapped cluster renders zero `seg-ovl-pill` red badges

render_html_report
req: R-VAL-016, R-VAL-020
in: A2LReport report
out: str html_doc
func: renders the standalone zero-CDN 8-section HTML5 report using summarize_audit_metrics with safe numeric coercion, uncapped actionable-vs-alias overview KPI cards, severity-driven §8 TOC badge, server-rendered and client-updated `#auditSummary` banner (updated before empty-list return), severity-accurate client JS `issuePillClass` / `renderSymbols` / `renderAudit` / `symOvlOnly` / `buildCsvSlice` that never paint INFO aliases or WARNING overlaps red, boolean-safe hex formatting and escaped v1.2 drawer metadata, and full HTML/Unicode-JSON/DOM XSS escaping
module: src/folio_a2l/export_html.py
examples: (T-10) report with 1 `ADDR_OVERLAP_PARTIAL`, 1 `ADDR_OVERLAP_CAL_EXACT`, and 2 `ADDR_OVERLAP_ALIAS` -> KPI card shows `2` overlaps and `2 alias pair(s)`, JS styles PARTIAL `p-alert`, CAL_EXACT `p-warn`, and ALIAS `p-dim`, and `#auditSummary` renders server-side

format_cli_summary
req: R-VAL-018, R-VAL-020
in: A2LReport report
out: str summary_text
func: formats the 5-line sanitized UTF-8 terminal summary free of Unicode line separators using summarize_audit_metrics to report exact uncapped actionable overlaps separately from informational aliases alongside normalized severity counts, unmapped counts, orphan counts including ORPHAN_COMPU_TAB, and truncation status
module: src/folio_a2l/cli.py
examples: (T-11) report with 1 actionable overlap, 2 aliases, and 1 orphan compu tab -> `Audit:` line reports `overlaps: 1`, `aliases: 2`, and `orphans: 1`

build_json_summary
req: R-CLI-003, R-VAL-020
in: A2LReport report
out: dict[str, Any] summary_dict
func: builds the strict RFC 8259 22-key CLI summary dictionary using summarize_audit_metrics, preserving all 17 baseline keys with sanitized single-line keys and consistent valid finding_count while adding non-negative uncapped total_overlap_pairs, total_alias_pairs, total_parse_errors, actionable_overlap_symbols, and alias_overlap_symbols
module: src/folio_a2l/cli.py
examples: (T-12) report with `total_overlap_pairs=300` and `total_alias_pairs=4` -> JSON summary carries exact 22 keys with `total_overlap_pairs == 300` and `total_alias_pairs == 4`

_build_parser
req: R-VAL-019
in: None
out: _SanitizingArgumentParser parser
func: constructs the sanitizing CLI argument parser for folio-a2l including optional `--strict` exit gating alongside `--format`, `--out`, `--json-summary`, `--tui`, `--theme`, and `--max-bytes`
module: src/folio_a2l/cli.py
examples: (T-13) parsing `["sample.a2l", "--strict"]` -> `args.strict is True`; parsing `["sample.a2l"]` -> `args.strict is False`

main
req: R-CLI-003, R-VAL-019
in: Sequence[str] | None argv = None
out: int exit_code
func: runs the standalone CLI returning exit 0 on default readable runs or clean/INFO-only `--strict` runs, exit 3 with sanitized ASD-STE100 stderr counts after emitting requested output on `--strict` runs with ERROR or WARNING findings, exit 2 on invalid or conflicting flags including `--strict --tui` before importing Textual, and exit 1 on runtime/IO failures
module: src/folio_a2l/cli.py
examples: (T-14) `main(["alias_only.a2l", "--strict"])` -> `0`; (T-15) `main(["warn.a2l", "--format", "json", "--out", "out.json", "--strict"])` -> writes `out.json` and returns `3`; (T-16) `main(["sample.a2l", "--tui", "--strict"])` -> `2` with zero textual import
