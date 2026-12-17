# folio-a2l v1.2 inc-3 graph

## Nodes

summarize_audit_metrics
req: R-VAL-016, R-VAL-017, R-VAL-018, R-CLI-003, R-VAL-020
in: A2LReport report
out: dict[str, Any] metrics
func: computes normalized severity counts, sorted code counts, exact uncapped actionable overlap pair, informational alias pair, and parse-error totals (with fallback to classified finding counts including legacy ADDR_OVERLAP for synthetic reports), actionable versus alias symbol counts, unmapped and orphan counts including ORPHAN_COMPU_TAB, and truncation status in read-only mode without importing audit or textual
module: src/folio_a2l/export_text.py
examples: (T-1) analyzed report with 250 overlaps (200 emitted + FINDINGS_TRUNCATED) and 12 aliases -> `total_overlap_pairs == 250`, `total_alias_pairs == 12`, `has_truncation is True`; (T-2) synthetic report with `ADDR_OVERLAP_ALIAS` only -> `total_overlap_pairs == 0`, `total_alias_pairs == 1`, `actionable_overlap_symbols == 0`

_append_audit_findings
req: R-VAL-017, R-VAL-020
in: list[str] lines; A2LReport report
out: None result
func: appends the Markdown Integrity Audit Findings section using summarize_audit_metrics, outputting severity counts, uncapped actionable overlap and informational alias totals, truncation callout when capped, and GFM-escaped ASD-STE100 finding rows
module: src/folio_a2l/export_text.py
examples: (T-3) report with 2 actionable overlap pairs, 3 alias pairs, and 0 parse errors -> emits `Summary:` line, `Totals:` line citing `2` and `3`, and escaped finding rows

render_markdown_report
req: R-VAL-017
in: A2LReport report
out: str markdown_doc
func: renders a complete read-only UTF-8 Markdown report across all nine sections with GFM-escaped cells and uncapped integrity audit totals without mutating the input report
module: src/folio_a2l/export_text.py
examples: (T-4) report with pipe and backslash in finding message -> emits escaped `\|` and `\\` cells plus uncapped totals without mutating `report`

render_csv_symbols
req: R-VAL-017
in: A2LReport report
out: str csv_doc
func: renders RFC 4180 CRLF-terminated UTF-8 CSV with the exact 16-column header and formula neutralization while preserving finite signed numeric limits and actionable-only symbol issue codes
module: src/folio_a2l/export_text.py
examples: (T-5) report with alias-only symbol and actionable-overlap symbol -> 16-column header with empty `issues` on alias symbol and `ADDR_OVERLAP_PARTIAL` on conflicting symbol

render_json_report
req: R-VAL-017
in: A2LReport report
out: str json_doc
func: serializes the full A2LReport into strict RFC 8259 indented UTF-8 JSON disallowing NaN/Infinity and retaining all five uncapped audit total fields and extended symbol/segment fields
module: src/folio_a2l/export_text.py
examples: (T-6) report with `total_overlap_pairs=250`, `total_alias_pairs=5`, `parse_ms=float("nan")` -> strict JSON with `parse_ms == 0.0` and exact uncapped counts

_build_payload
req: R-VAL-016, R-VAL-020
in: A2LReport report; Counter[str] sev_counts; Counter[str] code_counts
out: dict[str, Any] payload
func: builds the read-only JSON-safe HTML explorer payload preserving all top-level keys and embedding exact uncapped overlap, alias, parse-error, overlap-symbol totals, and truncation state inside meta via summarize_audit_metrics
module: src/folio_a2l/export_html.py
examples: (T-7) capped report -> `payload["meta"]["total_overlap_pairs"] == 250` and `payload["meta"]["has_truncation"] is True`

build_memory_svg
req: R-VAL-016
in: A2LReport report
out: str svg_html
func: generates an offline zero-URL inline HTML5 SVG proportional memory segment and unmapped-cluster map with per-box clip paths, positive bounded box widths, and actionable-only overlap badges excluding informational aliases
module: src/folio_a2l/export_html.py
examples: (T-8) report with alias-only symbols (`overlap_count == 0`, `overlap_severity == "INFO"`) -> SVG renders zero `seg-ovl-pill` red badges

render_html_report
req: R-VAL-016, R-VAL-020
in: A2LReport report
out: str html_doc
func: renders the standalone zero-CDN 8-section HTML5 report with uncapped actionable-vs-alias overview KPI cards, audit summary and truncation banner, severity-accurate client-side JS pill and chip styling that never paints INFO aliases red, escaped v1.2 symbol drawer metadata, and full HTML/Unicode-JSON/DOM XSS escaping
module: src/folio_a2l/export_html.py
examples: (T-9) report with 1 `ADDR_OVERLAP_PARTIAL` and 2 `ADDR_OVERLAP_ALIAS` -> KPI card shows `1` overlap and `2 alias pair(s)`, and client JS styles `ADDR_OVERLAP_ALIAS` with `p-dim` not `p-alert`

format_cli_summary
req: R-VAL-018, R-VAL-020
in: A2LReport report
out: str summary_text
func: formats the 5-line sanitized UTF-8 terminal summary using summarize_audit_metrics to report exact uncapped actionable overlaps separately from informational aliases alongside severity counts, unmapped counts, orphan counts including ORPHAN_COMPU_TAB, and truncation status
module: src/folio_a2l/cli.py
examples: (T-10) report with 1 actionable overlap, 2 aliases, and 1 orphan compu tab -> `Audit:` line reports `overlaps: 1`, `aliases: 2`, and `orphans: 1`

build_json_summary
req: R-CLI-003, R-VAL-020
in: A2LReport report
out: dict[str, Any] summary_dict
func: builds the strict RFC 8259 22-key CLI summary dictionary using summarize_audit_metrics, preserving all 17 baseline keys and adding non-negative uncapped total_overlap_pairs, total_alias_pairs, total_parse_errors, actionable_overlap_symbols, and alias_overlap_symbols
module: src/folio_a2l/cli.py
examples: (T-11) report with `total_overlap_pairs=300` and `total_alias_pairs=4` -> JSON summary carries exact 22 keys with `total_overlap_pairs == 300` and `total_alias_pairs == 4`

_build_parser
req: R-VAL-019
in: None
out: _SanitizingArgumentParser parser
func: constructs the sanitizing CLI argument parser for folio-a2l including optional `--strict` exit gating alongside `--format`, `--out`, `--json-summary`, `--tui`, `--theme`, and `--max-bytes`
module: src/folio_a2l/cli.py
examples: (T-12) parsing `["sample.a2l", "--strict"]` -> `args.strict is True`; parsing `["sample.a2l"]` -> `args.strict is False`

main
req: R-CLI-003, R-VAL-019
in: Sequence[str] | None argv = None
out: int exit_code
func: runs the standalone CLI returning exit 0 on default readable runs or clean/INFO-only `--strict` runs, exit 3 with sanitized ASD-STE100 stderr counts after emitting requested output on `--strict` runs with ERROR or WARNING findings, exit 2 on invalid or conflicting flags including `--strict --tui` before importing Textual, and exit 1 on runtime/IO failures
module: src/folio_a2l/cli.py
examples: (T-13) `main(["alias_only.a2l", "--strict"])` -> `0`; (T-14) `main(["warn.a2l", "--format", "json", "--out", "out.json", "--strict"])` -> writes `out.json` and returns `3`; (T-15) `main(["sample.a2l", "--tui", "--strict"])` -> `2` with zero textual import
