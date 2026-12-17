# folio-a2l v1.1 inc-4 graph

## Nodes

render_markdown_report
req: R-EXP-011
in: A2LReport report
out: str markdown
func: renders UTF-8 Markdown adding a GFM-escaped Paired Firmware Summary section right after ECU Identity (stripping U+2028/U+2029, integer warning count, safe empty/duck-typed firmware coercion) and duplicate-safe FW Status/Value/Raw Hex symbol columns when report.firmware is set while keeping unpaired Markdown byte-identical to v1.0
module: src/folio_a2l/export_text.py
examples: (T-701) `render_markdown_report(paired_report)` contains `"## Paired Firmware Summary"` and `"1000 rpm"`; `render_markdown_report(unpaired_report)` omits `"## Paired Firmware Summary"`

render_csv_symbols
req: R-EXP-011
in: A2LReport report
out: str csv_text
func: renders RFC 4180 CRLF CSV emitting 19-column CSV_PAIRED_HEADERS (including header-only on empty symbols) with duplicate-safe formula-neutralized fw_status, raw_hex, and physical_value (preserving finite signed numbers) when report.firmware is set and exact 16-column CSV_HEADERS when unpaired
module: src/folio_a2l/export_text.py
examples: (T-702) `render_csv_symbols(paired_report)` header equals `list(CSV_PAIRED_HEADERS)` with `=cmd` neutralized to `'=cmd`; `render_csv_symbols(unpaired_report)` header equals `list(CSV_HEADERS)`

render_json_report
req: R-EXP-011
in: A2LReport report
out: str json_text
func: serializes A2LReport via report.to_dict() into strict RFC 8259 indented UTF-8 JSON (allow_nan=False) containing full paired firmware payload or null when unpaired
module: src/folio_a2l/export_text.py
examples: (T-703) `json.loads(render_json_report(paired_report))["firmware"]["firmware_format"] == "ihex"` with zero non-finite tokens

export_report
req: R-EXP-011, R-EXP-012
in: A2LReport report; object fmt; object out_path
out: tuple[Path, int] written
func: validates format and output path fail-fast and atomically writes paired or unpaired HTML, Markdown, CSV, or JSON report without mutating report
module: src/folio_a2l/export_text.py
examples: (T-704) `export_report(paired_report, "html", out)` and `export_report(paired_report, "csv", out_csv)` write complete paired files atomically leaving zero `.tmp` files

render_html_report
req: R-EXP-012
in: A2LReport report
out: str html_doc
func: renders standalone zero-CDN offline HTML5 report embedding normalized strict RFC 8259 Unicode-escaped firmware object, CSS-variable HTML-escaped Paired Firmware Overview banner, non-enumerable _origIdx, prototype-safe getFwValue, allowlist status pills (.p-ready/.p-warn/.p-alert/.p-dim), nullish index-0 selection, Detail Drawer firmware card, and 19-column formula-neutralized buildCsvSlice when paired while keeping unpaired HTML free of firmware UI
module: src/folio_a2l/export_html.py
examples: (T-705) `render_html_report(paired_report)` contains `id="fwBanner"`, `"1000 rpm"`, zero template `http://`/`https://` or inline `on*=` handlers, and inline JS passing `node --check`; unpaired report omits `id="fwBanner"`
