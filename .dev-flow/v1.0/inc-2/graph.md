# folio-a2l v1.0 inc-2 graph

## Nodes

validate_output_path
req: R-EXP-009
in: object out_path
out: Path target
func: rejects bytes, non-path-like values, empty or control-character paths, trailing separators or dot tail segments, missing or non-directory parents, and existing directories, symlinks, or non-regular files via lstat on final resolved-parent + leaf target without modifying the filesystem
module: src/folio_a2l/export_text.py
examples: (T-101) out_path `"bad\x00.html"` or `"dir/"` -> raises `ValueError`; (T-102) out_path pointing to symlink -> raises `ValueError`; (T-103) out_path inside missing dir -> raises `FileNotFoundError`

atomic_write_text
req: R-EXP-008, R-EXP-009
in: object out_path; str content
out: tuple[Path, int] written
func: validates out_path and UTF-8 encodes content before creating a bounded-prefix sibling temp file, closes handle before os.replace or error unlink (Windows-safe), preserves existing target on failure with zero temp files left, and returns target path and exact byte count
module: src/folio_a2l/export_text.py
examples: (T-104) atomic_write_text(target, "hello\n") -> returns `(target, 6)` with zero `.tmp` files left; (T-105) failure during os.replace -> existing target bytes unchanged and temp file removed

render_markdown_report
req: R-EXP-005
in: A2LReport report
out: str markdown
func: renders a structured UTF-8 Markdown report covering ECU identity, MOD_COMMON/MOD_PAR, memory segments, symbol kinds, symbols table, groups/functions, COMPU_METHOD/RECORD_LAYOUT with orphan badges, XCP/ASAP2 1.7, and audit findings with sanitized cells escaping pipes and backslashes without mutating report
module: src/folio_a2l/export_text.py
examples: (T-106) report with symbol description `"a | b\\"` -> markdown contains escaped pipe and backslash and all major section headings

render_csv_symbols
req: R-EXP-006
in: A2LReport report
out: str csv_text
func: renders RFC 4180 CRLF-terminated UTF-8 CSV with exact 16-column CSV_HEADERS, neutralizing formula triggers (`=`, `+`, `-`, `@`, tab, CR, LF, including after leading whitespace) on all cells by prepending `'`, preserving finite signed numeric strings in lower_limit and upper_limit
module: src/folio_a2l/export_text.py
examples: (T-107) symbol named `" =CMD"` with `lower_limit="-255"` and `upper_limit="=1+1"` -> CSV cells `"' =CMD"`, `"-255"`, `"'=1+1"`

render_json_report
req: R-EXP-007
in: A2LReport report
out: str json_text
func: serializes report.to_dict() (finite-coerced) to indented UTF-8 RFC 8259 JSON with allow_nan=False cleanly round-trippable via json.loads
module: src/folio_a2l/export_text.py
examples: (T-108) `json.loads(render_json_report(report))["filename"] == report.filename`

export_markdown_report
req: R-EXP-005, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path fail-fast and atomically writes render_markdown_report(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-109) export_markdown_report(report, tmp_path / "r.md") -> writes valid UTF-8 Markdown and returns `(path, byte_count)`

export_csv_symbols
req: R-EXP-006, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path fail-fast and atomically writes render_csv_symbols(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-110) export_csv_symbols(report, tmp_path / "r.csv") -> writes 16-column CRLF CSV and returns `(path, byte_count)`

export_json_report
req: R-EXP-007, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path fail-fast and atomically writes render_json_report(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-111) export_json_report(report, tmp_path / "r.json") -> writes strict RFC 8259 JSON and returns `(path, byte_count)`

export_report
req: R-EXP-008, R-EXP-009, R-EXP-010
in: A2LReport report; object fmt; object out_path
out: tuple[Path, int] written
func: validates fmt is str matching html/md/markdown/csv/json case-insensitively (else raises ValueError naming `html, md, csv, json`), validates out_path fail-fast, lazily imports export_html_report for html to stay acyclic, and returns `(path, byte_count)`
module: src/folio_a2l/export_text.py
examples: (T-112) export_report(report, "HTML", out) -> writes HTML report; (T-113) export_report(report, None, out) or `"xml"` -> raises ValueError containing `"html, md, csv, json"`

build_memory_svg
req: R-EXP-002
in: A2LReport report
out: str svg_markup
func: renders an inline HTML5 SVG proportional memory map (`viewBox="0 0 1040 158"`, no `xmlns` URL) with adaptive positive widths fitting inside 1040 for any number of zones, per-box clipPath definitions, overlap badges, and `data-seg` attributes, or a clean empty-state paragraph when both lists are empty
module: src/folio_a2l/export_html.py
examples: (T-114) report with 35 segments -> every rect has `width > 0` and `x + width <= 1040` and `seg-clip-0` present; (T-115) empty report -> returns clean empty-state paragraph with no `<svg`

render_html_report
req: R-EXP-001, R-EXP-002, R-EXP-003, R-EXP-004
in: A2LReport report
out: str html_doc
func: renders a standalone zero-CDN offline 8-section UTF-8 HTML5 report with dark/light toggle, print CSS, inline SVG map, HTML-escaped server markup, RFC 8259 Unicode-escaped embedded JSON payload (`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`), client-side 5-char esc() with zero inline on*= handlers, and formula-neutralized client CSV/JSON export
module: src/folio_a2l/export_html.py
examples: (T-116) report containing `<!-- </script><img onerror=1>` -> valid JSON.parse payload with zero raw `</script><img`, zero `http://`/`https://` URLs, and zero inline `onclick=` attributes; (T-117) rendered HTML includes all 8 section ids `#sec-overview`..`#sec-audit` and closes with `</html>`

export_html_report
req: R-EXP-001, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path fail-fast and atomically writes render_html_report(report) as UTF-8
module: src/folio_a2l/export_html.py
examples: (T-118) export_html_report(report, tmp_path / "r.html") -> writes standalone HTML report and returns `(path, byte_count)`
