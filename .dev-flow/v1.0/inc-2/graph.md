# folio-a2l v1.0 inc-2 graph

## Nodes

validate_output_path
req: R-EXP-009
in: object out_path
out: Path target
func: rejects bytes, non-path-like values, empty or control-character paths, missing parent directories, non-directory parents, existing directories, existing symlinks, and non-regular file targets via lstat without modifying the filesystem
module: src/folio_a2l/export_text.py
examples: (T-101) out_path `"bad\x00.html"` -> raises `ValueError`; (T-102) out_path pointing to symlink -> raises `ValueError`; (T-103) out_path inside missing dir -> raises `FileNotFoundError`

atomic_write_text
req: R-EXP-008, R-EXP-009
in: object out_path; str content
out: tuple[Path, int] written
func: validates out_path, writes UTF-8 encoded content to a sibling temporary file in the destination directory, atomically replaces target via os.replace, cleans up temporary file on failure without altering any existing target, and returns resolved path and exact byte count
module: src/folio_a2l/export_text.py
examples: (T-104) atomic_write_text(target, "hello\n") -> returns `(target, 6)` with zero `.tmp` files left; (T-105) failure during os.replace -> existing target bytes unchanged and temp file removed

render_markdown_report
req: R-EXP-005
in: A2LReport report
out: str markdown
func: renders a structured UTF-8 Markdown report covering ECU identity, MOD_COMMON/MOD_PAR, memory segments, symbol kinds, symbols table, groups/functions, COMPU_METHOD/RECORD_LAYOUT with orphan badges, XCP/ASAP2 1.7, and audit findings with escaped pipes in table cells
module: src/folio_a2l/export_text.py
examples: (T-106) report with symbol description `"a | b"` -> markdown contains `"a \\| b"` and all major section headings

render_csv_symbols
req: R-EXP-006
in: A2LReport report
out: str csv_text
func: renders RFC 4180 UTF-8 CSV with exact 16-column CSV_HEADERS, neutralizing spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab, CR) on text cells by prepending `'` while keeping valid signed numeric limits unchanged
module: src/folio_a2l/export_text.py
examples: (T-107) symbol named `"=CMD"` with `lower_limit="-255"` -> CSV cell `"'=CMD"` and limit cell `"-255"`

render_json_report
req: R-EXP-007
in: A2LReport report
out: str json_text
func: serializes report.to_dict() to indented UTF-8 RFC 8259 JSON with allow_nan=False cleanly round-trippable via json.loads
module: src/folio_a2l/export_text.py
examples: (T-108) `json.loads(render_json_report(report))["filename"] == report.filename`

export_markdown_report
req: R-EXP-005, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path and atomically writes render_markdown_report(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-109) export_markdown_report(report, tmp_path / "r.md") -> writes valid UTF-8 Markdown and returns `(path, byte_count)`

export_csv_symbols
req: R-EXP-006, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path and atomically writes render_csv_symbols(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-110) export_csv_symbols(report, tmp_path / "r.csv") -> writes 16-column CSV and returns `(path, byte_count)`

export_json_report
req: R-EXP-007, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path and atomically writes render_json_report(report) as UTF-8
module: src/folio_a2l/export_text.py
examples: (T-111) export_json_report(report, tmp_path / "r.json") -> writes strict RFC 8259 JSON and returns `(path, byte_count)`

export_report
req: R-EXP-008, R-EXP-009, R-EXP-010
in: A2LReport report; str fmt; object out_path
out: tuple[Path, int] written
func: dispatches case-insensitive format (`html`, `md`, `markdown`, `csv`, `json`) to the matching exporter or raises ValueError listing `html, md, csv, json` before touching the filesystem
module: src/folio_a2l/export_text.py
examples: (T-112) export_report(report, "HTML", out) -> writes HTML report; (T-113) export_report(report, "xml", out) -> raises ValueError containing `"html, md, csv, json"`

build_memory_svg
req: R-EXP-002
in: A2LReport report
out: str svg_markup
func: renders an inline SVG proportional memory map (`viewBox="0 0 1040 158"`) with per-box clipPath definitions, segment and unmapped boxes, overlap badges, and `data-seg` attributes, or a clean empty-state paragraph when both lists are empty
module: src/folio_a2l/export_html.py
examples: (T-114) report with 2 segments and 1 overlap -> SVG contains `seg-clip-0`, `data-seg=`, and `▲1`; (T-115) empty report -> returns clean empty-state paragraph with no `<svg`

render_html_report
req: R-EXP-001, R-EXP-002, R-EXP-003, R-EXP-004
in: A2LReport report
out: str html_doc
func: renders a standalone zero-CDN offline 8-section UTF-8 HTML5 report with dark/light toggle, print CSS, inline SVG map, HTML-escaped markup, XSS-safe embedded JSON payload (`</`, `<!--`, `\u2028`, `\u2029` escaped), and inline interactive explorer script
module: src/folio_a2l/export_html.py
examples: (T-116) report containing `</script><img onerror=1>` in description -> rendered HTML contains zero raw `</script><img` and zero `http://` or `https://` URLs; (T-117) rendered HTML includes all 8 section ids `#sec-overview`..`#sec-audit` and closes with `</html>`

export_html_report
req: R-EXP-001, R-EXP-008, R-EXP-009
in: A2LReport report; object out_path
out: tuple[Path, int] written
func: validates out_path and atomically writes render_html_report(report) as UTF-8
module: src/folio_a2l/export_html.py
examples: (T-118) export_html_report(report, tmp_path / "r.html") -> writes standalone HTML report and returns `(path, byte_count)`
