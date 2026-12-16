# Shared Interfaces — folio-a2l inc-2

## Public Constants (`src/folio_a2l/export_text.py`)
- `SUPPORTED_EXPORT_FORMATS: tuple[str, ...] = ("html", "md", "csv", "json")`
- `CSV_HEADERS: tuple[str, ...] = ("name", "section", "kind", "address", "length", "datatype", "segment", "memory_region", "compu_method", "record_layout", "unit", "lower_limit", "upper_limit", "groups", "functions", "issues")`
- `FORMULA_TRIGGER_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")`

## Function Contracts (`src/folio_a2l/export_text.py`)
- `validate_output_path(out_path: object) -> Path`
  - Rejects `bytes`, `os.PathLike[bytes]`, non-`str`/`os.PathLike` objects (`ValueError`).
  - Rejects empty/whitespace-only path or embedded NUL/C0/C1/DEL chars (`ValueError`).
  - Checks parent directory exists and is a directory (`FileNotFoundError` if missing, `ValueError` if not a dir).
  - Checks target itself using `os.lstat` (if it exists): rejects symlinks (`stat.S_ISLNK` -> `ValueError`), directories (`stat.S_ISDIR` -> `ValueError`), and non-regular files (`not stat.S_ISREG` -> `ValueError`).
  - Returns `Path(parent_resolved) / raw_path.name` (preserving lexical leaf name without following symlink).
- `atomic_write_text(out_path: object, content: str) -> tuple[Path, int]`
  - Calls `validate_output_path(out_path)`.
  - Creates a sibling temp file via `tempfile.NamedTemporaryFile(mode="wb", dir=target.parent, prefix=f".{target.name}.", suffix=".tmp", delete=False)`.
  - Encodes `content` as UTF-8 bytes (`data = content.encode("utf-8")`), writes, flushes, fsyncs (best-effort `os.fsync`), closes, and atomically replaces via `os.replace(tmp_name, target)`.
  - On any exception before/during `os.replace`, unlinks the temp file safely and re-raises without modifying any existing target file.
  - Returns `(target, len(data))`.
- `render_markdown_report(report: A2LReport) -> str`
  - Pure function returning UTF-8 Markdown string covering all sections: ECU Identity & `MOD_COMMON`/`MOD_PAR`, Memory Segments & Unmapped Clusters, Symbol Kind Breakdown, Symbols Table, Groups & Functions Summary, `COMPU_METHOD` & `RECORD_LAYOUT` Summary (with orphan badges), XCP/`IF_DATA` & ASAP2 1.7 Summary, and Integrity Audit Findings. Escapes `|` -> `\|` and collapses newlines inside Markdown table cells.
- `render_csv_symbols(report: A2LReport) -> str`
  - Pure function returning RFC 4180 UTF-8 CSV (`lineterminator="\n"` or `"\r\n"`, using `csv.writer`) starting with exact 16-column `CSV_HEADERS`.
  - Neutralizes formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) by prepending `'` on all text columns EXCEPT valid signed finite numeric strings in `lower_limit` / `upper_limit` (matched by `^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$`).
- `render_json_report(report: A2LReport) -> str`
  - Pure function returning `json.dumps(report.to_dict(), indent=2, ensure_ascii=False, allow_nan=False) + "\n"`.
- `export_markdown_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_csv_symbols(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_json_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_report(report: A2LReport, fmt: str, out_path: object) -> tuple[Path, int]`
  - Normalizes `fmt.strip().lower()`; accepts `"html"`, `"md"`, `"markdown"`, `"csv"`, `"json"`.
  - On invalid type or unsupported format, raises `ValueError(f"Unsupported export format {sanitize_text(fmt)!r}; expected one of: html, md, csv, json")` before touching the filesystem.

## Function Contracts (`src/folio_a2l/export_html.py`)
- `build_memory_svg(report: A2LReport) -> str`
  - Pure function returning inline `<svg class="mem-svg" ...>` with `<defs><clipPath id="seg-clip-<i>">` per box, proportional width math bounded strictly within `viewBox="0 0 1040 158"`, red overlap pill (`▲N`), `data-seg="..."` click hook, and clean empty-state `<p class="muted">` when both `segments` and `unmapped_ranges` are empty.
- `render_html_report(report: A2LReport) -> str`
  - Pure function returning a single self-contained zero-CDN UTF-8 HTML5 document (zero `http://` or `https://` URLs!) with:
    - Dark (`Corgi`) & Light (`Ledger`) CSS theme toggle + `@media print` rules
    - Sticky left TOC + global `/` search omnibox + all 8 sections (`#sec-overview`, `#sec-memory`, `#sec-symbols`, `#sec-hierarchy`, `#sec-compu`, `#sec-layouts`, `#sec-protocol`, `#sec-audit`)
    - All A2L-sourced text escaped via `html.escape(..., quote=True)` in markup AND embedded JSON payload serialized with `json.dumps(payload, ensure_ascii=False, allow_nan=False)` then escaped via `.replace("</", "<\\/").replace("<!--", "<\\!--").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")`.
    - Complete client-side JS: segment click filter, paginated multi-facet sortable Symbol Explorer + Parameter Detail Drawer + Raw A2L snippet, GROUP/FUNCTION collapsible cards with jump buttons, COMPU/RL unused toggles, Audit code chips, and client-side CSV/JSON slice download.
- `export_html_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
  - Calls `validate_output_path(out_path)` then `atomic_write_text(out_path, render_html_report(report))`.

## File Ownership Groups (for E4)
- Group A (`exp-text`): `src/folio_a2l/export_text.py`
- Group B (`exp-html`): `src/folio_a2l/export_html.py`
