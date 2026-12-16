# Shared Interfaces — folio-a2l inc-2

## Import Direction & Read-Only Invariants (F-3, F-9)
- **Acyclic import direction:** `src/folio_a2l/export_html.py` imports `validate_output_path` and `atomic_write_text` from `.export_text` at top level. `src/folio_a2l/export_text.py` MUST NOT import `.export_html` at top level; inside `export_report(...)`'s `"html"` branch, it performs a function-local `from .export_html import export_html_report`.
- **Zero third-party imports:** Both modules use Python 3.12 stdlib + `folio_a2l.model` ONLY (never `folio`, `s19_app`, `rich`, or `textual`).
- **Read-only `A2LReport`:** All renderers and exporters treat `report: A2LReport` as read-only (never mutate its lists/dicts in place; safe for `inc-4` background Textual worker threads).
- **Fail-fast validation:** Every `export_*` function calls `validate_output_path(out_path)` BEFORE rendering the report.

## Public Constants (`src/folio_a2l/export_text.py`)
- `SUPPORTED_EXPORT_FORMATS: tuple[str, ...] = ("html", "md", "csv", "json")`
- `CSV_HEADERS: tuple[str, ...] = ("name", "section", "kind", "address", "length", "datatype", "segment", "memory_region", "compu_method", "record_layout", "unit", "lower_limit", "upper_limit", "groups", "functions", "issues")`
- `FORMULA_TRIGGER_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n")`

## Function Contracts (`src/folio_a2l/export_text.py`)
- `validate_output_path(out_path: object) -> Path`
  - Rejects `bytes`, `os.PathLike[bytes]`, non-`str`/`os.PathLike` objects (`ValueError`).
  - Rejects empty/whitespace-only string, embedded NUL/C0/C1/DEL (`0x00..0x1f`, `0x7f..0x9f`), trailing `/` or `\`, or tail `.` / `..` segments BEFORE constructing `Path` (`ValueError`).
  - Checks `leaf = raw_path.name` is non-empty and not in `(".", "..")` (`ValueError`).
  - Resolves parent via `parent_raw.resolve(strict=True)` (allowing OS symlinked temp dirs such as macOS `/var -> /private/var`): maps `FileNotFoundError` to `FileNotFoundError`, `NotADirectoryError` to `ValueError`, and non-dir parent (`not parent_resolved.is_dir()`) to `ValueError`.
  - Constructs final `target = parent_resolved / leaf` (the exact path `os.replace` targets) and inspects via `os.lstat(target)` if it exists: rejects symlinks (`stat.S_ISLNK` -> `ValueError`), directories (`stat.S_ISDIR` -> `ValueError`), and non-regular files (`not stat.S_ISREG` -> `ValueError`).
  - Returns `target`.
- `atomic_write_text(out_path: object, content: str) -> tuple[Path, int]`
  - Calls `validate_output_path(out_path)`.
  - Validates `isinstance(content, str)` and encodes `data = content.encode("utf-8")` BEFORE creating any temporary file (zero filesystem side effects on bad content/surrogates).
  - Creates a sibling temp file with bounded prefix `f".{target.name[:64]}."` and `suffix=".tmp"` (`delete=False`), writes `data`, flushes, best-effort `os.fsync`, **closes the file handle BEFORE `os.replace` or error `os.unlink`** (Windows `WinError 32` safe!), atomically replaces `os.replace(tmp_name, target)`, and unlinks `tmp_name` in `try/except OSError` on any failure.
  - Returns `(target, len(data))`.
- `render_markdown_report(report: A2LReport) -> str`
  - Pure function returning UTF-8 Markdown string covering ECU Identity, `MOD_COMMON`/`MOD_PAR`, Memory Segments & Unmapped Clusters, Symbol Kind Breakdown, Symbols Table, Groups & Functions Summary, `COMPU_METHOD` & `RECORD_LAYOUT` Summary (with orphan badges), XCP/`IF_DATA` & ASAP2 1.7 Summary, and Integrity Audit Findings.
  - Sanitizes every table cell via `sanitize_text`, collapses newlines, escapes `\` -> `\\` (or trailing `\`) and `|` -> `\|` so no cell can break GFM table columns.
- `render_csv_symbols(report: A2LReport) -> str`
  - Pure function returning RFC 4180 UTF-8 CSV (`lineterminator="\r\n"`, via `csv.writer`) starting with exact 16-column `CSV_HEADERS`.
  - Column formatting: `address` -> `f"0x{sym.address:08X}"` if `sym.address is not None` else `""`; `length` -> `str(sym.length)` if `sym.length is not None` else `""`; tuple columns (`groups`, `functions`, `issue_codes`) joined with `";"` BEFORE formula neutralization.
  - Neutralization rule: neutralize any string starting with `("=", "+", "-", "@", "\t", "\r", "\n")` OR whose `s.lstrip(" \t\r\n")` starts with `("=", "+", "-", "@")` by prepending `"'"`, EXCEPT `lower_limit`/`upper_limit` values matching `re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", val)` AND `math.isfinite(float(val))`.
- `render_json_report(report: A2LReport) -> str`
  - Pure function serializing `report.to_dict()` (which coerces any non-finite float to `0.0`) via `json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"`.
- `export_markdown_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_csv_symbols(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_json_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
- `export_report(report: A2LReport, fmt: object, out_path: object) -> tuple[Path, int]`
  - Validates `isinstance(fmt, str)` FIRST; normalizes `fmt.strip().lower()`; accepts `"html"`, `"md"`, `"markdown"`, `"csv"`, `"json"`.
  - On non-`str` or unsupported format, raises `ValueError(f"Unsupported export format {sanitize_text(fmt, max_len=64)!r}; expected one of: html, md, csv, json")` BEFORE touching the filesystem.
  - Calls `validate_output_path(out_path)` before rendering.

## Function Contracts (`src/folio_a2l/export_html.py`)
- Upstream dict schemas read defensively via `.get(...)`:
  - `report.unmapped_ranges`: `{"start": int, "end": int, "count": int, "sample": list[str]}`
  - `report.protocol.advanced_items`: `{"kind": str, "name": str, "description": str, "line": int}`
- `build_memory_svg(report: A2LReport) -> str`
  - Pure function returning inline HTML5 `<svg class="mem-svg" viewBox="0 0 1040 158" ...>` (MUST NOT emit `xmlns="http://www.w3.org/2000/svg"` so emitted HTML contains zero `http://`/`https://` URLs!).
  - Uses adaptive gap/min-width clamping (`gap` shrinks down to `0`, `min_w = min(112, inner_w / n)` with proportional renormalization and uniform fallback when weights sum to 0) guaranteeing strictly positive `width > 0` and `x + width <= 1040` for any `n >= 1` (even 50–200 segments!).
  - Emits `<defs><clipPath id="seg-clip-<i>">` per box, `data-seg="..."` click hooks, overlap pills (`▲N`), and clean `<p class="muted">` empty state when `segments` and `unmapped_ranges` are both empty.
- `render_html_report(report: A2LReport) -> str`
  - Pure function returning single self-contained zero-CDN UTF-8 HTML5 document (zero `http://` or `https://` anywhere in template markup, CSS, JS, or inline SVG!).
  - Dark (`Corgi`) & Light (`Ledger`) toggle, `@media print` CSS, sticky left TOC, global `/` search, all 8 sections (`#sec-overview`, `#sec-memory`, `#sec-symbols`, `#sec-hierarchy`, `#sec-compu`, `#sec-layouts`, `#sec-protocol`, `#sec-audit`).
  - **Strict XSS defense-in-depth (F-1, F-2):**
    1. All server-rendered A2L text escaped via `html.escape(..., quote=True)`.
    2. Embedded JSON payload serialized with `json.dumps(payload, ensure_ascii=False, allow_nan=False)` then escaped strictly per RFC 8259: `.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")`.
    3. Client-side `esc(s)` escapes ALL 5 characters (`&`, `<`, `>`, `"`, `'`) on every `innerHTML` interpolation.
    4. Zero inline `on*=` handler interpolation of A2L data (all interactive actions use `esc()`-encoded `data-*` attributes + delegated `addEventListener`, and Print button uses `addEventListener` too so zero inline `onclick` exists anywhere!).
    5. Never render A2L text into `<a href>`.
    6. Client-side CSV slice download applies the exact same spreadsheet formula neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, leading whitespace, finite numeric limit exemption) and RFC 4180 `\r\n` quoting!
- `export_html_report(report: A2LReport, out_path: object) -> tuple[Path, int]`
  - Calls `validate_output_path(out_path)` BEFORE rendering, then writes via `atomic_write_text(out_path, render_html_report(report))`.

## File Ownership Groups (for E4)
- Group A (`exp-text`): `src/folio_a2l/export_text.py`
- Group B (`exp-html`): `src/folio_a2l/export_html.py`
