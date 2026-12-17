# Shared Interfaces — folio-a2l v1.1 inc-4 (Paired Firmware Exports: HTML, Markdown, CSV, JSON)

## Invariants
- Zero imports of `folio`, `s19_app`, or `textual` inside `src/folio_a2l/export_text.py` and `src/folio_a2l/export_html.py`.
- Zero `http://` / `https://` URLs and zero inline `on*=` event handler attributes in rendered HTML.
- Every text-mode I/O call uses explicit `encoding="utf-8"`; all exports treat `report` as strictly read-only.
- 100% backward compatibility when `report.firmware is None`:
  - `CSV_HEADERS` remains the exact 16-column v1.0 tuple.
  - Unpaired `render_csv_symbols(report)` emits the exact 16-column `CSV_HEADERS` (byte-identical to v1.0).
  - Unpaired `render_markdown_report(report)` emits zero `## Paired Firmware Summary` section and the exact 16-column `## Symbols Table` (byte-identical to v1.0).
  - Unpaired `render_html_report(report)` emits zero Paired Firmware banner, keeps the 8-column Symbol Explorer table, and embeds `"firmware": null` in `REPORT`.

## Text, CSV, and JSON Exporters (`src/folio_a2l/export_text.py`)
- Exported constant:
  - `CSV_HEADERS: tuple[str, ...]` (unchanged 16 columns)
  - `CSV_PAIRED_HEADERS: tuple[str, ...] = CSV_HEADERS + ("fw_status", "raw_hex", "physical_value")` (19 columns)
- Duplicate-safe helper `_lookup_fw_value(fw: Any, idx: int, name: str) -> Any | None`:
  - Uses `fw.value_for(idx, name)` when callable, else checks `duplicate_symbol_values.get(str(idx))` (verifying `.name == name`) then `symbol_values.get(name)` safely without crashing on duck-typed summaries.
- Format label helper `_fw_fmt_label(fmt: object) -> str`:
  - `"srec"` -> `"S19"`, `"ihex"` -> `"HEX"`, else sanitized uppercase fallback (`"FW"`), capped `<= 16` chars.
- `render_markdown_report(report: A2LReport) -> str`:
  - When `report.firmware is not None`:
    1. Inserts `## Paired Firmware Summary` right after `## ECU Identity & Metadata` with a GFM-escaped 2-column Property/Value table (`Firmware File`, `Format`, `File Size`, `Data Bytes`, `Segments`, `Address Range`, `Start Address`, optional `S0 Header`, `Symbol Coverage`, `Erased (0xFF)`, `Decoded Values`, `Overlaps`, `Checksum Errors`, `Warnings`).
    2. Extends `## Symbols Table` with 3 trailing columns (`FW Status`, `Value`, `Raw Hex`), resolving each row via `_lookup_fw_value(fw, idx, sym.name)` over `enumerate(report.symbols)` and escaping every cell with `_md_cell(...)` (`|` and `\` escaped, newlines stripped).
- `render_csv_symbols(report: A2LReport) -> str`:
  - When `report.firmware is None`: exact 16-column v1.0 output.
  - When `report.firmware is not None`: RFC 4180 CRLF-terminated UTF-8 CSV with 19-column `CSV_PAIRED_HEADERS`; for each `(idx, sym)` in `enumerate(report.symbols)`, resolves `sv = _lookup_fw_value(fw, idx, sym.name)` and appends:
    - `_neutralize_csv_cell(sv.status if sv else "")`
    - `_neutralize_csv_cell(sv.raw_hex if sv else "")`
    - `_neutralize_csv_cell(sv.display_value if sv else "", allow_numeric_limit=True)` (preserves clean finite numbers like `-40` / `-12.5` while neutralizing spreadsheet formula triggers `=`, `+`, `-`, `@`, `\t`, `\r` including `-40 °C` or `-1+cmd` or `=HYPERLINK(...)`!).
- `render_json_report(report: A2LReport) -> str`:
  - Strict RFC 8259 (`allow_nan=False`) JSON via `report.to_dict()` including complete `"firmware"` object when paired and `"firmware": null` when unpaired.
- `export_report(report: A2LReport, fmt: object, out_path: object) -> tuple[Path, int]`:
  - Dispatches `html`, `md`/`markdown`, `csv`, `json` atomically preserving `report.firmware`.

## Offline HTML Exporter (`src/folio_a2l/export_html.py`)
- `_build_payload(report, sev_counts, code_counts)`:
  - Includes `"firmware": data.get("firmware", None)` in the embedded `REPORT` payload (serialized via `_serialize_embedded_json` with `allow_nan=False` and `<`/`>`/`&`/`\u2028`/`\u2029` escaping).
- `render_html_report(report: A2LReport) -> str`:
  - **Paired Firmware Banner** (emitted inside `#sec-overview` directly under `.kpi-grid` ONLY when `report.firmware is not None`):
    - `<div class="subcard fw-banner" id="fwBanner">` displaying HTML-escaped (`_esc`) Firmware Filename, Format badge (`S19`/`HEX`), Data Bytes, Segments, Address Range, Start Address, Coverage (`mapped/addr`, `cov%`, `partial`, `missing`), Erased `0xFF`, Decoded Values, and optional S0 Header + warning count.
  - **Symbol Explorer Table (`#sec-symbols`):**
    - Server-rendered `<thead>` includes `<th>FW Value</th>` (9 columns) ONLY when `report.firmware is not None` (keeps exact 8 columns when unpaired).
    - Client JS annotates `REPORT.symbols` with stable 0-based `_origIdx` at `init()` (never mutated on sort/filter!), resolves duplicate-safe firmware value via `getFwValue(sym._origIdx, sym.name)` checking `duplicate_symbol_values[String(idx)]` (with `dup.name === symName`!) before `symbol_values[symName]`.
    - Tracks selection cleanly by `_origIdx` (with fallback by `name` for `jumpToSymbol`) so clicking the 2nd duplicate symbol row highlights and inspects occurrence #2!
    - When `REPORT.firmware` is non-null: renders escaped `display_value` + status pill (`p-ready` MAPPED, `p-warn` PARTIAL/ERASED, `p-alert` MISSING, `p-muted` NO_ADDR) in the 9th `<td>`, updates empty-table `colspan` to `9` (vs `8` unpaired), includes `display_value`/`status`/`raw_hex` in search haystacks, and updates `buildCsvSlice` to emit the matching 19-column formula-neutralized CSV!
  - **Symbol Detail Drawer (`renderDetailDrawer`):**
    - When `REPORT.firmware` is non-null: renders a dedicated escaped `<h3>Paired Firmware Value</h3>` subcard showing Status pill, optional `ERASED (0xFF)` pill, Decoded Value, Byte Coverage (`present / expected B`), Raw Hex, and Sample Values preview (`<= 8` items).
  - Client JS passes `node --check` syntax validation with zero errors.
