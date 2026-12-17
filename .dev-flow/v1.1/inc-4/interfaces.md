# Shared Interfaces — folio-a2l v1.1 inc-4 (Paired Firmware Exports: HTML, Markdown, CSV, JSON)

## Invariants
- Zero imports of `folio`, `s19_app`, or `textual` inside `src/folio_a2l/export_text.py` and `src/folio_a2l/export_html.py`.
- Zero `http://` / `https://` URLs emitted by template, CSS, JS, or SVG, zero inline `on*=` event handler attributes, and zero firmware/A2L values placed in `href`/`src`/`action`/`xlink:href` (all firmware strings rendered strictly as `_esc(...)` text nodes and Unicode-escaped JSON data).
- Every text-mode I/O call uses explicit `encoding="utf-8"`; all exports treat `report` as strictly read-only.
- 100% backward compatibility when `report.firmware is None`:
  - `CSV_HEADERS` remains the exact 16-column v1.0 tuple.
  - Unpaired `render_csv_symbols(report)` emits the exact 16-column `CSV_HEADERS` (byte-identical to v1.0).
  - Unpaired `render_markdown_report(report)` emits zero `## Paired Firmware Summary` section and the exact 16-column `## Symbols Table` (byte-identical to v1.0).
  - Unpaired `render_html_report(report)` emits zero Paired Firmware banner, keeps the 8-column Symbol Explorer table, and embeds `"firmware": null` in `REPORT`.

## Text, CSV, and JSON Exporters (`src/folio_a2l/export_text.py`)
- Exported constants (both listed in `__all__`):
  - `CSV_HEADERS: tuple[str, ...]` (unchanged 16 columns)
  - `CSV_PAIRED_HEADERS: tuple[str, ...] = CSV_HEADERS + ("fw_status", "raw_hex", "physical_value")` (19 columns)
- Sanitization & coercion helpers:
  - `_md_inline(raw)` replaces `\u2028` and `\u2029` with `" "` in addition to `\r\n`/`\r`/`\n` so GFM table rows never split on Unicode line separators.
  - Safe getters supporting both dataclass/object attributes AND `Mapping` dicts (`_fw_get(obj, key, default)`), safe nonneg `int` coercion (rejecting `bool`/non-int/negative), safe hex formatting (`isinstance(v, int) and not isinstance(v, bool) and v >= 0` -> `0x{v:08X}`, else `"-"`), safe finite percentage clamped `[0.0, 100.0]`, and safe warning count (`len(w)` only when `isinstance(w, (list, tuple))`, else `0`).
  - `_fw_fmt_label(fmt)` normalizes case/whitespace-insensitively: `"srec"` -> `"S19"`, `"ihex"` -> `"HEX"`, else sanitized uppercase fallback (`"FW"`) capped `<= 16` chars, always passed through `_md_cell(...)` when placed in Markdown.
  - Duplicate-safe helper `_lookup_fw_value(fw: Any, idx: int, name: str) -> Any | None`: uses `fw.value_for(idx, name)` when callable, else checks `duplicate_symbol_values.get(str(idx))` (verifying `dup.name == name`) then `symbol_values.get(name)` safely.
- `render_markdown_report(report: A2LReport) -> str`:
  - When `report.firmware is not None`:
    1. Inserts `## Paired Firmware Summary` right after `## ECU Identity` (before `## MOD_COMMON & MOD_PAR`) with a GFM-escaped 2-column Property/Value table (`Firmware File`, `Format`, `File Size`, `Data Bytes`, `Segments`, `Address Range` (`"-"` when empty), `Start Address` (`"-"` when `None`), optional `S0 Header` when non-empty, `Symbol Coverage`, `Erased (0xFF)`, `Decoded Values`, `Overlaps`, `Checksum Errors`, `Warnings` as integer count `str(warn_count)`).
    2. Extends `## Symbols Table` with 3 trailing columns (`FW Status`, `Value`, `Raw Hex`), resolving each row via `_lookup_fw_value(fw, idx, sym.name)` over `enumerate(report.symbols)` and escaping every cell via `_md_cell(...)`.
- `render_csv_symbols(report: A2LReport) -> str`:
  - When `report.firmware is None`: exact 16-column v1.0 output.
  - When `report.firmware is not None`: RFC 4180 CRLF-terminated UTF-8 CSV with 19-column `CSV_PAIRED_HEADERS` (emitting header-only CRLF row when `report.symbols` is empty); for each `(idx, sym)` in `enumerate(report.symbols)`, resolves `sv = _lookup_fw_value(fw, idx, sym.name)` and appends:
    - `_neutralize_csv_cell(status)`
    - `_neutralize_csv_cell(raw_hex)`
    - `_neutralize_csv_cell(display_value, allow_numeric_limit=True)` (preserves pure finite signed numbers like `-40` / `-12.5` while neutralizing spreadsheet formula triggers `=`, `+`, `-`, `@`, `\t`, `\r` including `-40 °C`, `-1+cmd`, `+Inf`/`-Inf`, `=HYPERLINK(...)`).
- `render_json_report(report: A2LReport) -> str`:
  - Strict RFC 8259 (`allow_nan=False`) JSON via `report.to_dict()`.
- `export_report(report: A2LReport, fmt: object, out_path: object) -> tuple[Path, int]`:
  - Dispatches `html`, `md`/`markdown`, `csv`, `json` atomically preserving `report.firmware`.

## Offline HTML Exporter (`src/folio_a2l/export_html.py`)
- `_normalize_firmware_payload(fw: Any) -> dict[str, Any] | None`:
  - When `fw is None`, returns `None`.
  - Normalizes dataclass, dict, or duck-typed `report.firmware` into a strict JSON-safe dict of canonical fields (`firmware_path`, `firmware_filename`, `firmware_format`, `size_bytes`, `total_data_bytes`, `segment_count`, `min_address`, `max_address`, `start_address`, `header`, `record_count`, `overlap_count`, `checksum_errors`, `warnings`, `mapped_symbols`, `partial_symbols`, `missing_symbols`, `no_addr_symbols`, `erased_ff_symbols`, `decoded_symbols`, `coverage_pct`, `symbol_values`, `duplicate_symbol_values`), guarding non-finite floats, non-int/bool counts, and `None` addresses so server HTML and client `REPORT.firmware` NEVER desync!
- `_build_payload(report, sev_counts, code_counts)`:
  - Includes `"firmware": _normalize_firmware_payload(getattr(report, "firmware", None))` serialized via `_serialize_embedded_json` (`allow_nan=False`, `<`/`>`/`&`/`\u2028`/`\u2029` escaped).
- `render_html_report(report: A2LReport) -> str`:
  - **Paired Firmware Banner** (emitted inside `#sec-overview` directly under `.kpi-grid` ONLY when `fw_payload is not None`):
    - `<div class="subcard fw-banner" id="fwBanner">` styled exclusively with `var(--...)` custom properties (dark/light + `@media print`), displaying HTML-escaped (`_esc`) Firmware Filename, Format badge (`S19`/`HEX`/`FW`), Data Bytes, Segments, Address Range (`"—"` if empty), Start Address (`"—"` if `None`), Coverage (`mapped/addr`, `cov%`, `partial`, `missing`), Erased `0xFF`, Decoded Values, Warning count, and optional S0 Header.
  - **Symbol Explorer Table (`#sec-symbols`) & Client JS:**
    - Server-rendered `<thead>` includes `<th>FW Value</th>` (9 columns) ONLY when `fw_payload is not None` (keeps exact 8 columns when unpaired).
    - `init()` attaches non-enumerable, non-writable `_origIdx` on each `REPORT.symbols[i]` via `Object.defineProperty(s, "_origIdx", { value: i, enumerable: false, writable: false, configurable: false })` so `JSON.stringify(REPORT, null, 2)` (**Download Full JSON**) NEVER leaks `"_origIdx"`.
    - Closed status-pill class allowlist: `const FW_STATUS_CLASS = Object.freeze({ MAPPED: "p-ready", PARTIAL: "p-warn", MISSING: "p-alert", NO_ADDR: "p-dim" });` accessed strictly via `hasOwn(FW_STATUS_CLASS, st)` (with `erased_ff` -> `"p-warn"`, fallback `"p-dim"`). Untrusted `sv.status` is NEVER interpolated into CSS `class` attributes; all rendered firmware fields (`display_value`, `status`, `raw_hex`, `present_bytes`, `expected_bytes`, `Array.isArray(sv.sample_values)` capped `.slice(0, 8)`) are passed through `esc()`.
    - Prototype-safe `getFwValue(symIdx, symName)` uses `hasOwn(obj, key)` (`obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key)`) and verifies `typeof entry === "object" && entry !== null`, checking `duplicate_symbol_values[String(symIdx)]` (with `dup.name === symName`) before `symbol_values[symName]`.
    - Nullish selection tracking `state.selectedSymIdx` (`state.selectedSymIdx === null || state.selectedSymIdx === undefined`, NEVER `!state.selectedSymIdx`), `data-sym-idx="${s._origIdx}"` alongside `data-sym="${esc(s.name)}"`, `jumpToSymbol(symName)` selecting/paging by `found._origIdx`, and deterministic `(a._origIdx ?? 0) - (b._origIdx ?? 0)` sort tie-breaker in `getFilteredSymbols()`.
    - When `REPORT.firmware` is a non-null object: renders escaped `display_value` + allowlist status pill in the 9th `<td>`, sets empty-table `colspan="9"` (vs `8` unpaired), includes `display_value`/`status`/`raw_hex` in symbol & omnibox search haystacks, renders `<h3>Paired Firmware Value</h3>` subcard in `renderDetailDrawer`, and emits 19-column `CSV_PAIRED_HEADERS` in `buildCsvSlice` using `getFwValue(r._origIdx, r.name)` with `isLimit = (idx === 11 || idx === 12 || idx === 18)` matching Python `_neutralize_csv_cell`!
  - Client JS passes `node --check` with zero syntax errors.
