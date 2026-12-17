# Validation — folio-a2l, v1.1 increment 4 (Paired Exporters)

## Scope & Verdict
- **Increment:** `v1.1 / inc-4` (`US-13`: `R-EXP-011`, `R-EXP-012`)
- **Modified source files (2 of 4 budget):** `src/folio_a2l/export_text.py`, `src/folio_a2l/export_html.py`
- **Blind test suite:** `tests/test_export_paired.py` (12 cases in `02-test-cases-export-paired.md`, all 12 verified `full`)
- **Verdict:** **PASS** — 0 open BLOCKER, 0 open MAJOR, 0 open MINOR findings; 360/360 full-suite tests pass; 2/2 requirement mutants killed (plus 6/6 extended mutants killed during E4).

## Requirements & Evidence Trace
- **`R-EXP-011` (`export_text.py`):**
  - `render_markdown_report`: inserts GFM-escaped `## Paired Firmware Summary` after `## ECU Identity` and before `## MOD_COMMON & MOD_PAR` (with `S19`/`HEX` label, coverage stats, integer `Warnings` count, optional `S0 Header`), extends `## Symbols Table` with `FW Status | Value | Raw Hex` using duplicate-safe `_lookup_fw_value(fw, idx, name)`, strips `\u2028`/`\u2029`/ANSI/control sequences, rejects floats/bools/malformed duck-typed fields safely, and keeps unpaired Markdown byte-identical to v1.0.
  - `render_csv_symbols`: exports `CSV_PAIRED_HEADERS` (19 cols) in `__all__`, emits header-only 19-col CRLF on empty paired symbols, neutralizes spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, leading whitespace, `+Inf`/`-Inf`, `-40 °C`, `-1+cmd`) while preserving finite signed limits (`-40`, `-12.5`), and keeps unpaired 16-col CSV byte-identical to v1.0.
  - `render_json_report` & `export_report`: strict RFC 8259 JSON (`allow_nan=False`) carrying full `"firmware"` object when paired and `null` when unpaired; atomic `html`, `md`/`markdown`, `csv`, and `json` dispatch with zero `.tmp` leftovers and zero input mutation.
  - Evidence: `tests/test_export_paired.py` (`R-EXP-011/1..6`), `evidence/mutants.txt` (`R-EXP-011: KILLED`), `evidence/green.txt`.
- **`R-EXP-012` (`export_html.py`):**
  - `render_html_report`: normalizes `report.firmware` into strict JSON-safe 23-key dict (`_normalize_firmware_payload`), embeds it in `<script id="reportData" type="application/json">` loaded via `JSON.parse(...)` (eliminating ECMAScript Annex B.3.1 `__proto__` prototype hijack), renders HTML-escaped `#fwBanner` inside `#sec-overview` after `.kpi-grid` with `.fw-banner`-scoped `var(--...)` CSS and `@media print` rules, emits 9th `<th>FW Value</th>` only when paired, and keeps unpaired HTML free of `#fwBanner` and extra columns.
  - Client JS (`_REPORT_JS_BODY`): passes `node --check`, attaches non-enumerable `_origIdx` (zero leak in Download Full JSON), uses explicit nullish `state.selectedSymIdx` checks (index `0` works even when `slice[0]._origIdx !== 0`), closed `Object.freeze` `FW_STATUS_CLASS` allowlist (`p-dim` fallback), `hasOwn`-guarded `getFwValue` safe for both absent and present mapped `constructor`/`toString`/`__proto__`, Detail Drawer capping `sample_values` at 8, and `buildCsvSlice` matching Python 19-col/16-col CSV formula neutralization on filtered and reversed slices.
  - Evidence: `tests/test_export_paired.py` (`R-EXP-012/1..6`, including live Node.js DOM shim execution), `evidence/mutants.txt` (`R-EXP-012: KILLED`), `evidence/green.txt`.

## Independent Review Closure (`03-rulings.md`)
- **E3 (code-free design & security review):** 6 `design-gap` findings (`F-1..F-6`: 1 BLOCKER, 4 MAJOR, 1 MINOR) — all 6 ruled `fixed` prior to E4.
- **E5 (code & security review):** 5 `impl` findings (`F-7..F-11`: 0 BLOCKER, 1 MAJOR, 4 MINOR) — all 5 fixed test-first (proven RED before source fix, GREEN after):
  - `F-7` (MAJOR): migrated embedded JSON from JS object literal to `<script id="reportData" type="application/json">` + `JSON.parse`, closing Annex B.3.1 `__proto__` hijack and Download Full JSON drop.
  - `F-8` (MINOR): caught `OverflowError` in `export_html.py:_safe_float()`.
  - `F-9` (MINOR): rejected floats in `export_text.py:_safe_nonneg_int()` and caught `AttributeError` in `_lookup_fw_value()`.
  - `F-10` (MINOR): rejected non-str `firmware_format` in `export_html.py` and fixed empty/ANSI/whitespace filename fallbacks in both exporters.
  - `F-11` (MINOR): strengthened `R-EXP-012/1..3` test oracles so all 12 test cases are verified `full`.

## Residual Risks & Checks Not Run
- Live Chromium/Firefox interactive print preview was not automated in CI; client JS syntax, DOM state transitions, XSS escaping, prototype isolation, and 19-col CSV slice parity were executed live in Node.js V8, and a real paired offline HTML sample is provided for operator browser inspection at Batch END.
