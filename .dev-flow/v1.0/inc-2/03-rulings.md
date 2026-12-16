# Rulings, increment 2

Note on `extract/diff-report.md` (inc-1 baseline): the 4 default-value notices reflect constant names (`DEFAULT_MAX_A2L_BYTES`, `MAX_SECTION_DEPTH`, `MAX_PARSE_ERRORS`) vs numeric literals (`67108864`, `32`, `200`) with identical runtime values; zero structural or signature drift.

All 9 design-gap findings from the independent E3 Design & Security Review were fixed in `01-requirements.md`, `interfaces.md`, and `graph.md` prior to Stage E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` R-EXP-003, `interfaces.md`, `graph.md` (strict RFC 8259 `\u003c`/`\u003e`/`\u0026`/`\u2028`/`\u2029` JSON escaping) |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` R-EXP-003, `interfaces.md`, `graph.md` (client 5-char `esc()`, zero inline `on*=` interpolation, zero A2L `<a href>`) |
| F-3 | E3 | BLOCKER | fixed | `interfaces.md`, `graph.md` (acyclic import direction: function-local `export_html_report` import inside `export_report`) |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` R-EXP-009, `interfaces.md`, `graph.md` (trailing sep/dot leaf rejection, `NotADirectoryError` -> `ValueError`, `lstat` on final target) |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` R-EXP-004/006, `interfaces.md`, `graph.md` (leading-ws CSV neutralization, `fullmatch` + `isfinite` limits, CRLF, client CSV neutralization) |
| F-6 | E3 | MAJOR | fixed | `01-requirements.md` R-EXP-001/002, `interfaces.md`, `graph.md` (adaptive positive SVG widths, no `xmlns` URL, pinned upstream dict keys) |
| F-7 | E3 | MAJOR | fixed | `01-requirements.md` R-EXP-007, `interfaces.md`, `graph.md` (disambiguated finite coercion via `to_dict()` + `allow_nan=False`) |
| F-8 | E3 | MINOR | fixed | `01-requirements.md` R-EXP-008, `interfaces.md`, `graph.md` (close-before-unlink Windows safety, 64-char temp prefix, pre-temp encode) |
| F-9 | E3 | MINOR | fixed | `01-requirements.md` R-EXP-005/009, `interfaces.md`, `graph.md` (`isinstance(fmt, str)` check, read-only `report`, backslash escape in Markdown cells) |
| F-10 | E5 | MINOR | fixed | `src/folio_a2l/export_text.py` `_NUMERIC_LIMIT_RE` (`re.ASCII` flag for JS parity) |
| F-11 | E5 | MINOR | fixed | `src/folio_a2l/export_html.py` `build_memory_svg` (`bisect_left` O(S + U log S) unmapped overlap counts) |
| F-12 | E5 | MINOR | fixed | `.dev-flow/v1.0/inc-2/02-test-cases-html.md` (`R-EXP-004/4` accurately marked `partial`) |
