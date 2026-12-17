# Rulings, v1.2 increment 3

One existing canonical requirement in `REQUIREMENTS.md` (`R-CLI-003`) is revised at `E1` to include the five uncapped v1.2 audit telemetry keys (`total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`) in `build_json_summary` and `--json-summary` output. Consequently, `REQUIRED_JSON_SUMMARY_KEYS` in `tests/test_cli.py` will be updated in `inc-3` E4 to expect the extended 22-key contract. `REQUIREMENTS.md` receives the folded canonical update at Batch END.

All 7 E3 Design & Security Review findings (`F-1` through `F-7`, all `design-gap`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4.

All 4 E5 Code & Security Review findings (`F-8` through `F-11`, all `impl`, zero `design-gap`) were ruled `fixed` test-first in `src/folio_a2l/export_html.py`, `src/folio_a2l/export_text.py`, and `tests/test_v12_inc3_export_cli.py` (3/3 RED -> GREEN plus tightening `R-VAL-016/5` and `R-VAL-017/4` assertions to `full`), followed by a fresh full mutant battery (pass-1 archived in `evidence/mutants-pass1.txt`).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-CLI-003 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-CLI-003; `tests/test_cli.py` REQUIRED_JSON_SUMMARY_KEYS |
| F-1 | E3 | MAJOR | fixed | `interfaces.md` §1, §2, §3; `graph.md` summarize_audit_metrics, _append_audit_findings, render_markdown_report; `01-requirements.md` R-VAL-017, R-VAL-018, R-VAL-020 |
| F-2 | E3 | MAJOR | fixed | `interfaces.md` §7; `graph.md` build_memory_svg; `01-requirements.md` R-VAL-016 |
| F-3 | E3 | MAJOR | fixed | `interfaces.md` §6, §8; `graph.md` _build_payload, render_html_report; `01-requirements.md` R-VAL-016 |
| F-4 | E3 | MAJOR | fixed | `interfaces.md` §8; `graph.md` render_html_report; `01-requirements.md` R-VAL-016 |
| F-5 | E3 | MAJOR | fixed | `interfaces.md` §1, §10, §11; `graph.md` summarize_audit_metrics; `01-requirements.md` R-VAL-020 |
| F-6 | E3 | MAJOR | fixed | `interfaces.md` §2, §4; `graph.md` _append_audit_findings, render_csv_symbols; `01-requirements.md` R-VAL-017 |
| F-7 | E3 | MINOR | fixed | `interfaces.md` §1 (`export_text.__all__`) |
| F-8 | E5 | MAJOR | fixed | `src/folio_a2l/export_html.py` renderAudit; `tests/test_v12_inc3_export_cli.py` test_e5_f8 |
| F-9 | E5 | MINOR | fixed | `src/folio_a2l/export_html.py` fmtHex, fmtCsvHex, fmtShortHex, renderSegments, _build_payload; `tests/test_v12_inc3_export_cli.py` test_e5_f9 |
| F-10 | E5 | MINOR | fixed | `src/folio_a2l/export_text.py` render_markdown_report, render_json_report, _append_*; `tests/test_v12_inc3_export_cli.py` test_e5_f10 |
| F-11 | E5 | MINOR | fixed | `tests/test_v12_inc3_export_cli.py` test_r_val_016_5, test_r_val_017_4 |
