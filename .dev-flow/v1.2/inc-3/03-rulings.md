# Rulings, v1.2 increment 3

One existing canonical requirement in `REQUIREMENTS.md` (`R-CLI-003`) is revised at `E1` to include the five uncapped v1.2 audit telemetry keys (`total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`) in `build_json_summary` and `--json-summary` output. Consequently, `REQUIRED_JSON_SUMMARY_KEYS` in `tests/test_cli.py` will be updated in `inc-3` E4 to expect the extended 22-key contract. `REQUIREMENTS.md` receives the folded canonical update at Batch END.

All 7 E3 Design & Security Review findings (`F-1` through `F-7`, all `design-gap`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4.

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
