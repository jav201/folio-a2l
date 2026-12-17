# Rulings, v1.2 increment 3

One existing canonical requirement in `REQUIREMENTS.md` (`R-CLI-003`) is revised at `E1` to include the five uncapped v1.2 audit telemetry keys (`total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`) in `build_json_summary` and `--json-summary` output. Consequently, `REQUIRED_JSON_SUMMARY_KEYS` in `tests/test_cli.py` will be updated in `inc-3` E4 to expect the extended 22-key contract. `REQUIREMENTS.md` receives the folded canonical update at Batch END.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-CLI-003 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-CLI-003; `tests/test_cli.py` REQUIRED_JSON_SUMMARY_KEYS |
