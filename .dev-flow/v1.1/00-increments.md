# Increment plan

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-9 | Formal dev-flow audit and hardening of Export Bar usability changes (uppercase and lowercase shortcuts, arrow format cycling, mouse-clickable pills and header hit-testing, prioritized OK/ERR status and path-edit cue) across widgets and screen | 1 | `export_bar_hit_action`, `header_hit_action`, `render_export_bar`, `A2LInspectorScreen` |
| inc-2 | US-10, US-11 | Standalone pure-Python Motorola S-record (.s19/.s28/.s37/.srec/.mot) and Intel HEX (.hex/.ihex) parser with checksum and hostile-input guards, plus A2L symbol byte-coverage analysis and raw/physical value decoding via COMPU_METHOD and BYTE_ORDER | 2 | `FirmwareImage`, `FirmwareSegment`, `SymbolValueReport`, `FirmwarePairingSummary`, `parse_firmware_file`, `pair_report_with_firmware` |
| inc-3 | US-12 | Interactive TUI non-blocking slide-down Pair Bar (auto-suggest sibling S19/HEX, clickable and keyboard controls), live decoded values and coverage in KPI strip, Parameter Card, and Cross-Refs dock, plus standalone CLI --pair flag | 3 | `render_pair_bar`, `pair_bar_hit_action`, `discover_sibling_firmware`, `A2LInspectorScreen`, `main` |
| inc-4 | US-13 | Optional paired firmware coverage summary and decoded raw/physical symbol values across offline HTML, Markdown, CSV, and JSON report exporters with full backward compatibility when unpaired | 4 | `render_html_report`, `render_markdown_report`, `render_csv_symbols`, `render_json_report`, `export_report` |
