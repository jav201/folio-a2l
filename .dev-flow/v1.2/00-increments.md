# Increment plan

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-14, US-15 | ASAM MCD-2 MC parser, lexer, multi-module, bitmask, address-extension, virtual, memory-layout, 64-bit segment, include-notice, and spec-faithful record-layout geometry hardening | 1 | `SymbolReport`, `MemorySegmentReport`, `A2LReport`, `extract_memory_segments`, `extract_compu_and_layouts`, `extract_symbols`, `extract_hierarchy`, `extract_protocol` |
| inc-2 | US-15, US-16 | First-principles 4-tier A2L integrity auditor with ASD-STE100 diagnostic messages, disjoint bitmask exemption, classified overlaps, virtual and unlinked zero-address handling, no-segment and segment-overflow rules, case-sensitive per-module duplicates, complete reference and orphan accounting, and separated truncation metadata | 2 | `audit_a2l_data`, `analyze_a2l`, `AuditFinding` |
| inc-3 | US-17 | Offline HTML, Markdown, CSV, JSON exporters and standalone CLI parity surfacing uncapped overlap and parse totals, actionable conflict versus informational alias distinctions, ASD-STE100 finding text, and optional strict mode exit gating | 3 | `export_html_report`, `export_markdown_report`, `export_csv_symbols`, `export_json_report`, `main` |
| inc-4 | US-17 | Braille Dossier preview and interactive Textual Inspector parity displaying actionable overlap conflicts distinctly from informational aliases and zero-noise clean bitfields | 4 | `render_dossier_for_path`, `render_braille_atlas`, `A2LInspectorScreen` |
