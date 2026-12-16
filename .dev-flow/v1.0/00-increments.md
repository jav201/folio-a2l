# Increment plan

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-2 | Standalone pure-Python ASAP2 parser, metadata, memory segment, symbol, hierarchy, conversion, layout, XCP extractor, integrity auditor, and hostile-input guards | 1 | `A2LReport`, `MemorySegmentReport`, `SymbolReport`, `HierarchyNode`, `CompuMethodReport`, `RecordLayoutReport`, `ProtocolReport`, `AuditFinding`, `analyze_a2l` |
| inc-2 | US-3, US-4 | Standalone offline 8-section HTML report exporter with inline SVG memory map and filterable explorer, plus Markdown, CSV, and JSON atomic file exporters | 2 | `export_html_report`, `export_markdown_report`, `export_csv_symbols`, `export_json_report`, `export_report` |
| inc-3 | US-5, US-6 | Duck-typed `folio.plugins` v1 entry point with lazy UI imports, compact Option-B Braille dot-matrix Spatial Memory Atlas Dossier preview, and shared Braille render helpers | 3 | `A2LFolioPlugin`, `create_plugin`, `is_supported_a2l_path`, `render_dossier_for_path`, `render_braille_atlas`, `render_braille_bar` |
| inc-4 | US-7, US-8 | Interactive Textual `A2LInspectorScreen` implementing the approved B+C Remix (2-row KPI strip, collapsible ASAP2 tree, center stream with Braille bars and raw snippet, right cross-refs folding at 120x34, slide-down Export Bar) and `folio-a2l` standalone CLI | 4 | `A2LInspectorScreen`, `main` |
