# Rulings, v1.2 increment 4

No existing canonical requirements in `REQUIREMENTS.md` conflict with increment 4 (`R-VAL-021` through `R-VAL-025` refine existing Dossier and Textual Inspector views additively and restore green on `tests/test_screen.py` lines 785 and 911 as logged in `inc-2/03-rulings.md`). The operator explicitly waived a separate UI prototype capture round for `inc-4` because layout geometry is unchanged.

All 8 E3 Design & Security Review findings (`F-1` through `F-8`, all `design-gap`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4. All 6 independent E5 Code & Security Review findings (`F-9` through `F-14`, all `impl`) were ruled `fixed` test-first prior to sealing E5. For `F-12`, hostile raising `Mapping` entries inside `unmapped_ranges`, `mod_common`, `mod_par`, `kind_counts`, and `xcp_can` are guarded inside `inc-4`'s owned files (`widgets.py` and `dossier.py`) without modifying upstream `export_text.py` outside `inc-4` ownership.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | MAJOR | fixed | `interfaces.md` §7, §8, §9, §10, §12; `graph.md` filter_symbols, render_param_card, _render_symbols_view, _render_audit_view, render_right_crossrefs; `01-requirements.md` R-VAL-024 |
| F-2 | E3 | BLOCKER | fixed | `interfaces.md` §8, §12; `graph.md` render_right_crossrefs, render_param_card; `01-requirements.md` R-VAL-024 |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` Slice, R-VAL-023, R-VAL-025; `interfaces.md` build_tree_entries; `graph.md` build_tree_entries |
| F-4 | E3 | MAJOR | fixed | `interfaces.md` §8; `graph.md` render_param_card |
| F-5 | E3 | MAJOR | fixed | `interfaces.md` §10; `graph.md` _render_audit_view |
| F-6 | E3 | MINOR | fixed | `interfaces.md` §12; `graph.md` render_right_crossrefs |
| F-7 | E3 | MINOR | fixed | `interfaces.md` §3; `graph.md` _render_telemetry_lines |
| F-8 | E3 | MINOR | fixed | `interfaces.md` §1, §13; `graph.md` A2LInspectorScreen._sync_active_symbol, _build_atlas_zones |
| F-9 | E5 | MAJOR | fixed | `src/folio_a2l/widgets.py` _render_compu_view, _render_layouts_view, _render_protocol_view |
| F-10 | E5 | MAJOR | fixed | `src/folio_a2l/widgets.py` _append_snippet_block, render_param_card |
| F-11 | E5 | MAJOR | fixed | `src/folio_a2l/screen.py` A2LInspectorScreen.action_activate_item |
| F-12 | E5 | MAJOR | fixed | `src/folio_a2l/widgets.py` _safe_map_get, _safe_map_items, _safe_summarize_audit_metrics; `src/folio_a2l/dossier.py` _format_subtitle, _render_telemetry_lines |
| F-13 | E5 | MINOR | fixed | `src/folio_a2l/widgets.py` _render_audit_view |
| F-14 | E5 | MINOR | fixed | `tests/test_v12_inc4_ui_dossier.py` test_r_val_023_5_audit_view_25char_codes_unclipped_wide, test_r_val_024_6_right_dock_multimodule_compu_layout_segment_match |
