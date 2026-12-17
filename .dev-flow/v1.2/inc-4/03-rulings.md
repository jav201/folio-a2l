# Rulings, v1.2 increment 4

No existing canonical requirements in `REQUIREMENTS.md` conflict with increment 4 (`R-VAL-021` through `R-VAL-025` refine existing Dossier and Textual Inspector views additively and restore green on `tests/test_screen.py` lines 785 and 911 as logged in `inc-2/03-rulings.md`). The operator explicitly waived a separate UI prototype capture round for `inc-4` because layout geometry is unchanged.

All 8 E3 Design & Security Review findings (`F-1` through `F-8`, all `design-gap`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4.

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
