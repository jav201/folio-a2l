# Rulings, increment 4

Note on `extract/diff-report.md` (`inc-1` + `inc-2` + `inc-3` baseline): all 41 marks matched across 73 calls with 0 structural or signature drift (only the 5 pre-existing constant-name vs numeric-literal default notices).

All 6 design-gap findings from the independent E3 Design & Security Review were fixed in `01-requirements.md`, `interfaces.md`, and `graph.md` prior to Stage E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` R-UI-004/006/008, `interfaces.md`, `graph.md` (eliminated `j`/`enter`/`space` collisions via `[H]/[M]/[C]/[X]` + `[W]`/`[P]` Export Bar keys and universal `isinstance(focused, Input)` suppression of single-char shortcuts) |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` R-UI-006/007, `interfaces.md`, `graph.md` (guarded `self._report is None` on export, pinned editable `#a2l-export-path` Input inside Slide-Down Export Bar, hardened direct `A2LInspectorScreen`/`A2LStandaloneApp` construction on hostile paths/max_bytes/report) |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` R-CLI-002/003/004, `interfaces.md`, `graph.md` (pinned CLI option conflict matrix, `1..1GiB` `--max-bytes` cap, sanitizing `ArgumentParser` returning `int` on `SystemExit`, `--tui` pre-import validation, `SUPPORTED_EXPORT_FORMATS` + 180-byte stem cap, `build_json_summary` fixed schema) |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` R-UI-006/007/008, `interfaces.md`, `graph.md` (host `ModalScreen[bool]` rescan contract dismissing `True` iff export succeeded, real focusable `#a2l-tree`/`#a2l-center` panes with painted delta, Light Ledger-safe borderless `Input` + `.input--placeholder`, `#a2l-footer`, unshifted lowercase bindings, decorative-only `track`) |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` R-UI-001..005/008, `interfaces.md`, `graph.md` (O(height) viewport windowing in `render_center_view`, `<= 6`-item and `<= 48`-line caps in `render_right_crossrefs`, uniform non-bool clamps, finite `parse_ms` guard, `seg:` routing and unique index-disambiguated `TreeEntry` keys) |
| F-6 | E3 | MINOR | fixed | `01-requirements.md` R-UI-001, `interfaces.md`, `graph.md` (reserved fixed right-side budget for `[E Export] [Esc Close]` in modal header and capped project/module and XCP labels on KPI strip so 120-col counts stay visible) |
| F-7 | E5 | MAJOR | fixed | `src/folio_a2l/screen.py`, `tests/test_screen.py` (capped `max_bytes` to `1..1<<30` and caught `OverflowError` in `_load_report_safely` so huge direct `max_bytes` mounts fault-isolated error banner cleanly) |
| F-8 | E5 | MAJOR | fixed | `src/folio_a2l/screen.py`, `tests/test_screen.py` (stripped `\u2028`/`\u2029` and clipped `#a2l-kpi`/`#a2l-error-banner` error-state lines strictly within width; updated `R-UI-007/4` test to assert `#a2l-error-banner` visibility, `#a2l-columns` hidden, and full banner sanitization) |
| F-9 | E5 | MINOR | fixed | `src/folio_a2l/screen.py`, `tests/test_screen.py` (added `_resolve_textual_palette` validating every token via `textual.color.Color.parse` with fallback to `DEFAULT_PALETTE` on Rich-only names like `orange3`) |
| F-10 | E5 | MINOR | fixed | `tests/test_cli.py`, `.dev-flow/v1.0/inc-4/02-test-cases-cli.md` (removed internal sibling repository naming from CLI tests and case table for public-repo hygiene) |
| F-11 | E5 | MINOR | fixed | `tests/test_screen.py`, `.dev-flow/v1.0/inc-4/02-test-cases-ui.md` (aligned `R-UI-004/3` with `render_param_card` fields and added assertions on `datatype`, `limits`, and `axes`) |
| F-12 | E5 | MINOR | fixed | `src/folio_a2l/screen.py` (sliced `cleaned[:_MAX_STEM_BYTES]` before UTF-8 byte trim loop in `_bounded_stem` for O(1) stem bounding) |
