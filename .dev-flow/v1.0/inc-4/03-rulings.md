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
