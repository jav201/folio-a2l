# Rulings, v1.1 increment 1

R-UI-006 is amended at E1 to incorporate case-insensitive (uppercase + lowercase) Export Bar shortcuts following the live usability diagnosis (`103719a`). E3 audit of `103719a` produced 7 concrete findings (`F-1..F-7`, 2 MAJOR, 5 MINOR), all ruled `fixed` for E4 implementation and design updates.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-UI-006 | E1 | MAJOR | fixed | `.dev-flow/v1.1/inc-1/01-requirements.md` (amends canon `R-UI-006` for fold into `REQUIREMENTS.md` at Batch END alongside new `R-UI-009` and `R-UI-010`) |
| F-1 | E3 | MAJOR | fixed | `src/folio_a2l/widgets.py` (`header_hit_action`), `interfaces.md`, `graph.md`, `01-requirements.md` — anchor strictly to trailing `" [E Export] [Esc Close]"` cluster at `cell_len >= 54` and `col_x < cell_len` so untrusted filename/metadata spoofing and narrow hidden headers never match |
| F-2 | E3 | MINOR | fixed | `src/folio_a2l/widgets.py` (`export_bar_hit_action`), `interfaces.md`, `graph.md` — enforce `col_x < cell_len(line_plain)` and clamp right padding `end = min(line_cells, ...)` for exact-fit widths (`61, 71, 84`) |
| F-3 | E3 | MAJOR | fixed | `src/folio_a2l/screen.py` (`_ThemedInput`, `_FocusablePane`, `_refresh_export_chrome`, `_refresh_footer`), `interfaces.md`, `graph.md` — guard `is_mounted`, `NoScreen`, and `NoMatches` so `dismiss()` teardown never raises |
| F-4 | E3 | MINOR | fixed | `src/folio_a2l/screen.py` (`_select_export_fmt`), `01-requirements.md`, `interfaces.md`, `graph.md` — preserve custom user output directory and stem across format switches by updating only the extension |
| F-5 | E3 | MINOR | fixed | `src/folio_a2l/screen.py` (`_set_export_open`), `interfaces.md`, `graph.md` — restore navigation focus only when `self.focused is exp_inp`, never stealing `#a2l-search-input` focus |
| F-6 | E3 | MINOR | fixed | `src/folio_a2l/screen.py` (`_ClickableStatic.on_click`), `01-requirements.md`, `interfaces.md`, `graph.md` — dispatch primary left-click (`event.button == 1`) only |
| F-7 | E3 | MINOR | fixed | `.dev-flow/v1.1/inc-1/03-rulings.md` — clarified `R-UI-006` `E1` row `Where` column to cite `.dev-flow/v1.1/inc-1/01-requirements.md` and Batch END canon fold |
| F-8 | E5 | MAJOR | fixed | `src/folio_a2l/screen.py` (`_is_interactive`, `_safe_dismiss`, `_handle_header_click`, `_handle_export_chrome_click`, `_set_export_open`, `action_handle_escape`, `action_dismiss_screen`) and `tests/test_export_audit.py` — guarded re-entrant double-dismiss and post-dismiss clicks via `_dismissed` latch, `is_attached`/`is_current`, and `NoMatches` |
| F-9 | E5 | MINOR | fixed | `src/folio_a2l/screen.py` (`_retarget_export_path`) and `tests/test_export_audit.py` — required `len(fname) > len(ext)` before replacing known export extensions so hidden dotfiles (`/tmp/.html`, `.md`) preserve their stem and append the target extension |
