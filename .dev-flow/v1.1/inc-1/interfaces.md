# Shared Interfaces — folio-a2l v1.1 inc-1 (Export Bar Usability Audit & Hardening)

## Invariants
- Zero imports of host (`folio`), sibling packages, or `textual` inside `src/folio_a2l/widgets.py`.
- Zero `Text.from_markup`, zero hardcoded `"white"`/`"black"`, zero `!important`, zero Windows Terminal wide-glyph culprits (`☑`, `✖`, `✔`, `⚠`, `⏸`).
- Every rendered line of `render_export_bar` has `no_wrap=True, overflow="crop"`, `cell_len <= clamped_w`, and zero `\r`, `\n`, `\u2028`, `\u2029`.
- All `show=True` bindings remain unshifted lowercase keys (`e`, `j`, `k`, `f`, `/`, `q`, `tab`, `escape`); uppercase equivalents (`E`, `H`, `M`, `C`, `X`, `W`, `P`) and `left`/`right` use `show=False` for full `/tui-design` `TUI-RUN-NAV-01` compliance.

## Audited & Hardened Surfaces (`src/folio_a2l/widgets.py`, `src/folio_a2l/screen.py`)
- `header_hit_action(line_plain: str, col_x: int) -> str | None`
  - Pure cell-width hit resolver on the rendered modal header line.
  - Rejects non-`str` `line_plain`, `bool`/non-`int`/`< 0` `col_x` returning `None`.
  - Computes exact terminal cell start/end ranges via `cell_len(line_plain[:pos])` for `"[E Export]"` (`"export"`) and `"[Esc Close]"` (`"close"`).
- `export_bar_hit_action(line_plain: str, col_x: int) -> tuple[str, str] | None`
  - Pure cell-width hit resolver on Line 0 of the Slide-Down Export Bar.
  - Rejects non-`str` `line_plain`, `bool`/non-`int`/`< 0` `col_x` returning `None`.
  - Maps exact cell ranges (including 1-cell pill padding) for `"[H] HTML"` -> `("fmt", "html")`, `"[M] MD"` -> `("fmt", "md")`, `"[C] CSV"` -> `("fmt", "csv")`, `"[X] JSON"` -> `("fmt", "json")`, `"[W] Write"` -> `("write", "")`, `"[P] Path"` -> `("path", "")`, `"[Esc] Close"` -> `("close", "")`.
- `render_export_bar(selected_fmt: str, target_path: str, status_msg: str, status_kind: str, width: int, pal: Mapping[str, str] | None, *, path_editing: bool = False) -> list[Text]`
  - Backward-compatible keyword-only `path_editing: bool = False`.
  - Line 1: `EXPORT` badge + `[H] HTML`, `[M] MD`, `[C] CSV`, `[X] JSON` + `[W] Write`, `[P] Path`, `[Esc] Close` (highlighting active format with `pal["accent"]`).
  - Line 2:
    - When `status_msg` is non-empty: leads with bold ` OK ` (`ready`) or ` ERR ` (`alert`) badge + sanitized `status_msg` so long paths never truncate feedback, appending `· <clipped target_path>` if `>= 10` cells remain.
    - When `status_msg` is empty and `path_editing=True`: displays ` EDIT PATH ` badge + `Enter=Write · click pills above · Esc=Close` + target path.
    - When idle: displays ` Target: <path>` plus compact shortcut hint (`<-/-> or h/m/c/x · w Write · click pills`) when width permits.
- `A2LInspectorScreen` (`src/folio_a2l/screen.py`)
  - Case-insensitive export bindings (`e`/`E`, `h`/`H`, `m`/`M`, `c`/`C`, `x`/`X`, `p`/`P`, `w`/`W`) plus `left`/`right` arrow format cycling (`action_export_cycle_fmt`, suppressed while any `Input` has focus and inactive when Export Bar is closed).
  - `_ClickableStatic` for `#a2l-header` and `#a2l-export-chrome` forwarding `events.Click` to `_handle_header_click` / `_handle_export_chrome_click` so mouse clicks on pills/Write/Path/Close execute even while `#a2l-export-path` has focus.
  - `_ThemedInput.on_focus` / `on_blur` refreshes export chrome and footer so `EDIT PATH` cue tracks focus live.
