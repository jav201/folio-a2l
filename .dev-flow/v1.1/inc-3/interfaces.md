# Shared Interfaces — folio-a2l v1.1 inc-3 (TUI Pair Bar, Live Decoded Values & CLI `--pair`)

## Invariants
- Zero imports of `folio`, `s19_app`, or `textual` inside `src/folio_a2l/widgets.py` and `src/folio_a2l/cli.py`.
- Zero `Text.from_markup`, zero hardcoded `"white"`/`"black"`, zero `!important`, zero Windows Terminal wide-glyph culprits (`☑`, `✖`, `✔`, `⚠`, `⏸`).
- All `show=True` bindings remain unshifted lowercase keys (`escape`, `q`, `tab`, `j`, `k`, `f`, `/`, `b`, `e`); uppercase (`B`, `A`, `U`) and pair-only keys (`a`, `u`) use `show=False` for full `/tui-design` `TUI-RUN-NAV-01` compliance.
- Every rendered line has `no_wrap=True, overflow="crop"`, `cell_len <= clamped_w`, and zero `\r`, `\n`, `\u2028`, `\u2029`.
- Full backward compatibility with v1.0 & v1.1 `inc-1` signatures: all new parameters on `render_modal_header`, `render_param_card`, `render_right_crossrefs`, `render_status_footer`, `A2LInspectorScreen`, and `A2LStandaloneApp` are keyword-only with safe defaults.

## New & Extended Surfaces (`src/folio_a2l/widgets.py`)
- `MAX_SIBLING_SCAN_ENTRIES: int = 512`
- `discover_sibling_firmware(a2l_path: object) -> Path | None`
  - Pure bounded sibling scan (no recursion, caps `os.scandir` at `MAX_SIBLING_SCAN_ENTRIES` entries, regular files only, zero exceptions on invalid/missing/unreadable paths).
  - Ranks candidates deterministically: matching stem (case-insensitive) preferred over other stems, then extension priority (`.s19`, `.hex`, `.srec`, `.s28`, `.s37`, `.mot`, `.ihex`), then lowercase filename.
- `render_modal_header(report, filename, width, pal, *, export_open=False, pair_open=False, paired=False) -> Text`
  - `w >= 64`: renders trailing `" [B Pair] [E Export] [Esc Close] "` (`[B Pair]` highlighted `ground on accent` when `pair_open`, `bold ready` when `paired`, else `bold source`).
  - `54 <= w < 64`: renders trailing `" [E Export] [Esc Close] "` (exact v1.1 `inc-1` threshold preserved).
  - `w < 54`: renders no action buttons.
- `header_hit_action(line_plain: str, col_x: int) -> str | None`
  - Rejects invalid types/negative/OOB coordinates (`col_x >= cell_len(line_plain)`).
  - First anchors strictly to trailing `" [B Pair] [E Export] [Esc Close]"` at `line_cells >= 64` -> `"pair" | "export" | "close"`.
  - Else anchors strictly to trailing `" [E Export] [Esc Close]"` at `line_cells >= 54` -> `"export" | "close"`.
  - Completely immune to untrusted filenames containing `[B Pair]`, `[E Export]`, or `[Esc Close]`.
- `render_pair_bar(target_path: str, paired_summary: Any | None, status_msg: str, status_kind: str, width: int, pal: Mapping[str, str] | None, *, path_editing: bool = False) -> list[Text]`
  - Returns 2 non-wrapping lines (`cell_len <= clamped_w`):
    - Line 1: ` PAIR ` badge + clickable `[A] Apply`, `[P] Path`, `[U] Unpair`, `[Esc] Close` (plus compact `S19 84/120` or `HEX 84/120` coverage pill when paired and space allows).
    - Line 2: Prioritized ` OK ` / ` ERR ` status ahead of clipped path; or ` EDIT PATH ` badge + `Enter=Apply · click pills above · Esc=Close · <path>` when `path_editing=True`; or paired summary / idle firmware hint.
- `pair_bar_hit_action(line_plain: str, col_x: int) -> tuple[str, str] | None`
  - Pure cell-width hit resolver rejecting invalid types, `< 0`, `>= cell_len(line_plain)`.
  - Maps clamped pill ranges for `"[A] Apply"` -> `("apply", "")`, `"[P] Path"` -> `("path", "")`, `"[U] Unpair"` -> `("unpair", "")`, `"[Esc] Close"` -> `("close", "")`.
- `build_kpi_strip(report, width, pal) -> list[Text]`
  - When `getattr(report, "firmware", None)` is not `None`, shows compact paired badge on Row 2 (`S19 <mapped>/<addr> (<cov>%)` or `HEX <mapped>/<addr> (<cov>%)`) colored by coverage (`ready`/`warn`/`alert`); unpaired output unchanged.
- `render_param_card(sym, width, pal, *, max_snippet_lines=8, sym_value=None) -> list[Text]`
  - When `sym_value` is provided, renders a sanitized bounded ` Value: <display_value> · FW: <status> (<present>/<expected>B) · Raw: <raw_hex>` row directly under the address/type row; unpaired output unchanged.
- `render_center_view(..., active_sym_index: int | None = None)`
  - Resolves `sym_value` for the active symbol from `report.firmware.value_for(orig_idx, chosen_sym.name)` (using `id(sym)` index mapping for duplicate safety!) and passes it to `render_param_card`.
- `render_right_crossrefs(report, active_sym, width, pal, *, active_sym_index: int | None = None) -> list[Text]`
  - When `report.firmware` and `active_sym` are present, inserts a compact `FIRMWARE VALUE` section (status + coverage + decoded value + raw hex) strictly within `_MAX_CROSSREF_LINES = 48` and footer reservation.
- `render_status_footer(section, focused_pane, sym_filter, search_query, export_open, width, pal, *, pair_open=False, paired_label="") -> Text`
  - Shows `PAIR` indicator when `pair_open`, or `paired_label` (e.g. `S19`/`HEX`) when paired, and includes `[b] Pair` in wide hints.

## Screen & App Extensions (`src/folio_a2l/screen.py`)
- `A2LInspectorScreen(path, pal=None, *, max_bytes=DEFAULT_MAX_A2L_BYTES, report=None, firmware_path=None)`
- `A2LStandaloneApp(path, pal=None, *, max_bytes=DEFAULT_MAX_A2L_BYTES, firmware_path=None)`
  - Keeps `self._base_report` (unpaired) and `self._report` (paired copy via `attach_firmware` or `_base_report`).
  - Tracks `self._active_sym_index: int | None` (0-based index into `self._report.symbols`) so duplicate symbols always render their exact `value_for(idx, name)`.
  - Slide-down `#a2l-pair-bar` (`_ClickableStatic#a2l-pair-chrome` + `_ThemedInput#a2l-pair-path`), mutually exclusive with `#a2l-export-bar`.
  - Bindings: `b` (`show=True`), `B` (`show=False`) toggle Pair Bar; `a,A` apply firmware (`_PAIR_ONLY_ACTIONS`), `u,U` unpair (`_PAIR_ONLY_ACTIONS`); `p,P` focuses `#a2l-pair-path` when Pair Bar is open or `#a2l-export-path` when Export Bar is open!
  - Escape priority: `search -> pair -> export -> _safe_dismiss()`.
  - Primary-button-only mouse clicks (`button == 1`), `_is_interactive()` / `_dismissed` / `NoMatches` / `NoScreen` guards, `#a2l-search-input` focus preserved when closing Pair Bar, `EDIT PATH` tracks `#a2l-pair-path` focus live.
  - If `firmware_path` is passed to `__init__` and A2L loads cleanly, pairs automatically during `on_mount` (fault-isolated: a bad `firmware_path` shows sanitized `ERR` in the Pair Bar without crashing screen load!).

## CLI Extensions (`src/folio_a2l/cli.py`)
- `--pair <PATH>` optional argument accepted in default summary, `--json-summary`, `--format`, and `--tui` modes.
- `format_cli_summary(report)`: appends sanitized `Firmware: <filename> (<FMT>, <size>, <mapped>/<addr> mapped <cov>%, <erased> erased)` line ONLY when `report.firmware is not None`.
- `build_json_summary(report)`: keeps exact 17 v1.0 keys when `report.firmware is None`; adds `"firmware"` compact summary dict (strict RFC 8259 finite JSON) ONLY when `report.firmware is not None`.
- `main(argv)`:
  - In `--tui` mode with `--pair`: validates and parses firmware via `parse_firmware_file(args.pair, max_bytes=args.max_bytes)` BEFORE lazily importing `.screen` / `textual`, returning exit `1` + sanitized stderr on error without loading Textual!
  - In headless modes with `--pair`: parses firmware via `parse_firmware_file(args.pair, max_bytes=args.max_bytes)`, attaches via `attach_firmware(report, fw_img)` (never loading Textual), and runs summary / JSON summary / export.
