# Shared Interfaces — folio-a2l v1.1 inc-3 (TUI Pair Bar, Live Decoded Values & CLI `--pair`)

## Invariants
- Zero imports of `folio`, `s19_app`, or `textual` inside `src/folio_a2l/widgets.py` and `src/folio_a2l/cli.py`.
- Zero `Text.from_markup`, zero hardcoded `"white"`/`"black"`, zero `!important`, zero Windows Terminal wide-glyph culprits (`☑`, `✖`, `✔`, `⚠`, `⏸`).
- All `show=True` bindings remain unshifted lowercase keys (`escape`, `q`, `tab`, `j`, `k`, `f`, `/`, `b`, `e`); uppercase (`B`, `A`, `U`) and pair-only keys (`a`, `u`) use `show=False` for full `/tui-design` `TUI-RUN-NAV-01` compliance. Zero duplicate `Binding` key entries (`p,P` bound ONCE via shared `focus_bar_path`).
- Every rendered line has `no_wrap=True, overflow="crop"`, `cell_len <= clamped_w`, and zero `\r`, `\n`, `\u2028`, `\u2029`.
- Full backward compatibility with v1.0 & v1.1 `inc-1` signatures: all new parameters on `render_modal_header`, `render_param_card`, `render_center_view`, `render_right_crossrefs`, `render_status_footer`, `A2LInspectorScreen`, and `A2LStandaloneApp` (retaining `report: A2LReport | None = None`!) are keyword-only with safe defaults.

## New & Extended Surfaces (`src/folio_a2l/widgets.py`)
- `MAX_SIBLING_SCAN_ENTRIES: int = 512`
- `discover_sibling_firmware(a2l_path: object) -> Path | None`
  - Rejects non-`str`/`bytes`/`PathLike[bytes]`/empty/whitespace/control-char/missing/non-regular `a2l_path` returning `None` (never scans CWD or parent of a missing path).
  - Uses `with os.scandir(parent) as it:` capped strictly at `MAX_SIBLING_SCAN_ENTRIES` entries; calls `entry.is_file(follow_symlinks=False)` inside per-entry `try ... except OSError: continue` (never follows symlinks/loops/FIFOs).
  - Skips `a2l_path` itself and any entry name failing UTF-8 encoding or containing C0/C1/DEL/`\u2028`/`\u2029`; matches `SUPPORTED_FIRMWARE_EXTENSIONS` case-insensitively.
  - Ranks candidates deterministically by `(stem_lower != a2l_stem_lower, ext_rank, name_lower)` where `ext_rank` orders `.s19 < .hex < .srec < .s28 < .s37 < .mot < .ihex`.
- `render_modal_header(report, filename, width, pal, *, export_open=False, pair_open=False, paired=False) -> Text`
  - `w >= 64`: renders trailing `" [B Pair] [E Export] [Esc Close] "` (`[B Pair]` highlighted `ground on accent` when `pair_open`, `bold ready` when `paired`, else `bold source`).
  - `54 <= w < 64`: renders trailing `" [E Export] [Esc Close] "` (exact `inc-1` threshold preserved).
  - `w < 54`: renders no action buttons.
- `header_hit_action(line_plain: str, col_x: int) -> str | None`
  - Rejects invalid types/negative/OOB coordinates (`col_x >= cell_len(line_plain)`).
  - First anchors strictly to trailing `" [B Pair] [E Export] [Esc Close]"` at `line_cells >= 64` -> `"pair" | "export" | "close"`.
  - Else anchors strictly to trailing `" [E Export] [Esc Close]"` at `line_cells >= 54` -> `"export" | "close"`.
- `render_pair_bar(target_path: str, paired_summary: Any | None, status_msg: str, status_kind: str, width: int, pal: Mapping[str, str] | None, *, path_editing: bool = False) -> list[Text]`
  - Returns 2 non-wrapping lines (`cell_len <= clamped_w`):
    - Line 1: ` PAIR ` badge (`ground on ready` when paired else `ground on source`) + unpadded pills separated by `  ` (2 spaces so `+-1` click targets are strictly disjoint): `[A] Apply  [P] Path  [U] Unpair  [Esc] Close`, plus normalized fixed-literal badge ` · S19 <mapped>/<addr>` or ` · HEX <mapped>/<addr>` (strictly `"S19"`/`"HEX"`/`"FW"`, never raw untrusted strings!) when paired and space allows.
    - Line 2: Prioritized ` OK ` / ` ERR ` status ahead of clipped path; or ` EDIT PATH ` badge + `Enter=Apply · click pills above · Esc=Close · <path>` when `path_editing=True`; or paired stats ahead of clipped filename (` Paired: S19 <mapped>/<addr> (<cov>%) · <filename>`); or idle hint ` Firmware: <path_or_none> · [A] Apply · [P] Path · S19/HEX`.
- `pair_bar_hit_action(line_plain: str, col_x: int) -> tuple[str, str] | None`
  - Pure cell-width hit resolver rejecting invalid types, `< 0`, `>= cell_len(line_plain)`.
  - Maps clamped disjoint pill ranges (`start = max(0, tok_start - 1)`, `end = min(line_cells, tok_start + cell_len(token) + 1)`) for `"[A] Apply"` -> `("apply", "")`, `"[P] Path"` -> `("path", "")`, `"[U] Unpair"` -> `("unpair", "")`, `"[Esc] Close"` -> `("close", "")`.
- `build_kpi_strip(report, width, pal) -> list[Text]`
  - When `getattr(report, "firmware", None)` is not `None`, inserts compact paired badge ` · <FMT> <mapped>/<addr> (<cov>%)` (`FMT` = `"S19"`/`"HEX"`/`"FW"`) immediately after `orphans` on Row 2 (so it stays visible even at `w = 80`), colored `ready` (`>= 80%`), `warn` (`> 0%`), or `alert` (`0%`); unpaired output is 100% unchanged.
- `render_param_card(sym, width, pal, *, max_snippet_lines=8, sym_value=None) -> list[Text]`
  - When `sym_value` is provided, renders a bounded ` Value: <capped_display> · FW: <status> (<present>/<expected>B) · Raw: <raw_hex>` row directly under Row 1 (capping `display_value` budget so `FW:` and `Raw:` remain visible at `w = 80..100`, using `"—"` and omitting empty `Raw:` for `MISSING`/`PARTIAL`/`NO_ADDR`); unpaired output is 100% unchanged.
- Duplicate-safe symbol value resolver (`_resolve_symbol_value(report, sym, active_sym_index=None)`):
  - 4-tier identity-safe lookup avoiding `list.index(sym)` equality pitfalls on frozen dataclasses: (1) valid non-bool int `active_sym_index` with `symbols[idx] is sym`, (2) identity scan (`for i, s in enumerate(symbols): if s is sym`), (3) valid non-bool int `active_sym_index` with `symbols[idx].name == sym.name` (or empty `symbols`), (4) `-1` fallback into `fw.value_for(-1, sym.name)`.
- `render_center_view(..., active_sym_index: int | None = None)`
  - Passes resolved `sym_value` into BOTH `render_param_card` call sites inside `_render_symbols_view` (normal match AND empty-match fallback).
- `render_right_crossrefs(report, active_sym, width, pal, *, active_sym_index: int | None = None) -> list[Text]`
  - When `report.firmware` and `active_sym` are present, inserts a compact `FIRMWARE VALUE` section immediately below the active symbol header (so crowded groups/functions/overlaps never truncate it), strictly within `_MAX_CROSSREF_LINES = 48` and footer reservation; unpaired output is 100% unchanged (contains zero `"S19"`).
- `render_status_footer(section, focused_pane, sym_filter, search_query, export_open, width, pal, *, pair_open=False, paired_label="") -> Text`
  - Sanitizes & clips `paired_label` (`<= 8` cells), shows `PAIR` when `pair_open` or `paired_label` when paired, and includes `[b] Pair` in wide hints.

## Screen & App Extensions (`src/folio_a2l/screen.py`)
- `A2LInspectorScreen(path, pal=None, *, max_bytes=DEFAULT_MAX_A2L_BYTES, report=None, firmware_path=None)`
- `A2LStandaloneApp(path, pal=None, *, max_bytes=DEFAULT_MAX_A2L_BYTES, report=None, firmware_path=None)`
  - Preserves `self._base_report` (unpaired: if preloaded `report` already has `report.firmware is not None`, sets `self._base_report = dataclasses.replace(report, firmware=None)` without mutating caller's `report`, keeps `self._report = report`, and prefills `#a2l-pair-path` from `report.firmware.firmware_path` if `firmware_path is None`).
  - Tracks `self._active_sym_index: int | None` without `list.index(sym)` (identity scan / direct index).
  - Slide-down `#a2l-pair-bar` (`_ClickableStatic#a2l-pair-chrome` + `_ThemedInput#a2l-pair-path`, height 3 accounted for in `chrome_rows`), mutually exclusive with `#a2l-export-bar`. Closing either bar disables its Input's `can_focus` and restores nav focus if that bar's Input held focus (never stranding focus on hidden inputs and never stealing `#a2l-search-input` focus!).
  - Bindings: `b` (`show=True`), `B` (`show=False`) -> `toggle_pair`; `a,A` -> `trigger_pair_apply` (`_PAIR_ONLY_ACTIONS`); `u,U` -> `trigger_pair_unpair` (`_PAIR_ONLY_ACTIONS`); `p,P` bound ONCE -> `focus_bar_path` (active when `_export_open or _pair_open`). All included in `_INPUT_BLOCKED_ACTIONS`.
  - `_ThemedInput.on_focus`/`on_blur` refreshes `_refresh_export_chrome`, `_refresh_pair_chrome`, and `_refresh_footer`. `on_input_submitted` dispatches `#a2l-pair-path` -> `action_apply_firmware()`. `on_input_changed` refreshes `_refresh_pair_chrome` WITHOUT wiping `_pair_status_msg`. `_focused_pane_label()` maps `"a2l-pair-path"` -> `"pair"`.
  - Escape priority: `search -> pair -> export -> _safe_dismiss()`.
  - When `self._base_report is None`, `on_mount` skips auto-pairing, `action_apply_firmware` displays sanitized `ERR` (`"Cannot pair: no A2L report loaded"`), and `action_unpair_firmware` is a clean no-op.
  - When explicit `firmware_path` fails on mount (on a loaded A2L), catches `(OSError, ValueError, TypeError, OverflowError)`, opens `#a2l-pair-bar` with sanitized `ERR` visible while keeping focus on `#a2l-tree`.

## CLI Extensions (`src/folio_a2l/cli.py`)
- `--pair <PATH>` optional argument across default summary, `--json-summary`, `--format`, and `--tui` modes.
- Format label helper: `"srec"` -> `"S19"`, `"ihex"` -> `"HEX"`, else sanitized uppercase fallback (`"FW"`).
- `format_cli_summary(report)`: appends sanitized `Firmware: <filename> (<FMT>, <total_data_bytes_fmt>, <mapped>/<addr> mapped <cov:.1f>%, <erased> erased)` ONLY when `report.firmware is not None` (`<addr> = mapped + partial + missing`); unpaired output unchanged.
- `build_json_summary(report)`: keeps exact 17 v1.0 keys when `report.firmware is None`; adds `"firmware"` dict ONLY when `report.firmware is not None` with pinned keys:
  `filename`, `format`, `size_bytes`, `total_data_bytes`, `segment_count`, `mapped_symbols`, `partial_symbols`, `missing_symbols`, `no_addr_symbols`, `erased_ff_symbols`, `decoded_symbols`, `coverage_pct`, `overlap_count`, `checksum_errors`, `warning_count` (all strings sanitized single-line, ints via `_safe_nonneg_int`, `coverage_pct` finite-clamped `[0.0, 100.0]`).
- `main(argv)`:
  - In `--tui` mode: validates A2L via `validate_input_path(args.file, max_bytes=args.max_bytes)` AND (when `args.pair is not None`) validates/parses firmware via `parse_firmware_file(args.pair, max_bytes=args.max_bytes)` BEFORE lazily importing `.screen` / `textual`; constructs `A2LStandaloneApp` passing `firmware_path=resolved_fw_path` (`Path(args.pair).resolve()` with `Path(args.pair)` fallback) ONLY when `args.pair is not None` (preserving exact v1.0 kwargs when unpaired!).
  - In headless modes with `--pair`: parses firmware via `parse_firmware_file(args.pair, max_bytes=args.max_bytes)`, attaches via `attach_firmware(report, fw_img)` (zero Textual import), and runs summary / `--json-summary` / `--format` export.
