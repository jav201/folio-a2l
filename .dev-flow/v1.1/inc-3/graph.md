# folio-a2l v1.1 inc-3 graph

## Nodes

discover_sibling_firmware
req: R-UI-011
in: object a2l_path
out: Path | None candidate
func: rejects invalid/missing/non-regular a2l_path, scans its parent directory with bounded scandir (<= 512 entries, non-symlink regular files only, valid UTF-8 names free of control chars), and returns the highest-priority sibling firmware Path (matching stem then extension order) or None safely
module: src/folio_a2l/widgets.py
examples: (T-601) directory with `ecu.a2l`, `other.s19`, `ecu.hex` -> `discover_sibling_firmware(dir / "ecu.a2l") == dir / "ecu.hex"`; missing path or symlink-only dir -> `None`

render_modal_header
req: R-UI-011
in: A2LReport | None report; str filename; int width; Mapping[str, str] | None pal; bool export_open = False; bool pair_open = False; bool paired = False
out: Text header
func: renders single-line modal header with trailing `[B Pair] [E Export] [Esc Close]` at width >= 64, `[E Export] [Esc Close]` at 54 <= width < 64, and no action buttons below 54
module: src/folio_a2l/widgets.py
examples: (T-602) `render_modal_header(None, "ecu.a2l", 90, None, pair_open=True).plain` ends with `" [B Pair] [E Export] [Esc Close] "` and `cell_len == 90`

header_hit_action
req: R-UI-011
in: str line_plain; int col_x
out: str | None action
func: resolves primary click columns strictly on the rightmost trailing `[B Pair] [E Export] [Esc Close]` (>= 64) or `[E Export] [Esc Close]` (>= 54) cluster, rejecting spoofed filenames and invalid or out-of-bounds coordinates
module: src/folio_a2l/widgets.py
examples: (T-603) `header_hit_action(hdr90, cell_len(hdr90[:hdr90.rfind("[B Pair]")]) + 1)` -> `"pair"`; spoofed filename `[B Pair].a2l` click on filename cells -> `None`

render_pair_bar
req: R-UI-011
in: str target_path; Any | None paired_summary; str status_msg; str status_kind; int width; Mapping[str, str] | None pal; bool path_editing = False
out: list[Text] lines
func: renders 2 bounded non-wrapping lines for the Option-B slide-down Pair Bar with 2-space-separated clickable Apply/Path/Unpair/Close pills + normalized fixed format badge on line 1 and prioritized OK/ERR status, EDIT PATH cue, or stats-first paired summary on line 2
module: src/folio_a2l/widgets.py
examples: (T-604) `render_pair_bar("C:\\long\\" + "x"*90 + ".hex", None, "Paired HEX (10/10 mapped) -> ecu.hex", "ok", 90, None)` -> 2 lines `cell_len <= 90` with `"OK"` and `"Paired HEX (10/10 mapped) -> ecu.hex"` intact

pair_bar_hit_action
req: R-UI-011
in: str line_plain; int col_x
out: tuple[str, str] | None action
func: resolves a mouse click column on line 0 of the Pair Bar clamped within `0 <= col_x < cell_len(line_plain)` to disjoint `("apply", "")`, `("path", "")`, `("unpair", "")`, `("close", "")`, or None on invalid or out-of-bounds coordinates
module: src/folio_a2l/widgets.py
examples: (T-605) `pair_bar_hit_action(line0, cell_len(line0[:line0.index("[A] Apply")]) + 1)` -> `("apply", "")`; `pair_bar_hit_action(line0, cell_len(line0))` -> `None`

build_kpi_strip
req: R-UI-012
in: A2LReport report; int width; Mapping[str, str] | None pal
out: list[Text] rows
func: renders compact 2-row KPI strip placing paired firmware format and coverage pill right after orphans on row 2 (visible even at width 80) when report.firmware is set while keeping unpaired output identical
module: src/folio_a2l/widgets.py
examples: (T-606) `build_kpi_strip(paired_report, 80, None)[1].plain` includes `"S19"` or `"HEX"` and coverage ratio within `cell_len <= 80`

render_param_card
req: R-UI-012
in: SymbolReport sym; int width; Mapping[str, str] | None pal; int max_snippet_lines = 8; Any | None sym_value = None
out: list[Text] lines
func: renders expanded parameter record including budget-capped decoded Value, FW status/coverage, and bounded Raw hex line (omitting empty Raw on MISSING/NO_ADDR) when sym_value is provided while keeping unpaired layout unchanged
module: src/folio_a2l/widgets.py
examples: (T-607) `render_param_card(sym, 100, None, sym_value=sv)` contains `"Value:"`, `"1000 rpm"`, `"MAPPED"`, and `"Raw:"` with every line `cell_len <= 100`

render_center_view
req: R-UI-012
in: A2LReport report; str section; int width; int height; Mapping[str, str] | None pal; str sym_filter = "ALL"; str search_query = ""; str scope_kind = ""; str scope_name = ""; int cursor_idx = 0; SymbolReport | None active_sym = None; bool focused = False; int | None active_sym_index = None
out: tuple[list[Text], int] view
func: renders center section view resolving duplicate-safe active symbol firmware values via 4-tier identity-safe lookup into both render_param_card call sites
module: src/folio_a2l/widgets.py
examples: (T-608) paired report with field-identical duplicate symbol names renders second occurrence's exact value when active_sym_index points to occurrence 2

render_right_crossrefs
req: R-UI-012
in: A2LReport report; SymbolReport | None active_sym; int width; Mapping[str, str] | None pal; int | None active_sym_index = None
out: list[Text] lines
func: renders right Cross-Refs dock placing a compact FIRMWARE VALUE section directly under the active symbol header when paired while keeping unpaired output unchanged and strictly within width and 48-line cap
module: src/folio_a2l/widgets.py
examples: (T-609) `render_right_crossrefs(paired_report, sym, 34, None, active_sym_index=0)` includes `"FIRMWARE VALUE"` and decoded value with `len(lines) <= 48`; unpaired output omits `"S19"`

render_status_footer
req: R-UI-011, R-UI-012
in: str section; str focused_pane; str sym_filter; str search_query; bool export_open; int width; Mapping[str, str] | None pal; bool pair_open = False; str paired_label = ""
out: Text footer
func: renders single-line status footer indicating PAIR state or sanitized/clipped paired format badge and unshifted lowercase `[b] Pair` hint when space permits
module: src/folio_a2l/widgets.py
examples: (T-610) `render_status_footer("symbols", "center", "ALL", "", False, 120, None, pair_open=True, paired_label="HEX").plain` includes `"PAIR"` and `"[b] Pair"`

A2LInspectorScreen
req: R-UI-011, R-UI-012
in: object path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None; object firmware_path = None
out: A2LInspectorScreen screen
func: integrates non-blocking slide-down Pair Bar mutually exclusive with Export Bar without stranding hidden focus, sibling auto-suggest, preloaded paired report unpairing, shared single p/P focus_bar_path binding, keyboard/Enter/primary-click Apply and Unpair, mount error visibility, Escape priority search->pair->export->dismiss, and live decoded values across KPI, Parameter Card, and Cross-Refs
module: src/folio_a2l/screen.py
examples: (T-611) Pilot pressing `b`, `a` pairs auto-discovered sibling `.hex` showing decoded RPM value in Parameter Card; pressing `u` unpairs preserving selection; dismiss returns `False`

A2LStandaloneApp
req: R-UI-011, R-CLI-006
in: object path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None; object firmware_path = None
out: A2LStandaloneApp app
func: preserves v1.0 report parameter and forwards optional firmware_path to mounted A2LInspectorScreen for CLI `--tui --pair` launch
module: src/folio_a2l/screen.py
examples: (T-612) `A2LStandaloneApp(a2l_path, firmware_path=hex_path)` mounts with `screen._report.firmware.firmware_format == "ihex"`

format_cli_summary
req: R-CLI-006
in: A2LReport report
out: str summary
func: appends a sanitized `Firmware: <filename> (<FMT>, <size>, <mapped>/<addr> mapped <cov>%, <erased> erased)` line (FMT S19/HEX) when report.firmware is populated while keeping unpaired summary unchanged
module: src/folio_a2l/cli.py
examples: (T-613) `format_cli_summary(paired_report)` contains `"Firmware:"`, `"HEX"`, and coverage percentage; `format_cli_summary(unpaired_report)` has no `"Firmware:"` line

build_json_summary
req: R-CLI-006
in: A2LReport report
out: dict[str, Any] summary
func: preserves exact 17 v1.0 keys when report.firmware is None and adds strict RFC 8259 JSON-safe pinned 15-key firmware metrics dict when paired
module: src/folio_a2l/cli.py
examples: (T-614) `"firmware" not in build_json_summary(unpaired_report)`; `build_json_summary(paired_report)["firmware"]["format"] == "ihex"` with all 15 pinned keys

main
req: R-CLI-006
in: Sequence[str] | None argv = None
out: int exit_code
func: accepts `--pair <PATH>` across summary, `--json-summary`, `--format`, and `--tui` modes, validates/parses firmware before lazily importing Textual in `--tui` mode, forwards `firmware_path` to A2LStandaloneApp ONLY when `--pair` is supplied, and exits 1 with sanitized stderr on missing/oversize/corrupt firmware
module: src/folio_a2l/cli.py
examples: (T-615) `main([str(a2l), "--pair", str(hex_file), "--json-summary"]) == 0` emits paired JSON without importing textual; `main([str(a2l), "--tui", "--pair", "missing.hex"]) == 1` without importing textual
