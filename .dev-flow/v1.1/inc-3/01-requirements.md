# Requirements, folio-a2l, v1.1 increment 3

## User stories

**US-12.** As a `folio` or CLI user analyzing an A2L file alongside an S-record or Intel HEX dump, I want an interactive slide-down Pair Bar in the TUI (auto-suggesting sibling firmware files with keyboard and mouse controls), live decoded values and flash coverage in the KPI strip, Parameter Card, and Cross-Refs dock, and a `--pair` flag on the standalone CLI, so that I can inspect live ECU values without leaving the analyzer.

## Requirements

### R-UI-011 Sibling firmware auto-discovery and non-blocking slide-down pair bar

- **Story:** US-12
- **Statement:** When the user toggles the pair shortcut in lowercase or uppercase or clicks the trailing header pair button at supported widths, the system shall reveal a non-blocking slide-down pair bar (mutually exclusive with the export bar), auto-populate an empty path field with the highest-priority regular sibling firmware file discovered within a bounded directory scan, support Enter, keyboard apply or unpair, and primary-button mouse clicks on pair controls including during active path input focus, prioritize sanitized OK or ERR feedback ahead of long paths with an EDIT PATH focus cue, and preserve navigation and search focus state without crashing on invalid files or rapid dismiss.
- **Pass threshold:** 7/7 sibling-discovery-priority-and-bounded-scan, toggle-pair-bar-lower-upper-and-header-click-spoof-safe, mutual-exclusion-with-export-bar-and-escape-order, apply-s19-and-hex-via-keys-enter-and-mouse-during-focus, unpair-restores-unpaired-state-preserving-selection, invalid-or-missing-firmware-sanitized-error-no-crash, and primary-button-only-and-path-edit-status-priority cases
- **Negative control:** a mutant that drops the pair bar toggle binding or accepts non-primary mouse clicks on pair bar controls

### R-UI-012 Live paired firmware coverage and decoded values in KPI strip, Parameter Card, and Cross-Refs

- **Story:** US-12
- **Statement:** When a firmware image is paired inside the analyzer screen, the system shall display paired format and coverage metrics in the KPI strip, render the active symbol's decoded value, firmware status, byte coverage, and bounded raw hex in both the Parameter Card and right Cross-Refs dock using duplicate-safe symbol index lookup across all three host themes within clamped viewport bounds, and keep unpaired rendering identical to the unpaired layout.
- **Pass threshold:** 5/5 kpi-strip-shows-paired-format-and-coverage, param-card-renders-value-status-and-raw-hex, crossrefs-renders-firmware-value-within-48-line-cap, duplicate-symbol-resolves-exact-occurrence-value, and unpaired-rendering-unchanged-and-bounded-three-themes cases
- **Negative control:** a mutant that omits decoded firmware value lines from the Parameter Card when a symbol value is provided

### R-CLI-006 Standalone CLI firmware pairing across summary, JSON summary, export, and TUI modes

- **Story:** US-12
- **Statement:** When the standalone CLI is invoked with a `--pair` firmware file argument, the system shall validate and load the S-record or Intel HEX image within the `--max-bytes` cap before lazily importing any TUI dependency, attach the paired firmware summary for terminal summary output, JSON summary output (adding a firmware summary object only on paired runs), report exports, and interactive TUI launch, and exit with status 1 and a sanitized single-line stderr message on missing, oversize, or malformed firmware inputs.
- **Pass threshold:** 6/6 cli-pair-summary-shows-firmware-coverage, cli-pair-json-summary-adds-firmware-and-unpaired-unchanged, cli-pair-format-export-attaches-firmware, cli-pair-tui-validates-before-textual-and-forwards-firmware, cli-pair-invalid-or-corrupt-exits-1-sanitized-stderr, and cli-pair-headless-imports-zero-textual cases
- **Negative control:** a mutant that ignores `--pair` in the CLI or imports `textual` before validating a missing `--pair` path in `--tui` mode

## Slice

| Function | File | Requirements |
|---|---|---|
| discover_sibling_firmware | src/folio_a2l/widgets.py | R-UI-011 |
| render_modal_header | src/folio_a2l/widgets.py | R-UI-011 |
| header_hit_action | src/folio_a2l/widgets.py | R-UI-011 |
| render_pair_bar | src/folio_a2l/widgets.py | R-UI-011 |
| pair_bar_hit_action | src/folio_a2l/widgets.py | R-UI-011 |
| build_kpi_strip | src/folio_a2l/widgets.py | R-UI-012 |
| render_param_card | src/folio_a2l/widgets.py | R-UI-012 |
| render_center_view | src/folio_a2l/widgets.py | R-UI-012 |
| render_right_crossrefs | src/folio_a2l/widgets.py | R-UI-012 |
| render_status_footer | src/folio_a2l/widgets.py | R-UI-011, R-UI-012 |
| A2LInspectorScreen | src/folio_a2l/screen.py | R-UI-011, R-UI-012 |
| A2LStandaloneApp | src/folio_a2l/screen.py | R-UI-011, R-CLI-006 |
| format_cli_summary | src/folio_a2l/cli.py | R-CLI-006 |
| build_json_summary | src/folio_a2l/cli.py | R-CLI-006 |
| main | src/folio_a2l/cli.py | R-CLI-006 |
