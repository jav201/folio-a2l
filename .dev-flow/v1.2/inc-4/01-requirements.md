# Requirements, folio-a2l v1.2, increment 4

## User stories

**US-17.** As an automotive calibration engineer, I want the Braille Dossier preview and interactive Textual Inspector to display actionable overlap conflicts distinctly from informational aliases with unclipped classified finding codes and zero noise on clean bitfields, so that terminal triage and deep inspection reflect the 4-tier audit policy accurately.

## Requirements

### R-VAL-021 Scoped actionable-only Braille Spatial Memory Atlas markers

- **Story:** US-17
- **Statement:** When rendering the Braille Spatial Memory Atlas for an analyzed or synthetic A2L report, the system shall guard against malformed or null collection entries, scope unmapped overlap markers strictly to unmapped symbols with actionable overlaps matching module name and address extension for scoped cluster metadata, omit red overlap markers for clean disjoint bitfields and informational alias-only symbols, and preserve 3-row bounded output within the clamped cell width.
- **Pass threshold:** 5/5 cross-module-mapped-overlap-not-leaked, alias-only-unmapped-no-alert-marker, disjoint-bitfield-segment-no-alert-marker, legacy-and-null-safe-unmapped-fallback, and width-bounded-at-20-and-60 cases
- **Negative control:** a mutant that leaks mapped cross-module overlaps onto clean unmapped atlas zones or displays overlap markers for alias-only symbols

### R-VAL-022 Actionable conflict versus informational alias telemetry in Braille Dossier previews

- **Story:** US-17
- **Statement:** When rendering the compact Dossier preview for a local A2L file, the system shall aggregate uncapped actionable overlap, informational alias, unmapped, and orphan counts including orphan conversion tables through the shared audit metric helper with safe collection guards, adapt audit telemetry formatting to terminal width so all four counts stay visible without alert styling on alias-only or clean bitfield reports, color symbol addresses by actionable overlap severity only, and preserve line-count, width, palette, and fault-isolation bounds without importing Textual.
- **Pass threshold:** 6/6 actionable-overlaps-alert-and-uncapped, alias-only-zero-overlaps-neutral-dim, disjoint-bitfield-zero-noise-clean, orphan-compu-tab-and-width-40-unclipped, symbol-line-severity-color-no-false-alert, and bounds-and-zero-textual-preserved cases
- **Negative control:** a mutant that counts only legacy exact ADDR_OVERLAP findings in Dossier telemetry or styles alias-only symbols with alert color

### R-VAL-023 Uncapped actionable KPI strip, severity-accurate Audit tree branch, and unclipped Audit view

- **Story:** US-17
- **Statement:** When rendering the executive KPI strip, ASAP2 structural tree Audit branch, or Integrity Audit center view for an analyzed or synthetic A2L report, the system shall compute uncapped actionable overlap, informational alias, unmapped, and orphan counts through the shared metric helper without counting informational aliases or segment overlaps as actionable address overlaps, style INFO-only Audit tree entries in neutral dim rather than warning amber and survive null findings, widen audit finding code columns to at least 25 cells on standard widths with highest-severity-rank bar coloring so 20-to-25-character classified overlap codes render unclipped, surface compact width-aware uncapped totals and truncation status without falsely reporting clean on empty rows with non-zero totals, and stay bounded within clamped width and height using resolved host palette colors.
- **Pass threshold:** 8/8 kpi-actionable-vs-alias-no-false-alert, kpi-uncapped-overlap-and-orphan-tab, kpi-segment-overlap-not-counted-as-addr-ovl, tree-audit-branch-dim-on-info-and-null-safe, audit-view-25char-codes-unclipped-wide, audit-view-uncapped-totals-truncation-and-empty-rows, audit-view-narrow-width-height-bounded, and all-three-palettes-no-hardcoded-bw cases
- **Negative control:** a mutant that counts ADDR_OVERLAP_ALIAS in the KPI overlap alert badge or clips 20-to-25-character overlap codes below 25 cells in the Audit view

### R-VAL-024 Severity-accurate symbol filtering, parameter cards, and right cross-reference dock

- **Story:** US-17
- **Statement:** When filtering symbols or rendering symbol rows, expanded parameter cards, and the right cross-reference dock, the system shall exclude empty and informational alias codes from the issues category filter and conflict tags using canonical error versus warning severity including dual-severity missing addresses, distinguish actionable conflict peers from neutral dim informational alias peers even on mixed-peer or unmapped-alias symbols without falsely marking zero-peer overlaps clean, resolve multi-module conversion, layout, and segment cross-references preferring matching module and extension, surface sanitized zero-padded hex bitmask and address extension, module name, non-direct address type, and unknown-size details on a dedicated parameter-card metadata row, and preserve width, height, and host palette bounds.
- **Pass threshold:** 7/7 issues-filter-excludes-alias-and-empty-codes, symbol-stream-severity-and-alias-markers, param-card-dedicated-v12-meta-and-dual-severity, param-card-alias-view-dim-not-alert, right-dock-mixed-and-unmapped-alias-peers-dim, right-dock-multimodule-compu-layout-segment-match, and bounds-and-markup-safety-preserved cases
- **Negative control:** a mutant that renders informational alias peers with alert styling in the right cross-reference dock or includes alias-only symbols in the issues filter

### R-VAL-025 Live Textual Inspector parity and address-aware audit-to-symbol synchronization

- **Story:** US-17
- **Statement:** When the interactive Textual analyzer screen mounts and navigates Audit and Symbols views on multi-module, alias-only, or colliding A2L files at 120x34 and 150x44 viewports, the system shall display unclipped classified finding codes, neutral dim Audit tree entries on INFO-only reports, and actionable-versus-alias KPI telemetry live, synchronize the active symbol and right cross-reference dock to the matching module symbol by non-boolean name, address, and line over valid findings on Audit selection, and preserve zero exceptions, keyboard focus switching, and host palette parity.
- **Pass threshold:** 5/5 live-audit-25char-codes-unclipped, live-alias-only-kpi-and-tree-zero-alert, live-multimodule-audit-syncs-exact-symbol-and-dock, live-120x34-and-150x44-bounds-and-fold, and live-palette-parity-unmutated cases
- **Negative control:** a mutant that ignores address and line during multi-module Audit symbol lookup or clips classified overlap codes in the live Audit pane

## Slice

| Function | File | Requirements |
|---|---|---|
| _build_atlas_zones | src/folio_a2l/render.py | R-VAL-021 |
| render_braille_atlas | src/folio_a2l/render.py | R-VAL-021 |
| _render_telemetry_lines | src/folio_a2l/dossier.py | R-VAL-022 |
| _format_symbol_line | src/folio_a2l/dossier.py | R-VAL-022 |
| render_dossier_for_path | src/folio_a2l/dossier.py | R-VAL-022 |
| build_kpi_strip | src/folio_a2l/widgets.py | R-VAL-023 |
| build_tree_entries | src/folio_a2l/widgets.py | R-VAL-023, R-VAL-025 |
| filter_symbols | src/folio_a2l/widgets.py | R-VAL-024 |
| render_param_card | src/folio_a2l/widgets.py | R-VAL-024 |
| _render_symbols_view | src/folio_a2l/widgets.py | R-VAL-024 |
| _render_audit_view | src/folio_a2l/widgets.py | R-VAL-023 |
| render_center_view | src/folio_a2l/widgets.py | R-VAL-023, R-VAL-024 |
| render_right_crossrefs | src/folio_a2l/widgets.py | R-VAL-024 |
| A2LInspectorScreen._sync_active_symbol | src/folio_a2l/screen.py | R-VAL-025 |
| A2LInspectorScreen._refresh_all | src/folio_a2l/screen.py | R-VAL-025 |
