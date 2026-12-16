# Requirements, folio-a2l, increment 3

## User stories

**US-5.** As a `folio` user, I want `folio-a2l` to register cleanly via the duck-typed `folio.plugins` v1 entry-point contract without importing `folio`, `s19_app`, or `textual` at discovery time, so that installing `folio-a2l` adds `.a2l` support safely with fast startup and full fault isolation.

**US-6.** As a `folio` user highlighting an `.a2l` file, I want a compact host-themed Dossier preview featuring a Braille dot-matrix Spatial Memory Atlas, live symbol and audit telemetry, and top calibration curves or maps, so that I can triage any ECU A2L file before even opening the full analyzer screen.

## Requirements

### R-PLG-001 Duck-typed plugin metadata and factory contract

- **Story:** US-5
- **Statement:** When the plugin factory creates a plugin instance, the system shall return an object exposing API version 1, plugin identifier `a2l`, label `A2L Analyzer`, extension tuple containing `.a2l`, and the three required plugin hook methods without importing `folio`, `s19_app`, or `textual`.
- **Pass threshold:** 4/4 metadata-values, hook-callables, zero-textual-import-in-subprocess, and zero-host-import cases
- **Negative control:** a mutant that returns an API version other than 1 or imports `textual` at package import time

### R-PLG-002 Pure lexical A2L path matching

- **Story:** US-5
- **Statement:** When checking whether a candidate path matches the A2L plugin, the system shall return a strict boolean `True` only for `Path` objects without embedded NUL or control characters whose suffix matches `.a2l` case-insensitively and perform zero filesystem access.
- **Pass threshold:** 6/6 lowercase-a2l, uppercase-A2L, non-a2l-rejected, non-Path-rejected, control-char-or-hostile-Path-rejected, and zero-fs-io cases
- **Negative control:** a mutant that matches `.s19` files or performs filesystem stat calls during lexical matching

### R-PLG-003 Lazy screen launch gating

- **Story:** US-5
- **Statement:** When the plugin screen launch hook receives an unsupported or malformed path, the system shall return `None` immediately without importing `textual` or mutating the host palette mapping.
- **Pass threshold:** 3/3 unsupported-returns-none-no-textual, malformed-path-returns-none, and host-palette-unmutated cases
- **Negative control:** a mutant that imports `textual` before checking path support or mutates the caller palette mapping

### R-PLG-004 Read-only host palette resolution

- **Story:** US-6
- **Statement:** When resolving rendering colors from a host palette mapping, the system shall accept valid CSS hex or standard color tokens over safe Corgi defaults, ignore invalid or hostile palette entries, and never mutate the caller palette mapping.
- **Pass threshold:** 4/4 full-host-palette-honored, partial-or-empty-defaults-filled, hostile-color-ignored, and read-only-mapping-proxy-safe cases
- **Negative control:** a mutant that mutates the input palette mapping or crashes on a read-only mapping proxy

### R-PLG-005 Braille dot-matrix bar rendering

- **Story:** US-6
- **Statement:** When rendering a proportional Braille dot-matrix bar at a requested cell width, the system shall produce a single non-wrapping Rich text run whose exact cell width equals the clamped positive width using Braille density glyphs and handling zero, negative, overflowing, or non-finite values safely.
- **Pass threshold:** 5/5 zero-fill, half-fill-exact-width, full-fill, overflow-clamped, and nan-or-zero-max-safe cases
- **Negative control:** a mutant that returns a bar exceeding the requested cell width or crashes when maximum is zero

### R-PLG-006 Braille spatial memory atlas rendering

- **Story:** US-6
- **Statement:** When rendering the spatial memory-address atlas for an analyzed A2L report at wide or compact widths, the system shall emit three non-wrapping Rich lines bounded strictly within the requested width displaying declared segments, unmapped address zones, Braille occupancy density, overlap markers, and an optional active cursor pin, emitting a single empty-state line on reports with zero segments and zero unmapped zones.
- **Pass threshold:** 5/5 wide-atlas-bounded, compact-dossier-atlas-bounded, overlap-and-unmapped-markers, active-cursor-pin, and empty-atlas-fallback cases
- **Negative control:** a mutant that overflows the requested width on compact 28-cell renders or omits overlap markers

### R-PLG-007 Compact Option-B Dossier preview rendering

- **Story:** US-6
- **Statement:** When rendering the Dossier preview for a valid local `.a2l` file, the system shall return a non-wrapping Rich text renderable of at most 36 lines with every line bounded to the requested cell width containing the A2L identity header, compact Braille Spatial Memory Atlas, live symbol and audit telemetry, top curves or maps summary, and action chips without mutating the host palette.
- **Pass threshold:** 5/5 header-and-telemetry, braille-atlas-included, top-curves-maps-included, width-and-36-line-cap-enforced, and narrow-28-and-wide-56-parity cases
- **Negative control:** a mutant that exceeds the 36-line Dossier cap or omits the Braille Spatial Memory Atlas from the Dossier preview

### R-PLG-008 Fault-isolated Dossier error and unsupported-path handling

- **Story:** US-6
- **Statement:** If the Dossier preview hook receives an unsupported or invalid path, a missing or unreadable `.a2l` file, or an oversize `.a2l` file, then the system shall return `None` for unsupported paths and return a compact sanitized non-wrapping Rich error notice without raising exceptions for unreadable or oversize `.a2l` files.
- **Pass threshold:** 4/4 unsupported-returns-none, missing-a2l-returns-notice, oversize-a2l-returns-notice, and control-chars-in-error-sanitized cases
- **Negative control:** a mutant that lets `FileNotFoundError` or oversize `ValueError` escape unhandled from Dossier rendering

## Slice

| Function | File | Requirements |
|---|---|---|
| resolve_palette | src/folio_a2l/render.py | R-PLG-004 |
| clip_text | src/folio_a2l/render.py | R-PLG-005, R-PLG-006, R-PLG-007 |
| panel_rule | src/folio_a2l/render.py | R-PLG-007 |
| render_braille_bar | src/folio_a2l/render.py | R-PLG-005 |
| render_braille_atlas | src/folio_a2l/render.py | R-PLG-006 |
| is_supported_a2l_path | src/folio_a2l/dossier.py | R-PLG-002 |
| render_dossier_for_path | src/folio_a2l/dossier.py | R-PLG-004, R-PLG-006, R-PLG-007, R-PLG-008 |
| A2LFolioPlugin.matches | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-002 |
| A2LFolioPlugin.render_dossier | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-007, R-PLG-008 |
| A2LFolioPlugin.open_screen | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-003 |
| create_plugin | src/folio_a2l/__init__.py | R-PLG-001 |
