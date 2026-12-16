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

### R-PLG-002 Pure lexical A2L path matching and single-fetch coercion

- **Story:** US-5
- **Statement:** When checking or coercing a candidate path for the A2L plugin, the system shall verify the runtime type via strict `Path` subclass check, invoke `os.fspath` at most once returning an exact built-in string without embedded NUL, C0, C1, DEL, trailing path separator, or bidirectional override characters whose suffix matches `.a2l` case-insensitively, return a fresh canonical `Path` or strict boolean `True` on match, and perform zero filesystem access.
- **Pass threshold:** 7/7 lowercase-a2l, uppercase-A2L, non-a2l-rejected, forged-class-property-rejected, stateful-double-fspath-coerced-once, control-or-trailing-sep-rejected, and zero-fs-io cases
- **Negative control:** a mutant that uses `isinstance` allowing forged class properties or invokes `os.fspath` twice across matching and loading

### R-PLG-003 Lazy screen launch gating

- **Story:** US-5
- **Statement:** When the plugin screen launch hook receives an unsupported or malformed path or the optional screen module is absent, the system shall return `None` without importing `textual` on unsupported paths and without mutating the host palette mapping.
- **Pass threshold:** 4/4 unsupported-returns-none-no-textual, malformed-path-returns-none, absent-screen-module-returns-none, and host-palette-unmutated cases
- **Negative control:** a mutant that imports `textual` before checking path support or mutates the caller palette mapping

### R-PLG-004 Read-only host palette resolution and safe color validation

- **Story:** US-6
- **Statement:** When resolving rendering colors from any host palette input, the system shall accept only the twelve known palette keys carrying exact six-digit `#RRGGBB` hex or Rich-validated safe named color tokens matching `\A...\Z` without trailing newlines or style modifiers, fall back to Corgi defaults on non-mapping, missing, raising, or hostile entries, and never mutate the caller palette mapping.
- **Pass threshold:** 6/6 full-host-palette-honored, partial-or-empty-defaults-filled, 3-digit-hex-and-newline-rejected, style-injection-rejected, non-mapping-or-raising-safe, and read-only-mapping-proxy-safe cases
- **Negative control:** a mutant that accepts 3-digit hex tokens crashing Rich or accepts trailing newlines in color strings

### R-PLG-005 Braille dot-matrix bar rendering

- **Story:** US-6
- **Statement:** When rendering a proportional Braille dot-matrix bar at a requested cell width, the system shall clamp non-boolean integer width within 1 to 512 cells, sanitize color tokens safely, and produce a single non-wrapping Rich text run whose exact cell width equals the clamped width using Braille density glyphs and handling zero, negative, overflowing, or non-finite values safely.
- **Pass threshold:** 6/6 zero-fill, half-fill-exact-width, full-fill, overflow-and-max-width-clamped, nan-or-zero-max-safe, and hostile-color-sanitized cases
- **Negative control:** a mutant that returns a bar exceeding the requested cell width or crashes on zero maximum or invalid color strings

### R-PLG-006 Braille spatial memory atlas rendering

- **Story:** US-6
- **Statement:** When rendering the spatial memory-address atlas for an analyzed A2L report at wide or compact widths clamped within 20 to 512 cells, the system shall emit three vertically aligned non-wrapping Rich lines bounded strictly within the clamped width displaying up to 24 visible zones with dynamic overflow reservation, Braille occupancy density, overlap and unmapped markers, and active-cursor windowing preserving the cursor pin, emitting a single bounded empty-state line on reports with zero segments and zero unmapped zones.
- **Pass threshold:** 6/6 wide-atlas-bounded, compact-20-and-28-bounded, many-zones-100-overflow-and-segment-cap, overlap-and-unmapped-markers, active-cursor-windowed-pin, and empty-atlas-fallback cases
- **Negative control:** a mutant that overflows the clamped width at 20 cells or drops the active cursor pin when more than 24 zones exist

### R-PLG-007 Compact Option-B Dossier preview rendering

- **Story:** US-6
- **Statement:** When rendering the Dossier preview for a valid local `.a2l` file at a width clamped within 20 to 512 cells, the system shall return a single non-wrapping Rich text renderable with crop overflow of at most 36 lines and at most 256 segments per line with every line bounded to the clamped width, stripping Unicode line and paragraph separators and never parsing untrusted markup, containing the A2L identity header, compact Braille Spatial Memory Atlas, live symbol and audit telemetry, top curves or maps summary, and responsive action chips without mutating the host palette.
- **Pass threshold:** 6/6 header-and-telemetry, braille-atlas-included, top-curves-maps-included, narrow-20-and-28-stacked-chips-bounded, wide-56-and-36-line-cap-enforced, and u2028-u2029-and-markup-safe cases
- **Negative control:** a mutant that exceeds the 36-line Dossier cap, omits the Braille Spatial Memory Atlas, or splits extra lines on Unicode line separators

### R-PLG-008 Fault-isolated Dossier error and unsupported-path handling

- **Story:** US-6
- **Statement:** If the Dossier preview hook receives an unsupported or invalid path, a missing or unreadable `.a2l` file, or an oversize `.a2l` file, then the system shall return `None` for unsupported paths and return a compact sanitized non-wrapping Rich error notice bounded to the clamped width without raising exceptions for unreadable or oversize `.a2l` files.
- **Pass threshold:** 4/4 unsupported-returns-none, missing-a2l-returns-notice, oversize-a2l-returns-notice, and control-and-u2028-in-error-sanitized cases
- **Negative control:** a mutant that lets `FileNotFoundError` or oversize `ValueError` escape unhandled from Dossier rendering

## Slice

| Function | File | Requirements |
|---|---|---|
| resolve_palette | src/folio_a2l/render.py | R-PLG-004 |
| clip_text | src/folio_a2l/render.py | R-PLG-005, R-PLG-006, R-PLG-007 |
| panel_rule | src/folio_a2l/render.py | R-PLG-007 |
| kind_color | src/folio_a2l/render.py | R-PLG-004, R-PLG-007 |
| format_addr | src/folio_a2l/render.py | R-PLG-007 |
| format_bytes | src/folio_a2l/render.py | R-PLG-007 |
| render_braille_bar | src/folio_a2l/render.py | R-PLG-005 |
| render_braille_atlas | src/folio_a2l/render.py | R-PLG-006 |
| coerce_supported_a2l_path | src/folio_a2l/dossier.py | R-PLG-002 |
| is_supported_a2l_path | src/folio_a2l/dossier.py | R-PLG-002 |
| render_dossier_for_path | src/folio_a2l/dossier.py | R-PLG-004, R-PLG-006, R-PLG-007, R-PLG-008 |
| A2LFolioPlugin.matches | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-002 |
| A2LFolioPlugin.render_dossier | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-007, R-PLG-008 |
| A2LFolioPlugin.open_screen | src/folio_a2l/__init__.py | R-PLG-001, R-PLG-003 |
| create_plugin | src/folio_a2l/__init__.py | R-PLG-001 |
