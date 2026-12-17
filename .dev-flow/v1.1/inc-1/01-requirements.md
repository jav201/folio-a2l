# Requirements, folio-a2l, v1.1 increment 1

## User stories

**US-9.** As a `folio` user exporting A2L reports from the slide-down Export Bar, I want uppercase and lowercase keyboard shortcuts, Left and Right arrow format cycling, mouse-clickable format pills and action controls that keep working even while the output path field is focused, and a prioritized status banner with a path-edit cue, so that selecting a report format and writing files works effortlessly on both Linux and Windows terminals.

## Requirements

### R-UI-006 Non-blocking slide-down export bar and safe atomic export

- **Story:** US-9
- **Statement:** When the user toggles the export shortcut in lowercase or uppercase inside the analyzer screen, the system shall reveal a non-blocking slide-down export bar with an editable target path input and case-insensitive non-colliding format and write controls supporting HTML, Markdown, CSV, and JSON atomic exports without destroying navigation state, refusing exports cleanly on an unloaded report, displaying sanitized confirmation or error status without raising exceptions, returning True on dismissal after any successful export and False otherwise.
- **Pass threshold:** 6/6 toggle-hidden-and-visible-lower-and-upper, export-html-md-csv-json-atomic-and-dismiss-true, preserves-selection-state, bad-output-path-and-unloaded-report-sanitized-error, editable-path-input-suppresses-shortcuts, and escape-closes-bar-before-screen cases
- **Negative control:** a mutant that drops uppercase export bindings or returns False on dismissal after a successful export

### R-UI-009 Mouse-clickable export controls and arrow format cycling

- **Story:** US-9
- **Statement:** When the slide-down export bar is open or the modal header is clicked, the system shall cycle export formats on Left and Right arrow keys outside text inputs, preserve custom user output directories and stems across format switches by updating only the extension, and resolve primary-button mouse clicks on the trailing header action cluster and bounded export bar controls including during active output path input focus without spoofing from untrusted header text or out-of-bounds coordinates.
- **Pass threshold:** 7/7 arrow-right-and-left-cycle-formats, arrow-ignored-inside-path-input, custom-path-dir-and-stem-preserved-on-format-switch, mouse-clicks-export-pills-and-write-during-input-focus, primary-button-only-click-dispatch, header-trailing-cluster-resists-untrusted-filename-spoofing, and invalid-or-out-of-bounds-hit-coords-safe cases
- **Negative control:** a mutant that ignores Left and Right arrow format cycling or matches untrusted filename text before the trailing header action cluster

### R-UI-010 Prioritized export status banner and path-edit mode display

- **Story:** US-9
- **Statement:** When rendering line two of the slide-down export bar across narrow and wide viewports, the system shall place sanitized OK or ERR status messages ahead of long target paths so confirmation and error reasons remain visible, display a clear path-edit indicator during active path input focus, and bound both lines strictly within the clamped cell width without hardcoded black or white or markup parsing.
- **Pass threshold:** 4/4 long-path-preserves-ok-and-err-status, path-edit-mode-cue-shown-on-focus, idle-hint-and-target-bounded, and untrusted-status-and-path-sanitized cases
- **Negative control:** a mutant that places long target paths ahead of the OK or ERR status message causing status truncation at 90 columns

## Slice

| Function | File | Requirements |
|---|---|---|
| header_hit_action | src/folio_a2l/widgets.py | R-UI-009 |
| export_bar_hit_action | src/folio_a2l/widgets.py | R-UI-009 |
| render_export_bar | src/folio_a2l/widgets.py | R-UI-006, R-UI-010 |
| A2LInspectorScreen | src/folio_a2l/screen.py | R-UI-006, R-UI-009, R-UI-010 |
