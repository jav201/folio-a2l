# Validation, increment 4

## Verdict

PASS

## Runs

Full suite, law guards, live Textual Pilot UI suite across Corgi, Darkside, and Light Ledger themes at `150x44` and `120x34`, and standalone CLI suite are green (251 passed, 0 skipped, 0 failed) on Linux Python 3.12; transcript in `evidence/green.txt`, mechanical mutant battery in `evidence/mutants.txt` produced by `evidence/run_mutants.py`, strict `/tui-design` static lint and runtime audit (0 errors, 0 warnings across all 3 themes) in `evidence/tui-audit.txt`, and 5 real GNOME VTE truecolor captures in `evidence/captures/01-corgi-overview-150x44.png`, `evidence/captures/02-corgi-symbols-150x44.png`, `evidence/captures/03-corgi-export-bar-150x44.png`, `evidence/captures/04-corgi-narrow-120x34.png`, and `evidence/captures/05-ledger-light-150x44.png`.

## Mutant score

12/12 killed.

## Review verdicts

PASS — E3 design review (F-1..F-6) fixed before E4; E5 independent code & security review returned FAIL on 2 MAJOR and 4 MINOR `impl` findings (F-7..F-12: cap `max_bytes` `<= 1<<30` and catch `OverflowError`, strip `\u2028`/`\u2029` and clip error-state `#a2l-kpi`/`#a2l-error-banner` lines with direct `#a2l-error-banner` test assertions, validate palette tokens against `textual.color.Color.parse` for Rich-only color names, remove internal sibling naming from CLI tests, assert `datatype`/`limits`/`axes` in `R-UI-004/3`, and O(1) stem prefix slicing in `_bounded_stem`), all fixed test-first and re-verified green (251 passed, 12/12 mutants killed, strict `tui_lint`/`tui_audit` 0 errors/0 warnings).

## Not run

Native Windows console interactive TTY run (deferred to `windows-latest` CI matrix at Batch END; UTF-8 stdio reconfiguration and Windows-Terminal-safe glyphs verified statically and on Linux).
