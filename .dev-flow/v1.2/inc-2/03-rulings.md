# Rulings, v1.2 increment 2

Five existing canonical requirements in `REQUIREMENTS.md` (`R-A2L-009`, `R-A2L-010`, `R-A2L-011`, `R-A2L-012`, `R-A2L-015`) are revised at `E1` to align with the approved Validation Policy Constitution and ASD-STE100 messaging criteria. `REQUIREMENTS.md` receives the folded canonical updates at Batch END.

Code-Wire extraction of `inc-1` (`extract/diff-report.md`) reported 3 benign default-value label mismatches (`200` vs `MAX_PARSE_ERRORS`, `32` vs `MAX_SECTION_DEPTH`); semantics match identically and no code change is needed.

All 8 E3 Design & Security Review findings (`F-1` through `F-8`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4. Under `F-7`, 8 superseded v1.0 tests in `tests/test_audit.py` and 1 superseded truncation test in `tests/test_parse.py` were updated in `inc-2` E4 to match the revised requirements, and `widgets.py:1649,1681` column widening (for 20–25 char overlap codes affecting 2 tests in `tests/test_screen.py`) is logged as a mandatory `inc-4` handoff item.

All 7 E5 Code & Security Review findings (`F-9` through `F-15`, all `impl`, zero `design-gap`) were ruled `fixed` test-first in `src/folio_a2l/audit.py` and `tests/test_v12_inc2_audit.py` (6/6 RED -> GREEN + 6 tightened assertions to `full` + 300-trial differential fuzzing + 4 hostile timing probes) and re-verified with a fresh full mutant battery (pass-1 archived in `evidence/mutants-pass1.txt`).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-A2L-009 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-009 |
| R-A2L-010 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-010 |
| R-A2L-011 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-011 |
| R-A2L-012 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-012 |
| R-A2L-015 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-015 |
| F-1 | E3 | BLOCKER | fixed | `interfaces.md` §3, §4; `graph.md` _detect_overlaps, audit_a2l_data; `01-requirements.md` R-A2L-009, R-VAL-015 |
| F-2 | E3 | BLOCKER | fixed | `interfaces.md` §1; `graph.md` _bitmask_byte_bits; `01-requirements.md` R-VAL-011 |
| F-3 | E3 | BLOCKER | fixed | `interfaces.md` §4, §5; `graph.md` audit_a2l_data, analyze_a2l; `01-requirements.md` R-A2L-015, R-VAL-015 |
| F-4 | E3 | MAJOR | fixed | `interfaces.md` Taxonomy, §2; `graph.md` _classify_overlap_pair; `01-requirements.md` R-VAL-011, R-VAL-012 |
| F-5 | E3 | MAJOR | fixed | `interfaces.md` Taxonomy, §4; `graph.md` audit_a2l_data; `01-requirements.md` R-A2L-010 |
| F-6 | E3 | MAJOR | fixed | `interfaces.md` Taxonomy, §3, §4, §5; `graph.md` audit_a2l_data, analyze_a2l; `01-requirements.md` R-A2L-009, R-A2L-011, R-VAL-013 |
| F-7 | E3 | MAJOR | fixed | `03-rulings.md`; `interfaces.md` Handoff Note |
| F-8 | E3 | MINOR | fixed | `interfaces.md` §4; `graph.md` audit_a2l_data; `01-requirements.md` R-VAL-013 |
| F-9 | E5 | BLOCKER | fixed | `src/folio_a2l/audit.py` _detect_overlaps_impl; `tests/test_v12_inc2_audit.py` test_e5_f9 |
| F-10 | E5 | MAJOR | fixed | `src/folio_a2l/audit.py` _detect_overlaps_impl; `tests/test_v12_inc2_audit.py` test_e5_f10 |
| F-11 | E5 | MAJOR | fixed | `src/folio_a2l/audit.py` _detect_overlaps_impl; `tests/test_v12_inc2_audit.py` test_e5_f11 |
| F-12 | E5 | MAJOR | fixed | `src/folio_a2l/audit.py` _detect_overlaps_impl; `tests/test_v12_inc2_audit.py` test_e5_f12 |
| F-13 | E5 | MINOR | fixed | `src/folio_a2l/audit.py` _classify_overlap_pair, _detect_overlaps_impl, audit_a2l_data; `tests/test_v12_inc2_audit.py` test_e5_f13 |
| F-14 | E5 | MINOR | fixed | `src/folio_a2l/audit.py` _count_overlapping_pairs, audit_a2l_data; `tests/test_v12_inc2_audit.py` test_e5_f14 |
| F-15 | E5 | MINOR | fixed | `tests/test_v12_inc2_audit.py` 6 tightened full assertions |
