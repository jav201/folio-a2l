# Rulings, v1.2 increment 1

Existing requirement `R-A2L-003` in `REQUIREMENTS.md` capped segment end addresses at 4 GiB (4294967296), rejecting valid 64-bit SoC and ADAS ECU memory segments. It is revised in `inc-1` to support 64-bit end addresses up to 2^64 (18446744073709551616) per the approved Validation Policy Constitution (`A2L-ADR-05`). `REQUIREMENTS.md` will receive the folded canonical update at Batch END.

All 11 E3 Design & Security Review findings (`F-1` through `F-11`) were ruled `fixed` and applied across `01-requirements.md`, `interfaces.md`, and `graph.md` prior to E4 implementation. All 8 E5 Code & Security Review findings (`F-12` through `F-19`, including 3 MAJOR and 5 MINOR `impl` findings) were ruled `fixed`, verified test-first (7 new RED-to-GREEN regression tests plus 6 tightened full-coverage assertions), and re-verified against the 11-mutant battery.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-A2L-003 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-003 |
| F-1 | E3 | BLOCKER | fixed | `interfaces.md` §8, §10; `graph.md` extract_compu_and_layouts, extract_symbols; `01-requirements.md` R-VAL-010 |
| F-2 | E3 | BLOCKER | fixed | `interfaces.md` §10; `graph.md` extract_symbols; `01-requirements.md` R-VAL-006 |
| F-3 | E3 | BLOCKER | fixed | `interfaces.md` §2, §3; `graph.md` strip_a2l_comments, build_section_tree; `01-requirements.md` R-VAL-002 |
| F-4 | E3 | MAJOR | fixed | `interfaces.md` Constants, §8; `graph.md` extract_compu_and_layouts; `01-requirements.md` R-VAL-010 |
| F-5 | E3 | MAJOR | fixed | `interfaces.md` Dataclass Extensions, §11, §12; `graph.md` extract_hierarchy, extract_protocol; `01-requirements.md` R-VAL-010 |
| F-6 | E3 | MAJOR | fixed | `interfaces.md` §8, §9, §10; `graph.md` compute_symbol_byte_length; `01-requirements.md` R-VAL-007, R-VAL-008, R-VAL-009 |
| F-7 | E3 | MAJOR | fixed | `interfaces.md` §3, §5, §10; `graph.md` build_section_tree, flatten_sections, extract_symbols; `01-requirements.md` R-VAL-003, R-VAL-004, R-VAL-006 |
| F-8 | E3 | MAJOR | fixed | `interfaces.md` §1, §3, §4; `graph.md` detect_binary_or_utf16, extract_includes; `01-requirements.md` R-VAL-001, R-VAL-003 |
| F-9 | E3 | MAJOR | fixed | `interfaces.md` §7, §10; `graph.md` extract_memory_segments, extract_symbols; `01-requirements.md` R-VAL-005, R-VAL-006 |
| F-10 | E3 | MAJOR | fixed | `03-rulings.md`; `01-requirements.md` R-A2L-003, R-VAL-009 |
| F-11 | E3 | MINOR | fixed | `interfaces.md` Dataclass Extensions, §3, §6; `graph.md` extract_metadata |
| F-12 | E5 | MAJOR | fixed | `src/folio_a2l/parser.py` compute_symbol_byte_length |
| F-13 | E5 | MAJOR | fixed | `src/folio_a2l/parser.py` _extract_matrix_dims, extract_symbols |
| F-14 | E5 | MAJOR | fixed | `src/folio_a2l/parser.py` extract_compu_and_layouts |
| F-15 | E5 | MINOR | fixed | `src/folio_a2l/parser.py` detect_binary_or_utf16 |
| F-16 | E5 | MINOR | fixed | `src/folio_a2l/parser.py` extract_symbols |
| F-17 | E5 | MINOR | fixed | `src/folio_a2l/parser.py` extract_symbols |
| F-18 | E5 | MINOR | fixed | `src/folio_a2l/parser.py` extract_protocol |
| F-19 | E5 | MINOR | fixed | `tests/test_v12_inc1_parser.py` |
