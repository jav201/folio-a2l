# Rulings, increment 1

All 8 design-gap findings from the independent E3 Design & Security Review were resolved cleanly in `01-requirements.md`, `interfaces.md`, and `graph.md` prior to Stage E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `interfaces.md`, `graph.md`, `01-requirements.md` Slice (`flatten_sections`, `extract_metadata`, typed Group A-to-B dicts, `audit_a2l_data` signature) |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` R-A2L-004/005/009/015, `interfaces.md`, `graph.md` (sweep-line O(N log N), caps: 200 findings, 16 peers, 4096 snippet chars, 200 parse errors, non-duplicating section lines) |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` R-A2L-013/014, `interfaces.md`, `graph.md` (`S_ISREG`, reject bytes/DEL/bool `max_bytes`, bounded `max_bytes + 1` binary read) |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` R-A2L-016, `interfaces.md`, `graph.md` (all display fields/keys/snippets/messages sanitized; `\r\n`/`\t` normalized; 7/8-bit escapes + DEL + bidi stripped) |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` R-A2L-001/002/015, `interfaces.md`, `graph.md` (linear comment scanner with `\"` + space sep, quoted `/begin`/`/end` ignored, `(line, msg)` error tuples) |
| F-6 | E3 | MAJOR | fixed | `01-requirements.md` R-A2L-007/011/012, `interfaces.md`, `graph.md` (`NO_COMPU_METHOD` exempt, `AXIS_DESCR` compu refs counted, explicit severities, `issue_codes`, 5-tuple sort) |
| F-7 | E3 | MAJOR | fixed | `01-requirements.md` R-A2L-003/009/010, `interfaces.md`, `graph.md` (segment `base+size <= 2**32`, clamped occupancy, `address == 0` rule, 4096-byte unmapped gap, `memory_region` & `region_counts`) |
| F-8 | E3 | MINOR | fixed | `01-requirements.md` R-A2L-001, `interfaces.md`, `graph.md` (strict RFC 8259 JSON finite floats, `__init__.py` owned by inc-3, inc-4 tree built from domain lists) |
