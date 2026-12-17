# Rulings, v1.2 increment 1

Existing requirement `R-A2L-003` in `REQUIREMENTS.md` capped segment end addresses at 4 GiB (4294967296), rejecting valid 64-bit SoC and ADAS ECU memory segments. It is revised in `inc-1` to support 64-bit end addresses up to 2^64 (18446744073709551616) per the approved Validation Policy Constitution (`A2L-ADR-05`).

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-A2L-003 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-A2L-003 |
