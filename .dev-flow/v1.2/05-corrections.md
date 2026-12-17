# Corrections, folio-a2l v1.2

## 1. Full-suite wall-clock jitter in `test_e5_f9_prefix_link_and_cross_cat_performance`

- **Requirement:** `R-A2L-009`
- **Cause:** During the full sequential repository test run (485 tests), `tests/test_v12_inc2_audit.py::test_e5_f9_prefix_link_and_cross_cat_performance` failed once on `elapsed_b_ov < 0.10` (`0.133s` observed after 30+ seconds of prior Textual Pilot tests and GC pressure; standalone unprofiled baseline is `0.045s` to `0.056s`, strictly linear O(N) on 5,001 symbols / 12.5M alias pairs). All four wall-clock budgets in that test (`0.25s`, `0.35s`, `0.10s`, `0.35s`) had less than 2.2x headroom over baseline.
- **Files changed:** `tests/test_v12_inc2_audit.py`
- **Correction:** Widened the four linear-time regression budgets in `test_e5_f9_prefix_link_and_cross_cat_performance` to `0.75s`, `1.0s`, `0.50s`, and `1.0s` (still >10x tighter than an O(N^2) regression while tolerating normal CI and full-suite CPU/GC jitter), then re-ran the full repository suite (`485 passed, 0 failed`).
