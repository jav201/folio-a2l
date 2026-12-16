# Rulings, increment 3

Note on `extract/diff-report.md` (`inc-1` + `inc-2` baseline): the 4 default-value notices are the pre-existing `inc-1` constant names vs numeric literals; 0 new drifts across `inc-2`.

All 6 design-gap findings from the independent E3 Design & Security Review were fixed in `01-requirements.md`, `interfaces.md`, and `graph.md` prior to Stage E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` R-PLG-004/005, `interfaces.md`, `graph.md` (reject `#RGB` and trailing `\n`, `\A...\Z`, fixed 12-key safe iteration, per-renderer color validation) |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` R-PLG-002/003/008, `interfaces.md`, `graph.md` (strict `issubclass(type(path), Path)` + single-fetch `coerce_supported_a2l_path`) |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` R-PLG-005..007, `interfaces.md`, `graph.md` (unified `[20, 512]` width clamp, `MAX_ATLAS_ZONES = 24`, responsive stacked action chips for `w < 34`) |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` R-PLG-007/008, `interfaces.md`, `graph.md` (strip `\u2028`/`\u2029`, forbid `Text.from_markup`, join with `Text("\n", no_wrap=True, overflow="crop")`) |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` R-PLG-006, `interfaces.md`, `graph.md` (pinned `unmapped_ranges` schema, dynamic `+N` overflow reservation, active-cursor windowing, exact `zone_w` alignment) |
| F-6 | E3 | MINOR | fixed | `01-requirements.md` R-PLG-003/Slice, `interfaces.md`, `graph.md` (`ModuleNotFoundError -> None` documented, `kind_color`/`format_addr`/`format_bytes` graphed, no hardcoded white/black) |
| F-7 | E5 | MAJOR | fixed | `src/folio_a2l/__init__.py`, `tests/test_plugin_dossier.py` (narrowed `ModuleNotFoundError` catch in `open_screen` to `exc.name == f"{__name__}.screen"` so missing transitive deps propagate) |
| F-8 | E5 | MAJOR | fixed | `tests/test_plugin_dossier.py` (placed `\u2028`/`\u2029` inside quoted rendered `PROJECT`/`MEMORY_SEGMENT`/`CHARACTERISTIC` identifiers with anti-vacuous report precondition so `R-PLG-007/6` is genuinely full) |
| F-9 | E5 | MINOR | fixed | `src/folio_a2l/dossier.py`, `tests/test_plugin_dossier.py` (tightened `type(raw_parts) is not list` and added real stdlib `Path("dir.a2l/")`..`Path("dir.a2l/..")` assertions so `R-PLG-002/6` is genuinely full) |
| F-10 | E5 | MINOR | fixed | `src/folio_a2l/dossier.py`, `tests/test_plugin_dossier.py` (replaced O(L²) `cell_len(acc + ch)` accumulation with O(L) `used += cell_len(ch)` in `_build_clipped_line` and `_wrap_error_lines`, plus 15k combining-char linear-time test) |
| F-11 | E5 | MINOR | fixed | `src/folio_a2l/__init__.py`, `src/folio_a2l/dossier.py`, `src/folio_a2l/render.py` (removed internal sibling repo naming from public source module docstrings) |
