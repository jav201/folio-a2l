# Shared Interfaces — folio-a2l v1.2, increment 2

Increment 2 owns `src/folio_a2l/audit.py` (1 source file). It consumes the module-scoped parser outputs and `ParserDiagnostic` records pinned in `inc-1`, preserves backward compatibility for existing 9-argument callers of `audit_a2l_data`, and populates all new `A2LReport` and `SymbolReport` fields for `inc-3` and `inc-4`.

## Group ownership (inc-2)

- Group `audit`: owns `src/folio_a2l/audit.py` (1 source file).
- No other source files may be modified in `inc-2`.

## Canonical Audit Finding Taxonomy (`AuditFinding.severity`, `AuditFinding.code`)

| Severity | Code | Trigger |
|---|---|---|
| `ERROR` | `PARSE_ERROR` | Lexer/tree syntax error, nesting > 32, UTF-16/NUL binary input, malformed block header |
| `ERROR` | `INVALID_ADDR` | Negative, non-integer, or `>= 2^64` declared ECU address |
| `ERROR` | `INVALID_BIT_MASK` | Non-positive or `>= 2^64` declared `BIT_MASK` |
| `ERROR` | `INVALID_ALIGNMENT` | Non-power-of-two or `> 64` `ALIGNMENT_*` directive |
| `ERROR` | `MISSING_ADDR` | Non-virtual `CHARACTERISTIC` or `AXIS_PTS` missing positional ECU address (`address_invalid=False`) |
| `ERROR` | `SEGMENT_OVERFLOW` | Non-virtual symbol starts inside a segment and `effective_addr + length > seg.end` |
| `ERROR` | `DUPLICATE_SYMBOL` | Exact case-sensitive duplicate symbol name in the same `MODULE` |
| `ERROR` | `MISSING_COMPU` | Undefined non-sentinel `COMPU_METHOD` referenced by symbol or `AXIS_DESCR` in same `MODULE` |
| `ERROR` | `MISSING_LAYOUT` | Undefined `RECORD_LAYOUT` referenced by `CHARACTERISTIC` or `AXIS_PTS` in same `MODULE` |
| `ERROR` | `MISSING_COMPU_TAB` | Undefined `COMPU_TAB_REF` or `STATUS_STRING_REF` referenced by `COMPU_METHOD` in same `MODULE` |
| `ERROR` | `MISSING_AXIS_REF` | Undefined `AXIS_PTS_REF` or `CURVE_AXIS_REF` in same `MODULE` |
| `ERROR` | `MISSING_TYPEDEF` | Undefined `TYPEDEF_*` referenced by `INSTANCE` or `STRUCTURE_COMPONENT` in same `MODULE` |
| `ERROR` | `ADDR_OVERLAP_PARTIAL` | Partial-span overlap involving at least one `CHARACTERISTIC`, `AXIS_PTS`, or `READ_WRITE` `MEASUREMENT` (non-subview) |
| `WARNING` | `ADDR_OVERLAP_BITFIELD_RW` | Two writable symbols sharing >= 1 bit via overlapping `BIT_MASK` or writable parent + writable bitfield |
| `WARNING` | `ADDR_OVERLAP_CAL_EXACT` | Exact-span overlap between two unrelated writable `CHARACTERISTIC`/`AXIS_PTS` symbols |
| `WARNING` | `ADDR_OVERLAP_PARTIAL_MEAS` | Partial-span overlap strictly between two read-only `MEASUREMENT` symbols (non-subview) |
| `WARNING` | `UNLINKED_ZERO_ADDR` | Non-virtual symbol at `0x00000000` when no segment in `(module, ext)` covers `0x0` |
| `WARNING` | `MISSING_ADDR` | Non-virtual `MEASUREMENT` omitting optional `ECU_ADDRESS` |
| `WARNING` | `UNMAPPED_ADDR` | Non-virtual, non-zero symbol outside all declared segments/layouts in a module that declares >= 1 segment |
| `WARNING` | `SEGMENT_OVERLAP` | Two segments overlap in same `(module, ext)` without distinct non-None mirror offsets |
| `WARNING` | `CASE_COLLISION_SYMBOL` | Case-only symbol collision (`Foo` vs `foo`) inside the same `MODULE` |
| `WARNING` | `BROKEN_REF` | Unresolved `GROUP`/`FUNCTION` reference across module symbols, `INSTANCE`, `BLOB`, `GROUP`, and `FUNCTION` |
| `WARNING` | `UNRESOLVED_INCLUDE` | Unquoted `/include <target>` directive (notice-only, zero FS I/O) |
| `WARNING` | `UNKNOWN_SIZE` | Non-virtual symbol with `size_unknown=True` |
| `WARNING` | `INVERTED_LIMITS` | Symbol with finite numeric `lower_limit > upper_limit` |
| `WARNING` | `DUPLICATE_DEFINITION` | Duplicate `COMPU_METHOD`, `COMPU_TAB*`, or `RECORD_LAYOUT` name in same `MODULE` |
| `INFO` | `ADDR_BITFIELD_VIEW` | Unmasked parent container enclosing a `BIT_MASK` child with at most one writable symbol |
| `INFO` | `ADDR_OVERLAP_ALIAS` | Exact-span intentional alias (`CHARACTERISTIC`+`MEASUREMENT` mirror, matching `SYMBOL_LINK`+offset, or read-only union) |
| `INFO` | `ADDR_SUBVIEW` | Referenced `AXIS_PTS` or shared base `SYMBOL_LINK` struct/array subview enclosed in parent |
| `INFO` | `NO_MEMORY_SEGMENTS` | Module declaring zero `MEMORY_SEGMENT` and zero `MEMORY_LAYOUT` blocks |
| `INFO` | `ORPHAN_COMPU` | `COMPU_METHOD` with zero references across symbols, axes, `TYPEDEF_*`, and `OVERWRITE` in same `MODULE` |
| `INFO` | `ORPHAN_LAYOUT` | `RECORD_LAYOUT` with zero references across symbols, `TYPEDEF_*`, and `MOD_COMMON S_REC_LAYOUT` in same `MODULE` |
| `INFO` | `ORPHAN_COMPU_TAB` | `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE` with zero references across `COMPU_METHOD` `COMPU_TAB_REF`/`STATUS_STRING_REF` in same `MODULE` |
| `INFO` | `FINDINGS_TRUNCATED` | Separate truncation notice when emitted overlap findings or parse errors exceed `200` |

## Functions (`src/folio_a2l/audit.py`)

1. `_bitmask_byte_bits(address: int, byte_length: int, endian: str, bit_mask: int) -> dict[int, int]`
   - Computes byte-address -> active-bit-mask mapping honoring `MSB_FIRST` (big-endian), `MSB_LAST`/default (little-endian), `MSB_FIRST_MSW_LAST`, and `MSB_LAST_MSW_FIRST`.
   - If `bit_mask >= (1 << (8 * byte_length))` (mask overflows container width), fails safe by marking all container bytes `0xFF`.

2. `_classify_overlap_pair(a: dict[str, Any], b: dict[str, Any], seg_name: str) -> tuple[str, str, str] | None`
   - Classifies two overlapping span records in the same `(module_index, address_extension)` scope.
   - Returns `None` (`CLEAN`) for disjoint positive `BIT_MASK` footprints; otherwise returns `(severity, code, asd_ste100_message)`.

3. `_detect_overlaps(spans: list[dict[str, Any]]) -> tuple[dict[int, int], dict[int, str], dict[int, tuple[str, ...]], list[AuditFinding], dict[str, int]]`
   - Groups spans by `(module_index, address_extension)`, runs sweep-line overlap detection with a linear bit-bucket fast path for same-span bitmasked symbols, classifies every overlapping pair via `_classify_overlap_pair`.
   - Returns `(actionable_overlap_counts, highest_severity_by_sym, peers_by_sym, findings, stats)`.
   - `actionable_overlap_counts` counts ONLY `WARNING`/`ERROR` pairs per symbol (`INFO` aliases never inflate `SymbolReport.overlap_count` or `MemorySegmentReport.overlap_count`).
   - Emits at most `MAX_OVERLAP_FINDINGS` (`200`) overlap findings prioritized by severity (`ERROR` -> `WARNING` -> `INFO`) so `INFO` aliases never crowd out `ERROR`/`WARNING` collisions; when total emitted-eligible pairs exceed `200`, appends one `INFO: FINDINGS_TRUNCATED` notice.
   - `stats` carries exact uncapped integers: `total_overlap_pairs` (actionable `WARNING`/`ERROR`), `total_alias_pairs` (`INFO`), `actionable_overlap_symbols`, `alias_overlap_symbols`.

4. `audit_a2l_data(raw_symbols, seg_defs, groups, functions, sym_groups, sym_funcs, compu_methods_raw, record_layouts_raw, parse_errors, *, compu_tabs_raw=None, scoped_compu=None, scoped_tabs=None, scoped_layouts=None, scoped_sym_groups=None, scoped_sym_funcs=None, modules_meta=None, protocol=None, includes=None, parser_diagnostics=None, parse_error_total=None, audit_stats=None)`
   - Preserves the exact 6-tuple return `(segments, unmapped_ranges, symbols, compu_methods, record_layouts, findings)` for backward compatibility.
   - Populates `audit_stats` when supplied with exact uncapped counts (`total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`).
   - Sorts all findings deterministically by `(SEVERITY_RANK.get(f.severity, 9), f.code, f.symbol, f.line or 0, f.message)`.

5. `analyze_a2l(path: str | os.PathLike[str], *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> A2LReport`
   - Wires `detect_binary_or_utf16`, `strip_a2l_comments(..., error_stats=...)`, `extract_includes`, `build_section_tree(..., error_stats=...)`, `extract_metadata`, `extract_memory_segments(..., diagnostics=...)`, `extract_compu_and_layouts(..., diagnostics=..., scoped_out=...)`, `extract_symbols(..., diagnostics=..., modules_meta=..., scoped_compu=..., scoped_layouts=...)`, `extract_hierarchy(..., scoped_maps_out=...)`, `extract_protocol`, and `audit_a2l_data(...)`.
   - Populates `A2LReport.total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`.
