# Shared Interfaces — folio-a2l v1.2, increment 2

Increment 2 owns `src/folio_a2l/audit.py` (1 source file). It consumes the module-scoped parser outputs and `ParserDiagnostic` records pinned in `inc-1`, preserves backward compatibility for existing 9-argument callers of `audit_a2l_data`, and populates all new `A2LReport` and `SymbolReport` fields for `inc-3` and `inc-4`.

## Group ownership (inc-2)

- Group `audit`: owns `src/folio_a2l/audit.py` (1 source file).
- No other source files may be modified in `inc-2`.

## Canonical Audit Finding Taxonomy (`AuditFinding.severity`, `AuditFinding.code`)

| Severity | Code | Trigger |
|---|---|---|
| `ERROR` | `PARSE_ERROR` | Lexer/tree syntax error, nesting > 32, UTF-16/NUL binary input, malformed block header (unified pool capped at `200`) |
| `ERROR` | `INVALID_ADDR` | Negative, non-integer, `>= 2^64`, or `ECU_CALIBRATION_OFFSET`-overflowed declared ECU address (deduplicated) |
| `ERROR` | `INVALID_BIT_MASK` | Non-positive or `>= 2^64` declared `BIT_MASK` |
| `ERROR` | `INVALID_ALIGNMENT` | Non-power-of-two or `> 64` `ALIGNMENT_*` directive |
| `ERROR` | `MISSING_ADDR` | Non-virtual `CHARACTERISTIC` or `AXIS_PTS` missing positional ECU address (`address_invalid=False`) |
| `ERROR` | `SEGMENT_OVERFLOW` | Non-virtual symbol starts inside a segment and `effective_addr + length > seg.end` |
| `ERROR` | `DUPLICATE_SYMBOL` | Exact case-sensitive duplicate symbol name in the same `MODULE` |
| `ERROR` | `MISSING_COMPU` | Undefined non-sentinel `COMPU_METHOD` referenced by symbol, `AXIS_DESCR`, `TYPEDEF_*`, or `OVERWRITE` in same `MODULE` |
| `ERROR` | `MISSING_LAYOUT` | Undefined `RECORD_LAYOUT` referenced by `CHARACTERISTIC`, `AXIS_PTS`, `TYPEDEF_*`, or `MOD_COMMON S_REC_LAYOUT` in same `MODULE` |
| `ERROR` | `MISSING_COMPU_TAB` | Undefined `COMPU_TAB_REF` or `STATUS_STRING_REF` referenced by `COMPU_METHOD` in same `MODULE` |
| `ERROR` | `MISSING_AXIS_REF` | Undefined `AXIS_PTS_REF` or `CURVE_AXIS_REF` (resolved against same-module `AXIS_PTS` union `CURVE` `CHARACTERISTIC`s) |
| `ERROR` | `MISSING_TYPEDEF` | Undefined `TYPEDEF_*` referenced by `INSTANCE` or `STRUCTURE_COMPONENT` in same `MODULE` |
| `ERROR` | `ADDR_OVERLAP_PARTIAL` | Non-enclosed or unrelated partial-span overlap involving at least one `CHARACTERISTIC`, `AXIS_PTS`, or writable `MEASUREMENT` |
| `WARNING` | `ADDR_OVERLAP_BITFIELD_RW` | Two writable symbols sharing >= 1 bit via overlapping `BIT_MASK` or enclosed writable parent + writable bitfield |
| `WARNING` | `ADDR_OVERLAP_CAL_EXACT` | Exact-span overlap between two unrelated writable symbols (or RW+RO unrelated characteristics) without shared `SYMBOL_LINK` |
| `WARNING` | `ADDR_OVERLAP_PARTIAL_MEAS` | Partial-span overlap strictly between two read-only `MEASUREMENT` symbols (non-subview) |
| `WARNING` | `UNLINKED_ZERO_ADDR` | Non-virtual symbol at `raw_addr == 0` and `effective_addr == 0` when no segment in `(module, ext)` covers `0x0` |
| `WARNING` | `MISSING_ADDR` | Non-virtual `MEASUREMENT` omitting optional `ECU_ADDRESS` |
| `WARNING` | `UNMAPPED_ADDR` | Non-virtual, non-zero symbol outside all declared segments/layouts in a module declaring >= 1 segment |
| `WARNING` | `SEGMENT_OVERLAP` | Two segments overlap in same `(module, ext)` without distinct non-None mirror offsets (capped at `200`) |
| `WARNING` | `CASE_COLLISION_SYMBOL` | Case-only symbol collision (`Foo` vs `foo`) inside the same `MODULE` |
| `WARNING` | `BROKEN_REF` | Unresolved `GROUP`/`FUNCTION` member (vs symbols + `INSTANCE` + `BLOB`) or child `SUB_GROUP`/`SUB_FUNCTION` (vs same-module `GROUP`/`FUNCTION`) |
| `WARNING` | `UNRESOLVED_INCLUDE` | Unquoted, uncommented `/include <target>` directive (notice-only, zero FS I/O) |
| `WARNING` | `UNKNOWN_SIZE` | Non-virtual symbol with `size_unknown=True` |
| `WARNING` | `INVERTED_LIMITS` | Symbol with finite numeric `lower_limit > upper_limit` (parsed via float with `0x` hex fallback, never raising) |
| `WARNING` | `DUPLICATE_DEFINITION` | Duplicate `COMPU_METHOD`, `COMPU_TAB*`, or `RECORD_LAYOUT` name in same `MODULE` |
| `INFO` | `ADDR_BITFIELD_VIEW` | Shared bitfield view with at most one writable symbol (masked+masked or enclosing unmasked container + child bitfield) |
| `INFO` | `ADDR_OVERLAP_ALIAS` | Exact-span intentional alias (matching `SYMBOL_LINK`+offset, read-only pair, or `CHARACTERISTIC`/`AXIS_PTS` + read-only `MEASUREMENT` mirror) |
| `INFO` | `ADDR_SUBVIEW` | Strictly enclosed (`p.start <= c.start and c.end <= p.end`) referenced `AXIS_PTS` or shared base `SYMBOL_LINK` struct/array member |
| `INFO` | `NO_MEMORY_SEGMENTS` | Module declaring zero `MEMORY_SEGMENT` and zero `MEMORY_LAYOUT` blocks that contains >= 1 non-virtual addressed symbol |
| `INFO` | `ORPHAN_COMPU` | `COMPU_METHOD` with zero references across symbols, axes, `TYPEDEF_*`, and `OVERWRITE` in same `MODULE` |
| `INFO` | `ORPHAN_LAYOUT` | `RECORD_LAYOUT` with zero references across symbols, `TYPEDEF_*`, and `MOD_COMMON S_REC_LAYOUT` in same `MODULE` |
| `INFO` | `ORPHAN_COMPU_TAB` | `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE` with zero references across `COMPU_METHOD` `COMPU_TAB_REF`/`STATUS_STRING_REF` in same `MODULE` |
| `INFO` | `FINDINGS_TRUNCATED` | Separate truncation notice when emitted overlap findings, segment overlaps, or parse errors exceed `200` |

## Symbol Writability & `SymbolReport` Polarity

- `_is_writable(sym)`:
  - `MEASUREMENT`: writable iff `access.strip().upper() in {"READ_WRITE", "RW", "CALIBRATION", "WRITE"}`.
  - `CHARACTERISTIC` / `AXIS_PTS`: writable unless `access.strip().upper() in {"READ_ONLY", "RO", "NO_CALIBRATION", "NOT_IN_MCD_SYSTEM", "OFFLINE_CALIBRATION"}` (so legacy `"RW"`, `"READ_WRITE"`, `"CALIBRATION"`, or `""` default to writable).
- `SymbolReport.issue_codes`: carries **actionable (`ERROR`/`WARNING`) codes ONLY** (never `INFO` codes like `ADDR_OVERLAP_ALIAS`, `ADDR_BITFIELD_VIEW`, `ADDR_SUBVIEW`), keeping downstream alert badges and "Issues Only" filters noise-free.
- `SymbolReport.overlap_count`: counts **actionable (`WARNING`/`ERROR`)** overlap peers only.
- `SymbolReport.overlap_severity`: highest overlap severity on that symbol (`"ERROR"` > `"WARNING"` > `"INFO"` > `""`).
- `SymbolReport.overlap_with`: up to `MAX_OVERLAP_PEERS` (`16`) peer names, prioritizing `ERROR`/`WARNING` peers ahead of `INFO` peers.
- `MemorySegmentReport.overlap_count`: count of distinct symbols in that segment with `overlap_count > 0` (`WARNING`/`ERROR` only).
- `A2LReport.actionable_overlap_symbols`: distinct symbols with `overlap_severity in {"ERROR", "WARNING"}`; `A2LReport.alias_overlap_symbols`: distinct symbols with `overlap_severity == "INFO"` only (disjoint sets).

## Functions (`src/folio_a2l/audit.py`)

1. `_bitmask_byte_bits(address: int, byte_length: int, endian: str, bit_mask: int) -> dict[int, int] | None`
   - Fast-reject guard: if `byte_length <= 0 or byte_length > 8 or bit_mask <= 0 or bit_mask.bit_length() > 8 * byte_length`, returns `None` (fail-safe full unmasked span `[address, address + byte_length)`, zero large-int or dict allocation).
   - Byte-offset formulas for value byte `v` (`0` = LSB, `byte_length - 1` = MSB):
     - `""`, `"MSB_LAST"`, `"LITTLE_ENDIAN"` -> `mem_off = v`
     - `"MSB_FIRST"`, `"BIG_ENDIAN"` -> `mem_off = byte_length - 1 - v`
     - `"MSB_FIRST_MSW_LAST"` -> `0` if `byte_length == 1`, `v ^ 1` if `byte_length % 2 == 0`, else `None`
     - `"MSB_LAST_MSW_FIRST"` -> `0` if `byte_length == 1`, `(byte_length - 1 - v) ^ 1` if `byte_length % 2 == 0`, else `None`
     - Any other non-empty endian -> `None` (fail safe).
   - Returns `{address + mem_off: byte_mask}` for non-zero bytes (at most 8 entries).

2. `_classify_overlap_pair(a: dict[str, Any], b: dict[str, Any], seg_name: str) -> tuple[str, str, str] | None`
   - Partition-exhaustive classification:
     1. Same non-empty `name` in same module -> `None` (handled by `DUPLICATE_SYMBOL`).
     2. At least one positive `bit_mask` (only when `not size_unknown` and `length is not None`):
        - Compute footprints via `_bitmask_byte_bits`; if `None`, treat that side as fail-safe full unmasked span `[start, end)`.
        - Disjoint bit footprints (checking masked dict `<= 8` bytes against other masked dict or unmasked `[start, end)`) -> `None` (`CLEAN`).
        - Shared bits with both masked -> `WARNING: ADDR_OVERLAP_BITFIELD_RW` if both writable else `INFO: ADDR_BITFIELD_VIEW`.
        - Shared bits with one unmasked `u` and one masked `m`: if `u.start <= m.start and m.end <= u.end` -> `WARNING: ADDR_OVERLAP_BITFIELD_RW` if both writable else `INFO: ADDR_BITFIELD_VIEW`; else fall through to step 4.
     3. Unmasked exact span (`a.start == b.start and a.end == b.end`):
        - Shared non-empty `symbol_link` with matching `(symbol_link_offset or 0)` -> `INFO: ADDR_OVERLAP_ALIAS`.
        - Referenced axis (`b.name in a.axis_refs` or `a.name in b.axis_refs`) -> `INFO: ADDR_SUBVIEW`.
        - Both read-only -> `INFO: ADDR_OVERLAP_ALIAS`.
        - `CHARACTERISTIC`/`AXIS_PTS` + read-only `MEASUREMENT` mirror -> `INFO: ADDR_OVERLAP_ALIAS`.
        - Otherwise -> `WARNING: ADDR_OVERLAP_CAL_EXACT`.
     4. Unmasked non-exact span:
        - Strictly enclosed (`p.start <= c.start and c.end <= p.end`) AND (`c.name in p.axis_refs` OR shared non-empty base `symbol_link` where `p_link == c_link` or `c_link.startswith((p_link + ".", p_link + "["))`) -> `INFO: ADDR_SUBVIEW`.
        - Both read-only `MEASUREMENT`s -> `WARNING: ADDR_OVERLAP_PARTIAL_MEAS`.
        - Otherwise -> `ERROR: ADDR_OVERLAP_PARTIAL`.

3. `_detect_overlaps(spans: list[dict[str, Any]]) -> tuple[dict[int, int], dict[int, str], dict[int, tuple[str, ...]], list[AuditFinding], dict[str, int]]`
   - Groups spans by `(module_index, address_extension)`.
   - Uses three $O(1)$-bounded finding buffers (`err_findings`, `warn_findings`, `info_findings`, each max `200`).
   - Collapses identical `(start, end)` spans into equivalence classes for $O(N)$ exact intra-span pair counting (`K*(K-1)//2` and `K1*K2`, adjusting for sparse `axis_refs` and same-name duplicates) without $O(N^2)$ loops on 5,000-symbol address piles.
   - Uses $O(N \log N)$ endpoint binary search (partitioned into `MEAS_RO` vs `NON_MEAS_RO`, subtracting exact-span bucket pairs and sparse subviews) for staggered unmasked overlap counting, with bounded sweep-line witness/peer extraction (`<= 200` per buffer, `<= 16` peers/sym, plus hard pair backstop for pathological distinct-span bitmask cliques).
   - Emits up to `MAX_OVERLAP_FINDINGS` (`200`) findings prioritized `ERROR` -> `WARNING` -> `INFO`, plus one `INFO: FINDINGS_TRUNCATED` when `total_overlap_pairs + total_alias_pairs > 200`.

4. `audit_a2l_data(raw_symbols, seg_defs, groups, functions, sym_groups, sym_funcs, compu_methods_raw, record_layouts_raw, parse_errors, *, compu_tabs_raw=None, scoped_compu=None, scoped_tabs=None, scoped_layouts=None, scoped_sym_groups=None, scoped_sym_funcs=None, modules_meta=None, protocol=None, includes=None, parser_diagnostics=None, parse_error_total=None, audit_stats=None)`
   - Preserves exact 6-tuple return `(segments, unmapped_ranges, symbols, compu_methods, record_layouts, findings)`.
   - Partitions segments, `SEGMENT_OVERLAP` (capped at `200` + `INFO: FINDINGS_TRUNCATED`), and `_cluster_unmapped` by `(module_index, address_extension)` with default `(-1, 0)`.
   - Applies per-module `ecu_calibration_offset` to `CHARACTERISTIC`/`AXIS_PTS` for segment lookup, occupancy, `SEGMENT_OVERFLOW`, unmapped clusters, and overlap spans (keeping `SymbolReport.address` as declared address); emits `ERROR: INVALID_ADDR` if `effective_addr < 0` or `>= MAX_ADDRESS_SPACE`.
   - Emits single `INFO: NO_MEMORY_SEGMENTS` (and `unmapped_ranges == []`) for any module with 0 segments that has >= 1 non-virtual addressed symbol.
   - Deduplicates `INVALID_ADDR` / `INVALID_BIT_MASK` between `parser_diagnostics` and `raw_symbols`.
   - Merges `parse_errors` (stripping any synthetic `line is None` `"Additional parse errors truncated..."` sentinel) with `MALFORMED_BLOCK`/`PARSE_ERROR` `ParserDiagnostic`s into one pool capped at `200` `ERROR: PARSE_ERROR` + one `INFO: FINDINGS_TRUNCATED` when `total_parse_errors > 200`.
   - Iterates `scoped_compu` / `scoped_layouts` / `scoped_tabs` when provided, builds all `CompuMethodReport`/`RecordLayoutReport`/`SymbolReport`/`MemorySegmentReport` objects carrying all `inc-1` fields, populates `audit_stats`, and sorts findings by `(SEVERITY_RANK, code, symbol, line or 0, message)`.

5. `analyze_a2l(path: str | os.PathLike[str], *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> A2LReport`
   - Calls `validate_input_path`, bounded read, `detect_binary_or_utf16(raw_bytes)`, strips UTF-8 BOM `\ufeff` and normalizes `\r\n`/`\r` to `\n`, runs `strip_a2l_comments(..., error_stats=...)`, `extract_includes(clean_text)` (exclusively on comment-stripped text), `build_section_tree(..., error_stats=...)`, `flatten_sections`, `extract_metadata`, `extract_memory_segments(..., diagnostics=...)`, `extract_compu_and_layouts(..., diagnostics=..., scoped_out=...)`, `extract_symbols(..., diagnostics=..., modules_meta=..., scoped_compu=..., scoped_layouts=...)`, `extract_hierarchy(..., scoped_maps_out=...)`, `extract_protocol`, and `audit_a2l_data(...)`.
   - Populates `A2LReport.total_overlap_pairs`, `total_alias_pairs`, `total_parse_errors`, `actionable_overlap_symbols`, `alias_overlap_symbols`.

## Handoff Note for `inc-3` and `inc-4`

- `inc-3` (`export_html.py`, `export_text.py`, `cli.py`): update exact `"ADDR_OVERLAP"` checks (`cli.py:392`, `export_html.py:1547`) to recognize the classified overlap codes and report exact uncapped `A2LReport` totals.
- `inc-4` (`widgets.py:1649,1681`, `dossier.py`, `render.py`, `screen.py`): widen audit finding code columns to `>= 25` cells so `ADDR_OVERLAP_PARTIAL_MEAS` (25 chars) and `ADDR_OVERLAP_PARTIAL` (20 chars) never clip, restoring full green on `tests/test_screen.py` L785 and L911.
