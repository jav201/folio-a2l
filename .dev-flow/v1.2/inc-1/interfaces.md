# Shared Interfaces — folio-a2l v1.2, increment 1

All additions to `src/folio_a2l/model.py` and `src/folio_a2l/parser.py` preserve backward compatibility for existing `v1.0` callers (`audit.py`, `export_html.py`, `export_text.py`, `dossier.py`, `render.py`, `widgets.py`, `screen.py`, `cli.py`) via trailing default values on dataclasses and optional keyword-only arguments on extractor functions.

## Group ownership (inc-1)

- Group `core`: owns `src/folio_a2l/model.py` and `src/folio_a2l/parser.py` (2 source files).
- No other source files may be modified in `inc-1`.

## Constants & Diagnostic Record (`src/folio_a2l/model.py`)

- `MAX_ADDRESS_SPACE: int = 1 << 64` (widened from `1 << 32` per `R-A2L-003` and `R-VAL-005`).
- `MAX_ALIGNMENT_BYTES: int = 64` (upper cap on valid power-of-two `ALIGNMENT_*` values).
- `ParserDiagnostic` (frozen dataclass with `slots=True`):
  - `code: str` — canonical uppercase diagnostic code (`"PARSE_ERROR"`, `"DUPLICATE_DEFINITION"`, `"INVALID_ADDR"`, `"INVALID_BIT_MASK"`, `"INVALID_ALIGNMENT"`, `"MALFORMED_BLOCK"`).
  - `line: int | None` — 1-based line number or `None`.
  - `symbol: str` — sanitized owning symbol or definition name (or `""`).
  - `module_name: str` — sanitized enclosing module name (or `""`).
  - `message: str` — sanitized ASD-STE100 diagnostic text.

## Dataclass Extensions (`src/folio_a2l/model.py`)

All new fields are appended with safe defaults so existing positional/keyword constructions continue working:

- `MemorySegmentReport`:
  - `module_name: str = ""`
  - `address_extension: int = 0`
  - `source: str = "MEMORY_SEGMENT"` (`"MEMORY_SEGMENT"` or `"MEMORY_LAYOUT"`)
- `SymbolReport`:
  - `module_name: str = ""`
  - `address_extension: int = 0`
  - `bit_mask: int | None = None`
  - `bit_operation: str = ""`
  - `address_type: str = "DIRECT"`
  - `symbol_link_offset: int | None = None`
  - `axis_refs: tuple[str, ...] = ()`
  - `overlap_severity: str = ""` (`""`, `"INFO"`, `"WARNING"`, `"ERROR"`)
  - `size_unknown: bool = False`
  - `size_reason: str = ""`
- `HierarchyNode`:
  - `module_name: str = ""`
  - `module_index: int = -1`
- `CompuMethodReport`:
  - `module_name: str = ""`
- `RecordLayoutReport`:
  - `module_name: str = ""`
- `A2LReport`:
  - `total_overlap_pairs: int = 0` — exact uncapped count of actionable (`WARNING`/`ERROR`) overlap pairs (disjoint from `total_alias_pairs`).
  - `total_alias_pairs: int = 0` — exact uncapped count of informational (`INFO`) alias/dual-view/subview overlap pairs.
  - `total_parse_errors: int = 0` — exact uncapped count of parse errors before display truncation.
  - `actionable_overlap_symbols: int = 0` — distinct symbols carrying a `WARNING` or `ERROR` overlap.
  - `alias_overlap_symbols: int = 0` — distinct symbols carrying only `INFO` overlap pairs.

## Parser Functions (`src/folio_a2l/parser.py`)

1. `detect_binary_or_utf16(raw_bytes: bytes) -> tuple[str, list[tuple[int | None, str]]]`
   - Checks UTF-16 LE/BE BOM (`b"\xff\xfe"`, `b"\xfe\xff"`) or embedded NUL bytes (`b"\x00"`).
   - If detected, records `(1, "Input file contains UTF-16 encoding or binary NUL bytes; ASAP2 requires UTF-8 or ASCII text")`, decodes safely (`utf-16` on UTF-16 BOM, else `utf-8` with `errors="replace"`), strips any leading `\ufeff` and all remaining `"\x00"` characters so zero NUL bytes leak downstream.
   - Otherwise decodes UTF-8 with `errors="replace"` and returns empty error list.

2. `strip_a2l_comments(text: str, *, max_errors: int = MAX_PARSE_ERRORS, error_stats: dict[str, int] | None = None) -> tuple[str, list[tuple[int | None, str]]]`
   - Single-pass linear scanner over `/* ... */` and `// ...` outside double-quoted strings.
   - Detects unterminated block comments, unterminated double-quoted strings (`(open_line, "Unterminated quoted string")`), and stray `*/` outside comments/strings (`(line, "Stray closing block comment delimiter '*/'")`).
   - Caps collected errors at `max(0, max_errors)` to prevent OOM DoS on hostile delimiter floods, and populates `error_stats["total"]` and `error_stats["omitted"]` when `error_stats` is supplied.

3. `build_section_tree(text: str, *, max_depth: int = MAX_SECTION_DEPTH, max_errors: int = MAX_PARSE_ERRORS, error_stats: dict[str, int] | None = None) -> tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]]`
   - Supports single-line and multi-line `/begin\n<NAME>` and `/end\n<NAME>` across whitespace/blank lines; refuses quoted strings or another directive (`/begin`, `/end`, `/include`) as a pending block name (emitting malformed-directive parse error).
   - Strips unquoted `/include <target>` (quoted or unquoted target, zero FS I/O) from enclosing section body `lines` and records `(line_no, sanitize_text(target, max_len=256))` in `node["includes"]`. Top-level `/include` lines outside any section are extracted via `extract_includes(text)`.
   - Resolves each `MODULE` node's `module_name` from the first token of `_section_tokens(module_node)` (handling both inline `/begin MODULE M1` and multi-line `/begin MODULE\n  M1 ""`) and propagates `module_index` (`0, 1, ...`; `-1` outside modules) and `module_name` to every descendant node.
   - Populates `error_stats["total"]` and `error_stats["omitted"]` when `error_stats` is supplied.

4. `extract_includes(text: str) -> list[tuple[int, str]]`
   - Normalizes `\r\n`/`\r` and leading `\ufeff`; single-pass multi-line string-aware scanner with strict token boundaries (start-of-line, whitespace, or `"` before `/include`; whitespace or EOL after `/include`) so `foo/include`, `/included`, and quoted `"/include x"` never match.
   - Performs zero filesystem access; safely handles bare `/include` at EOL/EOF (skips without `IndexError`); returns ordered `(1-based line_no, sanitize_text(target, max_len=256))` pairs.

5. `flatten_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]`
   - Iterative pre-order DFS that also propagates `module_index` and resolved `module_name` from `MODULE` ancestors downward when a section tree was constructed manually.

6. `extract_metadata(raw_text: str, flat_sections: list[dict[str, Any]]) -> dict[str, Any]`
   - Masks double-quoted strings with an escape-aware linear scanner (`\"`, `\\`) before matching `ASAP2_VERSION` so quoted text never matches.
   - Returns all `v1.0` top-level keys (`asap2_version`, `project_name`, `project_comment`, `header_comment`, `header_version`, `project_no`, `module_name`, `mod_common`, `mod_par`) plus:
     - `modules: list[dict[str, Any]]` where each entry carries `module_index`, `module_name`, `mod_common`, `mod_par`, and `ecu_calibration_offset: int` (default `0`).

7. `extract_memory_segments(flat_sections: list[dict[str, Any]], *, diagnostics: list[ParserDiagnostic] | None = None) -> list[dict[str, Any]]`
   - Extracts valid `MEMORY_SEGMENT` (`len(toks) >= 7`) and `MEMORY_LAYOUT` (`len(toks) >= 3`: `<PrgType> <Addr> <Size> [Off0..4]`) blocks with `base >= 0`, `size > 0`, and `base + size <= MAX_ADDRESS_SPACE` (`1 << 64`).
   - Deterministic `MEMORY_LAYOUT` mapping: `name = f"{prg_type}_0x{base:X}"`, `usage = prg_type`, `kind = "FLASH"` for `PRG_CODE`/`PRG_DATA`, `"RAM"` for `PRG_RESERVED`, else `"UNKNOWN"`, `source = "MEMORY_LAYOUT"`.
   - Stops optional offset integer scanning at the first non-integer keyword token (so `ECU_ADDRESS_EXTENSION 3` never bleeds into `offset`) and parses keyword `ECU_ADDRESS_EXTENSION` / `ADDRESS_EXTENSION` into `address_extension: int` (default `0`).
   - Tags every segment with `module_index`, `module_name`, `address_extension`, and `source`. Appends `ParserDiagnostic(code="MALFORMED_BLOCK", ...)` to `diagnostics` when supplied for truncated or invalid-bound entries.

8. `extract_compu_and_layouts(flat_sections: list[dict[str, Any]], file_lines: list[str], *, diagnostics: list[ParserDiagnostic] | None = None, scoped_out: dict[str, dict[tuple[int, str], dict[str, Any]]] | None = None) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]`
   - Pass 1 indexes `COMPU_TAB`, `COMPU_VTAB`, `COMPU_VTAB_RANGE` by `(module_index, name)` with `line_start`, `line_end`, `module_index`, `module_name` (first-seen wins on duplicate within same module; appends `ParserDiagnostic(code="DUPLICATE_DEFINITION", ...)` to `diagnostics`).
   - Pass 2 indexes `COMPU_METHOD` (preserving `tab_ref`, distinct `compu_tab_ref`, distinct `status_string_ref`, `module_index`, `module_name`) and `RECORD_LAYOUT` (preserving `module_index`, `module_name`, `layout_items`, `alignments`, `fix_no_axis_pts`, `fnc_addr_type`) by `(module_index, name)` (first-seen wins within same module; appends `DUPLICATE_DEFINITION` to `diagnostics`).
   - Validates `ALIGNMENT_*` tokens as positive powers of two `<= MAX_ALIGNMENT_BYTES` (64); records `ParserDiagnostic(code="INVALID_ALIGNMENT", ...)` and omits invalid alignment entries.
   - Validates `FIX_NO_AXIS_PTS_*` as positive integers; records `ParserDiagnostic(code="MALFORMED_BLOCK", ...)` on non-positive values.
   - Records `AXIS_RESCALE_*` with exact arity-5 field parsing (`Pos`, `Datatype`, `MaxRescalePairs`, `IndexIncr`, `AddrType` at arg index 4).
   - When `scoped_out` is supplied, populates `scoped_out["compu_methods"]`, `scoped_out["compu_tabs"]`, and `scoped_out["record_layouts"]` keyed by `(module_index, name)` so multi-module callers never suffer flat-dict overwrites. Flat returned dicts preserve first-seen module entries for backward compatibility with `v1.0` single-module callers.

9. `compute_symbol_byte_length(section: str, kind: str, layout_info: dict[str, Any] | None, *, datatype: str = "", address_type: str = "DIRECT", virtual: bool = False, number_val: int | None = None, matrix_dims: list[int] | None = None, array_size: int | None = None, axis_entries: list[tuple[str, int | None, str]] | None = None, axis_pts_lookup: dict[tuple[int, str], int] | None = None, module_index: int = 0, mod_common_alignments: dict[str, int] | None = None, max_pts: int | None = None, record_layout_name: str = "") -> tuple[int | None, bool, str]`
   - Pure deterministic sizing returning `(byte_length, size_unknown, size_reason)`.
   - If `virtual` is `True`: returns `(None, False, "")` immediately (virtual objects have no ECU byte footprint).
   - If symbol-level `address_type` is an indirect pointer (`PBYTE`=1, `PWORD`=2, `PLONG`=4, `PLONGLONG`=8): returns `(ptr_bytes, False, "")`.
   - For `MEASUREMENT`: requires known `_DATATYPE_BYTES[datatype]` (else `(None, True, ...)`), multiplies by `matrix_dims` product or positive `array_size` or `1` (scalar).
   - For `CHARACTERISTIC` `ASCII`: uses positive `number_val` or `matrix_dims` product (else `(None, True, ...)`).
   - For `CHARACTERISTIC` (non-`ASCII`) and `AXIS_PTS`:
     - Requires known `CHARACTERISTIC` kind (`VALUE`, `VAL_BLK`, `CURVE`, `MAP`, `CUBOID`, `CUBE_4`, `CUBE_5`) and resolved `layout_info is not None` (bare datatype name without a `RECORD_LAYOUT` definition returns `(None, True, ...)`).
     - Walks `layout_items` sorted by `position` (`int`), aligning cumulative offset before each component using `layout_info["alignments"]` overriding `mod_common_alignments` (packed `1` for undeclared classes), clamping every addition/pad against `MAX_ADDRESS_SPACE`.
     - Per-component pointer `AddrType` (`PBYTE`/`PWORD`/`PLONG`/`PLONGLONG`) on `FNC_VALUES`, `AXIS_PTS_*`, or `AXIS_RESCALE_*` consumes pointer width bytes for that component without requiring element counts.
     - `FIX_NO_AXIS_PTS_<suffix>` takes precedence over descriptor `max_pts`; `COM_AXIS` resolves count from `axis_pts_lookup[(module_index, axis_ref)]` when available; `RES_AXIS` keeps curve point count from descriptor/matrix (using referenced `AXIS_PTS` only for rescale pair count when inline).
     - `VAL_BLK` requires positive `matrix_dims` or `number_val` (missing -> `(None, True, ...)`). `CURVE`/`MAP`/`CUBOID`/`CUBE_4`/`CUBE_5` with a non-pointer `FNC_VALUES` require every declared axis to resolve to a positive point count (a `0`-point axis with no `FIX_NO_AXIS_PTS` or `AXIS_PTS_REF` returns `(None, True, ...)`).
     - `AXIS_PTS` supports `AXIS_PTS_X`, `AXIS_RESCALE_X` (×2 pair multiplier), `NO_AXIS_PTS_X`, `NO_RESCALE_X`, `RESERVED`, metadata fields, and fallback `FNC_VALUES` when `AXIS_PTS_X` is absent; requires positive `max_pts` or `FIX_NO_AXIS_PTS_X` unless pointer-typed.

10. `extract_symbols(flat_sections: list[dict[str, Any]], file_lines: list[str], mod_common: dict[str, str], compu_methods_raw: dict[str, dict[str, Any]], record_layouts_raw: dict[str, dict[str, Any]], *, diagnostics: list[ParserDiagnostic] | None = None, modules_meta: list[dict[str, Any]] | None = None, scoped_compu: dict[tuple[int, str], dict[str, Any]] | None = None, scoped_layouts: dict[tuple[int, str], dict[str, Any]] | None = None) -> list[dict[str, Any]]`
    - Two-pass extraction (Pass 1 indexes `AXIS_PTS` by `(module_index, name)`, Pass 2 extracts all symbols in original file order).
    - Resolves `COMPU_METHOD` and `RECORD_LAYOUT` via `scoped_compu` / `scoped_layouts` keyed by `(module_index, name)` when supplied, falling back to flat maps.
    - Parses `BIT_MASK` (`<= 0` -> `bit_mask = None` + `INVALID_BIT_MASK` diagnostic), `BIT_OPERATION` (both inline tokens AND canonical nested `/begin RIGHT_SHIFT`, `LEFT_SHIFT`, `SIGN_EXTEND` sub-blocks), `ECU_ADDRESS_EXTENSION`, `ADDRESS_TYPE`, `SYMBOL_LINK` + `symbol_link_offset`, `VIRTUAL`/`VIRTUAL_CHARACTERISTIC`/`DEPENDENT_CHARACTERISTIC`, and `axis_refs`.
    - Enforces `0 <= addr < MAX_ADDRESS_SPACE`: negative, non-integer, or `>= 2**64` declared addresses set `address = None`, `address_invalid = True`, and append `ParserDiagnostic(code="INVALID_ADDR", ...)`. Omitted optional `ECU_ADDRESS` on `MEASUREMENT` sets `address = None`, `address_invalid = False`.
    - Truncated headers or unknown `CHARACTERISTIC` kind / `MEASUREMENT` datatype append `MALFORMED_BLOCK` diagnostics.

11. `extract_hierarchy(flat_sections: list[dict[str, Any]], *, scoped_maps_out: dict[str, dict[tuple[int, str], list[str]]] | None = None)`
    - Sets `module_name` and `module_index` on every `HierarchyNode`.
    - When `scoped_maps_out` is supplied, populates `scoped_maps_out["sym_groups"]` and `scoped_maps_out["sym_funcs"]` keyed by `(module_index, sym_name)` to prevent cross-module hierarchy contamination.

12. `extract_protocol(flat_sections: list[dict[str, Any]], section_counts: dict[str, int]) -> ProtocolReport`
    - Captures `TYPEDEF_*`, `INSTANCE`, `BLOB`, `TRANSFORMER`, and `OVERWRITE` blocks in `advanced_items` with sanitized `module_index`, `module_name`, `typedef_ref` (first ref), `typedef_refs` (tuple of all refs including `TYPEDEF_STRUCTURE` `STRUCTURE_COMPONENT` children), `compu_refs` (tuple), `layout_refs` (tuple), bounded non-negative 64-bit `address` (`int | None`), and `size` (`int | None`). Parses `OVERWRITE <Name> <AxisNumber> CONVERSION <CM>` without placing `AxisNumber` into `description`.
