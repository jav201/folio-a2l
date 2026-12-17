# Shared Interfaces — folio-a2l v1.2, increment 1

All additions to `src/folio_a2l/model.py` and `src/folio_a2l/parser.py` preserve backward compatibility for existing `v1.0` callers (`audit.py`, `export_html.py`, `export_text.py`, `dossier.py`, `render.py`, `widgets.py`, `screen.py`, `cli.py`) via trailing default values on dataclasses and optional keyword-only arguments on extractor functions.

## Group ownership (inc-1)

- Group `core`: owns `src/folio_a2l/model.py` and `src/folio_a2l/parser.py` (2 source files).
- No other source files may be modified in `inc-1`.

## Constants (`src/folio_a2l/model.py`)

- `MAX_ADDRESS_SPACE: int = 1 << 64` (widened from `1 << 32` per `R-A2L-003` and `R-VAL-005`).
- All other constants (`DEFAULT_MAX_A2L_BYTES`, `MAX_SECTION_DEPTH`, `MAX_SNIPPET_LINES`, `MAX_SNIPPET_CHARS`, `MAX_OVERLAP_FINDINGS`, `MAX_OVERLAP_PEERS`, `MAX_PARSE_ERRORS`, `UNMAPPED_CLUSTER_GAP`, `SEVERITY_RANK`) keep their existing values.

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
- `CompuMethodReport`:
  - `module_name: str = ""`
- `RecordLayoutReport`:
  - `module_name: str = ""`
- `A2LReport`:
  - `total_overlap_pairs: int = 0`
  - `total_alias_pairs: int = 0`
  - `total_parse_errors: int = 0`
  - `actionable_overlap_symbols: int = 0`
  - `alias_overlap_symbols: int = 0`

## Parser Functions (`src/folio_a2l/parser.py`)

1. `detect_binary_or_utf16(raw_bytes: bytes) -> tuple[str, list[tuple[int | None, str]]]`
   - Checks UTF-16 LE/BE BOM (`b"\xff\xfe"`, `b"\xfe\xff"`) or embedded NUL byte (`b"\x00"`).
   - If detected, records `(1, "Input file contains UTF-16 encoding or binary NUL bytes; ASAP2 requires UTF-8 or ASCII text")` and decodes safely (UTF-16 when BOM present, else UTF-8 replacement with NUL stripped).
   - Otherwise decodes UTF-8 with `errors="replace"` and returns empty error list.

2. `strip_a2l_comments(text: str) -> tuple[str, list[tuple[int | None, str]]]`
   - Preserves existing contract for `/* ... */` and `// ...` outside double-quoted strings.
   - Records `(open_line, "Unterminated quoted string")` when a double-quoted string reaches EOF without closing `"`.
   - Records `(line, "Stray closing block comment delimiter '*/'")` when `*/` appears outside comments and strings.

3. `build_section_tree(text: str, *, max_depth: int = MAX_SECTION_DEPTH, max_errors: int = MAX_PARSE_ERRORS) -> tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]]`
   - Supports multi-line `/begin\n<NAME>` and `/end\n<NAME>` across blank/whitespace lines.
   - Detects unquoted `/include <target>` (quoted or unquoted target), strips it from section body `lines`, and records `(line_no, sanitize_text(target))` in `node["includes"]` (for top-level includes outside any open section, attaches to root metadata or parsed via `extract_includes(text)`).
   - Sets `module_index: int` and `module_name: str` on every `MODULE` node and its descendants (`-1` / `""` outside any `MODULE`).

4. `extract_includes(text: str) -> list[tuple[int, str]]`
   - Single-pass scanner over comment-stripped A2L text returning ordered `(1-based line_no, sanitized_target)` tuples for every unquoted `/include <target>` directive outside double-quoted strings (ignoring `/include` inside strings).

5. `flatten_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]`
   - Propagates `module_index` and `module_name` downward if not already populated on a manually constructed section tree, returning pre-order DFS flat list.

6. `extract_metadata(raw_text: str, flat_sections: list[dict[str, Any]]) -> dict[str, Any]`
   - Masks out double-quoted strings before matching `ASAP2_VERSION` so version strings inside quotes are ignored.
   - Returns existing keys (`asap2_version`, `project_name`, `project_comment`, `header_comment`, `header_version`, `project_no`, `module_name`, `mod_common`, `mod_par`) plus:
     - `modules: list[dict[str, Any]]` where each entry carries `module_index`, `module_name`, `mod_common` (dict[str, str]), `mod_par` (dict[str, Any]), and `ecu_calibration_offset` (`int`, default `0`).

7. `extract_memory_segments(flat_sections: list[dict[str, Any]], *, diagnostics: list[tuple[int | None, str]] | None = None) -> list[dict[str, Any]]`
   - Extracts valid `MEMORY_SEGMENT` and `MEMORY_LAYOUT` blocks with `base >= 0`, `size > 0`, `base + size <= MAX_ADDRESS_SPACE` (`1 << 64`).
   - Each dict carries existing keys plus `module_index`, `module_name`, `address_extension` (int, default `0`), and `source` (`"MEMORY_SEGMENT"` or `"MEMORY_LAYOUT"`).
   - Appends `(line_start, message)` ASD-STE100 diagnostics to `diagnostics` when provided for truncated or invalid-bound segment/layout blocks.

8. `extract_compu_and_layouts(flat_sections: list[dict[str, Any]], file_lines: list[str], *, diagnostics: list[tuple[int | None, str]] | None = None) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]`
   - Extracts `module_index` and `module_name` on every `COMPU_METHOD`, `COMPU_TAB*`, and `RECORD_LAYOUT` dict.
   - On `RECORD_LAYOUT`, additionally populates:
     - `layout_items: tuple[dict[str, Any], ...]` — structured entries with `position: int`, `keyword: str`, `datatype: str`, `addr_type: str`, `raw_args: tuple[str, ...]`
     - `alignments: dict[str, int]` — declared `ALIGNMENT_*` values
     - `fix_no_axis_pts: dict[str, int]` — declared `FIX_NO_AXIS_PTS_<suffix>` values (`"X"`, `"Y"`, `"Z"`, `"4"`, `"5"`)
     - `fnc_addr_type: str` — `AddrType` of `FNC_VALUES` (`"DIRECT"` or `"PBYTE"`/`"PWORD"`/`"PLONG"`/`"PLONGLONG"`)
   - Detects duplicate `COMPU_METHOD`, `COMPU_TAB*`, or `RECORD_LAYOUT` names within the same `module_index` and appends `(line_start, "DUPLICATE_DEFINITION: ...")` or structured diagnostic tuple to `diagnostics` when provided.

9. `compute_symbol_byte_length(section: str, kind: str, layout_info: dict[str, Any] | None, *, datatype: str = "", address_type: str = "DIRECT", number_val: int | None = None, matrix_dims: list[int] | None = None, array_size: int | None = None, axis_entries: list[tuple[str, int | None, str]] | None = None, axis_pts_lookup: dict[tuple[int, str], int] | None = None, module_index: int = 0, mod_common_alignments: dict[str, int] | None = None, max_pts: int | None = None, record_layout_name: str = "") -> tuple[int | None, bool, str]`
   - Pure deterministic sizing function returning `(byte_length, size_unknown, size_reason)`.
   - Handles: indirect pointer width (`PBYTE`=1, `PWORD`=2, `PLONG`=4, `PLONGLONG`=8), `Position`-ordered layout components, alignment padding (`RECORD_LAYOUT` overriding `MOD_COMMON`, packed=1 for undeclared classes), `FIX_NO_AXIS_PTS_*`, `AXIS_PTS_REF` lookup for `COM_AXIS`/`RES_AXIS`, `RESERVED` (1/2/4/8 by DataSize), `OFFSET_*`/`DIST_OP_*`/`SHIFT_OP_*`/`IDENTIFICATION`/`SRC_ADDR_*`/`RIP_ADDR_*`, `NO_AXIS_PTS_*`/`NO_RESCALE_*`, `AXIS_PTS_*` (inline `STD_AXIS` & standalone `AXIS_PTS`), `AXIS_RESCALE_*` (×2 pair multiplier), `FNC_VALUES`.
   - When size cannot be determined, returns `(None, True, "<ASD-STE100 reason>")` without defaulting missing array/axis counts to `1`.

10. `extract_symbols(flat_sections: list[dict[str, Any]], file_lines: list[str], mod_common: dict[str, str], compu_methods_raw: dict[str, dict[str, Any]], record_layouts_raw: dict[str, dict[str, Any]], *, diagnostics: list[tuple[int | None, str]] | None = None, modules_meta: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]`
    - Preserves all existing dict keys plus: `module_index`, `module_name`, `address_extension`, `bit_mask`, `bit_operation`, `address_type`, `symbol_link_offset`, `axis_refs`, `size_unknown`, `size_reason`, `address_invalid` (bool).
    - Records negative `BIT_MASK`, truncated symbol headers, and unknown `CHARACTERISTIC` kind or `MEASUREMENT` datatype into `diagnostics` when provided.

11. `extract_hierarchy(flat_sections: list[dict[str, Any]])`
    - Populates `module_name` on each `HierarchyNode`.

12. `extract_protocol(flat_sections: list[dict[str, Any]], section_counts: dict[str, int]) -> ProtocolReport`
    - Populates `module_name`, `typedef_ref`, `compu_refs`, `layout_refs`, `address`, and `size` on `advanced_items` dicts for `TYPEDEF_*`, `INSTANCE`, `BLOB`, and `OVERWRITE` blocks.
