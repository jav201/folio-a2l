# folio-a2l v1.2 inc-1 graph

## Nodes

A2LReport.to_dict
req: R-VAL-010
in: A2LReport self
out: dict[str, Any] payload
func: converts extended A2LReport including module_name, address_extension, bit_mask, bit_operation, address_type, symbol_link_offset, axis_refs, overlap_severity, size_unknown, size_reason, and uncapped totals into strict RFC 8259 JSON-compatible Python data
module: src/folio_a2l/model.py
examples: (T-1) A2LReport carrying SymbolReport with `bit_mask=0x04`, `address_extension=1`, `size_unknown=True` -> `json.dumps(report.to_dict(), allow_nan=False)` succeeds and preserves `bit_mask == 4` and `size_unknown is True`

detect_binary_or_utf16
req: R-VAL-001
in: bytes raw_bytes
out: tuple[str, list[tuple[int | None, str]]] text_and_errors
func: inspects raw input bytes for UTF-16 LE or BE byte order marks or embedded NUL bytes, recording a line-1 ASD-STE100 parse error stating that ASAP2 requires UTF-8 or ASCII text while decoding safely without raising exceptions
module: src/folio_a2l/parser.py
examples: (T-2) raw_bytes `b"\xff\xfeA\x00S\x00"` -> error at line `1` containing `"UTF-16"` and `"ASAP2 requires UTF-8 or ASCII text"`; (T-3) raw_bytes `b"ASAP2_VERSION 1 71\n"` -> errors `[]`

strip_a2l_comments
req: R-VAL-002
in: str text
out: tuple[str, list[tuple[int | None, str]]] stripped_and_errors
func: single-pass linear scanner that removes block and line comments outside double-quoted strings, detects unterminated block comments, unterminated double-quoted strings, and stray closing block-comment delimiters with exact 1-based line numbers
module: src/folio_a2l/parser.py
examples: (T-4) text `'line1\nA "unclosed'` -> errors `[(2, "Unterminated quoted string")]`; (T-5) text `'line1\nline2 */ rest'` -> errors `[(2, "Stray closing block comment delimiter '*/'")]`

build_section_tree
req: R-VAL-003, R-VAL-004
in: str text; int max_depth = 32; int max_errors = 200
out: tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]] tree_errors_counts
func: iteratively parses single-line and multi-line `/begin` and `/end` directives outside quoted strings, strips unquoted `/include` directives from section body lines without token leakage, tags nodes with enclosing module_index and module_name, enforces max_depth, and caps errors at max_errors
module: src/folio_a2l/parser.py
examples: (T-6) text `'/begin\nPROJECT P ""\n/begin\nMODULE M1 ""\n/include "defs.a2l"\n/end\nMODULE\n/end\nPROJECT'` -> errors `[]`, MODULE node has `module_name == "M1"` and no `"/include"` token in `lines`

extract_includes
req: R-VAL-003
in: str text
out: list[tuple[int, str]] includes
func: scans comment-stripped ASAP2 text outside quoted strings and returns ordered `(line_no, sanitized_target)` pairs for every unquoted `/include` directive with either quoted or unquoted path targets
module: src/folio_a2l/parser.py
examples: (T-7) text `'line1\n/include "sub/common.a2l"\n/include bare.a2l\n"/include fake.a2l"'` -> `[(2, "sub/common.a2l"), (3, "bare.a2l")]`

flatten_sections
req: R-VAL-004
in: list[dict[str, Any]] sections
out: list[dict[str, Any]] flat_sections
func: iteratively flattens the section tree in pre-order depth-first sequence while propagating enclosing `module_index` and `module_name` from each `MODULE` block to all descendant sections
module: src/folio_a2l/parser.py
examples: (T-8) PROJECT containing MODULE `M0` and MODULE `M1` with child CHARACTERISTIC nodes -> child under `M0` has `module_index == 0, module_name == "M0"` and child under `M1` has `module_index == 1, module_name == "M1"`

extract_metadata
req: R-VAL-004
in: str raw_text; list[dict[str, Any]] flat_sections
out: dict[str, Any] metadata
func: extracts ASAP2_VERSION exclusively outside quoted strings, preserves top-level PROJECT/HEADER/first-MODULE metadata, and builds a per-module `modules` list carrying each module's MOD_COMMON, MOD_PAR, and parsed integer ECU_CALIBRATION_OFFSET
module: src/folio_a2l/parser.py
examples: (T-9) text with quoted `"ASAP2_VERSION 9 99"` and real `ASAP2_VERSION 1 71` plus two MODULEs where M2 declares `ECU_CALIBRATION_OFFSET 0x1000` -> `asap2_version == "1.71"` and `modules[1]["ecu_calibration_offset"] == 0x1000`

extract_memory_segments
req: R-A2L-003, R-VAL-005
in: list[dict[str, Any]] flat_sections; list[tuple[int | None, str]] | None diagnostics = None
out: list[dict[str, Any]] seg_defs
func: extracts valid MEMORY_SEGMENT and MEMORY_LAYOUT blocks with base >= 0, size > 0, and base + size <= 2**64 sorted by base address with module_index, module_name, address_extension, and source kind, recording malformed declarations in diagnostics when supplied
module: src/folio_a2l/parser.py
examples: (T-10) 64-bit MEMORY_SEGMENT at `0x100000000` size `0x1000` plus MEMORY_LAYOUT `PRG_DATA 0x8000 0x400` plus zero-size invalid segment -> 2 valid dicts (`source == "MEMORY_LAYOUT"` and 64-bit `"MEMORY_SEGMENT"`) and 1 diagnostic tuple

extract_compu_and_layouts
req: R-VAL-007, R-VAL-010
in: list[dict[str, Any]] flat_sections; list[str] file_lines; list[tuple[int | None, str]] | None diagnostics = None
out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]] compu_tabs_layouts
func: extracts module-tagged COMPU_METHOD, COMPU_TAB/VTAB/VTAB_RANGE, and structured RECORD_LAYOUT records carrying position-indexed layout_items, alignments, fix_no_axis_pts, and fnc_addr_type, reporting per-module duplicate definitions in diagnostics
module: src/folio_a2l/parser.py
examples: (T-11) RECORD_LAYOUT with `FNC_VALUES 3 ULONG ROW_DIR PLONG`, `NO_AXIS_PTS_X 1 UBYTE`, `ALIGNMENT_LONG 4`, `FIX_NO_AXIS_PTS_X 8` -> `fnc_addr_type == "PLONG"`, `alignments["ALIGNMENT_LONG"] == 4`, `fix_no_axis_pts["X"] == 8`, 2 structured layout_items

compute_symbol_byte_length
req: R-VAL-007, R-VAL-008, R-VAL-009
in: str section; str kind; dict[str, Any] | None layout_info; str datatype = ""; str address_type = "DIRECT"; int | None number_val = None; list[int] | None matrix_dims = None; int | None array_size = None; list[tuple[str, int | None, str]] | None axis_entries = None; dict[tuple[int, str], int] | None axis_pts_lookup = None; int module_index = 0; dict[str, int] | None mod_common_alignments = None; int | None max_pts = None; str record_layout_name = ""
out: tuple[int | None, bool, str] length_unknown_reason
func: computes exact byte length by pointer width for indirect address types or by position-sorted aligned record-layout walk honoring FIX_NO_AXIS_PTS, AXIS_PTS_REF, RESERVED, OFFSET/DIST_OP/SHIFT_OP/IDENTIFICATION/SRC_ADDR/RIP_ADDR, AXIS_RESCALE pair doubling, and STD_AXIS storage, returning `(None, True, reason)` when unresolvable
module: src/folio_a2l/parser.py
examples: (T-12) CURVE with out-of-order positions (`FNC_VALUES 3 ULONG`, `AXIS_PTS_X 2 UWORD`, `NO_AXIS_PTS_X 1 UBYTE`), `ALIGNMENT_WORD 2`, `ALIGNMENT_LONG 4`, STD_AXIS 2 pts -> `(16, False, "")`; (T-13) MAP with `FNC_VALUES` `PLONG` -> `(4, False, "")`; (T-14) VAL_BLK with no NUMBER or MATRIX_DIM -> `(None, True, ...)`

extract_symbols
req: R-VAL-006, R-VAL-007, R-VAL-008, R-VAL-009
in: list[dict[str, Any]] flat_sections; list[str] file_lines; dict[str, str] mod_common; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw; list[tuple[int | None, str]] | None diagnostics = None; list[dict[str, Any]] | None modules_meta = None
out: list[dict[str, Any]] raw_symbols
func: two-pass extractor indexing AXIS_PTS before CHARACTERISTIC and MEASUREMENT in original file order, preserving bit_mask, bit_operation, address_extension, address_type, symbol_link_offset, virtual/dependent flags, axis_refs, module scope, and computed length/size_unknown while reporting negative bitmasks and truncated headers in diagnostics
module: src/folio_a2l/parser.py
examples: (T-15) CHARACTERISTIC with `BIT_MASK 0x0C`, `/begin BIT_OPERATION RIGHT_SHIFT 2 /end BIT_OPERATION`, `ECU_ADDRESS_EXTENSION 2`, `SYMBOL_LINK "s.x" 4`, `/begin DEPENDENT_CHARACTERISTIC` -> `bit_mask == 0x0C`, `bit_operation == "RIGHT_SHIFT 2"`, `address_extension == 2`, `symbol_link == "s.x"`, `symbol_link_offset == 4`, `virtual is True`

extract_hierarchy
req: R-VAL-010
in: list[dict[str, Any]] flat_sections
out: tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]] hierarchy_and_maps
func: extracts GROUP and FUNCTION HierarchyNodes carrying their enclosing `module_name` alongside reverse symbol membership maps
module: src/folio_a2l/parser.py
examples: (T-16) GROUP `G1` inside MODULE `M1` -> `groups[0].module_name == "M1"`

extract_protocol
req: R-VAL-010
in: list[dict[str, Any]] flat_sections; dict[str, int] section_counts
out: ProtocolReport protocol
func: extracts A2ML, IF_DATA, XCP/DAQ/EVENT metadata and ASAP2 1.7 TYPEDEF_*, INSTANCE, BLOB, TRANSFORMER, and OVERWRITE inventory carrying module_name, typedef_ref, compu_refs, layout_refs, address, and size
module: src/folio_a2l/parser.py
examples: (T-17) TYPEDEF_CHARACTERISTIC referencing `RL_U16` and `CM_K` plus INSTANCE referencing that typedef at `0x800100` plus BLOB size `64` -> `advanced_items` carries `layout_refs`, `compu_refs`, `typedef_ref`, `address`, and `size`
