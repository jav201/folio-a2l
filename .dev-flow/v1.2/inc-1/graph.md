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
func: inspects raw input bytes for UTF-16 LE or BE byte order marks or embedded NUL bytes, recording a line-1 ASD-STE100 parse error stating that ASAP2 requires UTF-8 or ASCII text while decoding safely and stripping all remaining NUL bytes
module: src/folio_a2l/parser.py
examples: (T-2) raw_bytes `b"\xff\xfeA\x00S\x00"` -> error at line `1` containing `"ASAP2 requires UTF-8 or ASCII text"` and `"\x00" not in text`; (T-3) UTF-32-like `b"\xff\xfe\x00\x00A\x00\x00\x00"` -> error at line `1` and `"\x00" not in text`; (T-4) raw_bytes `b"ASAP2_VERSION 1 71\n"` -> errors `[]`

strip_a2l_comments
req: R-VAL-002
in: str text; int max_errors = 200; dict[str, int] | None error_stats = None
out: tuple[str, list[tuple[int | None, str]]] stripped_and_errors
func: single-pass linear scanner that removes block and line comments outside double-quoted strings, detects unterminated block comments, unterminated double-quoted strings, and stray closing block-comment delimiters capped at max_errors, recording exact uncapped totals in error_stats when supplied
module: src/folio_a2l/parser.py
examples: (T-5) text `'line1\nA "unclosed'` -> errors `[(2, "Unterminated quoted string")]`; (T-6) text `'*/' * 250` with `max_errors=200` and `error_stats={}` -> `len(errors) == 200`, `error_stats == {"total": 250, "omitted": 50}`

build_section_tree
req: R-VAL-003, R-VAL-004
in: str text; int max_depth = 32; int max_errors = 200; dict[str, int] | None error_stats = None
out: tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]] tree_errors_counts
func: iteratively parses single-line and multi-line `/begin` and `/end` directives outside quoted strings, strips unquoted `/include` directives from section body lines without filesystem I/O, resolves module_name across inline and multi-line MODULE headers and tags all descendants with module_index and module_name, enforces max_depth, and populates uncapped error_stats
module: src/folio_a2l/parser.py
examples: (T-7) text `'/begin\nPROJECT P ""\n/begin MODULE\n  M1 ""\n  /include "defs.a2l"\n/end\nMODULE\n/end\nPROJECT'` -> errors `[]`, MODULE node has `module_index == 0`, `module_name == "M1"`, no `"/include"` token in `lines`

extract_includes
req: R-VAL-003
in: str text
out: list[tuple[int, str]] includes
func: scans comment-stripped ASAP2 text with multi-line string awareness and strict token boundaries without performing filesystem I/O, returning ordered `(line_no, sanitized_target)` pairs capped at 256 characters for every unquoted `/include` directive
module: src/folio_a2l/parser.py
examples: (T-8) text `'line1\n/include "sub/common.a2l"\n/include bare.a2l\nfoo/include x\n"/include fake.a2l"\n/include'` -> `[(2, "sub/common.a2l"), (3, "bare.a2l")]`

flatten_sections
req: R-VAL-004
in: list[dict[str, Any]] sections
out: list[dict[str, Any]] flat_sections
func: iteratively flattens the section tree in pre-order depth-first sequence while resolving and propagating enclosing `module_index` and `module_name` from each `MODULE` block to all descendant sections
module: src/folio_a2l/parser.py
examples: (T-9) PROJECT containing MODULE `M0` and multi-line MODULE `M1` with child CHARACTERISTIC nodes -> child under `M0` has `module_index == 0, module_name == "M0"` and child under `M1` has `module_index == 1, module_name == "M1"`

extract_metadata
req: R-VAL-004
in: str raw_text; list[dict[str, Any]] flat_sections
out: dict[str, Any] metadata
func: masks double-quoted strings with an escape-aware linear scanner before matching ASAP2_VERSION, preserves top-level PROJECT/HEADER/first-MODULE metadata, and builds a per-module `modules` list carrying each module's MOD_COMMON, MOD_PAR, and parsed integer ECU_CALIBRATION_OFFSET
module: src/folio_a2l/parser.py
examples: (T-10) text with escaped-quote string `"foo \\" ASAP2_VERSION 9 99 \\""` and real `ASAP2_VERSION 1 71` plus two MODULEs where M2 declares `ECU_CALIBRATION_OFFSET 0x1000` -> `asap2_version == "1.71"` and `modules[1]["ecu_calibration_offset"] == 0x1000`

extract_memory_segments
req: R-A2L-003, R-VAL-005
in: list[dict[str, Any]] flat_sections; list[ParserDiagnostic] | None diagnostics = None
out: list[dict[str, Any]] seg_defs
func: extracts valid MEMORY_SEGMENT and MEMORY_LAYOUT blocks with base >= 0, size > 0, and base + size <= 2**64 sorted by base address with deterministic naming, module_index, module_name, source kind, and keyword-parsed address_extension without bleeding into offset, recording malformed declarations in diagnostics
module: src/folio_a2l/parser.py
examples: (T-11) 64-bit MEMORY_SEGMENT at `0x100000000` size `0x1000` with `-1 -1 ECU_ADDRESS_EXTENSION 3` plus MEMORY_LAYOUT `PRG_DATA 0x8000 0x400` plus zero-size invalid segment -> 2 valid dicts (`offset is None`, `address_extension == 3`, `name == "PRG_DATA_0x8000"`) and 1 `MALFORMED_BLOCK` diagnostic

extract_compu_and_layouts
req: R-VAL-007, R-VAL-010
in: list[dict[str, Any]] flat_sections; list[str] file_lines; list[ParserDiagnostic] | None diagnostics = None; dict[str, dict[tuple[int, str], dict[str, Any]]] | None scoped_out = None
out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]] compu_tabs_layouts
func: extracts module-scoped COMPU_METHOD (with distinct compu_tab_ref and status_string_ref), COMPU_TAB/VTAB/VTAB_RANGE (with line numbers), and structured RECORD_LAYOUT records carrying position-indexed layout_items, validated power-of-two alignments, fix_no_axis_pts, and fnc_addr_type, populating scoped_out without cross-module overwrites and emitting DUPLICATE_DEFINITION and INVALID_ALIGNMENT diagnostics
module: src/folio_a2l/parser.py
examples: (T-12) two MODULEs each defining `RL_COMMON` (UWORD in M0, ULONG in M1) plus COMPU_METHOD with both `COMPU_TAB_REF T1` and `STATUS_STRING_REF S1` -> `scoped_out["record_layouts"][(0, "RL_COMMON")]["elem_size"] == 2`, `scoped_out["record_layouts"][(1, "RL_COMMON")]["elem_size"] == 4`, `compu_tab_ref == "T1"`, `status_string_ref == "S1"`

compute_symbol_byte_length
req: R-VAL-007, R-VAL-008, R-VAL-009
in: str section; str kind; dict[str, Any] | None layout_info; str datatype = ""; str address_type = "DIRECT"; bool virtual = False; int | None number_val = None; list[int] | None matrix_dims = None; int | None array_size = None; list[tuple[str, int | None, str]] | None axis_entries = None; dict[tuple[int, str], int] | None axis_pts_lookup = None; int module_index = 0; dict[str, int] | None mod_common_alignments = None; int | None max_pts = None; str record_layout_name = ""
out: tuple[int | None, bool, str] length_unknown_reason
func: returns `(None, False, "")` for virtual symbols, pointer width for whole-symbol indirect address types, or position-sorted aligned record-layout byte span honoring per-component pointer AddrType, FIX_NO_AXIS_PTS, COM_AXIS AXIS_PTS_REF, RESERVED, metadata fields, AXIS_RESCALE pair doubling, and STD_AXIS storage, returning `(None, True, reason)` when unresolvable
module: src/folio_a2l/parser.py
examples: (T-13) CURVE with out-of-order positions (`FNC_VALUES 3 ULONG`, `AXIS_PTS_X 2 UWORD`, `NO_AXIS_PTS_X 1 UBYTE`), `ALIGNMENT_WORD 2`, `ALIGNMENT_LONG 4`, STD_AXIS 2 pts -> `(16, False, "")`; (T-14) CURVE with `NO_AXIS_PTS_X 1 UWORD` and `FNC_VALUES 2 UWORD ROW_DIR PLONG` -> `(6, False, "")`; (T-15) VAL_BLK with no NUMBER or MATRIX_DIM -> `(None, True, ...)`

extract_symbols
req: R-VAL-006, R-VAL-007, R-VAL-008, R-VAL-009
in: list[dict[str, Any]] flat_sections; list[str] file_lines; dict[str, str] mod_common; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw; list[ParserDiagnostic] | None diagnostics = None; list[dict[str, Any]] | None modules_meta = None; dict[tuple[int, str], dict[str, Any]] | None scoped_compu = None; dict[tuple[int, str], dict[str, Any]] | None scoped_layouts = None
out: list[dict[str, Any]] raw_symbols
func: two-pass extractor resolving module-scoped AXIS_PTS, COMPU_METHOD, and RECORD_LAYOUT definitions in original file order, preserving bit_mask, inline and nested BIT_OPERATION, address_extension, address_type, symbol_link_offset, virtual/dependent flags, axis_refs, and computed sizing while rejecting negative or overflow addresses (`address=None, address_invalid=True`) and non-positive bitmasks into typed diagnostics
module: src/folio_a2l/parser.py
examples: (T-16) CHARACTERISTIC with `BIT_MASK 0x0C`, nested `/begin BIT_OPERATION /begin RIGHT_SHIFT 2 /end RIGHT_SHIFT /begin SIGN_EXTEND /end SIGN_EXTEND /end BIT_OPERATION`, `ECU_ADDRESS_EXTENSION 2`, `SYMBOL_LINK "s.x" 4`, `/begin DEPENDENT_CHARACTERISTIC` -> `bit_mask == 0x0C`, `bit_operation == "RIGHT_SHIFT 2 SIGN_EXTEND"`, `address_extension == 2`, `symbol_link_offset == 4`, `virtual is True`; (T-17) CHARACTERISTIC at `-1` -> `address is None`, `address_invalid is True`, `INVALID_ADDR` diagnostic emitted

extract_hierarchy
req: R-VAL-010
in: list[dict[str, Any]] flat_sections; dict[str, dict[tuple[int, str], list[str]]] | None scoped_maps_out = None
out: tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]] hierarchy_and_maps
func: extracts GROUP and FUNCTION HierarchyNodes carrying enclosing `module_name` and `module_index`, populating module-scoped reverse maps in scoped_maps_out without cross-module symbol contamination
module: src/folio_a2l/parser.py
examples: (T-18) two MODULEs each with GROUP referencing `K_Gain` -> `scoped_maps_out["sym_groups"][(0, "K_Gain")] == ["G0"]` and `scoped_maps_out["sym_groups"][(1, "K_Gain")] == ["G1"]`

extract_protocol
req: R-VAL-010
in: list[dict[str, Any]] flat_sections; dict[str, int] section_counts
out: ProtocolReport protocol
func: extracts A2ML, IF_DATA, XCP/DAQ/EVENT metadata and ASAP2 1.7 TYPEDEF_*, INSTANCE, BLOB, TRANSFORMER, and OVERWRITE inventory carrying module_index, module_name, typedef_ref, typedef_refs, compu_refs, layout_refs, bounded address, and size without putting OVERWRITE AxisNumber into description
module: src/folio_a2l/parser.py
examples: (T-19) TYPEDEF_STRUCTURE with 2 STRUCTURE_COMPONENT children plus OVERWRITE `O1 0 CONVERSION CM_X` plus INSTANCE and BLOB -> `typedef_refs` holds both component typedefs, OVERWRITE has `compu_refs == ("CM_X",)` and `description == ""`
