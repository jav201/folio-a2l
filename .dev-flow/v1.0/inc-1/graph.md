# folio-a2l v1.0 inc-1 graph

## Nodes

sanitize_text
req: R-A2L-013, R-A2L-016
in: object raw; int | None max_len = None; bool multiline = False
out: str cleaned
func: converts raw to string and strips ANSI escape sequences, C0/C1 control characters (keeping newlines only when multiline is True), and Unicode bidirectional override marks, optionally clamping length
module: src/folio_a2l/model.py
examples: (T-1) raw `"\x1b[31mECU\u202e\x07\x1b[0m"` -> cleaned `"ECU"`; (T-2) raw `"line1\nline2"`, multiline `True` -> cleaned `"line1\nline2"`

validate_input_path
req: R-A2L-013, R-A2L-014
in: object path; int max_bytes = 67108864
out: tuple[Path, int] resolved_and_size
func: validates max_bytes > 0 (non-bool int), rejects non-path-like values, embedded NUL or control characters, missing files (FileNotFoundError), directories (ValueError), and files larger than max_bytes (ValueError with `A2L file exceeds size limit of <limit> bytes`)
module: src/folio_a2l/model.py
examples: (T-3) path `"bad\x00.a2l"` -> raises `ValueError`; (T-4) path `missing.a2l` -> raises `FileNotFoundError`; (T-5) 200-byte file with max_bytes `100` -> raises `ValueError("A2L file exceeds size limit of 100 bytes")`

A2LReport.to_dict
req: R-A2L-001
in: A2LReport self
out: dict[str, Any] payload
func: converts the structured A2LReport dataclass tree into plain JSON-serializable Python dicts and lists
module: src/folio_a2l/model.py
examples: (T-6) A2LReport with project_name `"Demo"` -> payload["project_name"] == `"Demo"`

strip_a2l_comments
req: R-A2L-001, R-A2L-015
in: str text
out: tuple[str, list[str]] stripped_and_errors
func: removes `/* ... */` block comments and `// ...` line comments outside double-quoted strings while preserving line breaks for exact 1-based line tracking and recording unterminated block comments in errors
module: src/folio_a2l/parser.py
examples: (T-7) text `'A /* c1\nc2 */ "keep /* in */ str" // tail\nB'` -> stripped `'A \n "keep /* in */ str" \nB'`, errors `[]`; (T-8) text `'A /* unclosed'` -> len(errors) == `1`

build_section_tree
req: R-A2L-002, R-A2L-015
in: str text; int max_depth = 32
out: tuple[list[dict[str, Any]], list[str], dict[str, int]] tree_errors_counts
func: iteratively parses `/begin <NAME>` and `/end <NAME>` blocks with exact 1-based start_line and end_line, tallies section_counts across all blocks, enforces max_depth without recursion errors, and records parse errors on depth overflow, mismatched or stray `/end`, and unclosed `/begin`
module: src/folio_a2l/parser.py
examples: (T-9) nested PROJECT/MODULE text -> 1 root section `PROJECT` with child `MODULE` and exact 1-based lines, counts `{"PROJECT": 1, "MODULE": 1}`; (T-10) 35-level nested `/begin` -> no RecursionError and `errors` contains depth error; (T-11) unclosed `/begin MODULE` -> `errors` non-empty

extract_memory_segments
req: R-A2L-003
in: list[dict[str, Any]] flat_sections
out: list[dict[str, Any]] seg_defs
func: parses MEMORY_SEGMENT sections into sorted dicts holding name, usage, kind, base, size, end, offset, line_start, and line_end, ignoring segments with missing, negative, or zero sizes or base+size > 2**32
module: src/folio_a2l/parser.py
examples: (T-12) two MEMORY_SEGMENT blocks at `0x810000` size `0x1000` and `0x16000` size `0x800` -> sorted list with `0x16000` first and `0x810000` second

extract_compu_and_layouts
req: R-A2L-007
in: list[dict[str, Any]] flat_sections; list[str] file_lines
out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]] compu_tabs_layouts
func: extracts COMPU_METHOD definitions (IDENTICAL, LINEAR, RAT_FUNC, FORM, TAB_INTP, TAB_NOINTP, TAB_VERB with coefficients, formula, unit, format, and tab ref), COMPU_TAB/COMPU_VTAB/COMPU_VTAB_RANGE lookup tables, and RECORD_LAYOUT definitions with fields, byte order, and bounded raw snippets
module: src/folio_a2l/parser.py
examples: (T-13) COMPU_METHOD `CM_LIN` LINEAR `COEFFS_LINEAR 2.5 -10` + COMPU_VTAB `VT_MODE` -> formula `"phys = 2.5 * raw + -10"`, 2 enum entries

extract_symbols
req: R-A2L-004, R-A2L-005
in: list[dict[str, Any]] flat_sections; list[str] file_lines; dict[str, str] mod_common; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw
out: list[dict[str, Any]] raw_symbols
func: extracts CHARACTERISTIC (VALUE, VAL_BLK, CURVE, MAP, CUBOID, CUBE_4, CUBE_5, ASCII plus AXIS_DESCR summaries), MEASUREMENT (with ECU_ADDRESS and MATRIX_DIM), and AXIS_PTS symbols with address, computed byte length, datatype, limits, unit, conversion, layout, endianness, sanitized description, and bounded raw snippet capped at 24 lines
module: src/folio_a2l/parser.py
examples: (T-14) CHARACTERISTIC CURVE at `0x810300` with 8-point AXIS_DESCR -> kind `"CURVE"`, address `0x810300`, len(axes) == `1`, raw_snippet <= 24 lines; (T-15) MEASUREMENT UWORD with `ECU_ADDRESS 0x13A00` and `MATRIX_DIM 4 2` -> length `16`

extract_hierarchy
req: R-A2L-006
in: list[dict[str, Any]] flat_sections
out: tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]] hierarchy_and_maps
func: extracts GROUP (ROOT, SUB_GROUP, REF_CHARACTERISTIC, REF_MEASUREMENT) and FUNCTION (SUB_FUNCTION, DEF_CHARACTERISTIC, REF_CHARACTERISTIC, IN_MEASUREMENT, OUT_MEASUREMENT) nodes and builds reverse symbol-to-groups and symbol-to-functions maps
module: src/folio_a2l/parser.py
examples: (T-16) GROUP `G_Root` (ROOT, REF_CHARACTERISTIC `K_Gain`) and FUNCTION `F_Ctrl` (DEF_CHARACTERISTIC `K_Gain`) -> `sym_groups["K_Gain"] == ["G_Root"]` and `sym_funcs["K_Gain"] == ["F_Ctrl"]`

extract_protocol
req: R-A2L-008
in: list[dict[str, Any]] flat_sections; dict[str, int] section_counts
out: ProtocolReport protocol
func: detects A2ML presence, counts IF_DATA blocks, extracts PROTOCOL_LAYER summary, XCP_ON_CAN IDs and hex-to-decimal baudrate, DAQ summary, EVENT entries, and ASAP2 1.7 TYPEDEF_*, INSTANCE, BLOB, and TRANSFORMER inventory
module: src/folio_a2l/parser.py
examples: (T-17) XCP_ON_CAN with `BAUDRATE 0x7A120` + 2 EVENTs + 1 BLOB -> `xcp_can["BAUDRATE"] == "500,000 bps (0x7A120)"`, len(events) == `2`, blob_count == `1`

audit_a2l_data
req: R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012
in: list[dict[str, Any]] raw_symbols; list[dict[str, Any]] seg_defs; list[HierarchyNode] groups; list[HierarchyNode] functions; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] compu_tabs_raw; dict[str, dict[str, Any]] record_layouts_raw; list[str] parse_errors; list[str] file_lines; dict[str, str] mod_common
out: tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]] audited
func: computes segment interval-union occupancy, clusters unmapped addresses, detects case-insensitive duplicate symbols, positive-address span overlaps, unmapped and missing addresses, broken group/function refs, undefined COMPU_METHOD/RECORD_LAYOUT refs, and orphan unused conversions/layouts, returning findings sorted by (severity_rank, code, symbol)
module: src/folio_a2l/audit.py
examples: (T-18) two 4-byte symbols at `0x810000` and `0x810002` inside segment `0x810000..0x810100` -> segment occupied_bytes == `6`, overlap_count == `2`, `ADDR_OVERLAP` finding emitted; (T-19) unused `CM_ORPHAN` and missing `RL_NONE` -> `MISSING_LAYOUT` (ERROR) sorted before `ORPHAN_COMPU` (INFO)

analyze_a2l
req: R-A2L-001, R-A2L-002, R-A2L-003, R-A2L-004, R-A2L-005, R-A2L-006, R-A2L-007, R-A2L-008, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-013, R-A2L-014, R-A2L-015, R-A2L-016
in: str | os.PathLike[str] path; int max_bytes = 67108864
out: A2LReport report
func: validates input path and file size cap, decodes UTF-8 with replacement and strips BOM, runs comment stripping, section tree parsing, metadata/segment/compu/layout/symbol/hierarchy/protocol extractors, and integrity audit, returning a complete sanitized A2LReport
module: src/folio_a2l/audit.py
examples: (T-20) BOM-prefixed ASAP2 1.71 sample file -> `report.asap2_version == "1.71"`, segments populated, findings sorted deterministically; (T-21) oversize file -> raises `ValueError("A2L file exceeds size limit of <limit> bytes")`
