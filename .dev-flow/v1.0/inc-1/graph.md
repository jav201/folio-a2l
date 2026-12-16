# folio-a2l v1.0 inc-1 graph

## Nodes

sanitize_text
req: R-A2L-013, R-A2L-016
in: object raw; int | None max_len = None; bool multiline = False
out: str cleaned
func: converts raw to str, normalizes CRLF/CR to LF when multiline is True, replaces tabs with spaces, strips 7-bit and 8-bit ANSI CSI/OSC/DCS/ESC sequences, C0/C1/DEL control chars, and Unicode bidirectional overrides, and optionally clamps length
module: src/folio_a2l/model.py
examples: (T-1) raw `"\x1b[31mECU\u202e\x7f\x9b31m\x1b[0m"` -> cleaned `"ECU"`; (T-2) raw `"a\tb\r\nc"`, multiline `True` -> cleaned `"a    b\nc"`

validate_input_path
req: R-A2L-013, R-A2L-014
in: object path; int max_bytes = 67108864
out: tuple[Path, int] resolved_and_size
func: rejects bool or non-positive max_bytes, rejects bytes/PathLike[bytes], non-path-like values, embedded NUL/C0/C1/DEL chars, missing paths (FileNotFoundError), non-regular files via S_ISREG (ValueError), and files with st_size > max_bytes (ValueError `A2L file exceeds size limit of <limit> bytes`)
module: src/folio_a2l/model.py
examples: (T-3) path `"bad\x00.a2l"` -> raises `ValueError`; (T-4) path `b"a.a2l"` -> raises `ValueError`; (T-5) 200-byte file with max_bytes `100` -> raises `ValueError("A2L file exceeds size limit of 100 bytes")`; (T-6) max_bytes `True` -> raises `ValueError`

A2LReport.to_dict
req: R-A2L-001
in: A2LReport self
out: dict[str, Any] payload
func: converts the A2LReport tree into strict RFC 8259 JSON-compatible Python dicts/lists with finite numbers and no Path or set objects
module: src/folio_a2l/model.py
examples: (T-7) A2LReport with project_name `"Demo"` -> `json.dumps(report.to_dict(), allow_nan=False)` succeeds and `payload["project_name"] == "Demo"`

strip_a2l_comments
req: R-A2L-001, R-A2L-015
in: str text
out: tuple[str, list[tuple[int | None, str]]] stripped_and_errors
func: single-pass linear scanner that removes `/* ... */` and `// ...` outside double-quoted strings (honoring `\"` escapes), preserves newlines and replaces inline block comments with a space for token separation, and reports unterminated block comments with 1-based line number
module: src/folio_a2l/parser.py
examples: (T-8) text `'A/*c*/B "keep \\" /* in */" // tail\nC'` -> stripped `'A B "keep \\" /* in */" \nC'`, errors `[]`; (T-9) text `'line1\nA /* unclosed'` -> errors `[(2, "Unterminated block comment")]`

build_section_tree
req: R-A2L-002, R-A2L-015
in: str text; int max_depth = 32; int max_errors = 200
out: tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]] tree_errors_counts
func: iteratively parses `/begin <NAME>` and `/end <NAME>` outside quoted strings storing only each section's own lines plus 1-based line_start and line_end, sanitizes section names and tallies section_counts, enforces max_depth without recursion error, and caps parse errors at max_errors with a truncation notice
module: src/folio_a2l/parser.py
examples: (T-10) PROJECT containing MODULE with `"see /end MODULE"` in quotes -> 1 root PROJECT with child MODULE and exact 1-based lines; (T-11) 35-level nested `/begin` -> no RecursionError and parse error with 1-based line

flatten_sections
req: R-A2L-002
in: list[dict[str, Any]] sections
out: list[dict[str, Any]] flat_sections
func: iteratively returns every section dict in pre-order depth-first sequence without recursion
module: src/folio_a2l/parser.py
examples: (T-12) tree `[PROJECT -> [HEADER, MODULE]]` -> `[PROJECT, HEADER, MODULE]`

extract_metadata
req: R-A2L-001, R-A2L-016
in: str raw_text; list[dict[str, Any]] flat_sections
out: dict[str, Any] metadata
func: extracts and sanitizes ASAP2_VERSION, PROJECT name/comment, HEADER comment/version/project_no, MODULE name, MOD_COMMON settings, and MOD_PAR settings including SYSTEM_CONSTANT list
module: src/folio_a2l/parser.py
examples: (T-13) BOM-prefixed ASAP2 1.71 text with MOD_COMMON `BYTE_ORDER MSB_LAST` and `SYSTEM_CONSTANT "K1" "3.5"` -> `asap2_version == "1.71"`, `mod_common["BYTE_ORDER"] == "MSB_LAST"`, `"K1 = 3.5"` in `mod_par["system_constants"]`

extract_memory_segments
req: R-A2L-003
in: list[dict[str, Any]] flat_sections
out: list[dict[str, Any]] seg_defs
func: parses MEMORY_SEGMENT sections with base >= 0, size > 0, and base + size <= 2**32 into sanitized dicts sorted by base address
module: src/folio_a2l/parser.py
examples: (T-14) segments at `0x810000` (64K) and `0x16000` (2K) plus invalid size `0` -> 2 sorted dicts starting with `0x16000`

extract_compu_and_layouts
req: R-A2L-007
in: list[dict[str, Any]] flat_sections; list[str] file_lines
out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]] compu_tabs_layouts
func: extracts sanitized COMPU_METHOD definitions (IDENTICAL, LINEAR, RAT_FUNC, FORM, TAB_INTP, TAB_NOINTP, TAB_VERB, rejecting non-finite coeffs) linked with COMPU_TAB/VTAB/VTAB_RANGE entries and RECORD_LAYOUT definitions with fields, elem_size, and bounded sanitized raw snippets
module: src/folio_a2l/parser.py
examples: (T-15) LINEAR `COEFFS_LINEAR 2.5 -10` + TAB_VERB `VT_MODE` -> formula `"phys = 2.5 * raw + -10"`, linked enum entries

extract_symbols
req: R-A2L-004, R-A2L-005
in: list[dict[str, Any]] flat_sections; list[str] file_lines; dict[str, str] mod_common; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw
out: list[dict[str, Any]] raw_symbols
func: extracts sanitized CHARACTERISTIC (VALUE, VAL_BLK, CURVE, MAP, CUBOID, CUBE_4, CUBE_5, ASCII plus AXIS_DESCR summaries and axis_compu_refs), MEASUREMENT (with ECU_ADDRESS and MATRIX_DIM), and AXIS_PTS records with sanitized raw snippets capped at 24 lines and 4096 chars
module: src/folio_a2l/parser.py
examples: (T-16) CHARACTERISTIC CURVE at `0x810300` with AXIS_DESCR referencing `CM_RPM` -> `kind == "CURVE"`, `axis_compu_refs == ("CM_RPM",)`, `len(raw_snippet) <= 4096`; (T-17) MEASUREMENT UWORD with `MATRIX_DIM 4 2` -> `length == 16`

extract_hierarchy
req: R-A2L-006
in: list[dict[str, Any]] flat_sections
out: tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]] hierarchy_and_maps
func: extracts sanitized GROUP and FUNCTION HierarchyNodes and builds reverse symbol-to-groups and symbol-to-functions maps
module: src/folio_a2l/parser.py
examples: (T-18) GROUP `G_Root` (ROOT, REF_CHARACTERISTIC `K_Gain`) and FUNCTION `F_Ctrl` (DEF_CHARACTERISTIC `K_Gain`) -> `sym_groups["K_Gain"] == ["G_Root"]` and `sym_funcs["K_Gain"] == ["F_Ctrl"]`

extract_protocol
req: R-A2L-008
in: list[dict[str, Any]] flat_sections; dict[str, int] section_counts
out: ProtocolReport protocol
func: detects A2ML presence, counts IF_DATA blocks, extracts sanitized PROTOCOL_LAYER summary, XCP_ON_CAN IDs and hex-to-decimal baudrate, DAQ summary, EVENT entries, and ASAP2 1.7 TYPEDEF/INSTANCE/BLOB/TRANSFORMER inventory
module: src/folio_a2l/parser.py
examples: (T-19) XCP_ON_CAN `BAUDRATE 0x7A120` + 2 EVENTs + 1 BLOB -> `xcp_can["BAUDRATE"] == "500,000 bps (0x7A120)"`, `len(events) == 2`, `blob_count == 1`

audit_a2l_data
req: R-A2L-003, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012
in: list[dict[str, Any]] raw_symbols; list[dict[str, Any]] seg_defs; list[HierarchyNode] groups; list[HierarchyNode] functions; dict[str, list[str]] sym_groups; dict[str, list[str]] sym_funcs; dict[str, dict[str, Any]] compu_methods_raw; dict[str, dict[str, Any]] record_layouts_raw; list[tuple[int | None, str]] parse_errors
out: tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]] audited
func: computes clamped interval-union segment occupancy and memory_region classification, merges unmapped addresses within 4096-byte gap, performs O(N log N) sweep-line overlap detection on positive addresses (capping findings at 200 and peers at 16), checks case-insensitive duplicates, broken refs, missing non-sentinel COMPU/RECORD_LAYOUT (counting axis_compu_refs), and orphan definitions, sorting findings by (severity_rank, code, symbol, line or 0, message)
module: src/folio_a2l/audit.py
examples: (T-20) two 4-byte symbols at `0x810000` and `0x810002` in segment `0x810000..0x810100` -> `occupied_bytes == 6`, segment `overlap_count == 2`, `ADDR_OVERLAP` emitted; (T-21) `NO_COMPU_METHOD` ignored, unused `CM_ORPHAN` emits INFO `ORPHAN_COMPU`, missing `RL_NONE` emits ERROR `MISSING_LAYOUT` sorted before INFO

analyze_a2l
req: R-A2L-001, R-A2L-002, R-A2L-003, R-A2L-004, R-A2L-005, R-A2L-006, R-A2L-007, R-A2L-008, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012, R-A2L-013, R-A2L-014, R-A2L-015, R-A2L-016
in: str | os.PathLike[str] path; int max_bytes = 67108864
out: A2LReport report
func: validates input path via validate_input_path, reads bounded binary content up to max_bytes + 1 bytes (raising ValueError on overflow), decodes UTF-8 with replacement, strips BOM, runs comment stripping, section tree parsing, metadata/segment/compu/layout/symbol/hierarchy/protocol extractors, and audit_a2l_data, returning a fully sanitized strict-JSON-safe A2LReport
module: src/folio_a2l/audit.py
examples: (T-22) BOM-prefixed ASAP2 1.71 sample file -> `report.asap2_version == "1.71"`, segments populated, `json.dumps(report.to_dict(), allow_nan=False)` succeeds; (T-23) oversize file -> raises `ValueError("A2L file exceeds size limit of <limit> bytes")`
