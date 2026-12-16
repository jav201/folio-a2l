# Shared Interfaces — folio-a2l inc-1

## Public Constants (`src/folio_a2l/model.py`)
- `DEFAULT_MAX_A2L_BYTES: int = 67_108_864` (64 MiB)
- `MAX_SECTION_DEPTH: int = 32`
- `MAX_SNIPPET_LINES: int = 24`
- `MAX_SNIPPET_CHARS: int = 4096`
- `MAX_OVERLAP_FINDINGS: int = 200`
- `MAX_OVERLAP_PEERS: int = 16`
- `MAX_PARSE_ERRORS: int = 200`
- `UNMAPPED_CLUSTER_GAP: int = 0x1000` (4096 bytes)
- `MAX_ADDRESS_SPACE: int = 1 << 32` (`4294967296`)
- `SEVERITY_RANK: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}`

## Typed Frozen Data Records (`src/folio_a2l/model.py`)
All frozen `@dataclass(frozen=True, slots=True)` with immutable `tuple` sequences; `A2LReport` is `@dataclass(slots=True)` with `to_dict() -> dict[str, Any]` guaranteed strict RFC 8259 JSON-serializable (`allow_nan=False` safe, no `Path`, no `set`, no non-finite floats). Note: `inc-4`'s collapsible ASAP2 tree is built directly from `A2LReport`'s domain lists (`segments`, `groups`, `functions`, `compu_methods`, `record_layouts`, `protocol`, `findings`), so `A2LReport` does NOT carry raw section tree dicts.

- `MemorySegmentReport`:
  - `name: str`, `usage: str`, `kind: str`, `base: int`, `size: int`, `end: int`, `offset: int | None`
  - `tag_count: int`, `occupied_bytes: int` (clamped `0 <= occupied_bytes <= size`), `occupancy_pct: float` (`0.0 <= occupancy_pct <= 100.0`)
  - `overlap_count: int` (count of distinct symbols in this segment participating in at least one overlap)
  - `line_start: int`, `line_end: int`
- `SymbolReport`:
  - `name: str`, `section: str` (`CHARACTERISTIC | MEASUREMENT | AXIS_PTS`), `kind: str`
  - `address: int | None`, `length: int | None`, `datatype: str`, `unit: str`
  - `lower_limit: str`, `upper_limit: str`, `compu_method: str`, `record_layout: str`
  - `memory_region: str` (`flash | ram | rom | eeprom | not_in_ecu | unknown`)
  - `segment_name: str` (segment name, `"(unmapped)"`, or `"(no address)"`)
  - `endian: str`, `access: str`, `virtual: bool`, `symbol_link: str`, `display_identifier: str`, `description: str`
  - `axes: tuple[str, ...]`, `axis_compu_refs: tuple[str, ...]`
  - `groups: tuple[str, ...]`, `functions: tuple[str, ...]`
  - `overlap_count: int`, `overlap_with: tuple[str, ...]` (capped at `MAX_OVERLAP_PEERS = 16`)
  - `issue_codes: tuple[str, ...]` (sorted tuple of codes affecting this symbol: `ADDR_OVERLAP`, `UNMAPPED_ADDR`, `MISSING_ADDR`, `DUPLICATE_SYMBOL`, `MISSING_COMPU`, `MISSING_LAYOUT`)
  - `line_start: int`, `line_end: int`, `raw_snippet: str` (sanitized, `<= 24` lines, `<= 4096` chars)
- `HierarchyNode`:
  - `kind: str` (`GROUP | FUNCTION`), `name: str`, `description: str`, `is_root: bool`
  - `children: tuple[str, ...]`, `def_chars: tuple[str, ...]`, `ref_chars: tuple[str, ...]`
  - `in_meas: tuple[str, ...]`, `out_meas: tuple[str, ...]`, `ref_meas: tuple[str, ...]`
  - `line_start: int`, `line_end: int`
- `CompuMethodReport`:
  - `name: str`, `conversion_type: str`, `format_str: str`, `unit: str`, `formula_summary: str`
  - `tab_ref: str`, `tab_entries: tuple[str, ...]`, `ref_count: int`, `unused: bool`
  - `line_start: int`, `line_end: int`, `raw_snippet: str`
- `RecordLayoutReport`:
  - `name: str`, `deposit_summary: str`, `byte_order: str`, `fields: tuple[str, ...]`
  - `ref_count: int`, `unused: bool`, `line_start: int`, `line_end: int`, `raw_snippet: str`
- `ProtocolReport`:
  - `has_a2ml: bool`, `if_data_count: int`, `protocol_layer: str`
  - `xcp_can: dict[str, str]`, `daq_summary: str`, `events: tuple[str, ...]`
  - `typedef_count: int`, `instance_count: int`, `blob_count: int`, `transformer_count: int`
  - `advanced_items: tuple[dict[str, Any], ...]` (each item keys: `kind: str`, `name: str`, `description: str`, `line: int`)
- `AuditFinding`:
  - `severity: str` (`ERROR | WARNING | INFO`), `code: str`, `symbol: str`, `address: int | None`, `line: int | None`, `message: str`
- `A2LReport`:
  - `filename: str`, `path: str`, `size_bytes: int`, `line_count: int`, `parse_ms: float`
  - `asap2_version: str`, `project_name: str`, `project_comment: str`, `header_comment: str`, `header_version: str`, `project_no: str`, `module_name: str`
  - `mod_common: dict[str, str]`, `mod_par: dict[str, Any]` (`system_constants: list[str]` + uppercase key/value strings)
  - `section_counts: dict[str, int]`, `kind_counts: dict[str, int]`, `region_counts: dict[str, int]`
  - `segments: list[MemorySegmentReport]`, `unmapped_ranges: list[dict[str, Any]]` (keys: `start: int`, `end: int`, `count: int`, `sample: list[str]`)
  - `symbols: list[SymbolReport]`, `groups: list[HierarchyNode]`, `functions: list[HierarchyNode]`
  - `compu_methods: list[CompuMethodReport]`, `record_layouts: list[RecordLayoutReport]`
  - `protocol: ProtocolReport`, `findings: list[AuditFinding]`

## Group A -> Group B Intermediate Schemas (Pinned)
1. **Section node dict** (`build_section_tree` / `flatten_sections`):
   - `{"name": str, "meta": str, "lines": list[str], "children": list[dict[str, Any]], "line_start": int, "line_end": int}`
   - `lines` stores ONLY the section's own lines (never duplicating child section lines).
2. **Parse error tuple:** `tuple[int | None, str]` (`(line_1based, sanitized_message)`).
3. **Metadata dict** (`extract_metadata`):
   - `{"asap2_version": str, "project_name": str, "project_comment": str, "header_comment": str, "header_version": str, "project_no": str, "module_name": str, "mod_common": dict[str, str], "mod_par": dict[str, Any]}`
4. **Segment def dict** (`extract_memory_segments`):
   - `{"name": str, "usage": str, "kind": str, "base": int, "size": int, "end": int, "offset": int | None, "line_start": int, "line_end": int}`
5. **Compu / Tab / Layout raw dicts** (`extract_compu_and_layouts`):
   - `compu_methods_raw[name]`: `{"name": str, "conversion_type": str, "format_str": str, "unit": str, "formula_summary": str, "tab_ref": str, "tab_entries": tuple[str, ...], "line_start": int, "line_end": int, "raw_snippet": str}`
   - `compu_tabs_raw[name]`: `{"name": str, "section": str, "entries": tuple[str, ...]}`
   - `record_layouts_raw[name]`: `{"name": str, "deposit_summary": str, "byte_order": str, "fields": tuple[str, ...], "elem_size": int | None, "line_start": int, "line_end": int, "raw_snippet": str}`
6. **Raw symbol dict** (`extract_symbols`):
   - `{"name": str, "section": str, "kind": str, "address": int | None, "length": int | None, "datatype": str, "unit": str, "lower_limit": str, "upper_limit": str, "compu_method": str, "record_layout": str, "endian": str, "access": str, "virtual": bool, "symbol_link": str, "display_identifier": str, "description": str, "axes": tuple[str, ...], "axis_compu_refs": tuple[str, ...], "line_start": int, "line_end": int, "raw_snippet": str}`

## Function Signatures
- `folio_a2l.model.sanitize_text(raw: object, *, max_len: int | None = None, multiline: bool = False) -> str`
  - Normalizes `\r\n`/`\r` to `\n` when `multiline=True`; expands `\t` to `"    "` (`multiline=True`) or `" "` (`multiline=False`); strips 7-bit/8-bit CSI/OSC/DCS/SOS/PM/APC/ESC sequences, C0/C1/DEL (`0x00..0x1f`, `0x7f..0x9f`), and Unicode bidi marks (`\u061c`, `\u200e`, `\u200f`, `\u202a..\u202e`, `\u2066..\u2069`).
- `folio_a2l.model.validate_input_path(path: object, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> tuple[Path, int]`
  - Rejects bool or `<= 0` `max_bytes`, `bytes`/`PathLike[bytes]`, non-path-like objects, embedded NUL/C0/C1/DEL chars, missing paths (`FileNotFoundError`), non-regular files via `stat.S_ISREG` (`ValueError`), and `st_size > max_bytes` (`ValueError(f"A2L file exceeds size limit of {max_bytes} bytes")`).
- `folio_a2l.parser.strip_a2l_comments(text: str) -> tuple[str, list[tuple[int | None, str]]]`
- `folio_a2l.parser.build_section_tree(text: str, *, max_depth: int = MAX_SECTION_DEPTH, max_errors: int = MAX_PARSE_ERRORS) -> tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]]`
- `folio_a2l.parser.flatten_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]`
- `folio_a2l.parser.extract_metadata(raw_text: str, flat_sections: list[dict[str, Any]]) -> dict[str, Any]`
- `folio_a2l.parser.extract_memory_segments(flat_sections: list[dict[str, Any]]) -> list[dict[str, Any]]`
- `folio_a2l.parser.extract_compu_and_layouts(flat_sections: list[dict[str, Any]], file_lines: list[str]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]`
- `folio_a2l.parser.extract_symbols(flat_sections: list[dict[str, Any]], file_lines: list[str], mod_common: dict[str, str], compu_methods_raw: dict[str, dict[str, Any]], record_layouts_raw: dict[str, dict[str, Any]]) -> list[dict[str, Any]]`
- `folio_a2l.parser.extract_hierarchy(flat_sections: list[dict[str, Any]]) -> tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]]`
- `folio_a2l.parser.extract_protocol(flat_sections: list[dict[str, Any]], section_counts: dict[str, int]) -> ProtocolReport`
- `folio_a2l.audit.audit_a2l_data(raw_symbols: list[dict[str, Any]], seg_defs: list[dict[str, Any]], groups: list[HierarchyNode], functions: list[HierarchyNode], sym_groups: dict[str, list[str]], sym_funcs: dict[str, list[str]], compu_methods_raw: dict[str, dict[str, Any]], record_layouts_raw: dict[str, dict[str, Any]], parse_errors: list[tuple[int | None, str]]) -> tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]]`
- `folio_a2l.audit.analyze_a2l(path: str | os.PathLike[str], *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> A2LReport`

## File Ownership Groups (for E4)
- Group A (`core-parse`): `src/folio_a2l/model.py`, `src/folio_a2l/parser.py`
- Group B (`core-audit`): `src/folio_a2l/audit.py`
- Note: `src/folio_a2l/__init__.py` remains untouched in `inc-1` (re-exports and `folio.plugins` v1 entry point are owned by `inc-3`).
