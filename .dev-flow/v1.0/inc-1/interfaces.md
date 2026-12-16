# Shared Interfaces — folio-a2l inc-1

## Public Constants (`src/folio_a2l/model.py`)
- `DEFAULT_MAX_A2L_BYTES: int = 67_108_864` (64 MiB)
- `MAX_SECTION_DEPTH: int = 32`
- `MAX_SNIPPET_LINES: int = 24`
- `MAX_OVERLAP_FINDINGS: int = 200`
- `SEVERITY_RANK: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}`

## Frozen Data Records (`src/folio_a2l/model.py`)
All frozen `@dataclass(frozen=True, slots=True)` except `A2LReport` (`@dataclass(slots=True)` with `to_dict() -> dict[str, Any]`):
- `MemorySegmentReport(name, usage, kind, base, size, end, offset, tag_count, occupied_bytes, occupancy_pct, overlap_count, line_start, line_end)`
- `SymbolReport(name, section, kind, address, length, datatype, unit, lower_limit, upper_limit, compu_method, record_layout, memory_region, segment_name, endian, access, virtual, symbol_link, display_identifier, description, axes, groups, functions, overlap_count, overlap_with, issue_codes, line_start, line_end, raw_snippet)`
- `HierarchyNode(kind, name, description, is_root, children, def_chars, ref_chars, in_meas, out_meas, ref_meas, line_start, line_end)`
- `CompuMethodReport(name, conversion_type, format_str, unit, formula_summary, tab_ref, tab_entries, ref_count, unused, line_start, line_end, raw_snippet)`
- `RecordLayoutReport(name, deposit_summary, byte_order, fields, ref_count, unused, line_start, line_end, raw_snippet)`
- `ProtocolReport(has_a2ml, if_data_count, protocol_layer, xcp_can, daq_summary, events, typedef_count, instance_count, blob_count, transformer_count, advanced_items)`
- `AuditFinding(severity, code, symbol, address, line, message)`
- `A2LReport(filename, path, size_bytes, line_count, parse_ms, asap2_version, project_name, project_comment, header_comment, header_version, project_no, module_name, mod_common, mod_par, section_counts, kind_counts, region_counts, segments, unmapped_ranges, symbols, groups, functions, compu_methods, record_layouts, protocol, findings)`

## Module Contracts
- `folio_a2l.model.sanitize_text(raw: object, *, max_len: int | None = None, multiline: bool = False) -> str`
  - Strips ANSI CSI/OSC/ESC sequences, C0/C1 controls (preserving `\n` only when `multiline=True`), and Unicode bidi overrides (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`).
- `folio_a2l.model.validate_input_path(path: object, *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> tuple[Path, int]`
  - Validates `max_bytes > 0` (non-bool int), `path` is `str | os.PathLike` with zero embedded NUL or C0/C1 control chars, file exists, is a regular file (not a directory), and `stat().st_size <= max_bytes`.
  - Raises `ValueError` on bad type, control chars, directory, non-positive `max_bytes`, or oversize (`f"A2L file exceeds size limit of {max_bytes} bytes"`); raises `FileNotFoundError` when missing.
- `folio_a2l.parser.strip_a2l_comments(text: str) -> tuple[str, list[str]]`
  - Strips `/* ... */` and `// ...` outside double-quoted strings while preserving newlines (so 1-based line numbers stay exact!) and reports unterminated `/*` block comments in errors list.
- `folio_a2l.parser.build_section_tree(text: str, *, max_depth: int = MAX_SECTION_DEPTH) -> tuple[list[dict[str, Any]], list[str], dict[str, int]]`
  - Tokenizes `/begin <NAME>` and `/end <NAME>` across comment-stripped lines, enforces `max_depth` cleanly without recursion error, tracks `start_line` and `end_line` (1-based), emits parse errors for depth overflow, mismatched/stray `/end`, and unclosed `/begin`.
- `folio_a2l.parser.extract_memory_segments(flat_sections: list[dict[str, Any]]) -> list[dict[str, Any]]`
- `folio_a2l.parser.extract_compu_and_layouts(flat_sections: list[dict[str, Any]], file_lines: list[str]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]`
- `folio_a2l.parser.extract_symbols(flat_sections: list[dict[str, Any]], file_lines: list[str], mod_common: dict[str, str], compu_methods_raw: dict[str, dict[str, Any]], record_layouts_raw: dict[str, dict[str, Any]]) -> list[dict[str, Any]]`
- `folio_a2l.parser.extract_hierarchy(flat_sections: list[dict[str, Any]]) -> tuple[list[HierarchyNode], list[HierarchyNode], dict[str, list[str]], dict[str, list[str]]]`
- `folio_a2l.parser.extract_protocol(flat_sections: list[dict[str, Any]], section_counts: dict[str, int]) -> ProtocolReport`
- `folio_a2l.audit.audit_a2l_data(raw_symbols, seg_defs, groups, functions, compu_methods_raw, compu_tabs_raw, record_layouts_raw, parse_errors, file_lines, mod_common) -> tuple[list[MemorySegmentReport], list[dict[str, Any]], list[SymbolReport], list[CompuMethodReport], list[RecordLayoutReport], list[AuditFinding]]`
- `folio_a2l.audit.analyze_a2l(path: str | os.PathLike[str], *, max_bytes: int = DEFAULT_MAX_A2L_BYTES) -> A2LReport`

## File Ownership Groups (for E4)
- Group A (`core-parse`): `src/folio_a2l/model.py`, `src/folio_a2l/parser.py`
- Group B (`core-audit`): `src/folio_a2l/audit.py`
