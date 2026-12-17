# folio-a2l v1.1 inc-2 graph

## Nodes

FirmwareSegment
req: R-FW-001, R-FW-002, R-FW-004, R-FW-005
in: int start; bytes data
out: FirmwareSegment segment
func: immutable validated contiguous firmware address segment rejecting bool/negative start, empty data, or 32-bit overflow and exposing start, data, size, and exclusive end address
module: src/folio_a2l/firmware.py
examples: (T-501) `FirmwareSegment(start=0x8000, data=b"\x01\x02\x03\x04")` -> `size == 4`, `end == 0x8004`; `FirmwareSegment(start=0xFFFFFFFF, data=b"\x01\x02")` raises `ValueError`

FirmwareImage
req: R-FW-001, R-FW-002, R-FW-005
in: str path; str filename; str fmt; int size_bytes; tuple[FirmwareSegment, ...] segments; str header; int | None start_address; int record_count; int overlap_count; int checksum_errors; tuple[str, ...] warnings
out: FirmwareImage image
func: immutable parsed firmware image with precomputed O(log S) bisect/prefix tables supporting read_bytes(address, length) and zero-copy is_erased_ff(address, length)
module: src/folio_a2l/firmware.py
examples: (T-502) `img.read_bytes(0x8000, 4)` -> `(b"\x01\x02\x03\x04", 4)`; `img.read_bytes(0x8002, 4)` across gap -> `(None, 2)`; `img.is_erased_ff(0x8100, 4)` -> `True` for `b"\xff"*4`

SymbolValueReport
req: R-FW-005, R-FW-006, R-FW-007
in: str name; str status; int | None address; int expected_bytes; int present_bytes; bool erased_ff; str raw_hex; int | float | str | None raw_value; float | None physical_value; str physical_text; str unit; str display_value; tuple[str, ...] sample_values
out: SymbolValueReport value
func: immutable per-symbol firmware coverage and finite decoded raw/physical value record with bounded hex preview and U+2028/U+2029-safe display string
module: src/folio_a2l/firmware.py
examples: (T-503) `SymbolValueReport` for UWORD raw `4000` with RAT_FUNC `COEFFS 0 4 0 0 0 1` -> `status == "MAPPED"`, `raw_value == 4000`, `physical_value == 1000.0`, `display_value == "1000 rpm"`

FirmwarePairingSummary
req: R-FW-005, R-FW-008
in: str firmware_path; str firmware_filename; str firmware_format; int size_bytes; int total_data_bytes; int segment_count; int | None min_address; int | None max_address; int | None start_address; str header; int record_count; int overlap_count; int checksum_errors; tuple[str, ...] warnings; int mapped_symbols; int partial_symbols; int missing_symbols; int no_addr_symbols; int erased_ff_symbols; int decoded_symbols; float coverage_pct; dict[str, SymbolValueReport] symbol_values; dict[str, SymbolValueReport] duplicate_symbol_values
out: FirmwarePairingSummary summary
func: immutable aggregate firmware pairing coverage metrics and per-symbol decoded value mapping with duplicate-symbol index fallback via value_for(index, name)
module: src/folio_a2l/firmware.py
examples: (T-504) 2 mapped + 1 missing + 1 no-addr symbols -> `mapped_symbols == 2`, `missing_symbols == 1`, `no_addr_symbols == 1`, `coverage_pct == 66.67`; duplicate symbol at index 3 retrieved via `summary.value_for(3, "DupSym")`

parse_firmware_file
req: R-FW-001, R-FW-002, R-FW-003, R-FW-004
in: object path; int max_bytes = 67108864; bool strict_checksum = True
out: FirmwareImage image
func: validates path, strict_checksum, and regular-file bounds pre- and post-open via Path.open("rb") + fstat + bounded read, strips optional UTF-8 BOM, auto-detects S-record or Intel HEX, enforces strict ASCII hex without whitespace, exact byte counts, checksums, decoded payload/segment/32-bit caps, and O(N log N + B) merging with capped warnings
module: src/folio_a2l/firmware.py
examples: (T-505) S3 at `0x00810000` + S0 header + S7 start -> `fmt == "srec"`, `segments[0].start == 0x00810000`; IHEX `04` `0081` + `00` `0000` + `01` -> `fmt == "ihex"`, `segments[0].start == 0x00810000`; embedded whitespace hex or bad checksum raises `ValueError`

pair_report_with_firmware
req: R-FW-005, R-FW-006, R-FW-007
in: A2LReport report; FirmwareImage image
out: FirmwarePairingSummary summary
func: computes O(log S) byte coverage, zero-copy erased 0xFF detection, bounded hex preview, record-layout inline axis offset resolution, endian-aware scalar/ASCII/bounded-8-element array decoding, and exact COMPU_METHOD physical conversion with finite-only raw/physical outputs and zero FORM eval without mutating report
module: src/folio_a2l/firmware.py
examples: (T-506) `pair_report_with_firmware(report, img)` decodes MSB_FIRST UWORD `0x0FA0` via `RAT_FUNC` to `1000.0`, sets `raw_value=None` on erased `0xFFFFFFFF` `FLOAT32_IEEE`, skips `STD_AXIS` prefix bytes on `CURVE`, caps 32-element `MAP` to 8 samples, and keeps `report.firmware is None`

attach_firmware
req: R-FW-008
in: A2LReport report; FirmwareImage image
out: A2LReport paired_report
func: pairs report with image via pair_report_with_firmware and returns a shallow copy of report with firmware populated while leaving original report unchanged
module: src/folio_a2l/firmware.py
examples: (T-507) `paired = attach_firmware(report, img)` -> `paired is not report`, `report.firmware is None`, `paired.firmware.firmware_format in ("srec", "ihex")`

CompuMethodReport
req: R-FW-006
in: str name; str conversion_type; str format_str; str unit; str formula_summary; str tab_ref; tuple[str, ...] tab_entries; int ref_count; bool unused; int line_start; int line_end; str raw_snippet; tuple[float, ...] coeffs = ()
out: CompuMethodReport compu
func: extends CompuMethodReport with optional exact numeric coeffs tuple preserving full float precision for LINEAR (2 floats) and RAT_FUNC (6 floats)
module: src/folio_a2l/model.py
examples: (T-508) `CompuMethodReport(..., coeffs=(0.0, 3.0, 0.0, 0.0, 0.0, 1.0)).coeffs == (0.0, 3.0, 0.0, 0.0, 0.0, 1.0)`

A2LReport
req: R-FW-008
in: str filename; Any | None firmware = None
out: dict[str, Any] payload
func: extends A2LReport with optional firmware field serialized uniformly via to_dict() as null when unpaired and strict RFC 8259 JSON-safe object when paired
module: src/folio_a2l/model.py
examples: (T-509) `A2LReport().to_dict()["firmware"] is None`; `attach_firmware(report, img).to_dict()["firmware"]` serializes with `json.dumps(..., allow_nan=False)`

extract_compu_and_layouts
req: R-FW-006
in: list[dict[str, Any]] flat_sections; list[str] file_lines
out: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]] extracted
func: populates exact parsed numeric coeffs tuple (from COEFFS_LINEAR or COEFFS after comment stripping and independent of 24-line snippet cap) in each COMPU_METHOD raw dict
module: src/folio_a2l/parser.py
examples: (T-510) `COMPU_METHOD` with commented fake `/* COEFFS 0 99 ... */` and real `COEFFS 0 3 0 0 0 1` after 25 comment lines yields `coeffs == (0.0, 3.0, 0.0, 0.0, 0.0, 1.0)`

audit_a2l_data
req: R-FW-006
in: dict[str, Any] parsed
out: A2LReport report
func: forwards exact parsed coeffs tuple from extracted COMPU_METHOD raw dicts onto CompuMethodReport instances
module: src/folio_a2l/audit.py
examples: (T-511) `analyze_a2l(path)` preserves exact `cm.coeffs` tuple on every LINEAR and RAT_FUNC CompuMethodReport
