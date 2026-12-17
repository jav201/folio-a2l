# folio-a2l v1.1 inc-2 graph

## Nodes

FirmwareSegment
req: R-FW-001, R-FW-002, R-FW-005
in: int start; bytes data
out: FirmwareSegment segment
func: immutable contiguous firmware address segment exposing start, data, size, and exclusive end address
module: src/folio_a2l/firmware.py
examples: (T-501) `FirmwareSegment(start=0x8000, data=b"\x01\x02\x03\x04")` -> `size == 4`, `end == 0x8004`

FirmwareImage
req: R-FW-001, R-FW-002, R-FW-005
in: str path; str filename; str fmt; int size_bytes; tuple[FirmwareSegment, ...] segments; str header; int | None start_address; int record_count; int overlap_count; int checksum_errors; tuple[str, ...] warnings
out: FirmwareImage image
func: immutable parsed firmware image with sorted non-overlapping segments and O(log S) bisect read_bytes(address, length) returning (bytes | None, present_bytes)
module: src/folio_a2l/firmware.py
examples: (T-502) `img.read_bytes(0x8000, 4)` -> `(b"\x01\x02\x03\x04", 4)`; `img.read_bytes(0x8002, 4)` across gap -> `(None, 2)`; `img.read_bytes(0x9000, 4)` -> `(None, 0)`

SymbolValueReport
req: R-FW-005, R-FW-006, R-FW-007
in: str name; str status; int | None address; int expected_bytes; int present_bytes; bool erased_ff; str raw_hex; int | float | str | None raw_value; float | None physical_value; str physical_text; str unit; str display_value; tuple[str, ...] sample_values
out: SymbolValueReport value
func: immutable per-symbol firmware coverage and decoded raw/physical value record with bounded hex preview and display string
module: src/folio_a2l/firmware.py
examples: (T-503) `SymbolValueReport` for UWORD raw `4000` with RAT_FUNC `COEFFS 0 4 0 0 0 1` -> `status == "MAPPED"`, `raw_value == 4000`, `physical_value == 1000.0`, `display_value == "1000 rpm"`

FirmwarePairingSummary
req: R-FW-005, R-FW-008
in: str firmware_path; str firmware_filename; str firmware_format; int size_bytes; int total_data_bytes; int segment_count; int | None min_address; int | None max_address; int | None start_address; str header; int record_count; int overlap_count; int checksum_errors; tuple[str, ...] warnings; int mapped_symbols; int partial_symbols; int missing_symbols; int no_addr_symbols; int erased_ff_symbols; int decoded_symbols; float coverage_pct; dict[str, SymbolValueReport] symbol_values
out: FirmwarePairingSummary summary
func: immutable aggregate firmware pairing coverage metrics and per-symbol decoded value mapping ready for JSON, TUI, and report export
module: src/folio_a2l/firmware.py
examples: (T-504) 2 mapped + 1 missing + 1 no-addr symbols -> `mapped_symbols == 2`, `missing_symbols == 1`, `no_addr_symbols == 1`, `coverage_pct == 66.67`

parse_firmware_file
req: R-FW-001, R-FW-002, R-FW-003, R-FW-004
in: object path; int max_bytes = 67108864; bool strict_checksum = True
out: FirmwareImage image
func: validates path and regular-file bounds pre- and post-open, auto-detects S-record or Intel HEX via extension or prefix sniff, validates byte counts and checksums, enforces payload and 32-bit address caps, merges contiguous segments with overlap warnings, and returns FirmwareImage
module: src/folio_a2l/firmware.py
examples: (T-505) S3 at `0x00810000` + S0 header + S7 start -> `fmt == "srec"`, `segments[0].start == 0x00810000`; IHEX `04` `0081` + `00` `0000` + `01` -> `fmt == "ihex"`, `segments[0].start == 0x00810000`; bad checksum raises `ValueError`

pair_report_with_firmware
req: R-FW-005, R-FW-006, R-FW-007
in: A2LReport report; FirmwareImage image
out: FirmwarePairingSummary summary
func: computes logarithmic byte coverage, erased 0xFF detection, bounded hex preview, endian-aware scalar/ASCII/bounded-array raw decoding, and safe COMPU_METHOD physical conversion (never evaluating FORM) without mutating report
module: src/folio_a2l/firmware.py
examples: (T-506) `pair_report_with_firmware(report, img)` decodes MSB_FIRST UWORD `0x0FA0` (`4000`) via `RAT_FUNC` to `1000.0`, flags `0xFFFF` as `erased_ff=True`, caps 32-element MAP to `len(sample_values) == 8`, and keeps `report.firmware is None`

attach_firmware
req: R-FW-008
in: A2LReport report; FirmwareImage image
out: A2LReport paired_report
func: pairs report with image via pair_report_with_firmware and returns a shallow copy of report with firmware populated while leaving original report unchanged
module: src/folio_a2l/firmware.py
examples: (T-507) `paired = attach_firmware(report, img)` -> `paired is not report`, `report.firmware is None`, `paired.firmware.firmware_format in ("srec", "ihex")`

A2LReport
req: R-FW-008
in: str filename; Any | None firmware = None
out: dict[str, Any] payload
func: extends A2LReport with optional firmware field and updates to_dict() to omit firmware key when None and emit strict RFC 8259 JSON-safe firmware data when paired
module: src/folio_a2l/model.py
examples: (T-508) `A2LReport().to_dict()` has `"firmware" not in payload`; `attach_firmware(report, img).to_dict()` has `"firmware"` serializable with `json.dumps(..., allow_nan=False)`
