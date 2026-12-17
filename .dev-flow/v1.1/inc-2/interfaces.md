# Shared Interfaces — folio-a2l v1.1 inc-2 (Standalone S19/HEX Parser & Symbol Value Decoder)

## Invariants
- `src/folio_a2l/firmware.py` is 100% pure Python stdlib + `folio_a2l.model` ONLY: zero imports of `textual`, `rich`, `folio`, or `s19_app`.
- Add `"firmware.py"` to `NON_UI_FILENAMES` and the runtime subprocess import guard in `tests/test_law_guards.py`.
- Zero `eval()` / `exec()` / `ast.literal_eval()` on untrusted A2L `FORM` formulas or firmware strings.
- Every text-mode I/O call (if any) uses explicit `encoding="utf-8"`; binary reads use `"rb"` with post-open `os.fstat(fh.fileno())` regular-file verification and bounded `fh.read(max_bytes + 1)`.
- Unpaired `A2LReport.to_dict()` omits `"firmware"` so 100% of v1.0 JSON/HTML/MD/CSV contracts remain byte-for-byte backward compatible.

## Public Constants (`src/folio_a2l/firmware.py`)
- `SUPPORTED_SREC_EXTENSIONS: frozenset[str] = frozenset({".s19", ".s28", ".s37", ".srec", ".mot"})`
- `SUPPORTED_IHEX_EXTENSIONS: frozenset[str] = frozenset({".hex", ".ihex"})`
- `SUPPORTED_FIRMWARE_EXTENSIONS: frozenset[str] = SUPPORTED_SREC_EXTENSIONS | SUPPORTED_IHEX_EXTENSIONS`
- `DEFAULT_MAX_FIRMWARE_BYTES: int = 67_108_864` (64 MiB)
- `MAX_FIRMWARE_BYTES_CAP: int = 1 << 30` (1 GiB)
- `MAX_FIRMWARE_DECODED_BYTES: int = 67_108_864` (64 MiB)
- `MAX_RAW_HEX_BYTES: int = 16`
- `MAX_ARRAY_PREVIEW_ELEMENTS: int = 8`
- `MAX_ASCII_DECODE_BYTES: int = 256`

## Data Models (`src/folio_a2l/firmware.py`)
- `@dataclass(frozen=True, slots=True) class FirmwareSegment:`
  - `start: int` (non-negative 32-bit start address)
  - `data: bytes` (non-empty contiguous payload)
  - Properties: `size -> int` (`len(self.data)`), `end -> int` (`self.start + len(self.data)`)
- `@dataclass(frozen=True, slots=True) class FirmwareImage:`
  - `path: str` (sanitized resolved path string)
  - `filename: str` (sanitized basename)
  - `fmt: str` (`"srec"` or `"ihex"`)
  - `size_bytes: int`
  - `segments: tuple[FirmwareSegment, ...]` (strictly ascending, non-overlapping, merged)
  - `header: str` (sanitized S0 ASCII header or `""`)
  - `start_address: int | None` (execution entry address from S7/S8/S9 or IHEX 03/05)
  - `record_count: int` (count of valid data records parsed)
  - `overlap_count: int` (count of overlapping data records encountered)
  - `checksum_errors: int` (count of skipped bad-checksum records under `strict_checksum=False`)
  - `warnings: tuple[str, ...]` (sanitized parse/overlap/count/EOF warnings, capped at `MAX_PARSE_ERRORS`)
  - Properties:
    - `total_data_bytes -> int`
    - `min_address -> int | None`
    - `max_address -> int | None` (exclusive end address of last segment, or `None` if empty)
  - Method: `read_bytes(self, address: int, length: int) -> tuple[bytes | None, int]`
    - O(log S) lookup via `bisect` over segment start addresses.
    - Rejects invalid (`bool`, non-`int`, `< 0`) `address` or `length <= 0` returning `(None, 0)`.
    - Computes exact `present_bytes` overlapping `[address, address + length)`.
    - Returns `(full_bytes, length)` when `present_bytes == length`, else `(None, present_bytes)`.
- `@dataclass(frozen=True, slots=True) class SymbolValueReport:`
  - `name: str`
  - `status: str` (`"MAPPED" | "PARTIAL" | "MISSING" | "NO_ADDR"`)
  - `address: int | None`
  - `expected_bytes: int`
  - `present_bytes: int`
  - `erased_ff: bool`
  - `raw_hex: str` (uppercase space-separated hex preview capped to `MAX_RAW_HEX_BYTES` bytes + `" …"` if truncated)
  - `raw_value: int | float | str | None`
  - `physical_value: float | None` (finite `float` only, never `NaN`/`Inf`)
  - `physical_text: str` (sanitized verbal/enum label or ASCII string text)
  - `unit: str` (sanitized unit from symbol or matched `COMPU_METHOD`)
  - `display_value: str` (concise sanitized single-line display string for TUI/HTML/MD/CSV)
  - `sample_values: tuple[str, ...]` (up to `MAX_ARRAY_PREVIEW_ELEMENTS` formatted values for array/curve/map/axis symbols)
- `@dataclass(frozen=True, slots=True) class FirmwarePairingSummary:`
  - `firmware_path: str`
  - `firmware_filename: str`
  - `firmware_format: str` (`"srec"` or `"ihex"`)
  - `size_bytes: int`
  - `total_data_bytes: int`
  - `segment_count: int`
  - `min_address: int | None`
  - `max_address: int | None`
  - `start_address: int | None`
  - `header: str`
  - `record_count: int`
  - `overlap_count: int`
  - `checksum_errors: int`
  - `warnings: tuple[str, ...]`
  - `mapped_symbols: int`
  - `partial_symbols: int`
  - `missing_symbols: int`
  - `no_addr_symbols: int`
  - `erased_ff_symbols: int`
  - `decoded_symbols: int`
  - `coverage_pct: float` (finite percentage `0.0..100.0` of addressable symbols that are `MAPPED`; `0.0` if 0 addressable)
  - `symbol_values: dict[str, SymbolValueReport]` (ordered by `report.symbols`)

## Public Functions (`src/folio_a2l/firmware.py`)
- `parse_firmware_file(path: object, *, max_bytes: int = DEFAULT_MAX_FIRMWARE_BYTES, strict_checksum: bool = True) -> FirmwareImage`
  - Validates `max_bytes` (`int`, not `bool`, `1 <= max_bytes <= MAX_FIRMWARE_BYTES_CAP`) and `path` (non-empty `str` or `str` `PathLike`, zero control chars, exists -> else `FileNotFoundError`, regular file before & after `open(..., "rb")` via `os.fstat`, size `<= max_bytes` via stat & bounded `read(max_bytes + 1)` -> else `ValueError`).
  - Auto-detects format from extension (case-insensitive) or content prefix (`S[0-9]` -> `"srec"`, `:` -> `"ihex"`).
  - Parses Motorola S-record (`S0/S1/S2/S3/S5/S6/S7/S8/S9`) or Intel HEX (`00/01/02/03/04/05`), enforces decoded payload cap (`<= MAX_FIRMWARE_DECODED_BYTES`) and 32-bit address bounds (`0 <= addr` and `addr + len <= 1 << 32`), merges contiguous segments with latest-record overlap overwrite + warning, and returns immutable `FirmwareImage`.
- `pair_report_with_firmware(report: A2LReport, image: FirmwareImage) -> FirmwarePairingSummary`
  - Pure, non-mutating coverage and value decoding pass over `report.symbols`, resolving symbol or `report.mod_common["BYTE_ORDER"]` endianness (`MSB_FIRST` big-endian, `MSB_LAST`/default little-endian) and `COMPU_METHOD` conversions (`IDENTICAL`, `LINEAR`, `RAT_FUNC`, `TAB_VERB`, `TAB_INTP`, `TAB_NOINTP`; never evaluates `FORM`).
- `attach_firmware(report: A2LReport, image: FirmwareImage) -> A2LReport`
  - Computes `summary = pair_report_with_firmware(report, image)` and returns a new `A2LReport` copy via `dataclasses.replace(report, firmware=summary)` without mutating `report`.

## Model Extension (`src/folio_a2l/model.py`)
- `A2LReport` adds one optional field at the end: `firmware: Any | None = None`.
- `A2LReport.to_dict()` serializes all fields via `_to_json_safe(self)`, omitting the `"firmware"` key when `self.firmware is None` so unpaired reports match the v1.0 schema identically, and emitting `"firmware": _to_json_safe(self.firmware)` (strict RFC 8259 JSON, `allow_nan=False`) when paired.
