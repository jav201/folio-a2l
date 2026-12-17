# Shared Interfaces — folio-a2l v1.1 inc-2 (Standalone S19/HEX Parser & Symbol Value Decoder)

## Invariants
- `src/folio_a2l/firmware.py` is 100% pure Python stdlib + `folio_a2l.model` ONLY: zero imports of `textual`, `rich`, `folio`, or `s19_app`.
- Add `"firmware.py"` to `NON_UI_FILENAMES` and `import folio_a2l.firmware` to the subprocess guard in `tests/test_law_guards.py` (plus a zero-`rich` assertion in `tests/test_firmware.py`).
- Zero `eval()` / `exec()` / `ast.literal_eval()` on untrusted A2L `FORM` formulas or firmware strings.
- All single-line firmware strings (`header`, `warnings`, `display_value`, `physical_text`, error messages) strip ANSI/C0/C1/DEL/bidi AND Unicode `\u2028`/`\u2029` line/paragraph separators with explicit length caps (`header <= 256`, `warning <= 256`, `display_value <= 160`).
- Every text-mode I/O call (if any) uses explicit `encoding="utf-8"`; binary reads use `resolved.open("rb")` + `os.fstat(fh.fileno())` regular-file AND `fd_st.st_size <= max_bytes` verification + bounded `fh.read(max_bytes + 1)` (matching `audit.py`).
- `A2LReport.to_dict()` emits all `fields(A2LReport)` keys uniformly (`"firmware": None` when unpaired, `"firmware": {...}` when paired), preserving 100% compatibility with v1.0 `test_json_all_top_level_keys_present` (`R-EXP-007`) and strict RFC 8259 JSON (`allow_nan=False`).

## Public Constants (`src/folio_a2l/firmware.py`)
- `SUPPORTED_SREC_EXTENSIONS: frozenset[str] = frozenset({".s19", ".s28", ".s37", ".srec", ".mot"})`
- `SUPPORTED_IHEX_EXTENSIONS: frozenset[str] = frozenset({".hex", ".ihex"})`
- `SUPPORTED_FIRMWARE_EXTENSIONS: frozenset[str] = SUPPORTED_SREC_EXTENSIONS | SUPPORTED_IHEX_EXTENSIONS`
- `DEFAULT_MAX_FIRMWARE_BYTES: int = 67_108_864` (64 MiB)
- `MAX_FIRMWARE_BYTES_CAP: int = 1 << 30` (1 GiB)
- `MAX_FIRMWARE_DECODED_BYTES: int = 67_108_864` (64 MiB)
- `MAX_FIRMWARE_SEGMENTS: int = 65_536`
- `MAX_RAW_HEX_BYTES: int = 16`
- `MAX_ARRAY_PREVIEW_ELEMENTS: int = 8`
- `MAX_ASCII_DECODE_BYTES: int = 256`

## Data Models (`src/folio_a2l/firmware.py`)
- `@dataclass(frozen=True, slots=True) class FirmwareSegment:`
  - `start: int` (validated in `__post_init__`: non-bool `int`, `0 <= start < MAX_ADDRESS_SPACE`)
  - `data: bytes` (validated in `__post_init__`: `bytes`, `len(data) > 0`, `start + len(data) <= MAX_ADDRESS_SPACE`)
  - Properties: `size -> int` (`len(self.data)`), `end -> int` (`self.start + len(self.data)`)
- `@dataclass(frozen=True, slots=True) class FirmwareImage:`
  - `path: str`, `filename: str`, `fmt: str` (`"srec"` or `"ihex"`), `size_bytes: int`
  - `segments: tuple[FirmwareSegment, ...]` (strictly ascending, non-overlapping, merged)
  - `header: str` (sanitized S0 ASCII header `<= 256` chars or `""`)
  - `start_address: int | None`
  - `record_count: int`, `overlap_count: int`, `checksum_errors: int`
  - `warnings: tuple[str, ...]` (sanitized single-line warnings `<= 256` chars each; strictly `len(warnings) <= MAX_PARSE_ERRORS` including any truncation notice)
  - Private precomputed indices (`init=False, repr=False, compare=False`): `_starts`, `_ends`, `_prefix_bytes` for strict `O(log S)` queries.
  - Properties: `total_data_bytes -> int`, `min_address -> int | None`, `max_address -> int | None` (inclusive highest populated byte address `segments[-1].end - 1`, or `None` when empty)
  - Methods:
    - `read_bytes(self, address: int, length: int) -> tuple[bytes | None, int]`: rejects invalid (`bool`/non-`int`/`< 0`) `address` or (`bool`/non-`int`/`<= 0`) `length` returning `(None, 0)`. Uses `O(log S)` bisect + `_prefix_bytes` to compute exact `present_bytes` overlapping `[address, address + length)`. Returns `(full_bytes, length)` when `present_bytes == length`, else `(None, present_bytes)`.
    - `is_erased_ff(self, address: int, length: int) -> bool`: rejects invalid `address`/`length` returning `False`. Returns `True` iff `[address, address + length)` is fully covered and every byte equals `0xFF`, checked via zero-copy `seg.data.count(0xFF, lo, hi) == (hi - lo)`.
- `@dataclass(frozen=True, slots=True) class SymbolValueReport:`
  - `name: str`, `status: str` (`"MAPPED" | "PARTIAL" | "MISSING" | "NO_ADDR"`)
  - `address: int | None`, `expected_bytes: int`, `present_bytes: int`, `erased_ff: bool`
  - `raw_hex: str` (uppercase space-separated hex preview capped to `MAX_RAW_HEX_BYTES` bytes + `" …"` if truncated)
  - `raw_value: int | float | str | None` (strictly finite — non-finite IEEE floats set `raw_value=None`, never `NaN`/`Inf`!)
  - `physical_value: float | None` (strictly finite `float` or `None`)
  - `physical_text: str` (sanitized single-line verbal/enum label, ASCII string, or `"NaN"`/`"+Inf"`/`"-Inf"`)
  - `unit: str` (sanitized single-line unit)
  - `display_value: str` (concise sanitized single-line display string `<= 160` chars)
  - `sample_values: tuple[str, ...]` (up to `MAX_ARRAY_PREVIEW_ELEMENTS` formatted values)
- `@dataclass(frozen=True, slots=True) class FirmwarePairingSummary:`
  - `firmware_path: str`, `firmware_filename: str`, `firmware_format: str` (`"srec"` | `"ihex"`)
  - `size_bytes: int`, `total_data_bytes: int`, `segment_count: int`
  - `min_address: int | None`, `max_address: int | None`, `start_address: int | None`
  - `header: str`, `record_count: int`, `overlap_count: int`, `checksum_errors: int`
  - `warnings: tuple[str, ...]`
  - `mapped_symbols: int`, `partial_symbols: int`, `missing_symbols: int`, `no_addr_symbols: int`, `erased_ff_symbols: int`, `decoded_symbols: int`
  - `coverage_pct: float` (finite `0.0..100.0`, rounded to 2 decimal places)
  - `symbol_values: dict[str, SymbolValueReport]` (first-occurrence-wins, ordered by `report.symbols`)
  - `duplicate_symbol_values: dict[str, SymbolValueReport]` (sparse map from `str(index)` -> `SymbolValueReport` for duplicate-name occurrences after the first; `{}` when all symbol names are unique)
  - Method: `value_for(self, index: int, name: str) -> SymbolValueReport | None` (checks `duplicate_symbol_values.get(str(index))` first, then `symbol_values.get(name)`).

## Public Functions (`src/folio_a2l/firmware.py`)
- `parse_firmware_file(path: object, *, max_bytes: int = DEFAULT_MAX_FIRMWARE_BYTES, strict_checksum: bool = True) -> FirmwareImage`
  - Validates `max_bytes` (`int`, not `bool`, `1 <= max_bytes <= MAX_FIRMWARE_BYTES_CAP`), `strict_checksum` (`bool`), and `path`.
  - Strips optional UTF-8 BOM (`\xef\xbb\xbf`), detects format from extension or first non-empty line prefix, validates strict ASCII hex (`^[0-9A-Fa-f]+$`, even length, zero embedded whitespace), enforces exact record byte counts, checksums, 32-bit bounds, cumulative & merged payload `<= MAX_FIRMWARE_DECODED_BYTES`, and disjoint segment count `<= MAX_FIRMWARE_SEGMENTS`, and merges in `O(N log N + B)` with latest-record overlap overwrite and capped warnings (`<= MAX_PARSE_ERRORS` total).
- `pair_report_with_firmware(report: A2LReport, image: FirmwareImage) -> FirmwarePairingSummary`
  - Pure, non-mutating pairing & decoding pass over `report.symbols`:
    - Negative/non-int/`bool`/`>= MAX_ADDRESS_SPACE` `sym.address` -> `"NO_ADDR"`.
    - `expected_bytes`: `sym.length` when valid positive `int`, else `_DATATYPE_BYTES.get(sym.datatype, 1)`.
    - Endianness: `MSB_FIRST`/`BIG_ENDIAN` -> `">"`; `MSB_LAST`/`LITTLE_ENDIAN`/default -> `"<"`.
    - `COMPU_METHOD`: reads exact `cm.coeffs` first, falling back to comment-stripped `raw_snippet` -> `formula_summary` for synthetic reports; handles `IDENTICAL`, `NO_COMPU_METHOD`, `LINEAR`, `RAT_FUNC` (linear + fractional-linear with zero-denom guard + quadratic raw-only fallback), `TAB_VERB` (exact + range + default), `TAB_INTP` (exact + interp + default/clamp), `TAB_NOINTP` (exact + default); NEVER evaluates `FORM`.
    - Inline `RECORD_LAYOUT` prefix offsets (`NO_AXIS_PTS_*`, `STD_AXIS` `AXIS_PTS_*`) skipped before reading `FNC_VALUES` (for `CURVE`/`MAP`/`VAL_BLK`/`CUBOID`/`CUBE_4`/`CUBE_5`) or `AXIS_PTS_*` (for `AXIS_PTS`), while preserving full-span `present_bytes` and zero-copy `erased_ff`.
    - Erased policy (`F-9`): finite integers decode and append `" [ERASED 0xFF]"`; non-finite floats & all-`0xFF` `ASCII` leave `raw_value=None, physical_value=None, physical_text=""` with `display_value="ERASED (0xFF)"`; NUL-empty `ASCII` -> `raw_value=""`, `physical_text=""`, `display_value='""'`; `decoded_symbols` counts `MAPPED` symbols with `raw_value is not None or bool(sample_values)`.
- `attach_firmware(report: A2LReport, image: FirmwareImage) -> A2LReport`
  - Returns `dataclasses.replace(report, firmware=pair_report_with_firmware(report, image))` without mutating `report`.

## Model & Parser Extensions (`src/folio_a2l/model.py`, `src/folio_a2l/parser.py`, `src/folio_a2l/audit.py`)
- `CompuMethodReport` (`model.py`): adds optional trailing field `coeffs: tuple[float, ...] = ()` (exact 2-tuple for `LINEAR`, 6-tuple for `RAT_FUNC`, `()` otherwise).
- `extract_compu_and_layouts` (`parser.py`) & `audit_a2l_data` (`audit.py`): populate `coeffs` on `CompuMethodReport`.
- `A2LReport` (`model.py`): adds optional trailing field `firmware: Any | None = None`; `A2LReport.to_dict()` returns `_to_json_safe(self)` with all `fields(A2LReport)` keys (`"firmware": None` when unpaired, structured dict when paired).
