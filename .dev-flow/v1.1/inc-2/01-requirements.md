# Requirements, folio-a2l, v1.1 increment 2

## User stories

**US-10.** As a `folio` user inspecting an ECU A2L file alongside a calibration dump, I want the analyzer to parse both Motorola S-record (`.s19`, `.s28`, `.s37`, `.srec`, `.mot`) and Intel HEX (`.hex`, `.ihex`) firmware images standalone without external libraries, validating checksums and rejecting hostile files, so that I can verify both flash formats reliably on Linux and Windows.

**US-11.** As a calibration engineer inspecting A2L symbols against a firmware dump, I want the analyzer to compute byte-level symbol coverage, detect erased `0xFF` flash regions, and decode raw and physical symbol values using each symbol's endianness and `COMPU_METHOD` without executing untrusted formulas, so that I can read live ECU parameter values directly inside reports and the TUI.

## Requirements

### R-FW-001 Motorola S-record parsing, checksum validation, and segment merging

- **Story:** US-10
- **Statement:** When a Motorola S-record firmware image containing S0, S1, S2, S3, S5, S6, S7, S8, or S9 records is parsed, the system shall strip any leading UTF-8 BOM, validate strict ASCII hex digits without embedded whitespace, verify exact byte counts and one's-complement checksums, reject reserved S4 or unknown record types, extract a sanitized S0 header and execution start address, merge data chunks in non-quadratic linearithmic time into ascending non-overlapping segments with latest-record overlap overwrite and warnings, and emit a warning on S5 or S6 data-record count mismatch.
- **Pass threshold:** 7/7 s1-s2-s3-data-and-merge, s0-header-sanitized-and-bom-stripped, s7-s8-s9-start-address, s5-s6-count-match-and-mismatch-warning, overlap-latest-wins-non-quadratic-and-warns, strict-hex-no-whitespace-and-s4-rejected, and checksum-and-exact-bytecount-validation cases
- **Negative control:** a mutant that accepts an inverted S-record checksum byte without raising an error

### R-FW-002 Intel HEX parsing, extended addressing, and checksum validation

- **Story:** US-10
- **Statement:** When an Intel HEX firmware image containing record types 00, 01, 02, 03, 04, or 05 is parsed, the system shall strip any leading UTF-8 BOM, validate strict ASCII hex digits without embedded whitespace, verify exact byte counts and two's-complement checksums, apply mutually exclusive extended linear and extended segment base addresses including 64 KiB segment wrap, reject unknown record types, capture linear or segment start addresses, merge data chunks with latest-record overlap warnings, warn on post-EOF non-blank trailing content, and emit a warning on missing EOF record.
- **Pass threshold:** 7/7 data-and-eof-records, extended-linear-04-32bit-addressing, extended-segment-02-addressing-wrap-and-mutual-exclusion, start-address-03-and-05, overlap-latest-wins-and-warns, strict-hex-and-unknown-type-or-bad-bytecount-rejected, and missing-eof-or-trailing-content-warning-and-bad-checksum-rejected cases
- **Negative control:** a mutant that drops extended linear address record 04 base shifting so high 32-bit addresses collapse to 16-bit offsets

### R-FW-003 Firmware format auto-detection and unsupported format rejection

- **Story:** US-10
- **Statement:** When a firmware file path is opened for parsing, the system shall identify Motorola S-record or Intel HEX format from known extensions (.s19, .s28, .s37, .srec, .mot, .hex, .ihex) case-insensitively and fall back to sniffing the first non-empty line prefix after optional UTF-8 BOM stripping on unrecognized extensions, rejecting empty files, mismatched format content, or unrecognized binary payloads with a clear sanitized ValueError.
- **Pass threshold:** 5/5 srec-extensions-case-insensitive, ihex-extensions-case-insensitive, content-sniff-fallback-on-custom-extension, empty-or-whitespace-file-rejected, and unrecognized-binary-or-text-rejected cases
- **Negative control:** a mutant that refuses `.hex` files or skips content sniffing on non-standard extensions

### R-FW-004 Hostile firmware input guards and bounded error reporting

- **Story:** US-10
- **Statement:** If a firmware path is non-str, bytes, empty, contains control characters, does not exist, points to a non-regular file before or after non-blocking open, exceeds the validated positive size cap up to 1 GiB, uses non-bool checksum strictness, decodes more than 64 MiB of cumulative or merged payload bytes, exceeds 65536 disjoint segments, wraps past 32-bit address space, or contains malformed records or checksum failures, then the system shall reject the input cleanly with FileNotFoundError or sanitized ValueError (or skip bad-checksum records with single-line warnings capped at 200 total entries under tolerant mode) without raising unhandled exceptions or leaking control or line-separator sequences.
- **Pass threshold:** 9/9 bad-path-types-and-ctrl-chars, missing-file-fnf, non-regular-file-pre-and-post-open-rejected, invalid-max-bytes-and-non-bool-strict-rejected, oversize-raw-decoded-and-segment-cap-rejected, address-32bit-overflow-rejected, malformed-whitespace-hex-and-truncated-record-rejected, tolerant-checksum-skips-bad-and-caps-at-200-total, and sanitized-u2028-u2029-bounded-header-and-errors cases
- **Negative control:** a mutant that omits the size limit check or accepts boolean `max_bytes` without raising ValueError

### R-FW-005 Sparse firmware lookup, symbol byte coverage, and erased flash detection

- **Story:** US-11
- **Statement:** When an analyzed A2L report is paired with a parsed firmware image, the system shall resolve each symbol's address span via logarithmic sparse segment lookup, classify coverage as MAPPED, PARTIAL, MISSING, or NO_ADDR (including negative or non-int addresses), detect fully mapped all-0xFF spans via zero-copy byte counting, preserve duplicate symbol occurrences alongside first-occurrence lookup, bound hex previews to 16 bytes, compute deterministic finite coverage totals and decoded symbol counts, and leave the input A2L report completely unmutated.
- **Pass threshold:** 7/7 mapped-partial-missing-no-addr-classification, zero-copy-erased-ff-detection-and-policy, duplicate-symbol-lookup-preserved, bounded-16-byte-hex-preview, finite-coverage-pct-and-decoded-counts, sparse-large-segment-lookup-fast, and input-report-unmutated cases
- **Negative control:** a mutant that classifies all-0xFF mapped symbols with `erased_ff=False` or mutates the input report in place

### R-FW-006 Deterministic scalar value decoding with endianness and COMPU_METHOD conversions

- **Story:** US-11
- **Statement:** When a mapped scalar symbol is decoded against a paired firmware image, the system shall unpack all standard ASAP2 integer and IEEE floating-point types using symbol or module MSB_FIRST, BIG_ENDIAN, MSB_LAST, or LITTLE_ENDIAN byte order, apply exact parsed COMPU_METHOD coefficients for IDENTICAL, LINEAR, RAT_FUNC (linear and fractional-linear with zero-denominator and quadratic fallbacks), TAB_VERB (exact, range, and default), TAB_INTP (clamped or default), and TAB_NOINTP safely with finite-only raw and physical outputs, and refuse to evaluate arbitrary FORM expressions.
- **Pass threshold:** 8/8 all-integer-and-float-types-both-endians-and-aliases, exact-coeffs-immune-to-comments-and-24-line-truncation, identical-and-linear-compu, rat-func-linear-fractional-zero-denom-and-quadratic-fallback, tab-verb-exact-range-and-default, tab-intp-and-nointp-lookup-clamp-and-default, form-never-evaluated-safely-falls-back, and non-finite-erased-float-raw-none-guarded cases
- **Negative control:** a mutant that ignores `MSB_FIRST` big-endian decoding or inverts the ASAP2 `RAT_FUNC` scale/offset formula

### R-FW-007 Bounded ASCII string and array or map symbol preview decoding

- **Story:** US-11
- **Statement:** When a mapped ASCII, multi-element MEASUREMENT, CURVE, MAP, VAL_BLK, AXIS_PTS, CUBOID, CUBE_4, or CUBE_5 symbol is decoded against a paired firmware image, the system shall decode NUL-terminated sanitized ASCII strings up to 256 raw bytes (treating all-0xFF ASCII as erased rather than replacement text), resolve inline record-layout axis prefix offsets before decoding up to 8 preview elements through the symbol's COMPU_METHOD, and report exact full-footprint coverage with bounded display text.
- **Pass threshold:** 5/5 ascii-nul-empty-erased-and-sanitized, record-layout-inline-axis-offset-resolved, array-curve-map-and-array-measurement-bounded-to-8-elements, full-span-partial-or-erased-detected-beyond-preview, and unknown-datatype-presence-only-safe cases
- **Negative control:** a mutant that emits more than 8 preview elements for a large MAP or leaves ANSI control characters unsanitized in decoded ASCII strings

### R-FW-008 Optional firmware pairing attachment and strict RFC 8259 JSON serialization

- **Story:** US-11
- **Statement:** When a firmware pairing summary is attached to an A2L report, the system shall return a non-mutating report copy containing the attached firmware summary and serialize every report field including optional firmware cleanly under strict RFC 8259 JSON with null for unpaired reports and finite structured data for paired reports.
- **Pass threshold:** 3/3 attach-returns-non-mutated-copy, paired-to-dict-strict-rfc8259-json-includes-firmware, and unpaired-to-dict-emits-null-firmware-preserving-all-fields cases
- **Negative control:** a mutant that mutates the caller's original report on attach or leaks non-finite float values into JSON serialization

## Slice

| Function | File | Requirements |
|---|---|---|
| FirmwareSegment | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-004, R-FW-005 |
| FirmwareImage | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-005 |
| SymbolValueReport | src/folio_a2l/firmware.py | R-FW-005, R-FW-006, R-FW-007 |
| FirmwarePairingSummary | src/folio_a2l/firmware.py | R-FW-005, R-FW-008 |
| parse_firmware_file | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-003, R-FW-004 |
| pair_report_with_firmware | src/folio_a2l/firmware.py | R-FW-005, R-FW-006, R-FW-007 |
| attach_firmware | src/folio_a2l/firmware.py | R-FW-008 |
| CompuMethodReport | src/folio_a2l/model.py | R-FW-006 |
| A2LReport | src/folio_a2l/model.py | R-FW-008 |
| extract_compu_and_layouts | src/folio_a2l/parser.py | R-FW-006 |
| audit_a2l | src/folio_a2l/audit.py | R-FW-006 |
