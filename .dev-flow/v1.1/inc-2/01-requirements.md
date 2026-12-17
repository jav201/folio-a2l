# Requirements, folio-a2l, v1.1 increment 2

## User stories

**US-10.** As a `folio` user inspecting an ECU A2L file alongside a calibration dump, I want the analyzer to parse both Motorola S-record (`.s19`, `.s28`, `.s37`, `.srec`, `.mot`) and Intel HEX (`.hex`, `.ihex`) firmware images standalone without external libraries, validating checksums and rejecting hostile files, so that I can verify both flash formats reliably on Linux and Windows.

**US-11.** As a calibration engineer inspecting A2L symbols against a firmware dump, I want the analyzer to compute byte-level symbol coverage, detect erased `0xFF` flash regions, and decode raw and physical symbol values using each symbol's endianness and `COMPU_METHOD` without executing untrusted formulas, so that I can read live ECU parameter values directly inside reports and the TUI.

## Requirements

### R-FW-001 Motorola S-record parsing, checksum validation, and segment merging

- **Story:** US-10
- **Statement:** When a Motorola S-record firmware image containing S0, S1, S2, S3, S5, S6, S7, S8, or S9 records is parsed, the system shall validate byte counts and one's-complement checksums, extract a sanitized S0 header and execution start address, merge adjacent data chunks into ascending non-overlapping segments, overwrite overlapping bytes with the later record alongside overlap warnings, and emit a warning on S5 or S6 data-record count mismatch.
- **Pass threshold:** 6/6 s1-s2-s3-data-and-merge, s0-header-sanitized, s7-s8-s9-start-address, s5-s6-count-match-and-mismatch-warning, overlap-latest-wins-and-warns, and checksum-and-bytecount-validation cases
- **Negative control:** a mutant that accepts an inverted S-record checksum byte without raising an error

### R-FW-002 Intel HEX parsing, extended addressing, and checksum validation

- **Story:** US-10
- **Statement:** When an Intel HEX firmware image containing record types 00, 01, 02, 03, 04, or 05 is parsed, the system shall validate byte counts and two's-complement checksums, apply extended linear and extended segment base addresses accurately including 64 KiB segment wrap, capture linear or segment start addresses, merge adjacent data chunks with latest-record overlap warnings, and emit a warning on missing EOF record.
- **Pass threshold:** 6/6 data-and-eof-records, extended-linear-04-32bit-addressing, extended-segment-02-addressing-and-wrap, start-address-03-and-05, overlap-latest-wins-and-warns, and missing-eof-warning-and-bad-checksum-rejected cases
- **Negative control:** a mutant that drops extended linear address record 04 base shifting so high 32-bit addresses collapse to 16-bit offsets

### R-FW-003 Firmware format auto-detection and unsupported format rejection

- **Story:** US-10
- **Statement:** When a firmware file path is opened for parsing, the system shall identify Motorola S-record or Intel HEX format from known extensions (.s19, .s28, .s37, .srec, .mot, .hex, .ihex) case-insensitively and fall back to sniffing the first non-empty line prefix on unrecognized extensions, rejecting empty files, mismatched format content, or unrecognized binary payloads with a clear sanitized ValueError.
- **Pass threshold:** 5/5 srec-extensions-case-insensitive, ihex-extensions-case-insensitive, content-sniff-fallback-on-custom-extension, empty-or-whitespace-file-rejected, and unrecognized-binary-or-text-rejected cases
- **Negative control:** a mutant that refuses `.hex` files or skips content sniffing on non-standard extensions

### R-FW-004 Hostile firmware input guards and bounded error reporting

- **Story:** US-10
- **Statement:** If a firmware path is non-str, bytes, empty, contains control characters, does not exist, points to a non-regular file before or after open, exceeds the validated positive size cap up to 1 GiB, decodes more than 64 MiB of payload bytes, wraps past 32-bit address space, or contains malformed records or checksum failures, then the system shall reject the input cleanly with FileNotFoundError or sanitized ValueError (or skip bad-checksum records with warnings capped at 200 entries under tolerant mode) without raising unhandled exceptions or leaking raw control sequences.
- **Pass threshold:** 8/8 bad-path-types-and-ctrl-chars, missing-file-fnf, non-regular-file-rejected, invalid-and-oversize-max-bytes, decoded-payload-and-32bit-overflow-rejected, malformed-hex-and-truncated-record-rejected, tolerant-checksum-skips-bad-and-caps-warnings, and sanitized-header-and-errors cases
- **Negative control:** a mutant that omits the size limit check or accepts boolean `max_bytes` without raising ValueError

### R-FW-005 Sparse firmware lookup, symbol byte coverage, and erased flash detection

- **Story:** US-11
- **Statement:** When an analyzed A2L report is paired with a parsed firmware image, the system shall resolve each symbol's address span via logarithmic sparse segment lookup, classify coverage as MAPPED, PARTIAL, MISSING, or NO_ADDR, flag fully mapped all-0xFF spans as erased flash, bound hex previews to 16 bytes, compute deterministic finite coverage totals, and leave the input A2L report completely unmutated.
- **Pass threshold:** 6/6 mapped-partial-missing-no-addr-classification, erased-ff-detection, bounded-16-byte-hex-preview, finite-coverage-pct-and-counts, sparse-large-segment-lookup-fast, and input-report-unmutated cases
- **Negative control:** a mutant that classifies all-0xFF mapped symbols with `erased_ff=False` or mutates the input report in place

### R-FW-006 Deterministic scalar value decoding with endianness and COMPU_METHOD conversions

- **Story:** US-11
- **Statement:** When a mapped scalar symbol is decoded against a paired firmware image, the system shall unpack all standard ASAP2 integer and IEEE floating-point types using symbol or module MSB_FIRST or MSB_LAST byte order, apply IDENTICAL, LINEAR, RAT_FUNC, TAB_VERB (including range tables and default fallback), TAB_INTP, and TAB_NOINTP conversions safely with division-by-zero and non-finite guards, and refuse to evaluate arbitrary FORM expressions.
- **Pass threshold:** 7/7 all-integer-and-float-types-both-endians, identical-and-linear-compu, rat-func-linear-rational-and-zero-denom-guard, tab-verb-exact-range-and-default, tab-intp-and-nointp-lookup, form-never-evaluated-safely-falls-back, and non-finite-float-guarded cases
- **Negative control:** a mutant that ignores `MSB_FIRST` big-endian decoding or inverts the ASAP2 `RAT_FUNC` scale/offset formula

### R-FW-007 Bounded ASCII string and array or map symbol preview decoding

- **Story:** US-11
- **Statement:** When a mapped ASCII, CURVE, MAP, VAL_BLK, AXIS_PTS, CUBOID, CUBE_4, or CUBE_5 symbol is decoded against a paired firmware image, the system shall decode NUL-terminated sanitized ASCII strings up to 256 raw bytes, decode at most 8 preview elements through the symbol's COMPU_METHOD, and report exact full-footprint coverage with bounded display text.
- **Pass threshold:** 4/4 ascii-nul-terminated-and-sanitized, array-curve-map-bounded-to-8-preview-elements, full-span-partial-or-erased-detected-beyond-preview, and unknown-datatype-presence-only-safe cases
- **Negative control:** a mutant that emits more than 8 preview elements for a large MAP or leaves ANSI control characters unsanitized in decoded ASCII strings

### R-FW-008 Optional firmware pairing attachment and backward-compatible JSON serialization

- **Story:** US-11
- **Statement:** When a firmware pairing summary is attached to an A2L report, the system shall return a report copy containing the attached firmware summary that serializes cleanly under strict RFC 8259 JSON, and keep unpaired report serialization identical to the unpaired schema with no firmware key emitted.
- **Pass threshold:** 3/3 attach-returns-non-mutated-copy, paired-to-dict-strict-rfc8259-json-includes-firmware, and unpaired-to-dict-omits-firmware-key cases
- **Negative control:** a mutant that emits `"firmware": null` on unpaired reports or mutates the caller's original report on attach

## Slice

| Function | File | Requirements |
|---|---|---|
| FirmwareSegment | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-005 |
| FirmwareImage | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-005 |
| SymbolValueReport | src/folio_a2l/firmware.py | R-FW-005, R-FW-006, R-FW-007 |
| FirmwarePairingSummary | src/folio_a2l/firmware.py | R-FW-005, R-FW-008 |
| parse_firmware_file | src/folio_a2l/firmware.py | R-FW-001, R-FW-002, R-FW-003, R-FW-004 |
| pair_report_with_firmware | src/folio_a2l/firmware.py | R-FW-005, R-FW-006, R-FW-007 |
| attach_firmware | src/folio_a2l/firmware.py | R-FW-008 |
| A2LReport | src/folio_a2l/model.py | R-FW-008 |
