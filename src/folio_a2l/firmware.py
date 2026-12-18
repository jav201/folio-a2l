"""Standalone Motorola S-record / Intel HEX firmware parser and A2L symbol decoder.

Pure Python 3.12 standard library + ``folio_a2l.model`` only (zero UI, Rich,
Textual, or external library dependencies).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
import math
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any

from folio_a2l.model import (
    A2LReport,
    CompuMethodReport,
    MAX_PARSE_ERRORS,
    RecordLayoutReport,
    SymbolReport,
    sanitize_text,
)

# Public constants (pinned by interfaces.md)
# S-record (S1/S2/S3) and Intel HEX (00/02/04) are strictly 32-bit address space.
MAX_FIRMWARE_ADDRESS_SPACE: int = 1 << 32
SUPPORTED_SREC_EXTENSIONS: frozenset[str] = frozenset(
    {".s19", ".s28", ".s37", ".srec", ".mot"}
)
SUPPORTED_IHEX_EXTENSIONS: frozenset[str] = frozenset({".hex", ".ihex"})
SUPPORTED_FIRMWARE_EXTENSIONS: frozenset[str] = (
    SUPPORTED_SREC_EXTENSIONS | SUPPORTED_IHEX_EXTENSIONS
)
DEFAULT_MAX_FIRMWARE_BYTES: int = 67_108_864  # 64 MiB
MAX_FIRMWARE_BYTES_CAP: int = 1 << 30  # 1 GiB
MAX_FIRMWARE_DECODED_BYTES: int = 67_108_864  # 64 MiB
MAX_FIRMWARE_SEGMENTS: int = 65_536
MAX_RAW_HEX_BYTES: int = 16
MAX_ARRAY_PREVIEW_ELEMENTS: int = 8
MAX_ASCII_DECODE_BYTES: int = 256

# Internal display / sanitization bounds
_MAX_HEADER_CHARS: int = 256
_MAX_WARNING_CHARS: int = 256
_MAX_DISPLAY_CHARS: int = 160
_MAX_ASCII_DISPLAY_CHARS: int = 128
_MAX_UNIT_CHARS: int = 64
_MAX_LABEL_CHARS: int = 128
_ERASED_TAG: str = " [ERASED 0xFF]"

# Strict linear regexes (zero backtracking)
_FW_LINE_SEP_RE = re.compile(r"[\u2028\u2029]")
_FW_PATH_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_STRICT_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_COMMENT_START_RE = re.compile(r'"|/\*|//')
_STRING_END_RE = re.compile(r'\\.|"', re.DOTALL)

_FLOAT_PAT = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
_COEFFS_LINEAR_RE = re.compile(
    rf"\bCOEFFS_LINEAR\s+({_FLOAT_PAT})\s+({_FLOAT_PAT})\b"
)
_COEFFS_RAT_RE = re.compile(
    rf"\bCOEFFS\s+({_FLOAT_PAT})\s+({_FLOAT_PAT})\s+({_FLOAT_PAT})\s+"
    rf"({_FLOAT_PAT})\s+({_FLOAT_PAT})\s+({_FLOAT_PAT})\b"
)
_FORMULA_LINEAR_RE = re.compile(
    rf"^\s*phys\s*=\s*({_FLOAT_PAT})\s*\*\s*raw"
    rf"(?:\s*([+-])\s*({_FLOAT_PAT}))?\s*$",
    re.IGNORECASE,
)
_FORMULA_RAT_RE = re.compile(
    rf"^\s*RAT_FUNC\(\s*({_FLOAT_PAT})\s*,\s*({_FLOAT_PAT})\s*,\s*({_FLOAT_PAT})\s*,"
    rf"\s*({_FLOAT_PAT})\s*,\s*({_FLOAT_PAT})\s*,\s*({_FLOAT_PAT})\s*\)\s*$",
    re.IGNORECASE,
)
_RANGE_FLOAT_PAT = r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?"
_TAB_VERB_RANGE_RE = re.compile(
    rf"^\[\s*({_RANGE_FLOAT_PAT})\s*\.\.\s*({_RANGE_FLOAT_PAT})\s*\]\s*=\s*(.*)$"
)
_TAB_VERB_DEFAULT_RE = re.compile(r"^default\s*=\s*(.*)$", re.IGNORECASE)
_TAB_VERB_EXACT_RE = re.compile(rf"^({_FLOAT_PAT})\s*=\s*(.*)$")
_TAB_NUM_DEFAULT_RE = re.compile(
    rf"^default\s*(?:->|=)\s*({_FLOAT_PAT})\s*$", re.IGNORECASE
)
_TAB_NUM_PAIR_RE = re.compile(
    rf"^({_FLOAT_PAT})\s*->\s*({_FLOAT_PAT})\s*$"
)
_AXIS_PTS_BRACKET_RE = re.compile(r"\[\s*(\d+)\s*pts\b", re.IGNORECASE)
_AXIS_PTS_FALLBACK_RE = re.compile(r"(?<!\w)(\d+)\s+pts\b", re.IGNORECASE)

# Standard ASAP2 datatype widths and struct pack characters
_DATATYPE_BYTES: dict[str, int] = {
    "UBYTE": 1,
    "SBYTE": 1,
    "UWORD": 2,
    "SWORD": 2,
    "ULONG": 4,
    "SLONG": 4,
    "A_UINT64": 8,
    "A_INT64": 8,
    "FLOAT16_IEEE": 2,
    "FLOAT32_IEEE": 4,
    "FLOAT64_IEEE": 8,
}

_DATATYPE_STRUCT_FMT: dict[str, str] = {
    "UBYTE": "B",
    "SBYTE": "b",
    "UWORD": "H",
    "SWORD": "h",
    "ULONG": "I",
    "SLONG": "i",
    "A_UINT64": "Q",
    "A_INT64": "q",
    "FLOAT16_IEEE": "e",
    "FLOAT32_IEEE": "f",
    "FLOAT64_IEEE": "d",
}

_FLOAT_DATATYPES: frozenset[str] = frozenset(
    {"FLOAT16_IEEE", "FLOAT32_IEEE", "FLOAT64_IEEE"}
)

_ARRAY_KINDS: frozenset[str] = frozenset(
    {"CURVE", "MAP", "VAL_BLK", "AXIS_PTS", "CUBOID", "CUBE_4", "CUBE_5"}
)

_AXIS_SUFFIXES: tuple[str, ...] = ("X", "Y", "Z", "4", "5")

_LAYOUT_SCALAR_PREFIX_PREFIXES: tuple[str, ...] = (
    "NO_AXIS_PTS_",
    "NO_RESCALE_",
    "SRC_ADDR_",
    "OFFSET_",
    "DIST_OP_",
    "SHIFT_OP_",
    "RIP_ADDR_",
)
_LAYOUT_SCALAR_PREFIX_EXACT: frozenset[str] = frozenset(
    {"IDENTIFICATION", "RESERVED"}
)

# S-record address byte widths by digit ('0'..'9', excluding reserved '4')
_SREC_ADDR_BYTES: dict[str, int] = {
    "0": 2,
    "1": 2,
    "2": 3,
    "3": 4,
    "5": 2,
    "6": 3,
    "7": 4,
    "8": 3,
    "9": 2,
}
_SREC_EXACT_COUNT_TYPES: frozenset[str] = frozenset({"5", "6", "7", "8", "9"})


def _clean_fw_text(raw: object, *, max_len: int | None = None) -> str:
    """Sanitize firmware text to a single safe line (stripping ANSI/ctrl/bidi/U+2028/U+2029)."""
    text = sanitize_text(raw, multiline=False)
    text = _FW_LINE_SEP_RE.sub("", text)
    if max_len is not None:
        if max_len <= 0:
            return ""
        if len(text) > max_len:
            text = text[:max_len]
    return text


def _format_num_display(val: int | float) -> str:
    """Format a finite int or float concisely (no trailing .0 on exact integers)."""
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)
    fval = float(val)
    if not math.isfinite(fval):
        return ""
    if fval == 0.0:
        return "0"
    if fval.is_integer() and abs(fval) < 1e15:
        return str(int(fval))
    return f"{fval:g}"


def _format_with_erased(base: str, erased_ff: bool) -> str:
    """Format a display string within _MAX_DISPLAY_CHARS, preserving [ERASED 0xFF] tag."""
    if not erased_ff:
        return _clean_fw_text(base, max_len=_MAX_DISPLAY_CHARS)
    clean_base = _clean_fw_text(base, max_len=_MAX_DISPLAY_CHARS - len(_ERASED_TAG))
    return f"{clean_base}{_ERASED_TAG}"


def _parse_finite_float(token: str) -> float | None:
    """Parse a finite float token, returning None on error or NaN/Inf."""
    try:
        val = float(token)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return val


def _strip_c_comments(text: str, *, strip_strings: bool = False) -> str:
    """Strip C-style /* ... */ and // ... comments outside double-quoted strings."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _COMMENT_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        if start > pos:
            out.append(text[pos:start])
        tok = m.group(0)
        if tok == '"':
            scan = start + 1
            end_pos = n
            while scan < n:
                sm = _STRING_END_RE.search(text, scan)
                if sm is None:
                    end_pos = n
                    break
                if sm.group(0) == '"':
                    end_pos = sm.end()
                    break
                scan = sm.end()
            out.append(" " if strip_strings else text[start:end_pos])
            pos = end_pos
        elif tok == "//":
            nl = text.find("\n", start + 2)
            pos = n if nl == -1 else nl
        else:  # "/*"
            end = text.find("*/", start + 2)
            if end == -1:
                pos = n
            else:
                out.append(" ")
                pos = end + 2
    return "".join(out)


class _WarningCollector:
    """Bounded warning collector guaranteeing len(warnings) <= MAX_PARSE_ERRORS total."""

    __slots__ = ("_cap", "_items", "_overflow")

    def __init__(self, cap: int = MAX_PARSE_ERRORS) -> None:
        self._cap = max(1, cap)
        self._items: list[str] = []
        self._overflow: int = 0

    def add(self, message: str) -> None:
        if len(self._items) < self._cap:
            self._items.append(_clean_fw_text(message, max_len=_MAX_WARNING_CHARS))
        else:
            self._overflow += 1

    def finalize(self) -> tuple[str, ...]:
        if self._overflow <= 0:
            return tuple(self._items)
        omitted = self._overflow + 1
        notice = _clean_fw_text(
            f"Additional firmware warnings truncated ({omitted} more not shown; cap {self._cap})",
            max_len=_MAX_WARNING_CHARS,
        )
        kept = self._items[: self._cap - 1]
        kept.append(notice)
        return tuple(kept)


@dataclass(frozen=True, slots=True)
class FirmwareSegment:
    """Immutable validated contiguous firmware address segment."""

    start: int
    data: bytes

    def __post_init__(self) -> None:
        if (
            isinstance(self.start, bool)
            or not isinstance(self.start, int)
            or self.start < 0
            or self.start >= MAX_FIRMWARE_ADDRESS_SPACE
        ):
            raise ValueError(
                f"FirmwareSegment start must be an int in [0, 0x{MAX_FIRMWARE_ADDRESS_SPACE:X}), "
                f"got {_clean_fw_text(self.start, max_len=64)}"
            )
        if not isinstance(self.data, bytes) or len(self.data) == 0:
            raise ValueError("FirmwareSegment data must be non-empty bytes")
        if self.start + len(self.data) > MAX_FIRMWARE_ADDRESS_SPACE:
            raise ValueError(
                f"FirmwareSegment [0x{self.start:08X}..0x{self.start + len(self.data):X}) "
                f"exceeds 32-bit address space"
            )

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def end(self) -> int:
        return self.start + len(self.data)


@dataclass(frozen=True, slots=True)
class FirmwareImage:
    """Immutable parsed firmware image with O(log S) sparse segment lookups."""

    path: str
    filename: str
    fmt: str
    size_bytes: int
    segments: tuple[FirmwareSegment, ...]
    header: str = ""
    start_address: int | None = None
    record_count: int = 0
    overlap_count: int = 0
    checksum_errors: int = 0
    warnings: tuple[str, ...] = ()
    _starts: tuple[int, ...] = field(init=False, repr=False, compare=False)
    _ends: tuple[int, ...] = field(init=False, repr=False, compare=False)
    _prefix_bytes: tuple[int, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        starts: list[int] = []
        ends: list[int] = []
        prefix: list[int] = [0]
        prev_end = -1
        for seg in self.segments:
            if not isinstance(seg, FirmwareSegment):
                raise ValueError(
                    "FirmwareImage segments must contain FirmwareSegment instances"
                )
            if seg.start < prev_end:
                raise ValueError(
                    "FirmwareImage segments must be strictly ascending and non-overlapping"
                )
            starts.append(seg.start)
            ends.append(seg.end)
            prefix.append(prefix[-1] + seg.size)
            prev_end = seg.end
        object.__setattr__(self, "_starts", tuple(starts))
        object.__setattr__(self, "_ends", tuple(ends))
        object.__setattr__(self, "_prefix_bytes", tuple(prefix))

    @property
    def total_data_bytes(self) -> int:
        return self._prefix_bytes[-1]

    @property
    def min_address(self) -> int | None:
        return self.segments[0].start if self.segments else None

    @property
    def max_address(self) -> int | None:
        return self.segments[-1].end - 1 if self.segments else None

    def _span_overlap_bounds(self, address: int, length: int) -> tuple[int, int, int]:
        """Compute (first_idx, last_idx, present_bytes) for [address, address+length) in O(log S)."""
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address < 0
            or address >= MAX_FIRMWARE_ADDRESS_SPACE
            or isinstance(length, bool)
            or not isinstance(length, int)
            or length <= 0
        ):
            return (0, 0, 0)

        if not self.segments:
            return (0, 0, 0)

        q_start = address
        q_end = address + length
        first = bisect_right(self._ends, q_start)
        last = bisect_left(self._starts, q_end)
        if first >= last:
            return (first, last, 0)

        if first == last - 1:
            seg = self.segments[first]
            ov_lo = q_start if q_start > seg.start else seg.start
            ov_hi = q_end if q_end < seg.end else seg.end
            return (first, last, ov_hi - ov_lo)

        s0 = self.segments[first]
        s1 = self.segments[last - 1]
        first_ov = s0.end - (q_start if q_start > s0.start else s0.start)
        mid_ov = self._prefix_bytes[last - 1] - self._prefix_bytes[first + 1]
        last_ov = (q_end if q_end < s1.end else s1.end) - s1.start
        return (first, last, first_ov + mid_ov + last_ov)

    def _present_bytes(self, address: int, length: int) -> int:
        """Return exact byte count present in [address, address + length) in O(log S) zero-copy."""
        return self._span_overlap_bounds(address, length)[2]

    def read_bytes(self, address: int, length: int) -> tuple[bytes | None, int]:
        """Read ``length`` bytes starting at ``address`` in O(log S).

        Returns ``(full_bytes, length)`` when the entire span is covered, or
        ``(None, present_bytes)`` when partially covered or missing. Invalid
        arguments return ``(None, 0)``.
        """
        first, last, present = self._span_overlap_bounds(address, length)
        if present != length or first >= last:
            return (None, present)

        if first == last - 1:
            seg = self.segments[first]
            off = address - seg.start
            return (seg.data[off : off + length], length)

        # Only reachable if caller manually constructed adjacent unmerged segments.
        q_start = address
        q_end = address + length
        parts: list[bytes] = []
        for idx in range(first, last):
            seg = self.segments[idx]
            lo = (q_start - seg.start) if q_start > seg.start else 0
            hi = (q_end - seg.start) if q_end < seg.end else seg.size
            parts.append(seg.data[lo:hi])
        return (b"".join(parts), length)

    def is_erased_ff(self, address: int, length: int) -> bool:
        """Return True iff [address, address + length) is fully covered and all bytes are 0xFF.

        Uses zero-copy ``bytes.count(0xFF, lo, hi)`` in O(log S) lookup time.
        """
        first, last, present = self._span_overlap_bounds(address, length)
        if present != length or first >= last:
            return False

        if first == last - 1:
            seg = self.segments[first]
            lo = address - seg.start
            return seg.data.count(0xFF, lo, lo + length) == length

        q_start = address
        q_end = address + length
        for idx in range(first, last):
            seg = self.segments[idx]
            lo = (q_start - seg.start) if q_start > seg.start else 0
            hi = (q_end - seg.start) if q_end < seg.end else seg.size
            if seg.data.count(0xFF, lo, hi) != (hi - lo):
                return False
        return True


@dataclass(frozen=True, slots=True)
class SymbolValueReport:
    """Immutable per-symbol firmware coverage and finite decoded value record."""

    name: str
    status: str
    address: int | None
    expected_bytes: int
    present_bytes: int
    erased_ff: bool
    raw_hex: str
    raw_value: int | float | str | None
    physical_value: float | None
    physical_text: str
    unit: str
    display_value: str
    sample_values: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FirmwarePairingSummary:
    """Immutable aggregate firmware pairing coverage metrics and decoded values."""

    firmware_path: str
    firmware_filename: str
    firmware_format: str
    size_bytes: int
    total_data_bytes: int
    segment_count: int
    min_address: int | None
    max_address: int | None
    start_address: int | None
    header: str
    record_count: int
    overlap_count: int
    checksum_errors: int
    warnings: tuple[str, ...]
    mapped_symbols: int
    partial_symbols: int
    missing_symbols: int
    no_addr_symbols: int
    erased_ff_symbols: int
    decoded_symbols: int
    coverage_pct: float
    symbol_values: dict[str, SymbolValueReport] = field(default_factory=dict)
    duplicate_symbol_values: dict[str, SymbolValueReport] = field(default_factory=dict)

    def value_for(self, index: int, name: str) -> SymbolValueReport | None:
        """Look up a symbol's decoded value, resolving duplicates by index first."""
        if not isinstance(index, bool) and isinstance(index, int) and index >= 0:
            dup = self.duplicate_symbol_values.get(str(index))
            if dup is not None and dup.name == name:
                return dup
        return self.symbol_values.get(name)


def _merge_chunks(
    chunks: list[tuple[int, int, bytes]],
    warnings: _WarningCollector,
) -> tuple[tuple[FirmwareSegment, ...], int]:
    """Merge (start, seq_idx, data) chunks in O(N log N + B) with latest-record overlap win."""
    if not chunks:
        return ((), 0)

    chunks.sort(key=lambda item: (item[0], item[1]))

    groups: list[tuple[int, int, list[tuple[int, int, bytes]]]] = []
    overlap_count = 0

    g_start, g_seq, g_data = chunks[0]
    g_end = g_start + len(g_data)
    g_items: list[tuple[int, int, bytes]] = [(g_start, g_seq, g_data)]

    for rec_start, rec_seq, rec_data in chunks[1:]:
        rec_end = rec_start + len(rec_data)
        if rec_start <= g_end:
            if rec_start < g_end:
                overlap_count += 1
                warnings.add(
                    f"Overlapping firmware record at 0x{rec_start:08X} "
                    f"({len(rec_data)} bytes); latest record takes precedence"
                )
            if rec_end > g_end:
                g_end = rec_end
            g_items.append((rec_start, rec_seq, rec_data))
        else:
            groups.append((g_start, g_end, g_items))
            g_start = rec_start
            g_end = rec_end
            g_items = [(rec_start, rec_seq, rec_data)]

    groups.append((g_start, g_end, g_items))

    if len(groups) > MAX_FIRMWARE_SEGMENTS:
        raise ValueError(
            f"Firmware image exceeds maximum segment limit of {MAX_FIRMWARE_SEGMENTS} "
            f"(got {len(groups)})"
        )

    total_merged_bytes = sum(end - start for start, end, _ in groups)
    if total_merged_bytes > MAX_FIRMWARE_DECODED_BYTES:
        raise ValueError(
            f"Firmware decoded payload exceeds limit of {MAX_FIRMWARE_DECODED_BYTES} bytes"
        )

    segments: list[FirmwareSegment] = []
    for g_start, g_end, g_items in groups:
        if len(g_items) == 1:
            segments.append(FirmwareSegment(start=g_start, data=g_items[0][2]))
            continue
        # Latest sequence index wins deterministically on overlapping bytes.
        g_items.sort(key=lambda item: item[1])
        buf = bytearray(g_end - g_start)
        for rec_start, _rec_seq, rec_data in g_items:
            off = rec_start - g_start
            buf[off : off + len(rec_data)] = rec_data
        segments.append(FirmwareSegment(start=g_start, data=bytes(buf)))

    return (tuple(segments), overlap_count)


def _detect_format(
    suffix: str,
    raw_lines: list[bytes],
    display_name: str,
) -> str:
    """Identify firmware format ('srec' or 'ihex') from extension or first non-empty line."""
    first_non_empty: bytes | None = None
    for raw_line in raw_lines:
        stripped = raw_line.strip(b" \t")
        if stripped:
            first_non_empty = stripped
            break

    if first_non_empty is None:
        raise ValueError(f"Firmware file is empty: {_clean_fw_text(display_name, max_len=128)}")

    if suffix in SUPPORTED_SREC_EXTENSIONS:
        return "srec"
    if suffix in SUPPORTED_IHEX_EXTENSIONS:
        return "ihex"

    # Unrecognized extension: sniff first non-empty ASCII line prefix.
    if any(b < 0x20 or b >= 0x80 for b in first_non_empty):
        raise ValueError(
            f"Unrecognized or binary firmware format: {_clean_fw_text(display_name, max_len=128)}"
        )

    if (
        len(first_non_empty) >= 2
        and first_non_empty[0] in (ord("S"), ord("s"))
        and 48 <= first_non_empty[1] <= 57
    ):
        return "srec"
    if first_non_empty[0] == ord(":"):
        return "ihex"

    raise ValueError(
        f"Unrecognized firmware format for '{_clean_fw_text(display_name, max_len=128)}'"
    )


def _parse_srec(
    raw_lines: list[bytes],
    *,
    strict_checksum: bool,
) -> tuple[
    tuple[FirmwareSegment, ...],
    str,
    int | None,
    int,
    int,
    int,
    tuple[str, ...],
]:
    """Parse Motorola S-record lines into merged segments and metadata."""
    warnings = _WarningCollector(MAX_PARSE_ERRORS)
    chunks: list[tuple[int, int, bytes]] = []
    header = ""
    start_address: int | None = None
    record_count = 0
    checksum_errors = 0
    cumulative_decoded = 0
    seq_idx = 0

    for line_no, raw_line in enumerate(raw_lines, start=1):
        stripped = raw_line.strip(b" \t")
        if not stripped:
            continue

        try:
            line = stripped.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError(
                f"Malformed S-record on line {line_no}: non-ASCII data"
            ) from None

        if len(line) < 2 or line[0] not in ("S", "s"):
            raise ValueError(
                f"Malformed S-record on line {line_no}: expected 'S' record prefix"
            )

        rec_digit = line[1]
        if rec_digit == "4":
            raise ValueError(
                f"Unsupported reserved S-record type S4 on line {line_no}"
            )
        addr_bytes = _SREC_ADDR_BYTES.get(rec_digit)
        if addr_bytes is None:
            raise ValueError(
                f"Unknown S-record type '{_clean_fw_text(line[:2], max_len=8)}' on line {line_no}"
            )

        hex_part = line[2:]
        if len(hex_part) < 8 or (len(hex_part) & 1) != 0 or _STRICT_HEX_RE.fullmatch(hex_part) is None:
            raise ValueError(
                f"Malformed S-record on line {line_no}: invalid hex payload"
            )

        raw = bytes.fromhex(hex_part)
        bc = raw[0]
        if len(raw) != 1 + bc:
            raise ValueError(
                f"Malformed S-record on line {line_no}: byte count mismatch "
                f"(declared {bc}, got {len(raw) - 1})"
            )

        min_bc = addr_bytes + 1
        if rec_digit in _SREC_EXACT_COUNT_TYPES:
            if bc != min_bc:
                raise ValueError(
                    f"Malformed S{rec_digit} record on line {line_no}: "
                    f"expected byte count {min_bc}, got {bc}"
                )
        elif bc < min_bc:
            raise ValueError(
                f"Malformed S{rec_digit} record on line {line_no}: "
                f"byte count {bc} smaller than minimum {min_bc}"
            )

        if (sum(raw) & 0xFF) != 0xFF:
            expected_cs = (~sum(raw[:-1])) & 0xFF
            if strict_checksum:
                raise ValueError(
                    f"S-record checksum mismatch on line {line_no}: "
                    f"got 0x{raw[-1]:02X}, expected 0x{expected_cs:02X}"
                )
            checksum_errors += 1
            warnings.add(
                f"Line {line_no}: S{rec_digit} checksum mismatch "
                f"(got 0x{raw[-1]:02X}, expected 0x{expected_cs:02X}); record skipped"
            )
            continue

        addr = int.from_bytes(raw[1 : 1 + addr_bytes], "big")
        data = raw[1 + addr_bytes : -1]

        if rec_digit == "0":
            if data and not header:
                raw_hdr = data.rstrip(b"\x00").decode("utf-8", errors="replace")
                header = _clean_fw_text(raw_hdr, max_len=_MAX_HEADER_CHARS)
        elif rec_digit in ("1", "2", "3"):
            record_count += 1
            if data:
                if addr + len(data) > MAX_FIRMWARE_ADDRESS_SPACE:
                    raise ValueError(
                        f"S{rec_digit} record on line {line_no} overflows 32-bit address space "
                        f"(0x{addr:08X} + {len(data)} bytes)"
                    )
                cumulative_decoded += len(data)
                if cumulative_decoded > MAX_FIRMWARE_DECODED_BYTES:
                    raise ValueError(
                        f"Firmware decoded payload exceeds limit of {MAX_FIRMWARE_DECODED_BYTES} bytes"
                    )
                chunks.append((addr, seq_idx, data))
                seq_idx += 1
        elif rec_digit in ("5", "6"):
            if addr != record_count:
                warnings.add(
                    f"Line {line_no}: S{rec_digit} record count mismatch "
                    f"(declared {addr}, actual {record_count})"
                )
        elif rec_digit in ("7", "8", "9"):
            start_address = addr

    segments, overlap_count = _merge_chunks(chunks, warnings)
    return (
        segments,
        header,
        start_address,
        record_count,
        overlap_count,
        checksum_errors,
        warnings.finalize(),
    )


def _parse_ihex(
    raw_lines: list[bytes],
    *,
    strict_checksum: bool,
) -> tuple[
    tuple[FirmwareSegment, ...],
    str,
    int | None,
    int,
    int,
    int,
    tuple[str, ...],
]:
    """Parse Intel HEX lines into merged segments and metadata."""
    warnings = _WarningCollector(MAX_PARSE_ERRORS)
    chunks: list[tuple[int, int, bytes]] = []
    start_address: int | None = None
    record_count = 0
    checksum_errors = 0
    cumulative_decoded = 0
    seq_idx = 0

    addr_mode = "linear"  # "linear" or "segment" (mutually exclusive per IHEX spec)
    lin_base = 0
    seg_base = 0
    eof_seen = False

    for line_no, raw_line in enumerate(raw_lines, start=1):
        stripped = raw_line.strip(b" \t")
        if not stripped:
            continue

        if eof_seen:
            warnings.add(
                f"Line {line_no}: trailing content after Intel HEX EOF record ignored"
            )
            break

        try:
            line = stripped.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError(
                f"Malformed Intel HEX record on line {line_no}: non-ASCII data"
            ) from None

        if not line.startswith(":"):
            raise ValueError(
                f"Malformed Intel HEX record on line {line_no}: expected ':' prefix"
            )

        hex_part = line[1:]
        if len(hex_part) < 10 or (len(hex_part) & 1) != 0 or _STRICT_HEX_RE.fullmatch(hex_part) is None:
            raise ValueError(
                f"Malformed Intel HEX record on line {line_no}: invalid hex payload"
            )

        raw = bytes.fromhex(hex_part)
        bc = raw[0]
        if len(raw) != 5 + bc:
            raise ValueError(
                f"Malformed Intel HEX record on line {line_no}: byte count mismatch "
                f"(declared {bc}, got {len(raw) - 5})"
            )

        addr16 = (raw[1] << 8) | raw[2]
        rec_type = raw[3]
        data = raw[4 : 4 + bc]

        if rec_type > 0x05:
            raise ValueError(
                f"Unsupported Intel HEX record type 0x{rec_type:02X} on line {line_no}"
            )
        if rec_type == 0x01 and bc != 0:
            raise ValueError(
                f"Malformed Intel HEX EOF record on line {line_no}: expected byte count 0, got {bc}"
            )
        if rec_type in (0x02, 0x04) and bc != 2:
            raise ValueError(
                f"Malformed Intel HEX type 0x{rec_type:02X} record on line {line_no}: "
                f"expected byte count 2, got {bc}"
            )
        if rec_type in (0x03, 0x05) and bc != 4:
            raise ValueError(
                f"Malformed Intel HEX type 0x{rec_type:02X} record on line {line_no}: "
                f"expected byte count 4, got {bc}"
            )

        if (sum(raw) & 0xFF) != 0x00:
            expected_cs = (-sum(raw[:-1])) & 0xFF
            if strict_checksum:
                raise ValueError(
                    f"Intel HEX checksum mismatch on line {line_no}: "
                    f"got 0x{raw[-1]:02X}, expected 0x{expected_cs:02X}"
                )
            checksum_errors += 1
            warnings.add(
                f"Line {line_no}: IHEX type 0x{rec_type:02X} checksum mismatch "
                f"(got 0x{raw[-1]:02X}, expected 0x{expected_cs:02X}); record skipped"
            )
            continue

        if rec_type == 0x00:
            record_count += 1
            if data:
                cumulative_decoded += len(data)
                if cumulative_decoded > MAX_FIRMWARE_DECODED_BYTES:
                    raise ValueError(
                        f"Firmware decoded payload exceeds limit of {MAX_FIRMWARE_DECODED_BYTES} bytes"
                    )
                if addr_mode == "segment":
                    if addr16 + len(data) <= 0x10000:
                        full_addr = seg_base + addr16
                        if full_addr + len(data) > MAX_FIRMWARE_ADDRESS_SPACE:
                            raise ValueError(
                                f"Intel HEX record on line {line_no} overflows 32-bit address space"
                            )
                        chunks.append((full_addr, seq_idx, data))
                        seq_idx += 1
                    else:
                        first_len = 0x10000 - addr16
                        part1 = data[:first_len]
                        part2 = data[first_len:]
                        addr1 = seg_base + addr16
                        addr2 = seg_base
                        if (
                            addr1 + len(part1) > MAX_FIRMWARE_ADDRESS_SPACE
                            or addr2 + len(part2) > MAX_FIRMWARE_ADDRESS_SPACE
                        ):
                            raise ValueError(
                                f"Intel HEX record on line {line_no} overflows 32-bit address space"
                            )
                        chunks.append((addr1, seq_idx, part1))
                        seq_idx += 1
                        chunks.append((addr2, seq_idx, part2))
                        seq_idx += 1
                else:
                    full_addr = lin_base + addr16
                    if full_addr + len(data) > MAX_FIRMWARE_ADDRESS_SPACE:
                        raise ValueError(
                            f"Intel HEX record on line {line_no} overflows 32-bit address space "
                            f"(0x{full_addr:08X} + {len(data)} bytes)"
                        )
                    chunks.append((full_addr, seq_idx, data))
                    seq_idx += 1
        elif rec_type == 0x01:
            eof_seen = True
        elif rec_type == 0x02:
            lin_base = 0
            addr_mode = "segment"
            seg_base = ((data[0] << 8) | data[1]) << 4
        elif rec_type == 0x03:
            cs = (data[0] << 8) | data[1]
            ip = (data[2] << 8) | data[3]
            start_address = (cs << 4) + ip
        elif rec_type == 0x04:
            seg_base = 0
            addr_mode = "linear"
            lin_base = ((data[0] << 8) | data[1]) << 16
        elif rec_type == 0x05:
            start_address = int.from_bytes(data, "big")

    if not eof_seen:
        warnings.add("Intel HEX file is missing EOF (type 01) record")

    segments, overlap_count = _merge_chunks(chunks, warnings)
    return (
        segments,
        "",
        start_address,
        record_count,
        overlap_count,
        checksum_errors,
        warnings.finalize(),
    )


def parse_firmware_file(
    path: object,
    *,
    max_bytes: int = DEFAULT_MAX_FIRMWARE_BYTES,
    strict_checksum: bool = True,
) -> FirmwareImage:
    """Validate and parse a Motorola S-record or Intel HEX firmware file standalone."""
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes <= 0
        or max_bytes > MAX_FIRMWARE_BYTES_CAP
    ):
        raise ValueError(
            f"max_bytes must be an integer in [1, {MAX_FIRMWARE_BYTES_CAP}], "
            f"got {_clean_fw_text(max_bytes, max_len=64)}"
        )

    if not isinstance(strict_checksum, bool):
        raise ValueError(
            "strict_checksum must be a bool, got "
            f"{_clean_fw_text(type(strict_checksum).__name__, max_len=64)}"
        )

    if isinstance(path, (bytes, bytearray, memoryview)):
        raise ValueError("Firmware path must be a str or str PathLike, not bytes")

    if isinstance(path, os.PathLike):
        raw_path = os.fspath(path)
        if not isinstance(raw_path, str):
            raise ValueError("Firmware path must be a str or str PathLike, not bytes")
    elif isinstance(path, str):
        raw_path = path
    else:
        raise ValueError(
            "Firmware path must be a str or str PathLike, got "
            f"{_clean_fw_text(type(path).__name__, max_len=64)}"
        )

    if not raw_path:
        raise ValueError("Firmware path must not be empty")

    if _FW_PATH_CTRL_RE.search(raw_path):
        raise ValueError(
            "Firmware path contains illegal control characters: "
            f"{_clean_fw_text(raw_path, max_len=128)}"
        )

    p = Path(raw_path)
    try:
        pre_st = p.stat()
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Firmware file not found: {_clean_fw_text(raw_path, max_len=256)}"
        ) from None
    except OSError as exc:
        raise ValueError(
            f"Cannot access firmware file '{_clean_fw_text(raw_path, max_len=256)}': "
            f"{_clean_fw_text(exc.strerror or str(exc), max_len=256)}"
        ) from None

    if not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(
            f"Firmware path is not a regular file: {_clean_fw_text(raw_path, max_len=256)}"
        )

    if pre_st.st_size > max_bytes:
        raise ValueError(f"Firmware file exceeds size limit of {max_bytes} bytes")

    try:
        resolved = p.resolve()
    except OSError:
        resolved = p

    try:
        with resolved.open("rb") as fh:
            fd_st = os.fstat(fh.fileno())
            if not stat.S_ISREG(fd_st.st_mode):
                raise ValueError(
                    f"Firmware path is not a regular file: {_clean_fw_text(raw_path, max_len=256)}"
                )
            if fd_st.st_size > max_bytes:
                raise ValueError(f"Firmware file exceeds size limit of {max_bytes} bytes")
            raw_bytes = fh.read(max_bytes + 1)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Firmware file not found: {_clean_fw_text(raw_path, max_len=256)}"
        ) from None
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(
            f"Cannot read firmware file '{_clean_fw_text(raw_path, max_len=256)}': "
            f"{_clean_fw_text(exc.strerror or str(exc), max_len=256)}"
        ) from None

    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Firmware file exceeds size limit of {max_bytes} bytes")

    size_bytes = len(raw_bytes)
    payload = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    raw_lines = payload.splitlines()

    fmt = _detect_format(resolved.suffix.lower(), raw_lines, resolved.name)

    if fmt == "srec":
        (
            segments,
            header,
            start_address,
            record_count,
            overlap_count,
            checksum_errors,
            warnings,
        ) = _parse_srec(raw_lines, strict_checksum=strict_checksum)
    else:
        (
            segments,
            header,
            start_address,
            record_count,
            overlap_count,
            checksum_errors,
            warnings,
        ) = _parse_ihex(raw_lines, strict_checksum=strict_checksum)

    return FirmwareImage(
        path=_clean_fw_text(str(resolved)),
        filename=_clean_fw_text(resolved.name),
        fmt=fmt,
        size_bytes=size_bytes,
        segments=segments,
        header=header,
        start_address=start_address,
        record_count=record_count,
        overlap_count=overlap_count,
        checksum_errors=checksum_errors,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# COMPU_METHOD compilation and evaluation (zero eval/exec)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _CompiledCompu:
    """Pre-parsed COMPU_METHOD converter for fast deterministic evaluation."""

    kind: str  # "IDENTICAL" | "LINEAR" | "RAT_FUNC" | "TAB_VERB" | "TAB_INTP" | "TAB_NOINTP" | "NONE"
    coeffs: tuple[float, ...] = ()
    verb_exact: dict[float, str] = field(default_factory=dict)
    verb_ranges: tuple[tuple[float, float, str], ...] = ()
    verb_default: str | None = None
    tab_xs: tuple[float, ...] = ()
    tab_ys: tuple[float, ...] = ()
    tab_default: float | None = None


def _extract_coeffs_for_compu(cm: CompuMethodReport, conv_type: str) -> tuple[float, ...]:
    """Resolve exact numeric coefficients for LINEAR (2) or RAT_FUNC (6)."""
    expected_len = 2 if conv_type == "LINEAR" else 6

    # Tier 1: exact parsed coeffs from CompuMethodReport
    if cm.coeffs and len(cm.coeffs) == expected_len:
        vals: list[float] = []
        valid = True
        for v in cm.coeffs:
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                valid = False
                break
            fv = float(v)
            if not math.isfinite(fv):
                valid = False
                break
            vals.append(fv)
        if valid:
            return tuple(vals)

    # Tier 2: comment- and string-stripped raw_snippet fallback (for synthetic CompuMethodReport)
    if cm.raw_snippet:
        clean_snip = _strip_c_comments(cm.raw_snippet, strip_strings=True)
        if conv_type == "LINEAR":
            ml = _COEFFS_LINEAR_RE.search(clean_snip)
            if ml:
                a = _parse_finite_float(ml.group(1))
                b = _parse_finite_float(ml.group(2))
                if a is not None and b is not None:
                    return (a, b)
        else:
            mr = _COEFFS_RAT_RE.search(clean_snip)
            if mr:
                parsed = [_parse_finite_float(mr.group(i)) for i in range(1, 7)]
                if all(v is not None for v in parsed):
                    return tuple(v for v in parsed if v is not None)

    # Tier 3: formula_summary fallback
    summary = (cm.formula_summary or "").strip()
    if summary:
        if conv_type == "RAT_FUNC":
            mrf = _FORMULA_RAT_RE.match(summary)
            if mrf:
                parsed = [_parse_finite_float(mrf.group(i)) for i in range(1, 7)]
                if all(v is not None for v in parsed):
                    return tuple(v for v in parsed if v is not None)

        mlin = _FORMULA_LINEAR_RE.match(summary)
        if mlin:
            scale = _parse_finite_float(mlin.group(1))
            sign = mlin.group(2)
            off_raw = mlin.group(3)
            offset = 0.0
            if off_raw is not None:
                parsed_off = _parse_finite_float(off_raw)
                if parsed_off is None:
                    scale = None
                else:
                    offset = -parsed_off if sign == "-" else parsed_off
            if scale is not None and math.isfinite(offset):
                if conv_type == "LINEAR":
                    return (scale, offset)
                # Represent phys = scale * raw + offset as RAT_FUNC(0, 1, -offset, 0, 0, scale)
                return (0.0, 1.0, -offset, 0.0, 0.0, scale)

    return ()


def _compile_compu_method(cm: CompuMethodReport) -> _CompiledCompu:
    """Compile a CompuMethodReport once into a deterministic converter."""
    conv_type = (cm.conversion_type or "").strip().upper()
    if conv_type in ("IDENTICAL", "NO_COMPU_METHOD"):
        return _CompiledCompu(kind="IDENTICAL")

    if conv_type == "LINEAR":
        coeffs = _extract_coeffs_for_compu(cm, "LINEAR")
        if len(coeffs) == 2:
            return _CompiledCompu(kind="LINEAR", coeffs=coeffs)
        return _CompiledCompu(kind="NONE")

    if conv_type == "RAT_FUNC":
        coeffs = _extract_coeffs_for_compu(cm, "RAT_FUNC")
        if len(coeffs) == 6:
            return _CompiledCompu(kind="RAT_FUNC", coeffs=coeffs)
        return _CompiledCompu(kind="NONE")

    if conv_type == "TAB_VERB":
        verb_exact: dict[float, str] = {}
        verb_ranges: list[tuple[float, float, str]] = []
        verb_default: str | None = None
        for entry in cm.tab_entries:
            s = entry.strip()
            if not s:
                continue
            mr = _TAB_VERB_RANGE_RE.match(s)
            if mr:
                lo = _parse_finite_float(mr.group(1))
                hi = _parse_finite_float(mr.group(2))
                lbl = _clean_fw_text(mr.group(3).strip(), max_len=_MAX_LABEL_CHARS)
                if lo is not None and hi is not None:
                    verb_ranges.append((lo, hi, lbl))
                continue
            md = _TAB_VERB_DEFAULT_RE.match(s)
            if md:
                verb_default = _clean_fw_text(md.group(1).strip(), max_len=_MAX_LABEL_CHARS)
                continue
            me = _TAB_VERB_EXACT_RE.match(s)
            if me:
                key = _parse_finite_float(me.group(1))
                lbl = _clean_fw_text(me.group(2).strip(), max_len=_MAX_LABEL_CHARS)
                if key is not None:
                    verb_exact[key] = lbl
        return _CompiledCompu(
            kind="TAB_VERB",
            verb_exact=verb_exact,
            verb_ranges=tuple(verb_ranges),
            verb_default=verb_default,
        )

    if conv_type in ("TAB_INTP", "TAB_NOINTP"):
        pairs: list[tuple[float, float]] = []
        tab_default: float | None = None
        for entry in cm.tab_entries:
            s = entry.strip()
            if not s:
                continue
            md = _TAB_NUM_DEFAULT_RE.match(s)
            if md:
                tab_default = _parse_finite_float(md.group(1))
                continue
            mp = _TAB_NUM_PAIR_RE.match(s)
            if mp:
                xv = _parse_finite_float(mp.group(1))
                yv = _parse_finite_float(mp.group(2))
                if xv is not None and yv is not None:
                    pairs.append((xv, yv))
        pairs.sort(key=lambda kv: kv[0])
        xs = tuple(p[0] for p in pairs)
        ys = tuple(p[1] for p in pairs)
        return _CompiledCompu(
            kind=conv_type,
            tab_xs=xs,
            tab_ys=ys,
            tab_default=tab_default,
        )

    # FORM and unknown conversion types are never evaluated dynamically.
    return _CompiledCompu(kind="NONE")


def _apply_compu(
    compiled: _CompiledCompu | None,
    raw_num: int | float,
) -> tuple[float | None, str]:
    """Apply a compiled COMPU_METHOD to a finite numeric raw value.

    Returns ``(physical_value, physical_text)`` where ``physical_value`` is
    guaranteed finite or ``None``.
    """
    if compiled is None or compiled.kind == "NONE":
        return (None, "")

    try:
        raw_f = float(raw_num)
    except OverflowError:
        return (None, "")
    if not math.isfinite(raw_f):
        return (None, "")

    kind = compiled.kind
    if kind == "IDENTICAL":
        return (raw_f, "")

    if kind == "LINEAR":
        a, b = compiled.coeffs
        try:
            phys = a * raw_f + b
        except OverflowError:
            return (None, "")
        return (phys if math.isfinite(phys) else None, "")

    if kind == "RAT_FUNC":
        a, b, c, d, e, f_val = compiled.coeffs
        if a != 0.0 or d != 0.0:
            # Quadratic RAT_FUNC: safe raw-only fallback
            return (None, "")
        try:
            if e == 0.0:
                if b == 0.0:
                    return (None, "")
                phys = (f_val * raw_f - c) / b
            else:
                denom = b - e * raw_f
                if denom == 0.0:
                    return (None, "")
                phys = (f_val * raw_f - c) / denom
        except (OverflowError, ZeroDivisionError):
            return (None, "")
        return (phys if math.isfinite(phys) else None, "")

    if kind == "TAB_VERB":
        if raw_f in compiled.verb_exact:
            return (None, compiled.verb_exact[raw_f])
        for lo, hi, lbl in compiled.verb_ranges:
            if lo <= raw_f <= hi:
                return (None, lbl)
        if compiled.verb_default is not None:
            return (None, compiled.verb_default)
        return (None, "")

    if kind in ("TAB_INTP", "TAB_NOINTP"):
        xs = compiled.tab_xs
        ys = compiled.tab_ys
        if not xs:
            if compiled.tab_default is not None:
                return (compiled.tab_default, "")
            return (None, "")

        idx = bisect_left(xs, raw_f)
        if idx < len(xs) and xs[idx] == raw_f:
            return (ys[idx], "")

        if kind == "TAB_NOINTP":
            if compiled.tab_default is not None:
                return (compiled.tab_default, "")
            return (None, "")

        # TAB_INTP interpolation / clamping / default
        if raw_f < xs[0]:
            if compiled.tab_default is not None:
                return (compiled.tab_default, "")
            return (ys[0], "")
        if raw_f > xs[-1]:
            if compiled.tab_default is not None:
                return (compiled.tab_default, "")
            return (ys[-1], "")

        x0, y0 = xs[idx - 1], ys[idx - 1]
        x1, y1 = xs[idx], ys[idx]
        if x1 == x0:
            return (y0, "")
        try:
            phys = y0 + (y1 - y0) * ((raw_f - x0) / (x1 - x0))
        except (OverflowError, ZeroDivisionError):
            return (None, "")
        return (phys if math.isfinite(phys) else None, "")

    return (None, "")


# ---------------------------------------------------------------------------
# Record layout inline axis prefix offset resolution
# ---------------------------------------------------------------------------


def _resolve_record_layout_value_span(
    sym: SymbolReport,
    layout: RecordLayoutReport | None,
    expected_bytes: int,
    elem_size: int | None,
) -> tuple[int, int]:
    """Compute (value_offset, value_bytes) for the target table (FNC_VALUES or AXIS_PTS_X)."""
    if layout is None or not layout.fields:
        return (0, expected_bytes)

    kind_upper = (sym.kind or "").strip().upper()
    if kind_upper == "AXIS_PTS":
        target_kw = "AXIS_PTS_X"
    elif kind_upper in ("CURVE", "MAP", "VAL_BLK", "CUBOID", "CUBE_4", "CUBE_5", "VALUE"):
        target_kw = "FNC_VALUES"
    else:
        return (0, expected_bytes)

    fix_axis_counts: dict[str, int] = {}
    positioned: list[tuple[int, str, str]] = []
    target_pos: int | None = None

    for entry in layout.fields:
        parts = entry.split()
        if not parts:
            continue
        kw = parts[0].upper()
        if kw.startswith("FIX_NO_AXIS_PTS_") and len(parts) >= 2:
            try:
                cnt = int(parts[1], 0)
            except ValueError:
                continue
            if cnt > 0:
                fix_axis_counts[kw[len("FIX_NO_AXIS_PTS_") :]] = cnt
            continue
        if len(parts) < 3:
            continue
        try:
            pos = int(parts[1], 10)
        except ValueError:
            continue
        if pos <= 0:
            continue
        dtype = parts[2].upper()
        if dtype not in _DATATYPE_BYTES:
            continue
        positioned.append((pos, kw, dtype))
        if kw == target_kw and target_pos is None:
            target_pos = pos

    if target_pos is None:
        return (0, expected_bytes)

    # Parse STD_AXIS point counts from sym.axes (preserving positional X/Y/Z/4/5)
    std_axis_counts: dict[str, int] = {}
    axis_declared: set[str] = set()
    for ax_i, ax_str in enumerate(sym.axes):
        if ax_i >= len(_AXIS_SUFFIXES):
            break
        suffix = _AXIS_SUFFIXES[ax_i]
        axis_declared.add(suffix)
        ax_parts = ax_str.split()
        if ax_parts and ax_parts[0].upper() == "STD_AXIS":
            m = _AXIS_PTS_BRACKET_RE.search(ax_str) or _AXIS_PTS_FALLBACK_RE.search(ax_str)
            if m:
                pts = int(m.group(1))
                if pts > 0:
                    std_axis_counts[suffix] = pts

    positioned.sort(key=lambda item: item[0])
    prefix_bytes = 0
    suffix_bytes = 0
    for pos, kw, dtype in positioned:
        if pos == target_pos:
            continue
        byte_w = _DATATYPE_BYTES[dtype]
        field_bytes = 0
        if kw.startswith("NO_AXIS_PTS_"):
            suffix = kw[len("NO_AXIS_PTS_") :]
            if kind_upper == "AXIS_PTS" or suffix in std_axis_counts or suffix not in axis_declared:
                field_bytes = byte_w
        elif kw in _LAYOUT_SCALAR_PREFIX_EXACT or kw.startswith(_LAYOUT_SCALAR_PREFIX_PREFIXES):
            field_bytes = byte_w
        elif kw.startswith("AXIS_PTS_"):
            suffix = kw[len("AXIS_PTS_") :]
            pts = std_axis_counts.get(suffix)
            if pts is None and suffix not in axis_declared and kind_upper != "AXIS_PTS":
                pts = fix_axis_counts.get(suffix)
            if pts is not None and pts > 0:
                field_bytes = pts * byte_w
        if pos < target_pos:
            prefix_bytes += field_bytes
        else:
            suffix_bytes += field_bytes

    min_needed = elem_size if elem_size is not None else 1
    if prefix_bytes < 0 or prefix_bytes >= expected_bytes or expected_bytes - prefix_bytes < min_needed:
        return (0, expected_bytes)
    remaining = expected_bytes - prefix_bytes
    if suffix_bytes > 0 and remaining - suffix_bytes >= min_needed:
        return (prefix_bytes, remaining - suffix_bytes)
    return (prefix_bytes, remaining)


def _resolve_endian_prefix(
    sym: SymbolReport,
    layout: RecordLayoutReport | None,
    mod_common: dict[str, str],
) -> str:
    """Resolve struct endian prefix ('>' big-endian, '<' little-endian)."""
    raw = (
        sym.endian
        or (layout.byte_order if layout is not None else "")
        or mod_common.get("BYTE_ORDER", "")
        or ""
    ).strip().upper()
    if raw in ("MSB_FIRST", "BIG_ENDIAN", "BYTE_ORDER_MSB_FIRST"):
        return ">"
    return "<"


def _format_raw_hex(data: bytes, expected_bytes: int) -> str:
    """Format bounded uppercase hex preview with ellipsis when truncated."""
    hex_str = " ".join(f"{b:02X}" for b in data)
    if expected_bytes > MAX_RAW_HEX_BYTES:
        return f"{hex_str} \u2026"
    return hex_str


def _decode_symbol(
    sym: SymbolReport,
    image: FirmwareImage,
    mod_common: dict[str, str],
    compu_map: dict[str, CompuMethodReport],
    compiled_compu_cache: dict[str, _CompiledCompu],
    layout_map: dict[str, RecordLayoutReport],
) -> SymbolValueReport:
    """Decode a single A2L symbol against a FirmwareImage without mutating inputs."""
    dt_upper = (sym.datatype or "").strip().upper()
    kind_upper = (sym.kind or "").strip().upper()
    elem_size = _DATATYPE_BYTES.get(dt_upper)

    if (
        sym.length is not None
        and not isinstance(sym.length, bool)
        and isinstance(sym.length, int)
        and sym.length > 0
    ):
        expected_bytes = sym.length
    elif elem_size is not None:
        expected_bytes = elem_size
    else:
        expected_bytes = 1

    cm_name = (sym.compu_method or "").strip()
    cm_report = compu_map.get(cm_name) if cm_name else None
    unit = _clean_fw_text(
        sym.unit or (cm_report.unit if cm_report is not None else ""),
        max_len=_MAX_UNIT_CHARS,
    )

    addr = sym.address
    if (
        addr is None
        or isinstance(addr, bool)
        or not isinstance(addr, int)
        or addr < 0
        or addr >= MAX_FIRMWARE_ADDRESS_SPACE
    ):
        return SymbolValueReport(
            name=sym.name,
            status="NO_ADDR",
            address=None,
            expected_bytes=expected_bytes,
            present_bytes=0,
            erased_ff=False,
            raw_hex="",
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="",
            sample_values=(),
        )

    present_bytes = image._present_bytes(addr, expected_bytes)
    if present_bytes == 0:
        return SymbolValueReport(
            name=sym.name,
            status="MISSING",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=0,
            erased_ff=False,
            raw_hex="",
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="",
            sample_values=(),
        )

    if present_bytes < expected_bytes:
        return SymbolValueReport(
            name=sym.name,
            status="PARTIAL",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=False,
            raw_hex="",
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="",
            sample_values=(),
        )

    # Fully MAPPED
    erased_ff = image.is_erased_ff(addr, expected_bytes)
    preview_len = min(expected_bytes, MAX_RAW_HEX_BYTES)
    preview_bytes, _ = image.read_bytes(addr, preview_len)
    raw_hex = _format_raw_hex(preview_bytes or b"", expected_bytes)

    # 1) ASCII string symbol
    if kind_upper == "ASCII" or dt_upper == "ASCII":
        if erased_ff:
            return SymbolValueReport(
                name=sym.name,
                status="MAPPED",
                address=addr,
                expected_bytes=expected_bytes,
                present_bytes=present_bytes,
                erased_ff=True,
                raw_hex=raw_hex,
                raw_value=None,
                physical_value=None,
                physical_text="",
                unit=unit,
                display_value="ERASED (0xFF)",
                sample_values=(),
            )
        ascii_len = min(expected_bytes, MAX_ASCII_DECODE_BYTES)
        ascii_raw, _ = image.read_bytes(addr, ascii_len)
        buf = ascii_raw or b""
        nul_idx = buf.find(b"\x00")
        trimmed = buf[:nul_idx] if nul_idx != -1 else buf
        txt = _clean_fw_text(
            trimmed.decode("utf-8", errors="replace"),
            max_len=MAX_ASCII_DECODE_BYTES,
        )
        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=False,
            raw_hex=raw_hex,
            raw_value=txt,
            physical_value=None,
            physical_text=txt,
            unit=unit,
            display_value=_clean_fw_text(f'"{txt}"', max_len=_MAX_DISPLAY_CHARS),
            sample_values=(),
        )

    # 2) Unknown datatype: presence-only safe fallback
    fmt_char = _DATATYPE_STRUCT_FMT.get(dt_upper)
    if elem_size is None or fmt_char is None:
        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=erased_ff,
            raw_hex=raw_hex,
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="ERASED (0xFF)" if erased_ff else f"({expected_bytes}B)",
            sample_values=(),
        )

    # Resolve COMPU_METHOD converter
    compiled: _CompiledCompu | None
    if cm_name in ("", "NO_COMPU_METHOD"):
        compiled = _CompiledCompu(kind="IDENTICAL")
    elif cm_report is not None:
        compiled = compiled_compu_cache.get(cm_name)
        if compiled is None:
            compiled = _compile_compu_method(cm_report)
            compiled_compu_cache[cm_name] = compiled
    else:
        compiled = None

    layout = layout_map.get(sym.record_layout) if sym.record_layout else None
    endian_prefix = _resolve_endian_prefix(sym, layout, mod_common)
    struct_fmt = f"{endian_prefix}{fmt_char}"
    is_float_dt = dt_upper in _FLOAT_DATATYPES

    # 3) Array / curve / map / axis / multi-element measurement preview
    is_array = (
        kind_upper in _ARRAY_KINDS
        or (kind_upper == "MEASUREMENT" and expected_bytes > elem_size)
        or (kind_upper not in ("VALUE", "MEASUREMENT") and expected_bytes > elem_size)
    )
    if is_array:
        if erased_ff and is_float_dt:
            return SymbolValueReport(
                name=sym.name,
                status="MAPPED",
                address=addr,
                expected_bytes=expected_bytes,
                present_bytes=present_bytes,
                erased_ff=True,
                raw_hex=raw_hex,
                raw_value=None,
                physical_value=None,
                physical_text="",
                unit=unit,
                display_value="ERASED (0xFF)",
                sample_values=(),
            )

        value_offset, avail_bytes = _resolve_record_layout_value_span(
            sym, layout, expected_bytes, elem_size
        )
        total_elements = avail_bytes // elem_size
        if total_elements <= 0:
            return SymbolValueReport(
                name=sym.name,
                status="MAPPED",
                address=addr,
                expected_bytes=expected_bytes,
                present_bytes=present_bytes,
                erased_ff=erased_ff,
                raw_hex=raw_hex,
                raw_value=None,
                physical_value=None,
                physical_text="",
                unit=unit,
                display_value="ERASED (0xFF)" if erased_ff else f"({expected_bytes}B)",
                sample_values=(),
            )

        preview_count = min(total_elements, MAX_ARRAY_PREVIEW_ELEMENTS)
        chunk_bytes, _ = image.read_bytes(addr + value_offset, preview_count * elem_size)
        if chunk_bytes is None:
            return SymbolValueReport(
                name=sym.name,
                status="MAPPED",
                address=addr,
                expected_bytes=expected_bytes,
                present_bytes=present_bytes,
                erased_ff=erased_ff,
                raw_hex=raw_hex,
                raw_value=None,
                physical_value=None,
                physical_text="",
                unit=unit,
                display_value="ERASED (0xFF)" if erased_ff else f"({expected_bytes}B)",
                sample_values=(),
            )

        samples: list[str] = []
        for idx in range(preview_count):
            val = struct.unpack_from(struct_fmt, chunk_bytes, idx * elem_size)[0]
            if is_float_dt and not math.isfinite(val):
                lbl = "NaN" if math.isnan(val) else ("+Inf" if val > 0 else "-Inf")
                samples.append(lbl)
                continue
            phys_val, phys_txt = _apply_compu(compiled, val)
            if phys_txt:
                samples.append(_clean_fw_text(phys_txt, max_len=32))
            elif phys_val is not None:
                samples.append(_format_num_display(phys_val))
            else:
                samples.append(_format_num_display(val))

        inner = ", ".join(samples)
        if total_elements > preview_count:
            inner = f"{inner}, \u2026"
        if unit:
            base_display = f"[{inner}] {unit} ({expected_bytes}B)"
        else:
            base_display = f"[{inner}] ({expected_bytes}B)"
        display_value = _format_with_erased(base_display, erased_ff)

        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=erased_ff,
            raw_hex=raw_hex,
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value=display_value,
            sample_values=tuple(samples),
        )

    # 4) Scalar symbol
    value_offset, avail_bytes = _resolve_record_layout_value_span(
        sym, layout, expected_bytes, elem_size
    )
    if avail_bytes < elem_size:
        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=erased_ff,
            raw_hex=raw_hex,
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="ERASED (0xFF)" if erased_ff else f"({expected_bytes}B)",
            sample_values=(),
        )

    scalar_bytes, _ = image.read_bytes(addr + value_offset, elem_size)
    if scalar_bytes is None:
        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=erased_ff,
            raw_hex=raw_hex,
            raw_value=None,
            physical_value=None,
            physical_text="",
            unit=unit,
            display_value="ERASED (0xFF)" if erased_ff else "",
            sample_values=(),
        )

    unpacked = struct.unpack(struct_fmt, scalar_bytes)[0]
    if is_float_dt and not math.isfinite(unpacked):
        if erased_ff:
            return SymbolValueReport(
                name=sym.name,
                status="MAPPED",
                address=addr,
                expected_bytes=expected_bytes,
                present_bytes=present_bytes,
                erased_ff=True,
                raw_hex=raw_hex,
                raw_value=None,
                physical_value=None,
                physical_text="",
                unit=unit,
                display_value="ERASED (0xFF)",
                sample_values=(),
            )
        nonfinite_txt = (
            "NaN" if math.isnan(unpacked) else ("+Inf" if unpacked > 0 else "-Inf")
        )
        return SymbolValueReport(
            name=sym.name,
            status="MAPPED",
            address=addr,
            expected_bytes=expected_bytes,
            present_bytes=present_bytes,
            erased_ff=False,
            raw_hex=raw_hex,
            raw_value=None,
            physical_value=None,
            physical_text=nonfinite_txt,
            unit=unit,
            display_value=nonfinite_txt,
            sample_values=(),
        )

    raw_val: int | float = unpacked
    phys_val, phys_txt = _apply_compu(compiled, raw_val)

    if phys_txt:
        base_display = f"{phys_txt} ({_format_num_display(raw_val)})"
    elif phys_val is not None:
        num_txt = _format_num_display(phys_val)
        base_display = f"{num_txt} {unit}" if unit else num_txt
    else:
        base_display = f"raw={_format_num_display(raw_val)}"

    display_value = _format_with_erased(base_display, erased_ff)

    return SymbolValueReport(
        name=sym.name,
        status="MAPPED",
        address=addr,
        expected_bytes=expected_bytes,
        present_bytes=present_bytes,
        erased_ff=erased_ff,
        raw_hex=raw_hex,
        raw_value=raw_val,
        physical_value=phys_val,
        physical_text=phys_txt,
        unit=unit,
        display_value=display_value,
        sample_values=(),
    )


def pair_report_with_firmware(
    report: A2LReport,
    image: FirmwareImage,
) -> FirmwarePairingSummary:
    """Pair an analyzed A2LReport with a FirmwareImage without mutating report."""
    compu_map: dict[str, CompuMethodReport] = {
        cm.name: cm for cm in report.compu_methods
    }
    layout_map: dict[str, RecordLayoutReport] = {
        rl.name: rl for rl in report.record_layouts
    }
    compiled_compu_cache: dict[str, _CompiledCompu] = {}
    mod_common = report.mod_common

    mapped_symbols = 0
    partial_symbols = 0
    missing_symbols = 0
    no_addr_symbols = 0
    erased_ff_symbols = 0
    decoded_symbols = 0

    symbol_values: dict[str, SymbolValueReport] = {}
    duplicate_symbol_values: dict[str, SymbolValueReport] = {}

    for idx, sym in enumerate(report.symbols):
        svr = _decode_symbol(
            sym=sym,
            image=image,
            mod_common=mod_common,
            compu_map=compu_map,
            compiled_compu_cache=compiled_compu_cache,
            layout_map=layout_map,
        )
        if svr.status == "MAPPED":
            mapped_symbols += 1
            if svr.erased_ff:
                erased_ff_symbols += 1
            if svr.raw_value is not None or bool(svr.sample_values):
                decoded_symbols += 1
        elif svr.status == "PARTIAL":
            partial_symbols += 1
        elif svr.status == "MISSING":
            missing_symbols += 1
        else:
            no_addr_symbols += 1

        if sym.name not in symbol_values:
            symbol_values[sym.name] = svr
        else:
            duplicate_symbol_values[str(idx)] = svr

    addressable = mapped_symbols + partial_symbols + missing_symbols
    if addressable > 0:
        raw_pct = round((mapped_symbols / addressable) * 100.0, 2)
        coverage_pct = (
            max(0.0, min(100.0, raw_pct)) if math.isfinite(raw_pct) else 0.0
        )
    else:
        coverage_pct = 0.0

    return FirmwarePairingSummary(
        firmware_path=image.path,
        firmware_filename=image.filename,
        firmware_format=image.fmt,
        size_bytes=image.size_bytes,
        total_data_bytes=image.total_data_bytes,
        segment_count=len(image.segments),
        min_address=image.min_address,
        max_address=image.max_address,
        start_address=image.start_address,
        header=image.header,
        record_count=image.record_count,
        overlap_count=image.overlap_count,
        checksum_errors=image.checksum_errors,
        warnings=image.warnings,
        mapped_symbols=mapped_symbols,
        partial_symbols=partial_symbols,
        missing_symbols=missing_symbols,
        no_addr_symbols=no_addr_symbols,
        erased_ff_symbols=erased_ff_symbols,
        decoded_symbols=decoded_symbols,
        coverage_pct=coverage_pct,
        symbol_values=symbol_values,
        duplicate_symbol_values=duplicate_symbol_values,
    )


def attach_firmware(report: A2LReport, image: FirmwareImage) -> A2LReport:
    """Pair report with image and return a shallow copy with firmware attached."""
    summary = pair_report_with_firmware(report, image)
    return replace(report, firmware=summary)
