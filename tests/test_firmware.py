"""Comprehensive blind verification suite for folio_a2l.firmware (R-FW-001..R-FW-008)."""

from __future__ import annotations

import copy
import dataclasses
import json
import math
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
from typing import Any

import pytest

from folio_a2l import analyze_a2l
import folio_a2l.firmware as fw
from folio_a2l.firmware import (
    DEFAULT_MAX_FIRMWARE_BYTES,
    MAX_ARRAY_PREVIEW_ELEMENTS,
    MAX_ASCII_DECODE_BYTES,
    MAX_FIRMWARE_ADDRESS_SPACE,
    MAX_FIRMWARE_BYTES_CAP,
    MAX_FIRMWARE_DECODED_BYTES,
    MAX_FIRMWARE_SEGMENTS,
    MAX_RAW_HEX_BYTES,
    SUPPORTED_FIRMWARE_EXTENSIONS,
    SUPPORTED_IHEX_EXTENSIONS,
    SUPPORTED_SREC_EXTENSIONS,
    FirmwareImage,
    FirmwarePairingSummary,
    FirmwareSegment,
    SymbolValueReport,
    attach_firmware,
    pair_report_with_firmware,
    parse_firmware_file,
)
from folio_a2l.model import (
    MAX_PARSE_ERRORS,
    A2LReport,
    CompuMethodReport,
    SymbolReport,
)


# ---------------------------------------------------------------------------
# Dynamic synthetic fixture helpers (checksums computed dynamically — never hardcoded)
# ---------------------------------------------------------------------------

_SREC_ADDR_LEN: dict[str, int] = {
    "S0": 2,
    "S1": 2,
    "S2": 3,
    "S3": 4,
    "S4": 4,
    "S5": 2,
    "S6": 3,
    "S7": 4,
    "S8": 3,
    "S9": 2,
}


def _srec_line(
    rec_type: str,
    addr: int,
    data: bytes = b"",
    *,
    corrupt_checksum: int | None = None,
    count_override: int | None = None,
) -> str:
    """Build a Motorola S-record line with dynamically computed one's-complement checksum."""
    addr_len = _SREC_ADDR_LEN[rec_type]
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = (addr_len + len(data) + 1) if count_override is None else count_override
    body = bytes([byte_count & 0xFF]) + addr_bytes + data
    checksum = (~sum(body)) & 0xFF
    if corrupt_checksum is not None:
        checksum = corrupt_checksum & 0xFF
    return f"{rec_type}{body.hex().upper()}{checksum:02X}"


def _ihex_line(
    rec_type: int,
    addr: int,
    data: bytes = b"",
    *,
    corrupt_checksum: int | None = None,
    count_override: int | None = None,
) -> str:
    """Build an Intel HEX line with dynamically computed two's-complement checksum."""
    byte_count = len(data) if count_override is None else count_override
    body = bytes([byte_count & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF, rec_type & 0xFF]) + data
    checksum = (-sum(body)) & 0xFF
    if corrupt_checksum is not None:
        checksum = corrupt_checksum & 0xFF
    return f":{body.hex().upper()}{checksum:02X}"


def _write_text(path: Path, lines: list[str], *, bom: bool = False) -> Path:
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    if bom:
        raw = b"\xef\xbb\xbf" + raw
    path.write_bytes(raw)
    return path


def _make_symbol(
    name: str,
    *,
    section: str = "CHARACTERISTIC",
    kind: str = "VALUE",
    address: Any = 0x1000,
    length: int | None = 2,
    datatype: str = "UWORD",
    unit: str = "",
    lower_limit: str = "0",
    upper_limit: str = "65535",
    compu_method: str = "NO_COMPU_METHOD",
    record_layout: str = "",
    memory_region: str = "FLASH",
    segment_name: str = "FLASH",
    endian: str = "MSB_LAST",
    access: str = "RW",
    virtual: bool = False,
    symbol_link: str = "",
    display_identifier: str = "",
    description: str = "",
    axes: tuple[str, ...] = (),
    axis_compu_refs: tuple[str, ...] = (),
    groups: tuple[str, ...] = (),
    functions: tuple[str, ...] = (),
    overlap_count: int = 0,
    overlap_with: tuple[str, ...] = (),
    issue_codes: tuple[str, ...] = (),
    line_start: int = 1,
    line_end: int = 5,
    raw_snippet: str = "",
) -> SymbolReport:
    return SymbolReport(
        name=name,
        section=section,
        kind=kind,
        address=address,
        length=length,
        datatype=datatype,
        unit=unit,
        lower_limit=lower_limit,
        upper_limit=upper_limit,
        compu_method=compu_method,
        record_layout=record_layout,
        memory_region=memory_region,
        segment_name=segment_name,
        endian=endian,
        access=access,
        virtual=virtual,
        symbol_link=symbol_link,
        display_identifier=display_identifier,
        description=description,
        axes=axes,
        axis_compu_refs=axis_compu_refs,
        groups=groups,
        functions=functions,
        overlap_count=overlap_count,
        overlap_with=overlap_with,
        issue_codes=issue_codes,
        line_start=line_start,
        line_end=line_end,
        raw_snippet=raw_snippet,
    )


def _make_compu(
    name: str,
    conversion_type: str,
    *,
    format_str: str = "%6.2",
    unit: str = "",
    formula_summary: str = "",
    tab_ref: str = "",
    tab_entries: tuple[str, ...] = (),
    raw_snippet: str = "",
    coeffs: tuple[float, ...] = (),
) -> CompuMethodReport:
    return CompuMethodReport(
        name=name,
        conversion_type=conversion_type,
        format_str=format_str,
        unit=unit,
        formula_summary=formula_summary,
        tab_ref=tab_ref,
        tab_entries=tab_entries,
        ref_count=1,
        unused=False,
        line_start=1,
        line_end=5,
        raw_snippet=raw_snippet,
        coeffs=coeffs,
    )


def _make_image(
    segments: list[tuple[int, bytes]],
    *,
    fmt: str = "srec",
    path: str = "/synthetic/test.s19",
    filename: str = "test.s19",
    header: str = "",
    start_address: int | None = None,
) -> FirmwareImage:
    segs = tuple(FirmwareSegment(start=s, data=d) for s, d in sorted(segments, key=lambda x: x[0]))
    return FirmwareImage(
        path=path,
        filename=filename,
        fmt=fmt,
        size_bytes=sum(len(d) for _, d in segments),
        segments=segs,
        header=header,
        start_address=start_address,
        record_count=len(segs),
        overlap_count=0,
        checksum_errors=0,
        warnings=(),
    )


def _parse_numeric_samples(samples: tuple[str, ...]) -> list[float]:
    return [float(tok.split()[0]) for tok in samples]


# ---------------------------------------------------------------------------
# R-FW-001: Motorola S-record parsing, checksum validation, and segment merging
# ---------------------------------------------------------------------------


def test_fw001_s1_s2_s3_data_and_merge(tmp_path: Path) -> None:
    """R-FW-001/1: S1 (16-bit), S2 (24-bit), and S3 (32-bit) data merge into ascending segments."""
    # Graph T-501: direct FirmwareSegment properties
    direct_seg = FirmwareSegment(start=0x8000, data=b"\x01\x02\x03\x04")
    assert direct_seg.size == 4
    assert direct_seg.end == 0x8004

    # Place S3 before S1 and S2 to verify deterministic ascending segment sorting
    lines = [
        _srec_line("S3", 0x80010004, b"\x55\x66\x77\x88"),
        _srec_line("S3", 0x80010000, b"\x11\x22\x33\x44"),
        _srec_line("S2", 0x00123450, b"\xAA\xBB"),
        _srec_line("S2", 0x00123452, b"\xCC\xDD"),
        _srec_line("S1", 0x1004, b"\x05\x06"),
        _srec_line("S1", 0x1000, b"\x01\x02\x03\x04"),
    ]
    fw_path = _write_text(tmp_path / "multi_srec.s19", lines)

    img = parse_firmware_file(fw_path)

    assert img.fmt == "srec"
    assert img.filename == "multi_srec.s19"
    assert img.record_count == 6
    assert img.overlap_count == 0
    assert img.checksum_errors == 0
    assert img.warnings == ()
    assert len(img.segments) == 3

    assert img.segments[0].start == 0x1000
    assert img.segments[0].data == b"\x01\x02\x03\x04\x05\x06"
    assert img.segments[0].size == 6
    assert img.segments[0].end == 0x1006

    assert img.segments[1].start == 0x00123450
    assert img.segments[1].data == b"\xAA\xBB\xCC\xDD"

    assert img.segments[2].start == 0x80010000
    assert img.segments[2].data == b"\x11\x22\x33\x44\x55\x66\x77\x88"

    assert img.total_data_bytes == 6 + 4 + 8
    assert img.min_address == 0x1000
    assert img.max_address == 0x80010007


def test_fw001_s0_header_sanitized_and_bom_stripped(tmp_path: Path) -> None:
    """R-FW-001/2: UTF-8 BOM stripped and S0 header sanitized (ANSI/ctrl/U+2028/U+2029, <= 256)."""
    dirty_header = (
        b"ECU_CAL\x1b[31mRED\x07\r\n"
        + "\u2028\u2029\u202e".encode("utf-8")
        + b"_REV1"
    )
    lines = [
        _srec_line("S0", 0x0000, dirty_header),
        _srec_line("S3", 0x00810000, b"\xDE\xAD\xBE\xEF"),
        _srec_line("S7", 0x00810000),
    ]
    fw_path = _write_text(tmp_path / "bom_header.s37", lines, bom=True)

    img = parse_firmware_file(fw_path)

    assert img.fmt == "srec"
    assert "ECU_CAL" in img.header
    assert "_REV1" in img.header
    assert len(img.header) <= 256
    for forbidden in ("\x1b", "\x07", "\r", "\n", "\u2028", "\u2029", "\u202e"):
        assert forbidden not in img.header
    assert img.read_bytes(0x00810000, 4) == (b"\xDE\xAD\xBE\xEF", 4)


def test_fw001_s7_s8_s9_start_address(tmp_path: Path) -> None:
    """R-FW-001/3: S7 (32-bit), S8 (24-bit), and S9 (16-bit) start addresses extracted."""
    p7 = _write_text(
        tmp_path / "s7.s37",
        [_srec_line("S3", 0x80010000, b"\x01\x02"), _srec_line("S7", 0x80012345)],
    )
    p8 = _write_text(
        tmp_path / "s8.s28",
        [_srec_line("S2", 0x00120000, b"\x03\x04"), _srec_line("S8", 0x00123456)],
    )
    p9 = _write_text(
        tmp_path / "s9.s19",
        [_srec_line("S1", 0x1000, b"\x05\x06"), _srec_line("S9", 0x1234)],
    )
    p_none = _write_text(
        tmp_path / "no_start.s19",
        [_srec_line("S1", 0x1000, b"\x07\x08")],
    )

    assert parse_firmware_file(p7).start_address == 0x80012345
    assert parse_firmware_file(p8).start_address == 0x00123456
    assert parse_firmware_file(p9).start_address == 0x00001234
    assert parse_firmware_file(p_none).start_address is None


def test_fw001_s5_s6_count_match_and_mismatch_warning(tmp_path: Path) -> None:
    """R-FW-001/4: S5 and S6 data-record counts match cleanly or emit warning on mismatch."""
    # S0 should NOT count as a data record for S5/S6
    p_s5_ok = _write_text(
        tmp_path / "s5_ok.s19",
        [
            _srec_line("S0", 0x0000, b"HDR"),
            _srec_line("S1", 0x1000, b"\x01\x02"),
            _srec_line("S1", 0x1002, b"\x03\x04"),
            _srec_line("S1", 0x1004, b"\x05\x06"),
            _srec_line("S5", 3),
            _srec_line("S9", 0x1000),
        ],
    )
    p_s5_bad = _write_text(
        tmp_path / "s5_bad.s19",
        [
            _srec_line("S1", 0x1000, b"\x01\x02"),
            _srec_line("S1", 0x1002, b"\x03\x04"),
            _srec_line("S5", 5),
            _srec_line("S9", 0x1000),
        ],
    )
    p_s6_ok = _write_text(
        tmp_path / "s6_ok.s28",
        [
            _srec_line("S2", 0x010000, b"\xAA\xBB"),
            _srec_line("S2", 0x010002, b"\xCC\xDD"),
            _srec_line("S6", 2),
            _srec_line("S8", 0x010000),
        ],
    )
    p_s6_bad = _write_text(
        tmp_path / "s6_bad.s28",
        [
            _srec_line("S2", 0x010000, b"\xAA\xBB"),
            _srec_line("S6", 9),
            _srec_line("S8", 0x010000),
        ],
    )

    assert parse_firmware_file(p_s5_ok).warnings == ()
    img_s5_bad = parse_firmware_file(p_s5_bad)
    assert len(img_s5_bad.warnings) >= 1

    assert parse_firmware_file(p_s6_ok).warnings == ()
    img_s6_bad = parse_firmware_file(p_s6_bad)
    assert len(img_s6_bad.warnings) >= 1


def test_fw001_overlap_latest_wins_non_quadratic_and_warns(tmp_path: Path) -> None:
    """R-FW-001/5: Overlapping forward, descending, and 10,000-record S3 chunks merge non-quadratically."""
    # Forward + out-of-order descending overlaps
    p_overlap = _write_text(
        tmp_path / "overlap.s37",
        [
            # Forward overlap: 0x1002..0x1004 overwritten by later record
            _srec_line("S3", 0x1000, b"\x11\x22\x33\x44"),
            _srec_line("S3", 0x1002, b"\xAA\xBB\xCC\xDD"),
            # Out-of-order descending overlap: earlier record at 0x2004, later at 0x2000 covering 0x2004..0x2006
            _srec_line("S3", 0x2004, b"\x01\x02\x03\x04"),
            _srec_line("S3", 0x2000, b"\xF0\xF1\xF2\xF3\xF4\xF5"),
        ],
    )
    img = parse_firmware_file(p_overlap)
    assert img.overlap_count >= 2
    assert len(img.warnings) >= 1
    assert img.read_bytes(0x1000, 6) == (b"\x11\x22\xAA\xBB\xCC\xDD", 6)
    assert img.read_bytes(0x2000, 8) == (b"\xF0\xF1\xF2\xF3\xF4\xF5\x03\x04", 8)

    # Adversarial 10,000 overlapping records in descending address order (catches O(N^2) mergers)
    n_records = 10_000
    base = 0x10000
    desc_lines: list[str] = []
    for i in range(n_records - 1, -1, -1):
        addr = base + i * 2
        tag = i & 0xFF
        payload = bytes([tag, (tag + 1) & 0xFF, 0xEE, 0xFF])
        desc_lines.append(_srec_line("S3", addr, payload))
    p_perf = _write_text(tmp_path / "desc_10k.s37", desc_lines)

    t0 = time.perf_counter()
    perf_img = parse_firmware_file(p_perf)
    elapsed = time.perf_counter() - t0

    assert elapsed < 3.0, f"10,000 descending overlapping S3 records took {elapsed:.2f}s (quadratic?)"
    assert len(perf_img.segments) == 1
    assert perf_img.segments[0].start == base
    assert perf_img.segments[0].size == n_records * 2 + 2
    assert perf_img.overlap_count >= n_records - 1
    assert len(perf_img.warnings) <= MAX_PARSE_ERRORS
    # i=0 was emitted LAST at base, so its bytes [0x00, 0x01, 0xEE, 0xFF] MUST win over i=1's start at base+2!
    assert perf_img.read_bytes(base, 4) == (b"\x00\x01\xEE\xFF", 4)


def test_fw001_strict_hex_no_whitespace_and_s4_rejected(tmp_path: Path) -> None:
    """R-FW-001/6: Embedded whitespace in hex, reserved S4, unknown record types, and non-S lines rejected."""
    valid_s1 = _srec_line("S1", 0x0000, b"\x01\x02\x03\x04")
    # Insert space or tab inside hex payload (bytes.fromhex would silently accept this!)
    spaced = valid_s1[:8] + " " + valid_s1[8:]
    tabbed = valid_s1[:8] + "\t" + valid_s1[8:]
    reserved_s4 = _srec_line("S4", 0x00001000, b"\x01\x02")
    unknown_type = "SA" + valid_s1[2:]
    garbage_line = "NOT_AN_SREC_LINE"

    for idx, bad_line in enumerate([spaced, tabbed, reserved_s4, unknown_type, garbage_line]):
        p = _write_text(tmp_path / f"bad_srec_{idx}.s19", [bad_line])
        with pytest.raises(ValueError):
            parse_firmware_file(p)


def test_fw001_checksum_and_exact_bytecount_validation(tmp_path: Path) -> None:
    """R-FW-001/7: Negative control — inverted/wrong S-record checksums and wrong byte counts rejected."""
    # Inverted checksum (sum == 0 instead of 0xFF)
    valid = _srec_line("S1", 0x1000, b"\x11\x22\x33\x44")
    valid_chk = int(valid[-2:], 16)
    inverted = _srec_line("S1", 0x1000, b"\x11\x22\x33\x44", corrupt_checksum=valid_chk ^ 0xFF)
    off_by_one = _srec_line("S1", 0x1000, b"\x11\x22\x33\x44", corrupt_checksum=(valid_chk + 1) & 0xFF)

    # Wrong byte counts on data and control records
    bad_s1_count = _srec_line("S1", 0x1000, b"\x11\x22", count_override=9)
    bad_s1_too_small = "S1020000FD"  # count=2 is less than 2 addr + 1 chk = 3
    bad_s5_extra = _srec_line("S5", 1, b"\x00")  # count=4 instead of exact 3
    bad_s6_extra = _srec_line("S6", 1, b"\x00")  # count=5 instead of exact 4
    bad_s7_extra = _srec_line("S7", 0x1000, b"\x00")  # count=6 instead of exact 5
    bad_s8_extra = _srec_line("S8", 0x1000, b"\x00")  # count=5 instead of exact 4
    bad_s9_extra = _srec_line("S9", 0x1000, b"\x00")  # count=4 instead of exact 3

    for idx, bad_line in enumerate(
        [
            inverted,
            off_by_one,
            bad_s1_count,
            bad_s1_too_small,
            bad_s5_extra,
            bad_s6_extra,
            bad_s7_extra,
            bad_s8_extra,
            bad_s9_extra,
        ]
    ):
        p = _write_text(tmp_path / f"bad_chk_bc_{idx}.s19", [bad_line])
        with pytest.raises(ValueError):
            parse_firmware_file(p)


# ---------------------------------------------------------------------------
# R-FW-002: Intel HEX parsing, extended addressing, and checksum validation
# ---------------------------------------------------------------------------


def test_fw002_data_and_eof_records(tmp_path: Path) -> None:
    """R-FW-002/1: UTF-8 BOM stripped, Intel HEX 00 data merged in ascending order, 01 EOF accepted."""
    lines = [
        _ihex_line(0x00, 0x2000, b"\xAA\xBB"),
        _ihex_line(0x00, 0x1004, b"\x05\x06"),
        _ihex_line(0x00, 0x1000, b"\x01\x02\x03\x04"),
        _ihex_line(0x01, 0x0000),
    ]
    fw_path = _write_text(tmp_path / "basic.hex", lines, bom=True)

    img = parse_firmware_file(fw_path)

    assert img.fmt == "ihex"
    assert img.warnings == ()
    assert img.checksum_errors == 0
    assert img.overlap_count == 0
    assert len(img.segments) == 2
    assert img.segments[0].start == 0x1000
    assert img.segments[0].data == b"\x01\x02\x03\x04\x05\x06"
    assert img.segments[1].start == 0x2000
    assert img.segments[1].data == b"\xAA\xBB"
    assert img.total_data_bytes == 8


def test_fw002_extended_linear_04_32bit_addressing(tmp_path: Path) -> None:
    """R-FW-002/2: Negative control — 04 extended linear address shifts high 32-bit addresses."""
    lines = [
        _ihex_line(0x04, 0x0000, b"\x00\x81"),  # base 0x00810000
        _ihex_line(0x00, 0x0000, b"\xDE\xAD\xBE\xEF"),
        _ihex_line(0x00, 0x0004, b"\x11\x22"),
        _ihex_line(0x04, 0x0000, b"\x80\x02"),  # base 0x80020000
        _ihex_line(0x00, 0x1234, b"\xCA\xFE"),
        _ihex_line(0x01, 0x0000),
    ]
    fw_path = _write_text(tmp_path / "ela32.hex", lines)

    img = parse_firmware_file(fw_path)

    assert img.fmt == "ihex"
    assert len(img.segments) == 2
    assert img.segments[0].start == 0x00810000
    assert img.segments[0].data == b"\xDE\xAD\xBE\xEF\x11\x22"
    assert img.segments[1].start == 0x80021234
    assert img.segments[1].data == b"\xCA\xFE"
    # Collapsed 16-bit addresses must NOT be populated
    assert img.read_bytes(0x0000, 4) == (None, 0)
    assert img.read_bytes(0x1234, 2) == (None, 0)


def test_fw002_extended_segment_02_addressing_wrap_and_mutual_exclusion(tmp_path: Path) -> None:
    """R-FW-002/3: 02 extended segment shifting, 64 KiB wraparound, and 02/04 mutual exclusion."""
    # Part A & B: 02 segment base + 64 KiB offset wraparound
    lines_wrap = [
        _ihex_line(0x02, 0x0000, b"\x10\x00"),  # SBA = 0x1000 << 4 = 0x10000
        _ihex_line(0x00, 0xFFFE, b"\xAA\xBB\xCC\xDD"),  # 0x1FFFE..0x1FFFF and wraps to 0x10000..0x10001
        _ihex_line(0x01, 0x0000),
    ]
    img_wrap = parse_firmware_file(_write_text(tmp_path / "esa_wrap.hex", lines_wrap))
    assert img_wrap.read_bytes(0x1FFFE, 2) == (b"\xAA\xBB", 2)
    assert img_wrap.read_bytes(0x10000, 2) == (b"\xCC\xDD", 2)
    assert img_wrap.read_bytes(0x20000, 2) == (None, 0)

    # Part C: mutual exclusion between 04 and 02
    lines_mutex = [
        _ihex_line(0x04, 0x0000, b"\x00\x81"),  # linear base = 0x00810000
        _ihex_line(0x00, 0x0000, b"\x11\x22"),  # -> 0x00810000
        _ihex_line(0x02, 0x0000, b"\x12\x34"),  # segment base = 0x12340 (MUST clear linear base!)
        _ihex_line(0x00, 0x0010, b"\x33\x44"),  # -> 0x12350 (NOT 0x00822350)
        _ihex_line(0x04, 0x0000, b"\x00\x90"),  # linear base = 0x00900000 (MUST clear segment base!)
        _ihex_line(0x00, 0x0020, b"\x55\x66"),  # -> 0x00900020 (NOT 0x00912360)
        _ihex_line(0x01, 0x0000),
    ]
    img_mutex = parse_firmware_file(_write_text(tmp_path / "mutex_02_04.hex", lines_mutex))
    assert img_mutex.read_bytes(0x00810000, 2) == (b"\x11\x22", 2)
    assert img_mutex.read_bytes(0x00012350, 2) == (b"\x33\x44", 2)
    assert img_mutex.read_bytes(0x00900020, 2) == (b"\x55\x66", 2)
    assert img_mutex.read_bytes(0x00822350, 2) == (None, 0)
    assert img_mutex.read_bytes(0x00912360, 2) == (None, 0)


def test_fw002_start_address_03_and_05(tmp_path: Path) -> None:
    """R-FW-002/4: Record 03 ((CS << 4) + IP) and record 05 (32-bit EIP) start addresses extracted."""
    # Record 03: CS=0x1234, IP=0x0056 -> (0x1234 << 4) + 0x0056 = 0x12396
    p03 = _write_text(
        tmp_path / "start03.hex",
        [
            _ihex_line(0x00, 0x0000, b"\x01\x02"),
            _ihex_line(0x03, 0x0000, b"\x12\x34\x00\x56"),
            _ihex_line(0x01, 0x0000),
        ],
    )
    # Record 05: EIP=0x8001ABCD
    p05 = _write_text(
        tmp_path / "start05.hex",
        [
            _ihex_line(0x00, 0x0000, b"\x01\x02"),
            _ihex_line(0x05, 0x0000, b"\x80\x01\xAB\xCD"),
            _ihex_line(0x01, 0x0000),
        ],
    )

    assert parse_firmware_file(p03).start_address == (0x1234 << 4) + 0x0056
    assert parse_firmware_file(p05).start_address == 0x8001ABCD


def test_fw002_overlap_latest_wins_and_warns(tmp_path: Path) -> None:
    """R-FW-002/5: Overlapping Intel HEX data records apply latest-record overwrite and emit warning."""
    lines = [
        _ihex_line(0x00, 0x1000, b"\x11\x22\x33\x44"),
        _ihex_line(0x00, 0x1002, b"\xAA\xBB\xCC\xDD"),
        _ihex_line(0x00, 0x2004, b"\x01\x02\x03\x04"),
        _ihex_line(0x00, 0x2000, b"\xF0\xF1\xF2\xF3\xF4\xF5"),
        _ihex_line(0x01, 0x0000),
    ]
    img = parse_firmware_file(_write_text(tmp_path / "ihex_overlap.hex", lines))

    assert img.overlap_count >= 2
    assert len(img.warnings) >= 1
    assert img.read_bytes(0x1000, 6) == (b"\x11\x22\xAA\xBB\xCC\xDD", 6)
    assert img.read_bytes(0x2000, 8) == (b"\xF0\xF1\xF2\xF3\xF4\xF5\x03\x04", 8)


def test_fw002_strict_hex_and_unknown_type_or_bad_bytecount_rejected(tmp_path: Path) -> None:
    """R-FW-002/6: Embedded whitespace, unknown type 06, wrong byte counts, and non-colon lines rejected."""
    valid_00 = _ihex_line(0x00, 0x0000, b"\x11\x22")
    spaced = valid_00[:5] + " " + valid_00[5:]
    tabbed = valid_00[:5] + "\t" + valid_00[5:]
    unknown_06 = _ihex_line(0x06, 0x0000, b"\x01\x02")
    bad_01_bc = _ihex_line(0x01, 0x0000, b"\x00")  # EOF must have bc == 0
    bad_02_bc = _ihex_line(0x02, 0x0000, b"\x01\x02\x03")  # must be 2
    bad_03_bc = _ihex_line(0x03, 0x0000, b"\x01\x02")  # must be 4
    bad_04_bc = _ihex_line(0x04, 0x0000, b"\x01\x02\x03")  # must be 2
    bad_05_bc = _ihex_line(0x05, 0x0000, b"\x01\x02")  # must be 4
    bad_00_bc = _ihex_line(0x00, 0x0000, b"\x11\x22", count_override=5)
    no_colon = valid_00[1:]

    for idx, bad_line in enumerate(
        [
            spaced,
            tabbed,
            unknown_06,
            bad_01_bc,
            bad_02_bc,
            bad_03_bc,
            bad_04_bc,
            bad_05_bc,
            bad_00_bc,
            no_colon,
        ]
    ):
        p = _write_text(tmp_path / f"bad_ihex_{idx}.hex", [bad_line, _ihex_line(0x01, 0x0000)])
        with pytest.raises(ValueError):
            parse_firmware_file(p)


def test_fw002_missing_eof_or_trailing_content_warning_and_bad_checksum_rejected(
    tmp_path: Path,
) -> None:
    """R-FW-002/7: Missing EOF warns, post-EOF non-blank warns, blank post-EOF clean, bad checksum raises."""
    # Missing EOF
    p_no_eof = _write_text(tmp_path / "no_eof.hex", [_ihex_line(0x00, 0x1000, b"\x11\x22")])
    img_no_eof = parse_firmware_file(p_no_eof)
    assert img_no_eof.read_bytes(0x1000, 2) == (b"\x11\x22", 2)
    assert len(img_no_eof.warnings) >= 1

    # Post-EOF non-blank trailing content
    p_trailing = _write_text(
        tmp_path / "trailing.hex",
        [
            _ihex_line(0x00, 0x1000, b"\x11\x22"),
            _ihex_line(0x01, 0x0000),
            _ihex_line(0x00, 0x2000, b"\xAA\xBB"),
        ],
    )
    img_trailing = parse_firmware_file(p_trailing)
    assert img_trailing.read_bytes(0x1000, 2) == (b"\x11\x22", 2)
    assert len(img_trailing.warnings) >= 1

    # Post-EOF blank lines only -> zero warnings
    p_blank_after = _write_text(
        tmp_path / "blank_after.hex",
        [_ihex_line(0x00, 0x1000, b"\x11\x22"), _ihex_line(0x01, 0x0000), "", "   "],
    )
    assert parse_firmware_file(p_blank_after).warnings == ()

    # Bad two's-complement checksum rejected
    good = _ihex_line(0x00, 0x1000, b"\x11\x22")
    good_chk = int(good[-2:], 16)
    bad_off1 = _ihex_line(0x00, 0x1000, b"\x11\x22", corrupt_checksum=(good_chk + 1) & 0xFF)
    bad_inv = _ihex_line(0x00, 0x1000, b"\x11\x22", corrupt_checksum=good_chk ^ 0xFF)
    for idx, line in enumerate([bad_off1, bad_inv]):
        p = _write_text(tmp_path / f"bad_ihex_chk_{idx}.hex", [line, _ihex_line(0x01, 0x0000)])
        with pytest.raises(ValueError):
            parse_firmware_file(p)


# ---------------------------------------------------------------------------
# R-FW-003: Firmware format auto-detection and unsupported format rejection
# ---------------------------------------------------------------------------


def test_fw003_srec_extensions_case_insensitive(tmp_path: Path) -> None:
    """R-FW-003/1: All S-record extensions (.s19/.s28/.s37/.srec/.mot) detected case-insensitively."""
    assert SUPPORTED_SREC_EXTENSIONS == frozenset({".s19", ".s28", ".s37", ".srec", ".mot"})
    lines = [_srec_line("S1", 0x1000, b"\x01\x02"), _srec_line("S9", 0x1000)]

    for ext in [".s19", ".s28", ".s37", ".srec", ".mot", ".S19", ".S28", ".S37", ".Srec", ".Mot"]:
        p = _write_text(tmp_path / f"sample{ext}", lines)
        img = parse_firmware_file(p)
        assert img.fmt == "srec"
        assert img.read_bytes(0x1000, 2) == (b"\x01\x02", 2)


def test_fw003_ihex_extensions_case_insensitive(tmp_path: Path) -> None:
    """R-FW-003/2: All Intel HEX extensions (.hex/.ihex) detected case-insensitively."""
    assert SUPPORTED_IHEX_EXTENSIONS == frozenset({".hex", ".ihex"})
    assert SUPPORTED_FIRMWARE_EXTENSIONS == (SUPPORTED_SREC_EXTENSIONS | SUPPORTED_IHEX_EXTENSIONS)
    lines = [_ihex_line(0x00, 0x1000, b"\x03\x04"), _ihex_line(0x01, 0x0000)]

    for ext in [".hex", ".ihex", ".HEX", ".IHEX", ".Hex", ".IHex"]:
        p = _write_text(tmp_path / f"sample{ext}", lines)
        img = parse_firmware_file(p)
        assert img.fmt == "ihex"
        assert img.read_bytes(0x1000, 2) == (b"\x03\x04", 2)


def test_fw003_content_sniff_fallback_on_custom_extension(tmp_path: Path) -> None:
    """R-FW-003/3: Unrecognized extensions content-sniff S-record and Intel HEX with/without BOM."""
    srec_lines = ["", "   ", _srec_line("S1", 0x1000, b"\xAA\xBB"), _srec_line("S9", 0x1000)]
    ihex_lines = ["", "   ", _ihex_line(0x00, 0x2000, b"\xCC\xDD"), _ihex_line(0x01, 0x0000)]

    for name, bom in [("img.fw", False), ("img.cal", True), ("img.bin", False), ("noext_srec", True)]:
        img = parse_firmware_file(_write_text(tmp_path / name, srec_lines, bom=bom))
        assert img.fmt == "srec"
        assert img.read_bytes(0x1000, 2) == (b"\xAA\xBB", 2)

    for name, bom in [("hex.fw", False), ("hex.cal", True), ("hex.bin", False), ("noext_hex", True)]:
        img = parse_firmware_file(_write_text(tmp_path / name, ihex_lines, bom=bom))
        assert img.fmt == "ihex"
        assert img.read_bytes(0x2000, 2) == (b"\xCC\xDD", 2)


def test_fw003_empty_or_whitespace_file_rejected(tmp_path: Path) -> None:
    """R-FW-003/4: Empty, whitespace-only, and BOM-only files rejected with ValueError."""
    cases = [
        ("empty.s19", b""),
        ("empty.hex", b""),
        ("empty.fw", b""),
        ("ws.s19", b"   \r\n\t\n  "),
        ("ws.hex", b"\n\n  \t \r\n"),
        ("ws.fw", b"   \n"),
        ("bom_only.fw", b"\xef\xbb\xbf"),
        ("bom_ws.s19", b"\xef\xbb\xbf   \r\n"),
    ]
    for name, content in cases:
        p = tmp_path / name
        p.write_bytes(content)
        with pytest.raises(ValueError):
            parse_firmware_file(p)


def test_fw003_unrecognized_binary_or_text_rejected(tmp_path: Path) -> None:
    """R-FW-003/5: Binary payloads, plain text, and extension/content mismatches rejected."""
    bin_file = tmp_path / "elf.bin"
    bin_file.write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\xff\xfe")
    with pytest.raises(ValueError):
        parse_firmware_file(bin_file)

    txt_file = _write_text(tmp_path / "notes.fw", ["Hello ECU world", "Not a firmware file"])
    with pytest.raises(ValueError):
        parse_firmware_file(txt_file)

    # Mismatched extension vs content
    ihex_as_s19 = _write_text(
        tmp_path / "wrong.s19",
        [_ihex_line(0x00, 0x1000, b"\x01\x02"), _ihex_line(0x01, 0x0000)],
    )
    with pytest.raises(ValueError):
        parse_firmware_file(ihex_as_s19)

    srec_as_hex = _write_text(
        tmp_path / "wrong.hex",
        [_srec_line("S1", 0x1000, b"\x01\x02"), _srec_line("S9", 0x1000)],
    )
    with pytest.raises(ValueError):
        parse_firmware_file(srec_as_hex)


# ---------------------------------------------------------------------------
# R-FW-004: Hostile firmware input guards and bounded error reporting
# ---------------------------------------------------------------------------


def test_fw004_bad_path_types_and_ctrl_chars(tmp_path: Path) -> None:
    """R-FW-004/1: Non-str, bytes, empty, control-char paths rejected; firmware has zero rich/textual/folio/s19_app."""
    class _BytesPathLike:
        def __fspath__(self) -> bytes:
            return b"bad.s19"

    bad_paths: list[Any] = [
        b"file.s19",
        bytearray(b"file.s19"),
        123,
        None,
        "",
        "bad\x00name.s19",
        "bad\nname.s19",
        "bad\x1b[31m.s19",
        _BytesPathLike(),
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError):
            parse_firmware_file(bad)

    # Valid pathlib.Path str PathLike works
    valid_p = _write_text(tmp_path / "ok.s19", [_srec_line("S1", 0x1000, b"\x01")])
    assert parse_firmware_file(valid_p).read_bytes(0x1000, 1) == (b"\x01", 1)

    # Pure stdlib + folio_a2l.model invariant: firmware.py AST imports zero rich/textual/folio/s19_app,
    # and subprocess import of folio_a2l.firmware never loads textual, folio, or s19_app.
    import ast

    fw_src = (Path(__file__).resolve().parent.parent / "src" / "folio_a2l" / "firmware.py").read_text(
        encoding="utf-8"
    )
    fw_tree = ast.parse(fw_src, filename="firmware.py")
    imported_roots: set[str] = set()
    for node in ast.walk(fw_tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported_roots.add(node.module.split(".", 1)[0])
    assert imported_roots.isdisjoint({"rich", "textual", "folio", "s19_app"}), (
        f"Forbidden imports in firmware.py AST: {sorted(imported_roots)}"
    )

    repo_src = str(Path(__file__).resolve().parent.parent / "src")
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{repo_src}{os.pathsep}{existing}" if existing else repo_src
    code = (
        "import sys, folio_a2l.firmware\n"
        "leaked = [m for m in ('textual', 'folio', 's19_app') if m in sys.modules]\n"
        "assert not leaked, f'Forbidden imports loaded with firmware.py: {leaked}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Subprocess failed:\n{proc.stdout}\n{proc.stderr}"


def test_fw004_missing_file_fnf(tmp_path: Path) -> None:
    """R-FW-004/2: Missing firmware file raises FileNotFoundError with sanitized message."""
    with pytest.raises(FileNotFoundError):
        parse_firmware_file(tmp_path / "does_not_exist.s19")

    missing_bidi = tmp_path / "missing_\u202e_file.s19"
    with pytest.raises(FileNotFoundError) as exc_info:
        parse_firmware_file(missing_bidi)
    msg = str(exc_info.value)
    for forbidden in ("\u202e", "\u2028", "\u2029", "\r", "\n"):
        assert forbidden not in msg


def test_fw004_non_regular_file_pre_and_post_open_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FW-004/3: Directories, POSIX FIFOs, and post-open fstat TOCTOU swaps rejected."""
    # Directory (pre-open or post-open)
    with pytest.raises(ValueError):
        parse_firmware_file(tmp_path)

    # Real POSIX FIFO (must never hang!)
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "pipe.s19"
        os.mkfifo(fifo_path)
        with pytest.raises(ValueError):
            parse_firmware_file(fifo_path)

    # Post-open TOCTOU guard: regular file on disk, os.fstat returns non-regular FIFO
    reg_file = _write_text(tmp_path / "toctou.s19", [_srec_line("S1", 0x1000, b"\x01\x02")])
    real_fstat = os.fstat

    def _fake_fifo_fstat(fd: int) -> os.stat_result:
        st = list(real_fstat(fd))
        st[stat.ST_MODE] = stat.S_IFIFO | 0o644
        return os.stat_result(st)

    monkeypatch.setattr(os, "fstat", _fake_fifo_fstat)
    if hasattr(fw, "fstat"):
        monkeypatch.setattr(fw, "fstat", _fake_fifo_fstat)
    with pytest.raises(ValueError):
        parse_firmware_file(reg_file)

    # Post-open TOCTOU guard: file grew past max_bytes after pre-check
    def _fake_huge_fstat(fd: int) -> os.stat_result:
        st = list(real_fstat(fd))
        st[stat.ST_SIZE] = 10_000  # st_size > max_bytes=128
        return os.stat_result(st)

    monkeypatch.setattr(os, "fstat", _fake_huge_fstat)
    if hasattr(fw, "fstat"):
        monkeypatch.setattr(fw, "fstat", _fake_huge_fstat)
    with pytest.raises(ValueError):
        parse_firmware_file(reg_file, max_bytes=128)


def test_fw004_invalid_max_bytes_and_non_bool_strict_rejected(tmp_path: Path) -> None:
    """R-FW-004/4: Negative control — invalid max_bytes and non-bool strict_checksum raise ValueError."""
    assert DEFAULT_MAX_FIRMWARE_BYTES == 67_108_864
    assert MAX_FIRMWARE_BYTES_CAP == (1 << 30)

    valid_p = _write_text(tmp_path / "valid.s19", [_srec_line("S1", 0x1000, b"\x01\x02")])

    for bad_max in (0, -1, True, False, 1.5, "1024", None, MAX_FIRMWARE_BYTES_CAP + 1):
        with pytest.raises(ValueError, match=r"max_bytes"):
            parse_firmware_file(valid_p, max_bytes=bad_max)  # type: ignore[arg-type]

    for bad_strict in (1, 0, "yes", None):
        with pytest.raises(ValueError):
            parse_firmware_file(valid_p, strict_checksum=bad_strict)  # type: ignore[arg-type]


def test_fw004_oversize_raw_decoded_and_segment_cap_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FW-004/5: Negative control — raw > max_bytes, decoded > cap, and > 65536 segments rejected."""
    assert MAX_FIRMWARE_DECODED_BYTES == 67_108_864
    assert MAX_FIRMWARE_SEGMENTS == 65_536

    # 1. Raw file size exceeds max_bytes
    p_raw = _write_text(
        tmp_path / "oversize_raw.s19",
        [_srec_line("S1", 0x1000 + i * 16, bytes(range(16))) for i in range(4)],
    )
    assert p_raw.stat().st_size > 64
    with pytest.raises(ValueError):
        parse_firmware_file(p_raw, max_bytes=64)

    # 2. Disjoint segment count exceeds real production MAX_FIRMWARE_SEGMENTS (65,536) — no mock!
    seg_lines: list[str] = []
    for i in range(MAX_FIRMWARE_SEGMENTS + 1):
        addr = i * 2
        chk = (~(5 + ((addr >> 16) & 0xFF) + ((addr >> 8) & 0xFF) + (addr & 0xFF) + 0xAA)) & 0xFF
        seg_lines.append(f"S205{addr:06X}AA{chk:02X}")
    p_segs = _write_text(tmp_path / "too_many_segs.s28", seg_lines)
    with pytest.raises(ValueError):
        parse_firmware_file(p_segs)

    # 3. Decoded payload exceeds MAX_FIRMWARE_DECODED_BYTES (both contiguous and cumulative overlap)
    monkeypatch.setattr(fw, "MAX_FIRMWARE_DECODED_BYTES", 64)
    p_contig = _write_text(
        tmp_path / "decoded_contig.s19",
        [_srec_line("S1", 0x1000 + i * 16, b"\x01" * 16) for i in range(5)],  # 80 bytes > 64
    )
    with pytest.raises(ValueError):
        parse_firmware_file(p_contig)

    p_cumul = _write_text(
        tmp_path / "decoded_cumul.hex",
        [_ihex_line(0x00, 0x1000, b"\x02" * 16) for _ in range(5)] + [_ihex_line(0x01, 0x0000)],
    )
    with pytest.raises(ValueError):
        parse_firmware_file(p_cumul)


def test_fw004_address_32bit_overflow_rejected(tmp_path: Path) -> None:
    """R-FW-004/6: 32-bit address overflow and invalid FirmwareSegment bounds raise ValueError."""
    # Exact top byte of 32-bit space is valid
    top_seg = FirmwareSegment(start=0xFFFFFFFF, data=b"\xAA")
    assert top_seg.size == 1
    assert top_seg.end == MAX_FIRMWARE_ADDRESS_SPACE

    # FirmwareSegment invalid bounds
    for bad_start, bad_data in [
        (0xFFFFFFFF, b"\x01\x02"),
        (-1, b"\x01"),
        (True, b"\x01"),
        (MAX_FIRMWARE_ADDRESS_SPACE, b"\x01"),
        (0x1000, b""),
    ]:
        with pytest.raises(ValueError):
            FirmwareSegment(start=bad_start, data=bad_data)  # type: ignore[arg-type]

    # S3 32-bit overflow
    p_s3_ovf = _write_text(tmp_path / "s3_ovf.s37", [_srec_line("S3", 0xFFFFFFFF, b"\x01\x02")])
    with pytest.raises(ValueError):
        parse_firmware_file(p_s3_ovf)

    # IHEX 04 + 00 32-bit overflow
    p_hex_ovf = _write_text(
        tmp_path / "hex_ovf.hex",
        [
            _ihex_line(0x04, 0x0000, b"\xFF\xFF"),
            _ihex_line(0x00, 0xFFFF, b"\x01\x02"),
            _ihex_line(0x01, 0x0000),
        ],
    )
    with pytest.raises(ValueError):
        parse_firmware_file(p_hex_ovf)


def test_fw004_malformed_whitespace_hex_and_truncated_record_rejected(tmp_path: Path) -> None:
    """R-FW-004/7: Truncated, odd-length, non-hex, and whitespace-containing records raise ValueError."""
    bad_srec = ["S1", "S10", "S105000011", "S1050000112", "S1050000GGZZ", "S105 00001122C7"]
    for idx, line in enumerate(bad_srec):
        with pytest.raises(ValueError):
            parse_firmware_file(_write_text(tmp_path / f"mal_srec_{idx}.s19", [line]))

    bad_ihex = [":", ":02", ":0200000011", ":010000001", ":01000000GG00", ":010000 0011EE"]
    for idx, line in enumerate(bad_ihex):
        with pytest.raises(ValueError):
            parse_firmware_file(_write_text(tmp_path / f"mal_ihex_{idx}.hex", [line]))


def test_fw004_tolerant_checksum_skips_bad_and_caps_at_200_total(tmp_path: Path) -> None:
    """R-FW-004/8: Tolerant checksum mode skips bad records, keeps valid bytes, and caps warnings <= 200."""
    # Motorola S-record
    srec_lines = [_srec_line("S1", 0x1000, b"\x11\x22")]
    for i in range(250):
        good = _srec_line("S1", 0x3000 + i * 2, b"\xDE\xAD")
        bad_chk = (int(good[-2:], 16) + 1) & 0xFF
        srec_lines.append(_srec_line("S1", 0x3000 + i * 2, b"\xDE\xAD", corrupt_checksum=bad_chk))
    srec_lines.append(_srec_line("S1", 0x2000, b"\x33\x44"))
    srec_lines.append(_srec_line("S9", 0x1000))

    img_srec = parse_firmware_file(_write_text(tmp_path / "tol.s19", srec_lines), strict_checksum=False)
    assert img_srec.checksum_errors == 250
    assert img_srec.read_bytes(0x1000, 2) == (b"\x11\x22", 2)
    assert img_srec.read_bytes(0x2000, 2) == (b"\x33\x44", 2)
    assert img_srec.read_bytes(0x3000, 2) == (None, 0)
    assert 1 <= len(img_srec.warnings) <= MAX_PARSE_ERRORS
    assert all("\n" not in w and "\r" not in w and len(w) <= 256 for w in img_srec.warnings)

    # Intel HEX
    ihex_lines = [_ihex_line(0x00, 0x1000, b"\xAA\xBB")]
    for i in range(220):
        good = _ihex_line(0x00, 0x4000 + i * 2, b"\xBE\xEF")
        bad_chk = (int(good[-2:], 16) + 1) & 0xFF
        ihex_lines.append(_ihex_line(0x00, 0x4000 + i * 2, b"\xBE\xEF", corrupt_checksum=bad_chk))
    ihex_lines.append(_ihex_line(0x01, 0x0000))

    img_ihex = parse_firmware_file(_write_text(tmp_path / "tol.hex", ihex_lines), strict_checksum=False)
    assert img_ihex.checksum_errors == 220
    assert img_ihex.read_bytes(0x1000, 2) == (b"\xAA\xBB", 2)
    assert img_ihex.read_bytes(0x4000, 2) == (None, 0)
    assert 1 <= len(img_ihex.warnings) <= MAX_PARSE_ERRORS
    assert all("\n" not in w and "\r" not in w and len(w) <= 256 for w in img_ihex.warnings)


def test_fw004_sanitized_u2028_u2029_bounded_header_and_errors(tmp_path: Path) -> None:
    """R-FW-004/9: ANSI/C0/C1/DEL/bidi/U+2028/U+2029 stripped and length-capped on headers, warnings, errors."""
    # Hostile header bytes (within max single S0 record payload <= 252 bytes)
    raw_hdr = (
        b"START\x1b[31m\x9b32m\x07\x7f"
        + "\u2028\u2029\u202e".encode("utf-8")
        + b"X" * 220
    )
    p_hdr = _write_text(
        tmp_path / "san_hdr.s19",
        [_srec_line("S0", 0x0000, raw_hdr), _srec_line("S1", 0x1000, b"\x01\x02")],
    )
    img = parse_firmware_file(p_hdr)
    assert len(img.header) <= 256
    for ch in ("\x1b", "\x9b", "\x07", "\x7f", "\u2028", "\u2029", "\u202e", "\r", "\n"):
        assert ch not in img.header

    # Hostile content in error message on a clean filename (tests parser content error sanitization!)
    p_bad_content = _write_text(
        tmp_path / "clean_bad_content.s19",
        ["BAD\x1b[31mLINE\u2028\u2029\u202e"],
    )
    with pytest.raises(ValueError) as exc_content:
        parse_firmware_file(p_bad_content)
    for ch in ("\x1b", "\x07", "\x7f", "\u2028", "\u2029", "\u202e", "\r", "\n"):
        assert ch not in str(exc_content.value)

    # Hostile filename in path error message
    p_bad = _write_text(
        tmp_path / "bad_\u2028_\u2029_\u202e.s19",
        ["BAD\x1b[31mLINE\u2028\u2029\u202e"],
    )
    with pytest.raises(ValueError) as exc_info:
        parse_firmware_file(p_bad)
    err_msg = str(exc_info.value)
    for ch in ("\x1b", "\x07", "\x7f", "\u2028", "\u2029", "\u202e", "\r", "\n"):
        assert ch not in err_msg

    # Non-empty warnings from tolerant mode / overlap are sanitized and bounded <= 256
    p_warn = _write_text(
        tmp_path / "warn_san.s19",
        [
            _srec_line("S1", 0x1000, b"\x01\x02"),
            _srec_line("S1", 0x1000, b"\x03\x04"),
            _srec_line("S5", 0x0099, b""),
        ],
    )
    img_warn = parse_firmware_file(p_warn)
    assert len(img_warn.warnings) >= 2
    for w in img_warn.warnings:
        assert len(w) <= 256
        for ch in ("\x1b", "\x07", "\x7f", "\u2028", "\u2029", "\u202e", "\r", "\n"):
            assert ch not in w

    # Hostile unit / display value sanitized & bounded <= 160
    sym = _make_symbol(
        "SanSym",
        address=0x1000,
        length=2,
        datatype="UWORD",
        unit="rpm\x1b[31m\u2028\u2029\u202e" + "U" * 200,
    )
    rep = A2LReport(filename="san.a2l", symbols=[sym])
    summary = pair_report_with_firmware(rep, img)
    sv = summary.symbol_values["SanSym"]
    assert len(sv.display_value) <= 160
    for text in (sv.unit, sv.display_value, sv.physical_text):
        for ch in ("\x1b", "\x07", "\x7f", "\u2028", "\u2029", "\u202e", "\r", "\n"):
            assert ch not in text


# ---------------------------------------------------------------------------
# R-FW-005: Sparse firmware lookup, symbol byte coverage, and erased flash detection
# ---------------------------------------------------------------------------


def test_fw005_mapped_partial_missing_no_addr_classification() -> None:
    """R-FW-005/1: MAPPED, PARTIAL, MISSING, NO_ADDR classification, length=None fallback, read_bytes guards."""
    img = _make_image([(0x1000, b"\x01\x02\x03\x04\x05\x06\x07\x08")])

    # Direct FirmwareImage.read_bytes & is_erased_ff validation
    assert img.read_bytes(0x1000, 4) == (b"\x01\x02\x03\x04", 4)
    assert img.read_bytes(0x1006, 4) == (None, 2)
    assert img.read_bytes(0x2000, 4) == (None, 0)
    for bad_addr, bad_len in [
        (-1, 4),
        (True, 4),
        (False, 4),
        (0x1000, 0),
        (0x1000, -2),
        (0x1000, True),
        (0x1000, False),
    ]:
        assert img.read_bytes(bad_addr, bad_len) == (None, 0)  # type: ignore[arg-type]
        assert img.is_erased_ff(bad_addr, bad_len) is False  # type: ignore[arg-type]

    report = A2LReport(
        filename="cov.a2l",
        symbols=[
            _make_symbol("SymMapped", address=0x1000, length=4, datatype="ULONG"),
            _make_symbol("SymPartial", address=0x1006, length=4, datatype="ULONG"),
            _make_symbol("SymMissing", address=0x2000, length=4, datatype="ULONG"),
            _make_symbol("SymNoAddrNone", address=None, length=4, datatype="ULONG"),
            _make_symbol("SymNoAddrNeg", address=-1, length=4, datatype="ULONG"),
            _make_symbol("SymNoAddrBool", address=True, length=4, datatype="ULONG"),
            _make_symbol("SymNoAddrOver", address=MAX_FIRMWARE_ADDRESS_SPACE, length=4, datatype="ULONG"),
            _make_symbol("SymLenNone", address=0x1000, length=None, datatype="ULONG"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    assert isinstance(summary.symbol_values["SymMapped"], SymbolValueReport)
    assert summary.symbol_values["SymMapped"].status == "MAPPED"
    assert summary.symbol_values["SymMapped"].present_bytes == 4

    assert summary.symbol_values["SymPartial"].status == "PARTIAL"
    assert summary.symbol_values["SymPartial"].present_bytes == 2
    assert summary.symbol_values["SymPartial"].expected_bytes == 4
    assert summary.symbol_values["SymPartial"].raw_value is None

    assert summary.symbol_values["SymMissing"].status == "MISSING"
    assert summary.symbol_values["SymMissing"].present_bytes == 0

    for name in ("SymNoAddrNone", "SymNoAddrNeg", "SymNoAddrBool", "SymNoAddrOver"):
        assert summary.symbol_values[name].status == "NO_ADDR"
        assert summary.symbol_values[name].present_bytes == 0

    assert summary.symbol_values["SymLenNone"].expected_bytes == 4
    assert summary.symbol_values["SymLenNone"].status == "MAPPED"

    assert summary.mapped_symbols == 2
    assert summary.partial_symbols == 1
    assert summary.missing_symbols == 1
    assert summary.no_addr_symbols == 4


def test_fw005_zero_copy_erased_ff_detection_and_policy() -> None:
    """R-FW-005/2: Negative control — zero-copy is_erased_ff detects all-0xFF vs partial/mixed and sets policy."""
    img = _make_image([(0x1000, b"\xFF\xFF\xFF\xFF\xFF\xFF\x00\xFF")])

    assert img.is_erased_ff(0x1000, 4) is True
    assert img.is_erased_ff(0x1000, 6) is True
    assert img.is_erased_ff(0x1004, 4) is False  # byte 0x1006 is 0x00
    assert img.is_erased_ff(0x1007, 2) is False  # partial/unmapped at 0x1008
    assert img.is_erased_ff(0x2000, 4) is False  # missing

    report = A2LReport(
        filename="erased.a2l",
        symbols=[
            _make_symbol("ErasedUword", address=0x1000, length=2, datatype="UWORD"),
            _make_symbol("MixedUword", address=0x1005, length=2, datatype="UWORD"),
            _make_symbol("PartialFF", address=0x1007, length=2, datatype="UWORD"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    erased_sv = summary.symbol_values["ErasedUword"]
    assert erased_sv.status == "MAPPED"
    assert erased_sv.erased_ff is True
    assert erased_sv.raw_value == 0xFFFF
    assert "[ERASED 0xFF]" in erased_sv.display_value

    mixed_sv = summary.symbol_values["MixedUword"]
    assert mixed_sv.status == "MAPPED"
    assert mixed_sv.erased_ff is False
    assert "[ERASED 0xFF]" not in mixed_sv.display_value

    partial_sv = summary.symbol_values["PartialFF"]
    assert partial_sv.status == "PARTIAL"
    assert partial_sv.erased_ff is False

    assert summary.erased_ff_symbols == 1


def test_fw005_duplicate_symbol_lookup_preserved() -> None:
    """R-FW-005/3: Duplicate symbol names keep first occurrence in symbol_values and preserve extras via value_for."""
    payload = struct.pack("<HHH", 10, 20, 30)
    img = _make_image([(0x1000, payload)])

    report_dups = A2LReport(
        filename="dups.a2l",
        symbols=[
            _make_symbol("DupSym", address=0x1000, length=2, datatype="UWORD"),
            _make_symbol("UniqueSym", address=0x1002, length=2, datatype="UWORD"),
            _make_symbol("DupSym", address=0x1004, length=2, datatype="UWORD"),
        ],
    )
    summary = pair_report_with_firmware(report_dups, img)

    assert summary.symbol_values["DupSym"].raw_value == 10
    assert "2" in summary.duplicate_symbol_values
    assert summary.duplicate_symbol_values["2"].raw_value == 30

    v0 = summary.value_for(0, "DupSym")
    v1 = summary.value_for(1, "UniqueSym")
    v2 = summary.value_for(2, "DupSym")
    assert v0 is not None and v0.raw_value == 10
    assert v1 is not None and v1.raw_value == 20
    assert v2 is not None and v2.raw_value == 30
    assert summary.value_for(99, "DoesNotExist") is None

    # Unique-only report has empty duplicate_symbol_values
    report_unique = A2LReport(
        filename="unique.a2l",
        symbols=[_make_symbol("OnlyOne", address=0x1000, length=2, datatype="UWORD")],
    )
    assert pair_report_with_firmware(report_unique, img).duplicate_symbol_values == {}


def test_fw005_bounded_16_byte_hex_preview() -> None:
    """R-FW-005/4: raw_hex is uppercase space-separated and bounded to MAX_RAW_HEX_BYTES (16) + ellipsis."""
    assert MAX_RAW_HEX_BYTES == 16
    data32 = bytes(range(32))
    img = _make_image([(0x1000, data32)])

    report = A2LReport(
        filename="hexprev.a2l",
        symbols=[
            _make_symbol("Short4", address=0x1000, length=4, datatype="ULONG"),
            _make_symbol("Exact16", address=0x1000, length=16, datatype="UBYTE", kind="VAL_BLK"),
            _make_symbol("Long32", address=0x1000, length=32, datatype="UBYTE", kind="VAL_BLK"),
            _make_symbol("MissingSym", address=0x9000, length=4, datatype="ULONG"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    assert summary.symbol_values["Short4"].raw_hex == "00 01 02 03"
    expected_16 = " ".join(f"{b:02X}" for b in range(16))
    assert summary.symbol_values["Exact16"].raw_hex == expected_16
    assert summary.symbol_values["Long32"].raw_hex == f"{expected_16} …"
    assert summary.symbol_values["MissingSym"].raw_hex == ""


def test_fw005_finite_coverage_pct_and_decoded_counts() -> None:
    """R-FW-005/5: Deterministic finite coverage_pct (rounded to 2 decimals) and decoded_symbols count."""
    # Graph T-504: 2 mapped + 1 missing + 1 no-addr -> coverage_pct == 66.67
    img = _make_image(
        [
            (0x1000, struct.pack("<HH", 100, 200)),
            (0x1010, b"\xFF\xFF\xFF\xFF"),  # erased FLOAT32 -> raw_value=None (NOT decoded)
        ]
    )
    report = A2LReport(
        filename="t504.a2l",
        symbols=[
            _make_symbol("M1", address=0x1000, length=2, datatype="UWORD"),
            _make_symbol("M2", address=0x1002, length=2, datatype="UWORD"),
            _make_symbol("Miss1", address=0x5000, length=2, datatype="UWORD"),
            _make_symbol("NoAddr1", address=None, length=2, datatype="UWORD"),
        ],
    )
    s1 = pair_report_with_firmware(report, img)
    assert s1.mapped_symbols == 2
    assert s1.partial_symbols == 0
    assert s1.missing_symbols == 1
    assert s1.no_addr_symbols == 1
    assert s1.decoded_symbols == 2
    assert math.isfinite(s1.coverage_pct)
    assert s1.coverage_pct == 66.67

    # Zero addressable symbols -> coverage_pct == 0.0 (finite, never NaN/ZeroDivisionError)
    empty_rep = A2LReport(
        filename="empty.a2l",
        symbols=[_make_symbol("NoAddrOnly", address=None, length=2)],
    )
    s_empty = pair_report_with_firmware(empty_rep, img)
    assert s_empty.coverage_pct == 0.0
    assert math.isfinite(s_empty.coverage_pct)
    assert s_empty.decoded_symbols == 0

    # Erased FLOAT32_IEEE has raw_value=None and sample_values=() -> must NOT increment decoded_symbols
    erased_rep = A2LReport(
        filename="erased_cnt.a2l",
        symbols=[
            _make_symbol("OkInt", address=0x1000, length=2, datatype="UWORD"),
            _make_symbol("ErasedF32", address=0x1010, length=4, datatype="FLOAT32_IEEE"),
        ],
    )
    s_er = pair_report_with_firmware(erased_rep, img)
    assert s_er.mapped_symbols == 2
    assert s_er.erased_ff_symbols == 1
    assert s_er.decoded_symbols == 1


def test_fw005_sparse_large_segment_lookup_fast() -> None:
    """R-FW-005/6: 5,000 disjoint segments with 2,000 logarithmic lookups and pairing run fast."""
    n_segs = 5_000
    segments = [(i * 0x100, struct.pack("<II", i, i ^ 0xFFFFFFFF)) for i in range(n_segs)]
    img = _make_image(segments)
    assert len(img.segments) == n_segs

    symbols = [
        _make_symbol(
            f"Sym_{k}",
            address=(k * 2) * 0x100 if k % 4 != 3 else (k * 2) * 0x100 + 0x50,
            length=4,
            datatype="ULONG",
        )
        for k in range(2_000)
    ]
    report = A2LReport(filename="sparse5k.a2l", symbols=symbols)

    t0 = time.perf_counter()
    for k in range(2_000):
        idx = (k * 2) % n_segs
        raw, present = img.read_bytes(idx * 0x100, 4)
        assert present == 4 and raw == struct.pack("<I", idx)
    summary = pair_report_with_firmware(report, img)
    elapsed = time.perf_counter() - t0

    assert elapsed < 1.0, f"Sparse O(log S) lookups + pairing took {elapsed:.2f}s"
    assert summary.mapped_symbols == 1_500
    assert summary.missing_symbols == 500
    assert summary.symbol_values["Sym_0"].raw_value == 0
    assert summary.symbol_values["Sym_100"].raw_value == 200


def test_fw005_input_report_unmutated() -> None:
    """R-FW-005/7: Negative control — pair_report_with_firmware leaves input A2LReport untouched."""
    img = _make_image([(0x1000, struct.pack("<H", 4000))])
    report = A2LReport(
        filename="immut.a2l",
        symbols=[_make_symbol("Speed", address=0x1000, length=2, datatype="UWORD")],
    )
    before_copy = copy.deepcopy(report)
    before_dict = report.to_dict()

    summary = pair_report_with_firmware(report, img)

    assert isinstance(summary, FirmwarePairingSummary)
    assert summary.mapped_symbols == 1
    assert report.firmware is None
    assert report.to_dict() == before_dict
    assert report.symbols == before_copy.symbols


# ---------------------------------------------------------------------------
# R-FW-006: Deterministic scalar value decoding with endianness and COMPU_METHOD
# ---------------------------------------------------------------------------


def test_fw006_all_integer_and_float_types_both_endians_and_aliases() -> None:
    """R-FW-006/1: Negative control — all 11 ASAP2 scalar types under MSB_FIRST/BIG_ENDIAN, MSB_LAST/LITTLE_ENDIAN, and mod_common fallback."""
    scalar_specs: list[tuple[str, str, int, Any]] = [
        ("UBYTE", "B", 1, 200),
        ("SBYTE", "b", 1, -42),
        ("UWORD", "H", 2, 0x1234),
        ("SWORD", "h", 2, -1234),
        ("ULONG", "I", 4, 0x12345678),
        ("SLONG", "i", 4, -123456789),
        ("A_UINT64", "Q", 8, 0x0102030405060708),
        ("A_INT64", "q", 8, -123456789012345),
        ("FLOAT16_IEEE", "e", 2, 1.5),
        ("FLOAT32_IEEE", "f", 4, -12.5),
        ("FLOAT64_IEEE", "d", 8, 3.141592653589793),
    ]

    # Pack big-endian at 0x1000+ and little-endian at 0x2000+
    be_buf = bytearray()
    le_buf = bytearray()
    symbols: list[SymbolReport] = []
    offset = 0
    for dtype, fmt_char, size, expected in scalar_specs:
        be_buf.extend(struct.pack(">" + fmt_char, expected))
        le_buf.extend(struct.pack("<" + fmt_char, expected))
        symbols.append(
            _make_symbol(f"BE_{dtype}", address=0x1000 + offset, length=size, datatype=dtype, endian="MSB_FIRST")
        )
        symbols.append(
            _make_symbol(f"LE_{dtype}", address=0x2000 + offset, length=size, datatype=dtype, endian="MSB_LAST")
        )
        offset += size

    # Aliases BIG_ENDIAN / LITTLE_ENDIAN
    alias_be_addr = 0x3000
    alias_le_addr = 0x3010
    symbols.append(
        _make_symbol("AliasBE", address=alias_be_addr, length=2, datatype="UWORD", endian="BIG_ENDIAN")
    )
    symbols.append(
        _make_symbol("AliasLE", address=alias_le_addr, length=2, datatype="UWORD", endian="LITTLE_ENDIAN")
    )
    # Module fallback (sym.endian == "")
    symbols.append(
        _make_symbol("ModFallbackBE", address=alias_be_addr, length=2, datatype="UWORD", endian="")
    )

    img = _make_image(
        [
            (0x1000, bytes(be_buf)),
            (0x2000, bytes(le_buf)),
            (alias_be_addr, struct.pack(">H", 0x0FA0)),
            (alias_le_addr, struct.pack("<H", 0x0FA0)),
        ]
    )
    report = A2LReport(
        filename="scalars.a2l",
        mod_common={"BYTE_ORDER": "MSB_FIRST"},
        symbols=symbols,
    )
    summary = pair_report_with_firmware(report, img)

    for dtype, _, _, expected in scalar_specs:
        for prefix in ("BE_", "LE_"):
            sv = summary.symbol_values[f"{prefix}{dtype}"]
            assert sv.status == "MAPPED", f"{prefix}{dtype} not mapped"
            if isinstance(expected, float):
                assert sv.raw_value == pytest.approx(expected, rel=1e-6), f"{prefix}{dtype} mismatch"
            else:
                assert sv.raw_value == expected, f"{prefix}{dtype} mismatch"

    assert summary.symbol_values["AliasBE"].raw_value == 4000
    assert summary.symbol_values["AliasLE"].raw_value == 4000
    assert summary.symbol_values["ModFallbackBE"].raw_value == 4000


def test_fw006_exact_coeffs_immune_to_comments_and_24_line_truncation(tmp_path: Path) -> None:
    """R-FW-006/2: Exact CompuMethodReport.coeffs via analyze_a2l ignores commented COEFFS and >24 lines, plus synthetic fallback."""
    padding_comments = "\n".join(f"        // padding comment line {i:02d}" for i in range(1, 28))
    a2l_text = f"""ASAP2_VERSION 1 71
/begin PROJECT CoeffProj "Coeff precision test"
  /begin MODULE CoeffMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_RAT_DEEP "Deep RAT_FUNC"
      RAT_FUNC "%6.2" "rpm"
      /* COEFFS 0 99 0 0 0 1 */
      // COEFFS 0 88 0 0 0 1
{padding_comments}
      COEFFS 0 3 0 0 0 1
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_LIN_DEEP "Deep LINEAR"
      LINEAR "%8.6" "degC"
      /* COEFFS_LINEAR 9.0 9.0 */
{padding_comments}
      COEFFS_LINEAR 0.123456789123 -40.25
    /end COMPU_METHOD

    /begin CHARACTERISTIC SymRat "Rat"
      VALUE 0x1000 RL_UWORD 0 CM_RAT_DEEP 0 65535
    /end CHARACTERISTIC

    /begin CHARACTERISTIC SymLin "Lin"
      VALUE 0x1002 RL_UWORD 0 CM_LIN_DEEP 0 65535
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "deep_coeffs.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")

    report = analyze_a2l(a2l_path)
    cm_by_name = {cm.name: cm for cm in report.compu_methods}

    assert cm_by_name["CM_RAT_DEEP"].coeffs == (0.0, 3.0, 0.0, 0.0, 0.0, 1.0)
    assert cm_by_name["CM_LIN_DEEP"].coeffs == pytest.approx((0.123456789123, -40.25), rel=1e-12)

    img = _make_image([(0x1000, struct.pack("<HH", 300, 1000))])
    summary = pair_report_with_firmware(report, img)
    assert summary.symbol_values["SymRat"].raw_value == 300
    assert summary.symbol_values["SymRat"].physical_value == pytest.approx(100.0)
    assert summary.symbol_values["SymLin"].raw_value == 1000
    assert summary.symbol_values["SymLin"].physical_value == pytest.approx(
        0.123456789123 * 1000 - 40.25, rel=1e-11
    )

    # Synthetic fallback when coeffs == () reads comment-stripped raw_snippet
    synth_cm = _make_compu(
        "CM_SYNTH",
        "RAT_FUNC",
        unit="rpm",
        coeffs=(),
        raw_snippet="/* COEFFS 0 99 0 0 0 1 */\nCOEFFS 0 4 0 0 0 1",
    )
    synth_rep = A2LReport(
        filename="synth.a2l",
        compu_methods=[synth_cm],
        symbols=[_make_symbol("SynthSym", address=0x1000, length=2, datatype="UWORD", compu_method="CM_SYNTH")],
    )
    synth_img = _make_image([(0x1000, struct.pack("<H", 4000))])
    synth_sv = pair_report_with_firmware(synth_rep, synth_img).symbol_values["SynthSym"]
    assert synth_sv.physical_value == pytest.approx(1000.0)


def test_fw006_identical_and_linear_compu() -> None:
    """R-FW-006/3: IDENTICAL, NO_COMPU_METHOD, missing COMPU_METHOD, and LINEAR conversions."""
    img = _make_image([(0x1000, struct.pack("<HHHH", 42, 43, 44, 100))])
    report = A2LReport(
        filename="id_lin.a2l",
        compu_methods=[
            _make_compu("CM_IDENT", "IDENTICAL", unit="cnt"),
            _make_compu("CM_LIN", "LINEAR", unit="degC", coeffs=(0.5, -40.0)),
        ],
        symbols=[
            _make_symbol("SymIdent", address=0x1000, length=2, datatype="UWORD", compu_method="CM_IDENT"),
            _make_symbol("SymNoCM", address=0x1002, length=2, datatype="UWORD", compu_method="NO_COMPU_METHOD"),
            _make_symbol("SymMissingCM", address=0x1004, length=2, datatype="UWORD", compu_method="CM_UNDEFINED"),
            _make_symbol("SymLin", address=0x1006, length=2, datatype="UWORD", compu_method="CM_LIN"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    assert summary.symbol_values["SymIdent"].raw_value == 42
    assert summary.symbol_values["SymIdent"].physical_value == pytest.approx(42.0)

    assert summary.symbol_values["SymNoCM"].raw_value == 43
    assert summary.symbol_values["SymNoCM"].physical_value in (None, 43.0)

    assert summary.symbol_values["SymMissingCM"].raw_value == 44
    assert summary.symbol_values["SymMissingCM"].status == "MAPPED"

    lin_sv = summary.symbol_values["SymLin"]
    assert lin_sv.raw_value == 100
    assert lin_sv.physical_value == pytest.approx(10.0)
    assert "degC" in lin_sv.display_value


def test_fw006_rat_func_linear_fractional_zero_denom_and_quadratic_fallback() -> None:
    """R-FW-006/4: Negative control — RAT_FUNC linear, fractional-linear (e != 0), zero-denom, and quadratic fallback."""
    # Linear RAT_FUNC (T-503): COEFFS 0 4 0 0 0 1, raw 4000 -> 1000.0 rpm
    # Offset linear RAT_FUNC: COEFFS 0 2 80 0 0 1, raw 100 -> (100 - 80) / 2 = 10.0
    # Fractional-linear RAT_FUNC: COEFFS 0 10 0 0 1 2 -> X = (2*INT) / (10 - INT):
    #   raw 5  -> 10 / 5 = 2.0
    #   raw 10 -> denom 10 - 10 == 0 -> safe None (no ZeroDivisionError/Inf)
    # Quadratic RAT_FUNC: COEFFS 1 2 0 0 0 1 -> safe raw-only fallback (physical_value is None)
    img = _make_image([(0x1000, struct.pack("<HHHHH", 4000, 100, 5, 10, 25))])
    report = A2LReport(
        filename="rat.a2l",
        compu_methods=[
            _make_compu("CM_RPM", "RAT_FUNC", unit="rpm", coeffs=(0.0, 4.0, 0.0, 0.0, 0.0, 1.0)),
            _make_compu("CM_OFF", "RAT_FUNC", unit="deg", coeffs=(0.0, 2.0, 80.0, 0.0, 0.0, 1.0)),
            _make_compu("CM_FRAC", "RAT_FUNC", unit="bar", coeffs=(0.0, 10.0, 0.0, 0.0, 1.0, 2.0)),
            _make_compu("CM_QUAD", "RAT_FUNC", unit="Nm", coeffs=(1.0, 2.0, 0.0, 0.0, 0.0, 1.0)),
        ],
        symbols=[
            _make_symbol("Rpm", address=0x1000, length=2, datatype="UWORD", compu_method="CM_RPM"),
            _make_symbol("Off", address=0x1002, length=2, datatype="UWORD", compu_method="CM_OFF"),
            _make_symbol("FracOk", address=0x1004, length=2, datatype="UWORD", compu_method="CM_FRAC"),
            _make_symbol("FracZeroDenom", address=0x1006, length=2, datatype="UWORD", compu_method="CM_FRAC"),
            _make_symbol("Quad", address=0x1008, length=2, datatype="UWORD", compu_method="CM_QUAD"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    rpm_sv = summary.symbol_values["Rpm"]
    assert rpm_sv.raw_value == 4000
    assert rpm_sv.physical_value == pytest.approx(1000.0)
    assert "1000" in rpm_sv.display_value and "rpm" in rpm_sv.display_value

    assert summary.symbol_values["Off"].physical_value == pytest.approx(10.0)
    assert summary.symbol_values["FracOk"].physical_value == pytest.approx(2.0)

    zd_sv = summary.symbol_values["FracZeroDenom"]
    assert zd_sv.raw_value == 10
    assert zd_sv.physical_value is None

    quad_sv = summary.symbol_values["Quad"]
    assert quad_sv.raw_value == 25
    assert quad_sv.physical_value is None


def test_fw006_tab_verb_exact_range_and_default(tmp_path: Path) -> None:
    """R-FW-006/5: TAB_VERB exact match (COMPU_VTAB), range match (COMPU_VTAB_RANGE), and DEFAULT_VALUE."""
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT VerbProj "Verb"
  /begin MODULE VerbMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_STATE ""
      TAB_VERB "%s" ""
      COMPU_TAB_REF VTAB_STATE
    /end COMPU_METHOD

    /begin COMPU_VTAB VTAB_STATE "States"
      TAB_VERB 3
      0 "OFF"
      1 "ON"
      2 "FAULT"
      DEFAULT_VALUE "UNKNOWN"
    /end COMPU_VTAB

    /begin COMPU_METHOD CM_BAND ""
      TAB_VERB "%s" ""
      COMPU_TAB_REF VTAB_BAND
    /end COMPU_METHOD

    /begin COMPU_VTAB_RANGE VTAB_BAND "Load bands"
      2
      0 10 "LOW"
      11 20 "HIGH"
      DEFAULT_VALUE "OUT_OF_RANGE"
    /end COMPU_VTAB_RANGE

    /begin CHARACTERISTIC StateHit "" VALUE 0x1000 RL_UBYTE 0 CM_STATE 0 255 /end CHARACTERISTIC
    /begin CHARACTERISTIC StateDef "" VALUE 0x1001 RL_UBYTE 0 CM_STATE 0 255 /end CHARACTERISTIC
    /begin CHARACTERISTIC BandHit  "" VALUE 0x1002 RL_UBYTE 0 CM_BAND  0 255 /end CHARACTERISTIC
    /begin CHARACTERISTIC BandDef  "" VALUE 0x1003 RL_UBYTE 0 CM_BAND  0 255 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "verb.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    report = analyze_a2l(a2l_path)

    # raw values: 1 -> "ON", 99 -> "UNKNOWN", 15 -> "HIGH", 50 -> "OUT_OF_RANGE"
    img = _make_image([(0x1000, bytes([1, 99, 15, 50]))])
    summary = pair_report_with_firmware(report, img)

    assert summary.symbol_values["StateHit"].physical_text == "ON"
    assert "ON" in summary.symbol_values["StateHit"].display_value
    assert summary.symbol_values["StateDef"].physical_text == "UNKNOWN"
    assert summary.symbol_values["BandHit"].physical_text == "HIGH"
    assert summary.symbol_values["BandDef"].physical_text == "OUT_OF_RANGE"


def test_fw006_tab_intp_and_nointp_lookup_clamp_and_default(tmp_path: Path) -> None:
    """R-FW-006/6: TAB_INTP exact/interp/clamp/default and TAB_NOINTP exact/miss/default."""
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT TabProj "Tables"
  /begin MODULE TabMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_SWORD
      FNC_VALUES 1 SWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_INTP_CLAMP ""
      TAB_INTP "%6.2" "kPa"
      COMPU_TAB_REF TAB_PRESS_CLAMP
    /end COMPU_METHOD

    /begin COMPU_TAB TAB_PRESS_CLAMP "Clamp"
      TAB_INTP 3
      0 0.0
      10 50.0
      20 150.0
    /end COMPU_TAB

    /begin COMPU_METHOD CM_INTP_DEF ""
      TAB_INTP "%6.2" "kPa"
      COMPU_TAB_REF TAB_PRESS_DEF
    /end COMPU_METHOD

    /begin COMPU_TAB TAB_PRESS_DEF "Default"
      TAB_INTP 3
      0 0.0
      10 50.0
      20 150.0
      DEFAULT_VALUE_NUMERIC -999.0
    /end COMPU_TAB

    /begin COMPU_METHOD CM_NOINTP_DEF ""
      TAB_NOINTP "%6.2" "idx"
      COMPU_TAB_REF TAB_DISC_DEF
    /end COMPU_METHOD

    /begin COMPU_TAB TAB_DISC_DEF "Discrete default"
      TAB_NOINTP 2
      1 10.5
      5 55.5
      DEFAULT_VALUE_NUMERIC -1.0
    /end COMPU_TAB

    /begin COMPU_METHOD CM_NOINTP_NONE ""
      TAB_NOINTP "%6.2" "idx"
      COMPU_TAB_REF TAB_DISC_NONE
    /end COMPU_METHOD

    /begin COMPU_TAB TAB_DISC_NONE "Discrete no default"
      TAB_NOINTP 2
      1 10.5
      5 55.5
    /end COMPU_TAB

    /begin CHARACTERISTIC IntpExact "" VALUE 0x1000 RL_SWORD 0 CM_INTP_CLAMP -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC IntpMid   "" VALUE 0x1002 RL_SWORD 0 CM_INTP_CLAMP -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC IntpLow   "" VALUE 0x1004 RL_SWORD 0 CM_INTP_CLAMP -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC IntpHigh  "" VALUE 0x1006 RL_SWORD 0 CM_INTP_CLAMP -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC IntpOobDef "" VALUE 0x1008 RL_SWORD 0 CM_INTP_DEF  -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC NoIntpHit "" VALUE 0x100A RL_SWORD 0 CM_NOINTP_DEF -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC NoIntpDef "" VALUE 0x100C RL_SWORD 0 CM_NOINTP_DEF -100 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC NoIntpMiss "" VALUE 0x100E RL_SWORD 0 CM_NOINTP_NONE -100 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "tables.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    report = analyze_a2l(a2l_path)

    # raw SWORDs: 10 (exact 50.0), 15 (interp 100.0), -5 (clamp 0.0), 30 (clamp 150.0),
    # 30 (default -999.0 or clamp 150.0), 5 (exact 55.5), 3 (default -1.0), 3 (miss -> None)
    payload = struct.pack("<hhhhhhhh", 10, 15, -5, 30, 30, 5, 3, 3)
    img = _make_image([(0x1000, payload)])
    summary = pair_report_with_firmware(report, img)

    assert summary.symbol_values["IntpExact"].physical_value == pytest.approx(50.0)
    assert summary.symbol_values["IntpMid"].physical_value == pytest.approx(100.0)
    assert summary.symbol_values["IntpLow"].physical_value == pytest.approx(0.0)
    assert summary.symbol_values["IntpHigh"].physical_value == pytest.approx(150.0)
    assert summary.symbol_values["IntpOobDef"].physical_value == pytest.approx(-999.0)

    assert summary.symbol_values["NoIntpHit"].physical_value == pytest.approx(55.5)
    assert summary.symbol_values["NoIntpDef"].physical_value == pytest.approx(-1.0)
    assert summary.symbol_values["NoIntpMiss"].physical_value is None


def test_fw006_form_never_evaluated_safely_falls_back(tmp_path: Path) -> None:
    """R-FW-006/7: FORM expression with code-execution payload is NEVER evaluated and safely falls back."""
    sentinel = tmp_path / "pwned_sentinel.txt"
    evil_expr = f"__import__('pathlib').Path({str(sentinel)!r}).write_text('PWNED')"
    a2l_text = f"""ASAP2_VERSION 1 71
/begin PROJECT FormProj "Form"
  /begin MODULE FormMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_EVIL ""
      FORM "%6.2" "V"
      /begin FORMULA
        "{evil_expr}"
      /end FORMULA
    /end COMPU_METHOD

    /begin CHARACTERISTIC EvilSym ""
      VALUE 0x1000 RL_UWORD 0 CM_EVIL 0 65535
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "form_evil.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    report = analyze_a2l(a2l_path)

    img = _make_image([(0x1000, struct.pack("<H", 1234))])
    summary = pair_report_with_firmware(report, img)

    assert not sentinel.exists(), "Untrusted FORM formula MUST NEVER be executed!"
    sv = summary.symbol_values["EvilSym"]
    assert sv.status == "MAPPED"
    assert sv.raw_value == 1234
    assert sv.physical_value is None
    assert "1234" in sv.display_value


def test_fw006_non_finite_erased_float_raw_none_guarded() -> None:
    """R-FW-006/8: Erased IEEE floats and NaN/+Inf/-Inf produce raw_value=None and physical_value=None."""
    buf = bytearray()
    # 0x1000: erased FLOAT16 (2B)
    buf.extend(b"\xFF\xFF")
    # 0x1002: erased FLOAT32 (4B)
    buf.extend(b"\xFF\xFF\xFF\xFF")
    # 0x1006: erased FLOAT64 (8B)
    buf.extend(b"\xFF" * 8)
    # 0x100E: quiet NaN FLOAT32 (non-erased) (4B)
    buf.extend(struct.pack("<f", float("nan")))
    # 0x1012: +Inf FLOAT32 (4B)
    buf.extend(struct.pack("<f", float("inf")))
    # 0x1016: -Inf FLOAT32 (4B)
    buf.extend(struct.pack("<f", float("-inf")))
    # 0x101A: finite huge FLOAT64 overflowing LINEAR (8B)
    buf.extend(struct.pack("<d", 1e308))
    # 0x1022: erased UWORD integer (2B)
    buf.extend(b"\xFF\xFF")

    img = _make_image([(0x1000, bytes(buf))])
    report = A2LReport(
        filename="nonfinite.a2l",
        compu_methods=[_make_compu("CM_HUGE", "LINEAR", unit="x", coeffs=(1e10, 0.0))],
        symbols=[
            _make_symbol("ErF16", address=0x1000, length=2, datatype="FLOAT16_IEEE"),
            _make_symbol("ErF32", address=0x1002, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("ErF64", address=0x1006, length=8, datatype="FLOAT64_IEEE"),
            _make_symbol("NanF32", address=0x100E, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("PosInfF32", address=0x1012, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("NegInfF32", address=0x1016, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("OvfF64", address=0x101A, length=8, datatype="FLOAT64_IEEE", compu_method="CM_HUGE"),
            _make_symbol("ErUword", address=0x1022, length=2, datatype="UWORD"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    for name in ("ErF16", "ErF32", "ErF64"):
        sv = summary.symbol_values[name]
        assert sv.erased_ff is True
        assert sv.raw_value is None
        assert sv.physical_value is None
        assert sv.physical_text == ""
        assert sv.display_value == "ERASED (0xFF)"

    for name, label in [("NanF32", "NaN"), ("PosInfF32", "+Inf"), ("NegInfF32", "-Inf")]:
        sv = summary.symbol_values[name]
        assert sv.erased_ff is False
        assert sv.raw_value is None
        assert sv.physical_value is None
        assert sv.physical_text == label
        assert label in sv.display_value

    ovf_sv = summary.symbol_values["OvfF64"]
    assert ovf_sv.raw_value == pytest.approx(1e308)
    assert ovf_sv.physical_value is None

    int_sv = summary.symbol_values["ErUword"]
    assert int_sv.erased_ff is True
    assert int_sv.raw_value == 65535
    assert "[ERASED 0xFF]" in int_sv.display_value


# ---------------------------------------------------------------------------
# R-FW-007: Bounded ASCII string and array or map symbol preview decoding
# ---------------------------------------------------------------------------


def test_fw007_ascii_nul_empty_erased_and_sanitized(tmp_path: Path) -> None:
    """R-FW-007/1: ASCII NUL-terminated, NUL-empty, all-0xFF erased, sanitized, and 256-byte capped."""
    assert MAX_ASCII_DECODE_BYTES == 256
    dirty_ascii = b"FW\x1b[31m\x07" + "\u2028\u2029\u202e".encode("utf-8") + b"_OK\x00TAIL"
    long_ascii = b"A" * 400

    img = _make_image(
        [
            (0x1000, b"ECU_V1.2\x00GARBAGE"),
            (0x1100, b"\x00\x00\x00\x00"),
            (0x1200, b"\xFF\xFF\xFF\xFF"),
            (0x1300, dirty_ascii),
            (0x1400, long_ascii),
        ]
    )

    # Verify end-to-end real A2L ASCII characteristic parsing + pairing
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT AsciiProj "Ascii"
  /begin MODULE AsciiMod "Mod"
    /begin RECORD_LAYOUT RL_ASCII
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC RealAscii "SW version"
      ASCII 0x1000 RL_ASCII 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "ascii.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    real_sv = pair_report_with_firmware(analyze_a2l(a2l_path), img).symbol_values["RealAscii"]
    assert real_sv.status == "MAPPED"
    assert real_sv.raw_value == "ECU_V1.2"
    assert real_sv.physical_text == "ECU_V1.2"

    report = A2LReport(
        filename="ascii.a2l",
        symbols=[
            _make_symbol("AsciiNorm", kind="ASCII", address=0x1000, length=16, datatype="UBYTE"),
            _make_symbol("AsciiEmpty", kind="ASCII", address=0x1100, length=4, datatype="UBYTE"),
            _make_symbol("AsciiErased", kind="ASCII", address=0x1200, length=4, datatype="UBYTE"),
            _make_symbol("AsciiDirty", kind="ASCII", address=0x1300, length=len(dirty_ascii), datatype="UBYTE"),
            _make_symbol("AsciiLong", kind="ASCII", address=0x1400, length=400, datatype="UBYTE"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    norm = summary.symbol_values["AsciiNorm"]
    assert norm.raw_value == "ECU_V1.2"
    assert norm.physical_text == "ECU_V1.2"
    assert "GARBAGE" not in norm.display_value
    assert norm.erased_ff is False

    empty = summary.symbol_values["AsciiEmpty"]
    assert empty.raw_value == ""
    assert empty.physical_text == ""
    assert empty.display_value == '""'
    assert empty.erased_ff is False

    erased = summary.symbol_values["AsciiErased"]
    assert erased.erased_ff is True
    assert erased.raw_value is None
    assert erased.physical_value is None
    assert erased.physical_text == ""
    assert erased.display_value == "ERASED (0xFF)"

    dirty = summary.symbol_values["AsciiDirty"]
    assert isinstance(dirty.raw_value, str)
    assert "FW" in dirty.raw_value and "_OK" in dirty.raw_value
    assert "TAIL" not in dirty.raw_value
    for txt in (dirty.raw_value, dirty.physical_text, dirty.display_value):
        for ch in ("\x1b", "\x07", "\u2028", "\u2029", "\u202e", "\r", "\n"):
            assert ch not in txt

    lng = summary.symbol_values["AsciiLong"]
    assert isinstance(lng.raw_value, str)
    assert len(lng.raw_value) <= MAX_ASCII_DECODE_BYTES
    assert len(lng.display_value) <= 160


def test_fw007_record_layout_inline_axis_offset_resolved(tmp_path: Path) -> None:
    """R-FW-007/2: Inline RECORD_LAYOUT NO_AXIS_PTS_* and STD_AXIS AXIS_PTS_* prefix bytes skipped."""
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT LayoutProj "Layouts"
  /begin MODULE LayoutMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin COMPU_METHOD CM_IDENT ""
      IDENTICAL "%6.0" ""
    /end COMPU_METHOD

    /begin RECORD_LAYOUT RL_CURVE_STD
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_MAP_STD
      NO_AXIS_PTS_X 1 UWORD
      NO_AXIS_PTS_Y 2 UWORD
      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT
      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT
      FNC_VALUES 5 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_AXIS_CNT
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT

    /begin CHARACTERISTIC CurveStd "Curve with inline count and std axis"
      CURVE 0x1000 RL_CURVE_STD 0 CM_IDENT 0 65535
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 1000
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC MapStd "Map with inline counts and std axes"
      MAP 0x1100 RL_MAP_STD 0 CM_IDENT 0 65535
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 100
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin AXIS_PTS AxisWithCount "Shared axis with inline count"
      0x1200 NO_INPUT_QUANTITY RL_AXIS_CNT 0 CM_IDENT 4 0 1000
    /end AXIS_PTS
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "inline_layout.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    report = analyze_a2l(a2l_path)

    # CurveStd: count(4) + axis_x(100,200,300,400) + fnc(11,22,33,44)
    curve_bytes = struct.pack("<H4H4H", 4, 100, 200, 300, 400, 11, 22, 33, 44)
    # MapStd: nx(2) + ny(2) + axis_x(10,20) + axis_y(30,40) + fnc(701,702,703,704)
    map_bytes = struct.pack("<HH2H2H4H", 2, 2, 10, 20, 30, 40, 701, 702, 703, 704)
    # AxisWithCount: count(4) + axis_x(50,60,70,80)
    axis_bytes = struct.pack("<H4H", 4, 50, 60, 70, 80)

    img = _make_image([(0x1000, curve_bytes), (0x1100, map_bytes), (0x1200, axis_bytes)])
    summary = pair_report_with_firmware(report, img)

    curve_sv = summary.symbol_values["CurveStd"]
    assert curve_sv.status == "MAPPED"
    assert _parse_numeric_samples(curve_sv.sample_values) == pytest.approx([11.0, 22.0, 33.0, 44.0])

    map_sv = summary.symbol_values["MapStd"]
    assert map_sv.status == "MAPPED"
    assert _parse_numeric_samples(map_sv.sample_values) == pytest.approx([701.0, 702.0, 703.0, 704.0])

    axis_sv = summary.symbol_values["AxisWithCount"]
    assert axis_sv.status == "MAPPED"
    assert _parse_numeric_samples(axis_sv.sample_values) == pytest.approx([50.0, 60.0, 70.0, 80.0])


def test_fw007_array_curve_map_and_array_measurement_bounded_to_8_elements(tmp_path: Path) -> None:
    """R-FW-007/3: Negative control — CURVE, MAP, VAL_BLK, CUBOID, and multi-element MEASUREMENT capped to <= 8 samples."""
    assert MAX_ARRAY_PREVIEW_ELEMENTS == 8
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT ArrProj "Arrays"
  /begin MODULE ArrMod "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin COMPU_METHOD CM_LIN ""
      LINEAR "%6.1" ""
      COEFFS_LINEAR 0.5 1.0
    /end COMPU_METHOD

    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin CHARACTERISTIC Curve16 ""
      CURVE 0x2000 RL_UWORD 0 CM_LIN 0 65535
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 16 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC Map32 ""
      MAP 0x2100 RL_UWORD 0 NO_COMPU_METHOD 0 65535
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 8 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC ValBlk12 ""
      VAL_BLK 0x2200 RL_UWORD 0 NO_COMPU_METHOD 0 65535
      NUMBER 12
    /end CHARACTERISTIC

    /begin CHARACTERISTIC Cuboid16 ""
      CUBOID 0x2300 RL_UWORD 0 NO_COMPU_METHOD 0 65535
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 10 /end AXIS_DESCR
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 10 /end AXIS_DESCR
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 10 /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "arrays.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    report = analyze_a2l(a2l_path)

    curve_vals = [10 * (i + 1) for i in range(16)]
    map_vals = [100 + i for i in range(32)]
    blk_vals = [200 + i for i in range(12)]
    cub_vals = [300 + i for i in range(16)]
    meas_vals = [400 + i for i in range(12)]

    img = _make_image(
        [
            (0x2000, struct.pack("<16H", *curve_vals)),
            (0x2100, struct.pack("<32H", *map_vals)),
            (0x2200, struct.pack("<12H", *blk_vals)),
            (0x2300, struct.pack("<16H", *cub_vals)),
            (0x2400, struct.pack("<12H", *meas_vals)),
        ]
    )
    summary = pair_report_with_firmware(report, img)

    curve_sv = summary.symbol_values["Curve16"]
    assert len(curve_sv.sample_values) == MAX_ARRAY_PREVIEW_ELEMENTS
    assert _parse_numeric_samples(curve_sv.sample_values) == pytest.approx(
        [0.5 * v + 1.0 for v in curve_vals[:8]]
    )

    for name, expected_prefix in [
        ("Map32", map_vals[:8]),
        ("ValBlk12", blk_vals[:8]),
        ("Cuboid16", cub_vals[:8]),
    ]:
        sv = summary.symbol_values[name]
        assert sv.status == "MAPPED"
        assert len(sv.sample_values) == MAX_ARRAY_PREVIEW_ELEMENTS
        assert _parse_numeric_samples(sv.sample_values) == pytest.approx([float(v) for v in expected_prefix])
        assert len(sv.display_value) <= 160

    # Multi-element MEASUREMENT (12 UWORD elements = 24 bytes) bounded to 8 preview elements
    meas_rep = A2LReport(
        filename="meas_arr.a2l",
        symbols=[
            _make_symbol(
                "MeasArr12",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                address=0x2400,
                length=24,
                datatype="UWORD",
            )
        ],
    )
    meas_sv = pair_report_with_firmware(meas_rep, img).symbol_values["MeasArr12"]
    assert meas_sv.status == "MAPPED"
    assert len(meas_sv.sample_values) == MAX_ARRAY_PREVIEW_ELEMENTS
    assert _parse_numeric_samples(meas_sv.sample_values) == pytest.approx([float(v) for v in meas_vals[:8]])


def test_fw007_full_span_partial_or_erased_detected_beyond_preview() -> None:
    """R-FW-007/4: Full-footprint PARTIAL and non-erased bytes past the 8-element preview window are detected."""
    # 32-element UWORD VAL_BLK = 64 bytes; 8-element preview only reads first 16 bytes
    # 0x1000: only 32 bytes present (covers preview 16B, missing tail 32B) -> PARTIAL
    # 0x2000: 64 bytes present, first 16B are 0xFF, remaining 48B are 0x00 -> MAPPED, erased_ff is False!
    # 0x3000: 64 bytes all 0xFF -> MAPPED, erased_ff is True!
    img = _make_image(
        [
            (0x1000, b"\x01\x00" * 16),
            (0x2000, (b"\xFF" * 16) + (b"\x00" * 48)),
            (0x3000, b"\xFF" * 64),
        ]
    )
    report = A2LReport(
        filename="fullspan.a2l",
        symbols=[
            _make_symbol("PartialTail", kind="VAL_BLK", address=0x1000, length=64, datatype="UWORD"),
            _make_symbol("NonErasedTail", kind="VAL_BLK", address=0x2000, length=64, datatype="UWORD"),
            _make_symbol("AllErased64", kind="VAL_BLK", address=0x3000, length=64, datatype="UWORD"),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    pt = summary.symbol_values["PartialTail"]
    assert pt.status == "PARTIAL"
    assert pt.present_bytes == 32
    assert pt.expected_bytes == 64
    assert pt.erased_ff is False

    ne = summary.symbol_values["NonErasedTail"]
    assert ne.status == "MAPPED"
    assert ne.present_bytes == 64
    assert ne.erased_ff is False

    ae = summary.symbol_values["AllErased64"]
    assert ae.status == "MAPPED"
    assert ae.present_bytes == 64
    assert ae.erased_ff is True


def test_fw007_unknown_datatype_presence_only_safe() -> None:
    """R-FW-007/5: Unknown or empty datatype degrades safely to presence-only with raw_hex."""
    img = _make_image([(0x1000, b"\x01\x02\x03\x04\x05\x06")])
    report = A2LReport(
        filename="unk.a2l",
        symbols=[
            _make_symbol("CustomType", address=0x1000, length=6, datatype="UNKNOWN_CUSTOM_TYPE"),
            _make_symbol("EmptyType", address=0x1000, length=None, datatype=""),
        ],
    )
    summary = pair_report_with_firmware(report, img)

    c_sv = summary.symbol_values["CustomType"]
    assert c_sv.status == "MAPPED"
    assert c_sv.present_bytes == 6
    assert c_sv.expected_bytes == 6
    assert c_sv.raw_hex == "01 02 03 04 05 06"
    assert c_sv.raw_value is None
    assert c_sv.physical_value is None
    assert c_sv.sample_values == ()

    e_sv = summary.symbol_values["EmptyType"]
    assert e_sv.status == "MAPPED"
    assert e_sv.expected_bytes == 1
    assert e_sv.raw_value is None


# ---------------------------------------------------------------------------
# R-FW-008: Optional firmware pairing attachment and strict RFC 8259 JSON
# ---------------------------------------------------------------------------


def test_fw008_attach_returns_non_mutated_copy() -> None:
    """R-FW-008/1: Negative control — attach_firmware returns shallow copy and leaves original unmutated."""
    img = _make_image([(0x1000, struct.pack("<H", 1234))], fmt="ihex", filename="cal.hex")
    report = A2LReport(
        filename="ecu.a2l",
        symbols=[_make_symbol("CalVal", address=0x1000, length=2, datatype="UWORD")],
    )
    orig_dict = report.to_dict()

    paired = attach_firmware(report, img)

    assert paired is not report
    assert report.firmware is None
    assert report.to_dict() == orig_dict
    assert isinstance(paired.firmware, FirmwarePairingSummary)
    assert paired.firmware.firmware_format == "ihex"
    assert paired.firmware.firmware_filename == "cal.hex"
    assert paired.filename == report.filename
    assert paired.symbols == report.symbols


def test_fw008_paired_to_dict_strict_rfc8259_json_includes_firmware() -> None:
    """R-FW-008/2: Negative control — paired A2LReport.to_dict() serializes cleanly under strict RFC 8259 JSON."""
    img = _make_image(
        [
            (0x1000, struct.pack("<H", 4000)),
            (0x1002, b"\xFF\xFF\xFF\xFF"),
            (0x1006, struct.pack("<f", float("nan"))),
            (0x100A, struct.pack("<f", float("inf"))),
            (0x100E, struct.pack("<H", 99)),
        ],
        fmt="srec",
        filename="ecu.s19",
    )
    report = A2LReport(
        filename="ecu.a2l",
        compu_methods=[_make_compu("CM_RPM", "RAT_FUNC", unit="rpm", coeffs=(0.0, 4.0, 0.0, 0.0, 0.0, 1.0))],
        symbols=[
            _make_symbol("Rpm", address=0x1000, length=2, datatype="UWORD", compu_method="CM_RPM"),
            _make_symbol("ErasedF32", address=0x1002, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("NanF32", address=0x1006, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("InfF32", address=0x100A, length=4, datatype="FLOAT32_IEEE"),
            _make_symbol("Rpm", address=0x100E, length=2, datatype="UWORD", compu_method="CM_RPM"),
        ],
    )
    paired = attach_firmware(report, img)
    payload = paired.to_dict()

    assert set(payload.keys()) == {f.name for f in dataclasses.fields(A2LReport)}
    assert isinstance(payload["firmware"], dict)

    # Strict RFC 8259 JSON — MUST reject NaN/Infinity!
    encoded = json.dumps(payload, allow_nan=False)
    decoded = json.loads(encoded)
    fw_json = decoded["firmware"]

    expected_fw_keys = {f.name for f in dataclasses.fields(FirmwarePairingSummary)}
    assert set(fw_json.keys()) == expected_fw_keys
    assert fw_json["firmware_format"] == "srec"
    assert fw_json["symbol_values"]["Rpm"]["physical_value"] == 1000.0
    # Erased / NaN / Inf floats MUST serialize as JSON null (None), NEVER coerced to 0.0!
    for nf_name in ("ErasedF32", "NanF32", "InfF32"):
        assert fw_json["symbol_values"][nf_name]["raw_value"] is None
        assert fw_json["symbol_values"][nf_name]["physical_value"] is None
    assert "4" in fw_json["duplicate_symbol_values"]


def test_fw008_unpaired_to_dict_emits_null_firmware_preserving_all_fields() -> None:
    """R-FW-008/3: Unpaired A2LReport().to_dict() emits firmware: None preserving all dataclass fields."""
    report = A2LReport()
    payload = report.to_dict()

    expected_keys = {f.name for f in dataclasses.fields(A2LReport)}
    assert "firmware" in expected_keys
    assert set(payload.keys()) == expected_keys
    assert payload["firmware"] is None

    encoded = json.dumps(payload, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["firmware"] is None


def test_e5_f11_axis_pts_regex_linear_no_redos_and_exact_std_axis_token() -> None:
    """E5 F-11 (R-FW-007/2): Linear axis count parsing resists ReDoS, COM_AXIS CM_STD_AXIS, and Sig2pts."""
    import time
    from folio_a2l.model import RecordLayoutReport

    layout_curve = RecordLayoutReport(
        name="RL_CURVE_STD",
        deposit_summary="AXIS_PTS_X + FNC_VALUES",
        byte_order="MSB_LAST",
        fields=(
            "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT",
            "FNC_VALUES 2 UWORD COLUMN_DIR DIRECT",
        ),
        ref_count=2,
        unused=False,
        line_start=1,
        line_end=5,
        raw_snippet="",
    )
    # 1) COM_AXIS with CM_STD_AXIS in metadata must NOT be treated as STD_AXIS
    sym_com = _make_symbol(
        "ComCurve",
        kind="CURVE",
        address=0x2000,
        length=8,
        datatype="UWORD",
        record_layout="RL_CURVE_STD",
        axes=("COM_AXIS EngSpd [4 pts, 0..1000] (CM_STD_AXIS)",),
    )
    # 2) STD_AXIS whose input_qty contains "Sig2pts" must read [4 pts], not 2
    sym_std = _make_symbol(
        "StdCurve",
        kind="CURVE",
        address=0x2100,
        length=16,
        datatype="UWORD",
        record_layout="RL_CURVE_STD",
        axes=("STD_AXIS Sig2pts [4 pts, 0..1000] (NO_COMPU_METHOD)",),
    )
    # 3) Untrusted 20,000-digit AXIS_DESCR must complete in < 0.2s (no O(N^2) ReDoS)
    sym_redos = _make_symbol(
        "RedosCurve",
        kind="CURVE",
        address=0x2200,
        length=8,
        datatype="UWORD",
        record_layout="RL_CURVE_STD",
        axes=("STD_AXIS " + "9" * 20_000 + " NO_PTS",),
    )
    img = _make_image([
        (0x2000, struct.pack("<4H", 11, 22, 33, 44)),
        (0x2100, struct.pack("<8H", 100, 200, 300, 400, 55, 66, 77, 88)),
        (0x2200, struct.pack("<4H", 1, 2, 3, 4)),
    ])
    rep = A2LReport(
        filename="f11.a2l",
        record_layouts=[layout_curve],
        symbols=[sym_com, sym_std, sym_redos],
    )
    t0 = time.perf_counter()
    summary = pair_report_with_firmware(rep, img)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25, f"ReDoS detected in axis parsing: {elapsed:.3f}s"
    assert summary.symbol_values["ComCurve"].sample_values == ("11", "22", "33", "44")
    assert summary.symbol_values["StdCurve"].sample_values == ("55", "66", "77", "88")


def test_e5_f12_value_for_verifies_duplicate_name_match() -> None:
    """E5 F-12 (R-FW-005/3): value_for(index, name) only returns duplicate slot when name matches."""
    syms = [
        _make_symbol("Dup", address=0x3000, length=2, datatype="UWORD"),
        _make_symbol("Other", address=0x3002, length=2, datatype="UWORD"),
        _make_symbol("Dup", address=0x3004, length=2, datatype="UWORD"),
    ]
    img = _make_image([(0x3000, struct.pack("<3H", 10, 20, 30))])
    summary = pair_report_with_firmware(A2LReport(filename="f12.a2l", symbols=syms), img)

    assert summary.value_for(0, "Dup") is not None and summary.value_for(0, "Dup").raw_value == 10
    assert summary.value_for(2, "Dup") is not None and summary.value_for(2, "Dup").raw_value == 30
    # Asking for "Other" or non-existent name with index=2 must NOT return Dup!
    other = summary.value_for(2, "Other")
    assert other is not None and other.name == "Other" and other.raw_value == 20
    assert summary.value_for(2, "DoesNotExist") is None


def test_e5_f13_com_axis_does_not_skip_no_axis_pts_prefix() -> None:
    """E5 F-13 (R-FW-007/2): COM_AXIS curve sharing layout with NO_AXIS_PTS_X keeps all 4 function values."""
    from folio_a2l.model import RecordLayoutReport

    layout = RecordLayoutReport(
        name="RL_SHARED",
        deposit_summary="NO_AXIS_PTS_X + AXIS_PTS_X + FNC_VALUES",
        byte_order="MSB_LAST",
        fields=(
            "NO_AXIS_PTS_X 1 UWORD",
            "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT",
            "FNC_VALUES 3 UWORD COLUMN_DIR DIRECT",
        ),
        ref_count=1,
        unused=False,
        line_start=1,
        line_end=5,
        raw_snippet="",
    )
    sym = _make_symbol(
        "ComShared",
        kind="CURVE",
        address=0x4000,
        length=8,
        datatype="UWORD",
        record_layout="RL_SHARED",
        axes=("COM_AXIS SharedSpd [4 pts, 0..1000] (NO_COMPU_METHOD)",),
    )
    img = _make_image([(0x4000, struct.pack("<4H", 11, 22, 33, 44))])
    summary = pair_report_with_firmware(
        A2LReport(filename="f13.a2l", record_layouts=[layout], symbols=[sym]), img
    )
    assert summary.symbol_values["ComShared"].sample_values == ("11", "22", "33", "44")


def test_e5_f14_synthetic_compu_snippet_ignores_quoted_coeffs() -> None:
    """E5 F-14 (R-FW-006/2): Tier-2 raw_snippet fallback ignores COEFFS inside quoted description strings."""
    cm = CompuMethodReport(
        name="CM_SYN_QUOTED",
        conversion_type="RAT_FUNC",
        format_str="%6.2",
        unit="rpm",
        formula_summary="",
        tab_ref="",
        tab_entries=(),
        ref_count=1,
        unused=False,
        line_start=1,
        line_end=5,
        raw_snippet='  /begin COMPU_METHOD CM_SYN_QUOTED "Note: COEFFS 0 99 0 0 0 1"\n    RAT_FUNC "%6.2" "rpm"\n    COEFFS 0 4 0 0 0 1\n  /end COMPU_METHOD',
        coeffs=(),
    )
    sym = _make_symbol("QuotedRpm", address=0x5000, length=2, datatype="UWORD", compu_method="CM_SYN_QUOTED")
    img = _make_image([(0x5000, struct.pack("<H", 4000))])
    summary = pair_report_with_firmware(
        A2LReport(filename="f14.a2l", compu_methods=[cm], symbols=[sym]), img
    )
    assert summary.symbol_values["QuotedRpm"].physical_value == pytest.approx(1000.0)


def test_e5_f16_ascii_preserves_full_256_bytes_in_raw_and_physical_text() -> None:
    """E5 F-16 (R-FW-007/1): 200-byte ASCII symbol preserves full 200 chars in raw_value/physical_text while display_value <= 160."""
    text_200 = "A" * 150 + "B" * 50
    sym = _make_symbol("LongAscii", kind="ASCII", address=0x6000, length=200, datatype="UBYTE")
    img = _make_image([(0x6000, text_200.encode("ascii"))])
    summary = pair_report_with_firmware(A2LReport(filename="f16.a2l", symbols=[sym]), img)
    sv = summary.symbol_values["LongAscii"]
    assert sv.raw_value == text_200
    assert sv.physical_text == text_200
    assert len(sv.display_value) <= 160

