"""Blind specification tests for folio-a2l v1.2, increment 1 (group: parser).

Covers R-A2L-003 and R-VAL-001 through R-VAL-010 strictly from
01-requirements.md, interfaces.md, and graph.md.
"""

from __future__ import annotations

import builtins
from dataclasses import FrozenInstanceError
import json
import math
import os
from pathlib import Path
from typing import Any

import pytest

BIDI_MARKS = (
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
)


# ---------------------------------------------------------------------------
# Pure fixture and assertion helpers (no package imports at module top level)
# ---------------------------------------------------------------------------


def _line_of(text: str, needle: str) -> int:
    """Return 1-based line number of the first line containing needle."""
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"Marker {needle!r} not found in fixture text")


def _interval_union_len(intervals: list[tuple[int, int]], lo: int, hi: int) -> int:
    """Compute exact clamped interval-union byte length within [lo, hi)."""
    clamped: list[tuple[int, int]] = []
    for start, end in intervals:
        s = max(start, lo)
        e = min(end, hi)
        if e > s:
            clamped.append((s, e))
    if not clamped:
        return 0
    clamped.sort()
    merged: list[tuple[int, int]] = [clamped[0]]
    for start, end in clamped[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))
    return sum(end - start for start, end in merged)


def _wrap_single_module(
    module_body: str,
    *,
    version: str = "1 71",
    project_name: str = "ProjV12",
    project_comment: str = "v1.2 test project",
    module_name: str = "Mod0",
    mod_common_body: str = "      BYTE_ORDER MSB_LAST",
    mod_par_body: str = "",
) -> str:
    """Build a canonical single-module ASAP2 source string."""
    parts = [
        f"ASAP2_VERSION {version}",
        f'/begin PROJECT {project_name} "{project_comment}"',
        f'  /begin MODULE {module_name} "Primary module"',
    ]
    if mod_common_body:
        parts.append('    /begin MOD_COMMON "Common settings"')
        parts.append(mod_common_body)
        parts.append("    /end MOD_COMMON")
    if mod_par_body:
        parts.append('    /begin MOD_PAR "Module parameters"')
        parts.append(mod_par_body)
        parts.append("    /end MOD_PAR")
    if module_body:
        parts.append(module_body)
    parts.append("  /end MODULE")
    parts.append("/end PROJECT")
    return "\n".join(parts) + "\n"


def _parse_pipeline(a2l_text: str) -> tuple[list[dict[str, Any]], list[str], dict[str, int]]:
    """Run comment stripping, section tree building, and flattening on A2L text."""
    from folio_a2l.parser import build_section_tree, flatten_sections, strip_a2l_comments

    stripped, strip_errs = strip_a2l_comments(a2l_text)
    assert strip_errs == [], f"Unexpected strip_a2l_comments errors: {strip_errs!r}"
    tree, tree_errs, counts = build_section_tree(stripped)
    assert tree_errs == [], f"Unexpected build_section_tree errors: {tree_errs!r}"
    flat = flatten_sections(tree)
    return flat, a2l_text.splitlines(), counts


def _extract_all_symbols(
    a2l_text: str,
) -> tuple[list[dict[str, Any]], list[Any], dict[str, Any], dict[str, dict[tuple[int, str], dict[str, Any]]]]:
    """Parse A2L text through metadata, scoped compu/layouts, and extract_symbols."""
    from folio_a2l.parser import (
        extract_compu_and_layouts,
        extract_metadata,
        extract_symbols,
    )

    flat, file_lines, _ = _parse_pipeline(a2l_text)
    meta = extract_metadata(a2l_text, flat)
    diags: list[Any] = []
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    compu_raw, _tabs_raw, layouts_raw = extract_compu_and_layouts(
        flat, file_lines, diagnostics=diags, scoped_out=scoped
    )
    syms = extract_symbols(
        flat,
        file_lines,
        meta["mod_common"],
        compu_raw,
        layouts_raw,
        diagnostics=diags,
        modules_meta=meta["modules"],
        scoped_compu=scoped["compu_methods"],
        scoped_layouts=scoped["record_layouts"],
    )
    return syms, diags, meta, scoped


def _sym_by_name(syms: list[dict[str, Any]], name: str, module_index: int | None = None) -> dict[str, Any]:
    """Find a symbol dict by name (and optional module_index)."""
    for sym in syms:
        if sym["name"] == name and (module_index is None or sym.get("module_index") == module_index):
            return sym
    avail = [(s.get("name"), s.get("module_index")) for s in syms]
    raise AssertionError(f"Symbol ({name!r}, mod={module_index}) not found in {avail!r}")


def _assert_clean_controls(text: str) -> None:
    """Assert no C0/C1/DEL/ESC/bidi control characters remain in text."""
    for ch in text:
        code = ord(ch)
        assert not (0x00 <= code <= 0x1F), f"C0 char U+{code:04X} remained in {text!r}"
        assert not (0x7F <= code <= 0x9F), f"DEL/C1 char U+{code:04X} remained in {text!r}"
        assert ch not in BIDI_MARKS, f"Bidi char U+{code:04X} remained in {text!r}"


def _assert_json_safe_tree(obj: Any) -> None:
    """Recursively assert strict RFC 8259 JSON-compatible Python data."""
    assert not isinstance(obj, (Path, set, frozenset)), f"Disallowed type: {type(obj)}"
    if isinstance(obj, float):
        assert math.isfinite(obj), f"Non-finite float found: {obj!r}"
    elif isinstance(obj, dict):
        for key, value in obj.items():
            assert isinstance(key, str), f"Non-str dict key: {key!r}"
            _assert_json_safe_tree(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_json_safe_tree(item)
    else:
        assert obj is None or isinstance(obj, (bool, int, str)), (
            f"Unsupported JSON leaf type: {type(obj)}"
        )


def _make_raw_sym_for_audit(
    name: str,
    *,
    address: int,
    length: int,
    line_start: int = 10,
) -> dict[str, Any]:
    """Build a minimal raw symbol dict compatible with audit_a2l_data."""
    return {
        "name": name,
        "section": "CHARACTERISTIC",
        "kind": "VALUE",
        "address": address,
        "length": length,
        "datatype": "ULONG",
        "unit": "",
        "lower_limit": "0",
        "upper_limit": "100",
        "compu_method": "NO_COMPU_METHOD",
        "record_layout": "",
        "endian": "MSB_LAST",
        "access": "RW",
        "virtual": False,
        "symbol_link": "",
        "display_identifier": "",
        "description": "",
        "axes": (),
        "axis_compu_refs": (),
        "line_start": line_start,
        "line_end": line_start + 2,
        "raw_snippet": "",
    }


# ---------------------------------------------------------------------------
# R-A2L-003: Memory segment extraction and interval-union occupancy (5/5)
# ---------------------------------------------------------------------------


def test_seg_single_64bit_occupancy_and_region(tmp_path: Path) -> None:
    """Verify R-A2L-003 (R-A2L-003/1): single valid 64-bit segment computes occupancy and lowercase region."""
    from folio_a2l.audit import analyze_a2l

    base = 0x0000_0001_0000_0000
    size = 256
    a2l = _wrap_single_module(
        f"""
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC SymA "A" VAL_BLK {hex(base)} RL_U8 0 NO_COMPU_METHOD 0 255 NUMBER 32 /end CHARACTERISTIC
    /begin CHARACTERISTIC SymB "B" VAL_BLK {hex(base + 64)} RL_U8 0 NO_COMPU_METHOD 0 255 NUMBER 32 /end CHARACTERISTIC
        """,
        mod_par_body=(
            f'      /begin MEMORY_SEGMENT CalFlash64 "64-bit flash" '
            f"DATA FLASH INTERN {hex(base)} {hex(size)} -1 -1 -1 -1 -1 /end MEMORY_SEGMENT"
        ),
    )
    p = tmp_path / "single_64bit.a2l"
    p.write_text(a2l, encoding="utf-8")
    report = analyze_a2l(p)

    assert len(report.segments) == 1
    seg = report.segments[0]
    expected_bytes = 32 + 32
    expected_pct = (expected_bytes / size) * 100.0
    assert seg.name == "CalFlash64"
    assert seg.base == base
    assert seg.size == size
    assert seg.end == base + size
    assert seg.tag_count == 2
    assert seg.occupied_bytes == expected_bytes
    assert seg.occupancy_pct == pytest.approx(expected_pct, abs=0.05)
    assert 0.0 <= seg.occupancy_pct <= 100.0
    assert report.unmapped_ranges == []
    assert report.region_counts == {"flash": 2}
    assert [f for f in report.findings if f.code in {"UNMAPPED_ADDR", "ADDR_OVERLAP"}] == []
    for sym in report.symbols:
        assert sym.segment_name == "CalFlash64"
        assert sym.memory_region == "flash"


def test_seg_overlapping_symbols_interval_union() -> None:
    """Verify R-A2L-003 (R-A2L-003/2): overlapping and nested symbols use clamped interval-union occupancy."""
    from folio_a2l.audit import audit_a2l_data
    from folio_a2l.parser import extract_memory_segments

    base = 0x0000_0002_0000_0000
    size = 0x100
    a2l = _wrap_single_module(
        "",
        mod_par_body=(
            f'      /begin MEMORY_SEGMENT CalFlashUnion "Union seg" '
            f"DATA FLASH INTERN {hex(base)} {hex(size)} -1 -1 -1 -1 -1 /end MEMORY_SEGMENT"
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    seg_defs = extract_memory_segments(flat)
    assert len(seg_defs) == 1

    spans = [
        (base, 4),
        (base + 2, 4),
        (base + 0x10, 16),
        (base + 0x14, 4),
    ]
    raw_syms = [
        _make_raw_sym_for_audit(f"S{i}", address=addr, length=length, line_start=10 + i * 5)
        for i, (addr, length) in enumerate(spans)
    ]
    segments, _, _, _, _, _ = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    expected_union = _interval_union_len([(a, a + n) for a, n in spans], base, base + size)
    naive_sum = sum(n for _, n in spans)
    assert expected_union < naive_sum

    seg = segments[0]
    assert seg.tag_count == len(spans)
    assert seg.occupied_bytes == expected_union
    assert seg.occupied_bytes < naive_sum
    assert seg.occupancy_pct == pytest.approx((expected_union / size) * 100.0, abs=0.05)


def test_seg_straddling_clamped_100pct() -> None:
    """Verify R-A2L-003 (R-A2L-003/3): straddling symbols clamp occupied_bytes <= size and occupancy_pct <= 100."""
    from folio_a2l.audit import audit_a2l_data
    from folio_a2l.parser import extract_memory_segments

    seg_a_base, seg_a_size = 0x0000_0003_0000_0000, 16
    seg_b_base, seg_b_size = 0x0000_0003_0001_0000, 16
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                f'      /begin MEMORY_SEGMENT SmallHalf "Half" DATA FLASH INTERN {hex(seg_a_base)} {hex(seg_a_size)} -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                f'      /begin MEMORY_SEGMENT SmallFull "Full" VARIABLES RAM INTERN {hex(seg_b_base)} {hex(seg_b_size)} -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    seg_defs = extract_memory_segments(flat)
    assert len(seg_defs) == 2

    raw_syms = [
        _make_raw_sym_for_audit("StraddleHalf", address=seg_a_base + 8, length=64, line_start=10),
        _make_raw_sym_for_audit("StraddleFull", address=seg_b_base, length=64, line_start=20),
    ]
    segments, _, _, _, _, _ = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )
    by_name = {s.name: s for s in segments}
    half = by_name["SmallHalf"]
    full = by_name["SmallFull"]

    assert half.occupied_bytes == 8
    assert half.occupied_bytes <= half.size
    assert half.occupancy_pct == pytest.approx(50.0, abs=0.05)
    assert 0.0 <= half.occupancy_pct <= 100.0

    assert full.occupied_bytes == seg_b_size
    assert full.occupied_bytes <= full.size
    assert full.occupancy_pct == pytest.approx(100.0, abs=0.05)
    assert 0.0 <= full.occupancy_pct <= 100.0


def test_seg_multi_sorted_and_region_counts(tmp_path: Path) -> None:
    """Verify R-A2L-003 (R-A2L-003/4): unsorted 32/64-bit segments sort by base and tally lowercase regions."""
    from folio_a2l.audit import analyze_a2l

    a2l = _wrap_single_module(
        """
    /begin RECORD_LAYOUT RL_U32
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Flash "" VALUE 0x0000000180000000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Ram "" VALUE 0x00016000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Eeprom "" VALUE 0x00200000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Rom "" VALUE 0x00004000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Off "" VALUE 0x0000000200000000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Unk "" VALUE 0x0000000900000000 RL_U32 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
        """,
        mod_par_body="\n".join(
            [
                '      /begin MEMORY_SEGMENT SegFlash64 "Flash" DATA FLASH INTERN 0x0000000180000000 0x10000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT SegRam "RAM" VARIABLES RAM INTERN 0x00016000 0x800 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT SegEeprom "EEPROM" DATA EEPROM INTERN 0x00200000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT SegRom "ROM" CODE ROM INTERN 0x00004000 0x2000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT SegOff64 "Offline" DATA NOT_IN_ECU INTERN 0x0000000200000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            ]
        ),
    )
    p = tmp_path / "multi_sorted.a2l"
    p.write_text(a2l, encoding="utf-8")
    report = analyze_a2l(p)

    assert [s.base for s in report.segments] == sorted(s.base for s in report.segments)
    assert [s.name for s in report.segments] == [
        "SegRom",
        "SegRam",
        "SegEeprom",
        "SegFlash64",
        "SegOff64",
    ]
    sym_by_name = {s.name: s for s in report.symbols}
    expected = {
        "C_Flash": ("SegFlash64", "flash"),
        "C_Ram": ("SegRam", "ram"),
        "C_Eeprom": ("SegEeprom", "eeprom"),
        "C_Rom": ("SegRom", "rom"),
        "C_Off": ("SegOff64", "not_in_ecu"),
        "C_Unk": ("(unmapped)", "unknown"),
    }
    for name, (seg_name, region) in expected.items():
        assert sym_by_name[name].segment_name == seg_name
        assert sym_by_name[name].memory_region == region
    assert report.region_counts == {
        "flash": 1,
        "ram": 1,
        "eeprom": 1,
        "rom": 1,
        "not_in_ecu": 1,
        "unknown": 1,
    }


def test_seg_invalid_bounds_ignored_64bit_limit() -> None:
    """Verify R-A2L-003 (R-A2L-003/5): MAX_ADDRESS_SPACE is 2**64; invalid bounds ignored and exact 2**64 accepted."""
    from folio_a2l.model import MAX_ADDRESS_SPACE
    from folio_a2l.parser import extract_memory_segments

    expected_limit = 1 << 64
    assert MAX_ADDRESS_SPACE == expected_limit == 18446744073709551616

    top_base = expected_limit - 0x1000
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                '      /begin MEMORY_SEGMENT BadZero "Zero" DATA FLASH INTERN 0x20000 0x0 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT BadNegSize "Neg size" DATA FLASH INTERN 0x30000 -16 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT BadNegBase "Neg base" DATA FLASH INTERN -16 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                f'      /begin MEMORY_SEGMENT BadOver64 "Over 64" DATA FLASH INTERN {hex(top_base)} 0x2000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                f'      /begin MEMORY_SEGMENT ValidTop64 "Exact 64" DATA ROM INTERN {hex(top_base)} 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT ValidLow "Low" DATA FLASH INTERN 0x10000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    seg_defs = extract_memory_segments(flat)

    assert [s["name"] for s in seg_defs] == ["ValidLow", "ValidTop64"]
    assert seg_defs[0]["base"] == 0x10000
    assert seg_defs[1]["base"] == top_base
    assert seg_defs[1]["end"] == expected_limit


# ---------------------------------------------------------------------------
# R-VAL-001: Binary and UTF-16 input detection (5/5)
# ---------------------------------------------------------------------------


def test_detect_utf16_le_bom() -> None:
    """Verify R-VAL-001 (R-VAL-001/1): UTF-16 LE BOM triggers line-1 error and strips BOM and NULs."""
    from folio_a2l.parser import detect_binary_or_utf16

    # T-2 contract
    sample = "ASAP2_VERSION 1 71\n"
    raw = b"\xff\xfe" + sample.encode("utf-16-le")
    text, errors = detect_binary_or_utf16(raw)

    assert len(errors) == 1
    assert errors[0][0] == 1
    assert "ASAP2 requires UTF-8 or ASCII text" in errors[0][1]
    assert "\x00" not in text
    assert not text.startswith("\ufeff")
    assert "ASAP2_VERSION 1 71" in text

    # Exact short T-2 vector
    short_text, short_errors = detect_binary_or_utf16(b"\xff\xfeA\x00S\x00")
    assert len(short_errors) == 1
    assert short_errors[0][0] == 1
    assert "ASAP2 requires UTF-8 or ASCII text" in short_errors[0][1]
    assert "\x00" not in short_text
    assert short_text == "AS"


def test_detect_utf16_be_bom() -> None:
    """Verify R-VAL-001 (R-VAL-001/2): UTF-16 BE BOM triggers line-1 error and strips BOM and NULs."""
    from folio_a2l.parser import detect_binary_or_utf16

    sample = "ASAP2_VERSION 1 71\n"
    raw = b"\xfe\xff" + sample.encode("utf-16-be")
    text, errors = detect_binary_or_utf16(raw)

    assert len(errors) == 1
    assert errors[0][0] == 1
    assert "ASAP2 requires UTF-8 or ASCII text" in errors[0][1]
    assert "\x00" not in text
    assert not text.startswith("\ufeff")
    assert "ASAP2_VERSION 1 71" in text


def test_detect_utf32_like_nuls_stripped() -> None:
    """Verify R-VAL-001 (R-VAL-001/3): UTF-32-like input triggers line-1 error and leaves zero NUL bytes."""
    from folio_a2l.parser import detect_binary_or_utf16

    # T-3 contract
    raw = b"\xff\xfe\x00\x00A\x00\x00\x00"
    text, errors = detect_binary_or_utf16(raw)

    assert len(errors) == 1
    assert errors[0][0] == 1
    assert "ASAP2 requires UTF-8 or ASCII text" in errors[0][1]
    assert "\x00" not in text
    assert not text.startswith("\ufeff")
    assert "A" in text


def test_detect_embedded_nul_byte() -> None:
    """Verify R-VAL-001 (R-VAL-001/4): embedded NUL byte triggers line-1 error and strips all NULs."""
    from folio_a2l.parser import detect_binary_or_utf16

    raw = b"ASAP2_VERSION\x00 1 71\x00\n"
    text, errors = detect_binary_or_utf16(raw)

    assert len(errors) == 1
    assert errors[0][0] == 1
    assert "ASAP2 requires UTF-8 or ASCII text" in errors[0][1]
    assert "\x00" not in text
    assert text == "ASAP2_VERSION 1 71\n"


def test_detect_clean_utf8_zero_errors() -> None:
    """Verify R-VAL-001 (R-VAL-001/5): clean UTF-8 input decodes faithfully with zero errors."""
    from folio_a2l.parser import detect_binary_or_utf16

    # T-4 contract
    raw = b"ASAP2_VERSION 1 71\n"
    text, errors = detect_binary_or_utf16(raw)

    assert errors == []
    assert text == "ASAP2_VERSION 1 71\n"
    assert "\x00" not in text


# ---------------------------------------------------------------------------
# R-VAL-002: Strict lexer comment and string termination checks (5/5)
# ---------------------------------------------------------------------------


def test_lexer_unterminated_string_at_eof() -> None:
    """Verify R-VAL-002 (R-VAL-002/1): unterminated double-quoted string reports opening 1-based line."""
    from folio_a2l.parser import strip_a2l_comments

    # T-5 exact contract
    sample = 'line1\nA "unclosed'
    _, errors = strip_a2l_comments(sample)
    assert errors == [(_line_of(sample, '"unclosed'), "Unterminated quoted string")]

    # Multi-line unterminated string must report the OPENING line, not EOF line
    multiline = 'header\nstart "line2\nline3\nline4'
    stats: dict[str, int] = {}
    _, ml_errors = strip_a2l_comments(multiline, error_stats=stats)
    assert ml_errors == [(_line_of(multiline, 'start "'), "Unterminated quoted string")]
    assert stats == {"total": 1, "omitted": 0}


def test_lexer_stray_block_comment_close() -> None:
    """Verify R-VAL-002 (R-VAL-002/2): stray '*/' outside comments and strings records exact 1-based line."""
    from folio_a2l.parser import strip_a2l_comments

    text = "line1\nline2\nTOKEN */ AFTER\nline4\n"
    expected_err = (
        _line_of(text, "TOKEN */"),
        "Stray closing block comment delimiter '*/'",
    )
    stripped, errors = strip_a2l_comments(text)
    assert errors == [expected_err]
    assert stripped.count("\n") == text.count("\n")

    stats: dict[str, int] = {}
    _, errors_with_stats = strip_a2l_comments(text, error_stats=stats)
    assert errors_with_stats == [expected_err]
    assert stats == {"total": 1, "omitted": 0}


def test_lexer_stray_delimiter_flood_capped_with_stats() -> None:
    """Verify R-VAL-002 (R-VAL-002/3): stray delimiter flood caps errors and reports exact uncapped stats."""
    from folio_a2l.parser import strip_a2l_comments

    # T-6 exact contract
    flood = "*/" * 250
    stats: dict[str, int] = {}
    _, errors = strip_a2l_comments(flood, max_errors=200, error_stats=stats)
    assert len(errors) == 200
    assert stats == {"total": 250, "omitted": 50}
    assert all(line == 1 and "*/" in msg for line, msg in errors)

    # Custom tighter cap with per-line stray delimiters
    lines_flood = "*/\n" * 12
    small_stats: dict[str, int] = {}
    _, small_errors = strip_a2l_comments(lines_flood, max_errors=5, error_stats=small_stats)
    assert len(small_errors) == 5
    assert [line for line, _ in small_errors] == [1, 2, 3, 4, 5]
    assert small_stats == {"total": 12, "omitted": 7}


def test_lexer_valid_escaped_quote_clean() -> None:
    """Verify R-VAL-002 (R-VAL-002/4): valid escaped quotes and '*/' inside strings yield zero errors."""
    from folio_a2l.parser import strip_a2l_comments

    text = 'A "keep \\" /* inside */ */ not stray" /* real comment */ B\n'
    stats: dict[str, int] = {}
    stripped, errors = strip_a2l_comments(text, error_stats=stats)

    assert errors == []
    assert stats == {"total": 0, "omitted": 0}
    assert '"keep \\" /* inside */ */ not stray"' in stripped
    assert "real comment" not in stripped


def test_lexer_valid_comment_clean() -> None:
    """Verify R-VAL-002 (R-VAL-002/5): valid block and line comments including '*/' in '//' yield zero errors."""
    from folio_a2l.parser import strip_a2l_comments

    text = "X /* block\ncomment */ Y // line comment with */ token\nZ\n"
    stats: dict[str, int] = {}
    stripped, errors = strip_a2l_comments(text, error_stats=stats)

    assert errors == []
    assert stats == {"total": 0, "omitted": 0}
    assert stripped.count("\n") == text.count("\n")
    assert "block" not in stripped
    assert "line comment" not in stripped
    assert "X" in stripped and "Y" in stripped and "Z" in stripped


# ---------------------------------------------------------------------------
# R-VAL-003: Multi-line block directives and zero-IO include extraction (6/6)
# ---------------------------------------------------------------------------


def test_tree_multiline_begin_and_end() -> None:
    """Verify R-VAL-003 (R-VAL-003/1): multi-line /begin and /end pair cleanly and invalid pending targets error."""
    from folio_a2l.parser import build_section_tree

    # T-7 multi-line /begin and /end (including blank line before section name)
    text = (
        "/begin\n"
        'PROJECT P ""\n'
        "/begin\n"
        "\n"
        'HEADER "Multi-line header"\n'
        "/end\n"
        "HEADER\n"
        "/begin MODULE\n"
        '  M1 ""\n'
        "/end\n"
        "MODULE\n"
        "/end\n"
        "PROJECT\n"
    )
    tree, errors, counts = build_section_tree(text)
    assert errors == []
    assert counts == {"PROJECT": 1, "HEADER": 1, "MODULE": 1}
    assert len(tree) == 1
    proj = tree[0]
    assert proj["name"] == "PROJECT"
    assert [c["name"] for c in proj["children"]] == ["HEADER", "MODULE"]

    stats: dict[str, int] = {}
    _, stats_errors, _ = build_section_tree(text, error_stats=stats)
    assert stats_errors == []
    assert stats == {"total": 0, "omitted": 0}

    # Refusing quoted string or another directive as pending block name
    bad_quoted = '/begin\n"NOT_A_NAME"\n/end PROJECT\n'
    _, bad_q_errs, bad_q_counts = build_section_tree(bad_quoted)
    assert bad_q_counts == {}
    assert any("Malformed /begin" in msg for _, msg in bad_q_errs)

    bad_directive = "/begin\n/end MODULE\n"
    _, bad_d_errs, bad_d_counts = build_section_tree(bad_directive)
    assert bad_d_counts == {}
    assert any("Malformed /begin" in msg for _, msg in bad_d_errs)


def test_tree_multiline_module_name_on_next_line() -> None:
    """Verify R-VAL-003 (R-VAL-003/2): /begin MODULE with name on next line resolves module_name for subtree."""
    from folio_a2l.parser import build_section_tree

    text = (
        '/begin PROJECT P ""\n'
        "  /begin MODULE\n"
        '    M1 "Next-line module name"\n'
        '    /begin CHARACTERISTIC K_Child "Child"\n'
        "      VALUE 0x1000 RL_U8 0 NO_COMPU_METHOD 0 10\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    tree, errors, counts = build_section_tree(text)

    assert errors == []
    assert counts == {"PROJECT": 1, "MODULE": 1, "CHARACTERISTIC": 1}
    proj = tree[0]
    assert proj["module_index"] == -1
    assert proj["module_name"] == ""
    mod = proj["children"][0]
    assert mod["name"] == "MODULE"
    assert mod["module_index"] == 0
    assert mod["module_name"] == "M1"
    child = mod["children"][0]
    assert child["name"] == "CHARACTERISTIC"
    assert child["module_index"] == 0
    assert child["module_name"] == "M1"


def test_include_quoted_extracted_no_leak() -> None:
    """Verify R-VAL-003 (R-VAL-003/3): quoted /include is stripped from section body and recorded with line."""
    from folio_a2l.parser import build_section_tree, extract_includes

    # T-7 exact quoted include case
    text = (
        "/begin\n"
        'PROJECT P ""\n'
        "/begin MODULE\n"
        '  M1 ""\n'
        '  /include "defs.a2l"\n'
        "/end\n"
        "MODULE\n"
        "/end\n"
        "PROJECT\n"
    )
    expected_line = _line_of(text, '/include "defs.a2l"')
    tree, errors, _ = build_section_tree(text)
    assert errors == []

    mod = tree[0]["children"][0]
    assert mod["module_index"] == 0
    assert mod["module_name"] == "M1"
    body_text = "\n".join(mod["lines"])
    assert "/include" not in body_text
    assert "defs.a2l" not in body_text
    assert mod["includes"] == [(expected_line, "defs.a2l")]

    assert extract_includes(text) == [(expected_line, "defs.a2l")]


def test_include_unquoted_extracted_no_leak() -> None:
    """Verify R-VAL-003 (R-VAL-003/4): unquoted /include is stripped from section body and recorded with line."""
    from folio_a2l.parser import build_section_tree, extract_includes

    text = (
        '/begin PROJECT P ""\n'
        '  /begin MODULE M0 ""\n'
        "    /include bare_defs.a2l\n"
        "    /begin MOD_COMMON \"Common\"\n"
        "      BYTE_ORDER MSB_LAST\n"
        "    /end MOD_COMMON\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    expected_line = _line_of(text, "/include bare_defs.a2l")
    tree, errors, _ = build_section_tree(text)
    assert errors == []

    mod = tree[0]["children"][0]
    body_text = "\n".join(mod["lines"])
    assert "/include" not in body_text
    assert "bare_defs.a2l" not in body_text
    assert mod["includes"] == [(expected_line, "bare_defs.a2l")]
    assert extract_includes(text) == [(expected_line, "bare_defs.a2l")]


def test_include_string_and_token_boundary_ignored() -> None:
    """Verify R-VAL-003 (R-VAL-003/5): includes inside strings, bad token boundaries, and bare /include are ignored."""
    from folio_a2l.parser import extract_includes

    # T-8 exact contract
    t8 = (
        "line1\n"
        '/include "sub/common.a2l"\n'
        "/include bare.a2l\n"
        "foo/include x\n"
        '"/include fake.a2l"\n'
        "/include"
    )
    assert extract_includes(t8) == [
        (_line_of(t8, "sub/common.a2l"), "sub/common.a2l"),
        (_line_of(t8, "bare.a2l"), "bare.a2l"),
    ]

    # Additional boundary checks: /included ignored, multi-line quoted string ignored,
    # BOM + CRLF/CR normalized, quote directly before /include accepted, bare /include before newline skipped
    extra = (
        '\ufeff/include "bom.a2l"\r\n'
        "/included wrong.a2l\r\n"
        '"multi-line\n'
        '/include "inside_multiline.a2l"\n'
        'end"\r\n'
        '"lbl"/include "after_quote.a2l"\r'
        "/include\r\n"
        "/include cr_end.a2l\r"
    )
    found = extract_includes(extra)
    targets = [target for _, target in found]
    assert targets == ["bom.a2l", "after_quote.a2l", "cr_end.a2l"]
    assert "wrong.a2l" not in targets
    assert "inside_multiline.a2l" not in targets


def test_include_target_sanitized_zero_io(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify R-VAL-003 (R-VAL-003/6): include targets are sanitized and capped at 256 chars with zero FS I/O."""
    from folio_a2l.parser import build_section_tree, extract_includes

    fs_calls: list[str] = []

    def _forbid(name: str) -> Any:
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            fs_calls.append(f"{name}({args!r})")
            raise AssertionError(f"Forbidden filesystem call {name} during include extraction")

        return _blocked

    monkeypatch.setattr(builtins, "open", _forbid("builtins.open"))
    monkeypatch.setattr(os, "open", _forbid("os.open"))
    monkeypatch.setattr(os, "stat", _forbid("os.stat"))
    monkeypatch.setattr(Path, "open", _forbid("Path.open"))
    monkeypatch.setattr(Path, "read_text", _forbid("Path.read_text"))
    monkeypatch.setattr(Path, "read_bytes", _forbid("Path.read_bytes"))
    monkeypatch.setattr(Path, "exists", _forbid("Path.exists"))
    monkeypatch.setattr(Path, "stat", _forbid("Path.stat"))

    hostile_target = "/etc/passwd\x1b[31m\x07\u202e" + ("a" * 350)
    text = (
        '/begin PROJECT P ""\n'
        '  /begin MODULE M0 ""\n'
        f'    /include "{hostile_target}"\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    expected_line = _line_of(text, "/include")

    extracted = extract_includes(text)
    tree, errors, _ = build_section_tree(text)

    assert fs_calls == []
    assert errors == []
    assert len(extracted) == 1
    line_no, cleaned = extracted[0]
    assert line_no == expected_line
    assert len(cleaned) <= 256
    assert cleaned.startswith("/etc/passwd")
    _assert_clean_controls(cleaned)
    assert "\x1b" not in cleaned
    assert "[31m" not in cleaned

    mod = tree[0]["children"][0]
    assert mod["includes"] == [(expected_line, cleaned)]
    assert "/include" not in "\n".join(mod["lines"])


# ---------------------------------------------------------------------------
# R-VAL-004: Per-module metadata, calibration offset, and version safety (5/5)
# ---------------------------------------------------------------------------


def test_metadata_version_inside_escaped_quote_ignored() -> None:
    """Verify R-VAL-004 (R-VAL-004/1): ASAP2_VERSION inside escaped-quote strings is ignored."""
    from folio_a2l.parser import extract_metadata

    # T-10 escaped-quote string holding fake version followed by real version
    a2l = (
        '/begin PROJECT P "foo \\" ASAP2_VERSION 9 99 \\""\n'
        "ASAP2_VERSION 1 71\n"
        '  /begin MODULE M0 ""\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)
    meta = extract_metadata(a2l, flat)
    assert meta["asap2_version"] == "1.71"

    # Quoted-only fake version with NO real ASAP2_VERSION must NOT match 9.99
    quoted_only = (
        '/begin PROJECT P "only \\" ASAP2_VERSION 9 99 \\""\n'
        '  /begin MODULE M0 ""\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat_q, _, _ = _parse_pipeline(quoted_only)
    meta_q = extract_metadata(quoted_only, flat_q)
    assert meta_q["asap2_version"] == ""

    # Escaped backslash immediately before closing quote: ASAP2_VERSION after it IS outside string
    escaped_backslash = (
        '/begin PROJECT P "ends with backslash \\\\"\n'
        "ASAP2_VERSION 1 71\n"
        '  /begin MODULE M0 ""\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat_bs, _, _ = _parse_pipeline(escaped_backslash)
    meta_bs = extract_metadata(escaped_backslash, flat_bs)
    assert meta_bs["asap2_version"] == "1.71"


def test_sections_two_modules_distinct_tags() -> None:
    """Verify R-VAL-004 (R-VAL-004/2): two modules tag their descendants with distinct module_index and module_name."""
    # T-9 contract
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT DualMod "Two modules"\n'
        '  /begin HEADER "Hdr"\n'
        '    VERSION "1.0"\n'
        "  /end HEADER\n"
        '  /begin MODULE M0 "First"\n'
        '    /begin CHARACTERISTIC K0 "In M0"\n'
        "      VALUE 0x1000 RL_U16 0 NO_COMPU_METHOD 0 10\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "  /begin MODULE\n"
        '    M1 "Second"\n'
        '    /begin CHARACTERISTIC K1 "In M1"\n'
        "      VALUE 0x2000 RL_U16 0 NO_COMPU_METHOD 0 10\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)

    proj = next(n for n in flat if n["name"] == "PROJECT")
    hdr = next(n for n in flat if n["name"] == "HEADER")
    mods = [n for n in flat if n["name"] == "MODULE"]
    chars = [n for n in flat if n["name"] == "CHARACTERISTIC"]

    assert proj["module_index"] == -1 and proj["module_name"] == ""
    assert hdr["module_index"] == -1 and hdr["module_name"] == ""
    assert len(mods) == 2
    assert (mods[0]["module_index"], mods[0]["module_name"]) == (0, "M0")
    assert (mods[1]["module_index"], mods[1]["module_name"]) == (1, "M1")
    assert len(chars) == 2
    assert (chars[0]["module_index"], chars[0]["module_name"]) == (0, "M0")
    assert (chars[1]["module_index"], chars[1]["module_name"]) == (1, "M1")


def test_flatten_multiline_module_name_propagated() -> None:
    """Verify R-VAL-004 (R-VAL-004/3): flatten_sections propagates multi-line MODULE names on manual trees too."""
    from folio_a2l.parser import flatten_sections

    # Manually constructed section tree without pre-populated module_index/module_name
    manual_tree = [
        {
            "name": "PROJECT",
            "line_start": 1,
            "line_end": 12,
            "lines": ['P "Manual"'],
            "children": [
                {
                    "name": "MODULE",
                    "line_start": 2,
                    "line_end": 11,
                    "lines": ["", '  M_MultiLine "Second line name"'],
                    "children": [
                        {
                            "name": "CHARACTERISTIC",
                            "line_start": 5,
                            "line_end": 9,
                            "lines": ['K_Deep "Deep" VALUE 0x1000 RL_U8 0 NO_COMPU_METHOD 0 10'],
                            "children": [
                                {
                                    "name": "AXIS_DESCR",
                                    "line_start": 6,
                                    "line_end": 8,
                                    "lines": ["STD_AXIS X NO_COMPU_METHOD 4 0 10"],
                                    "children": [],
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    ]

    flat = flatten_sections(manual_tree)
    assert [n["name"] for n in flat] == ["PROJECT", "MODULE", "CHARACTERISTIC", "AXIS_DESCR"]
    assert flat[0]["module_index"] == -1
    assert flat[0]["module_name"] == ""
    for node in flat[1:]:
        assert node["module_index"] == 0
        assert node["module_name"] == "M_MultiLine"


def test_metadata_per_module_mod_common_and_offset() -> None:
    """Verify R-VAL-004 (R-VAL-004/4): per-module MOD_COMMON, MOD_PAR, and ECU_CALIBRATION_OFFSET preserved."""
    from folio_a2l.parser import extract_metadata

    # T-10 contract
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT MultiMeta "Per-module metadata"\n'
        '  /begin MODULE M0 "First module"\n'
        '    /begin MOD_COMMON "Common 0"\n'
        "      BYTE_ORDER MSB_FIRST\n"
        "      ALIGNMENT_LONG 2\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par 0"\n'
        '      CPU_TYPE "TC397"\n'
        "    /end MOD_PAR\n"
        "  /end MODULE\n"
        "  /begin MODULE\n"
        '    M1 "Second module"\n'
        '    /begin MOD_COMMON "Common 1"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_LONG 4\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par 1"\n'
        '      CPU_TYPE "S32G"\n'
        "      ECU_CALIBRATION_OFFSET 0x1000\n"
        "    /end MOD_PAR\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)
    meta = extract_metadata(a2l, flat)

    assert len(meta["modules"]) == 2
    m0, m1 = meta["modules"]
    assert m0["module_index"] == 0
    assert m0["module_name"] == "M0"
    assert m0["mod_common"]["BYTE_ORDER"] == "MSB_FIRST"
    assert str(m0["mod_common"]["ALIGNMENT_LONG"]) == "2"
    assert m0["mod_par"]["CPU_TYPE"] == "TC397"
    assert m0["ecu_calibration_offset"] == 0

    assert m1["module_index"] == 1
    assert m1["module_name"] == "M1"
    assert m1["mod_common"]["BYTE_ORDER"] == "MSB_LAST"
    assert str(m1["mod_common"]["ALIGNMENT_LONG"]) == "4"
    assert m1["mod_par"]["CPU_TYPE"] == "S32G"
    assert m1["ecu_calibration_offset"] == 0x1000


def test_metadata_legacy_top_level_preserved() -> None:
    """Verify R-VAL-004 (R-VAL-004/5): all legacy v1.0 top-level metadata keys remain intact."""
    from folio_a2l.parser import extract_metadata

    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT LegacyProj "Legacy comment"\n'
        '  /begin HEADER "Header desc"\n'
        '    VERSION "H-2.0"\n'
        "    PROJECT_NO PRJ_42\n"
        "  /end HEADER\n"
        '  /begin MODULE PrimaryMod "First"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par"\n'
        '      CPU_TYPE "MPC5777C"\n'
        "    /end MOD_PAR\n"
        "  /end MODULE\n"
        '  /begin MODULE SecondaryMod "Second"\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)
    meta = extract_metadata(a2l, flat)

    assert meta["asap2_version"] == "1.71"
    assert meta["project_name"] == "LegacyProj"
    assert meta["project_comment"] == "Legacy comment"
    assert meta["header_comment"] == "Header desc"
    assert meta["header_version"] == "H-2.0"
    assert meta["project_no"] == "PRJ_42"
    assert meta["module_name"] == "PrimaryMod"
    assert meta["mod_common"]["BYTE_ORDER"] == "MSB_LAST"
    assert meta["mod_par"]["CPU_TYPE"] == "MPC5777C"
    assert len(meta["modules"]) == 2


# ---------------------------------------------------------------------------
# R-VAL-005: 64-bit memory segments, memory layouts, and address extension (6/6)
# ---------------------------------------------------------------------------


def test_memseg_64bit_accepted() -> None:
    """Verify R-VAL-005 (R-VAL-005/1): 64-bit segments above 4 GiB and at exact 2**64 boundary are accepted."""
    from folio_a2l.parser import extract_memory_segments

    top_base = (1 << 64) - 0x1000
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                f'      /begin MEMORY_SEGMENT Top64 "Top 64-bit" DATA ROM INTERN {hex(top_base)} 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT Mid64 "Above 4GiB" DATA FLASH INTERN 0x100000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    diags: list[Any] = []
    segs = extract_memory_segments(flat, diagnostics=diags)

    assert diags == []
    assert [s["name"] for s in segs] == ["Mid64", "Top64"]
    assert segs[0]["base"] == 0x100000000
    assert segs[0]["end"] == 0x100001000
    assert segs[0]["source"] == "MEMORY_SEGMENT"
    assert segs[1]["base"] == top_base
    assert segs[1]["end"] == 1 << 64


def test_memseg_overflow_above_64bit_rejected() -> None:
    """Verify R-VAL-005 (R-VAL-005/2): segment ending above 2**64 is rejected with MALFORMED_BLOCK diagnostic."""
    from folio_a2l.model import ParserDiagnostic
    from folio_a2l.parser import extract_memory_segments

    top_base = (1 << 64) - 0x1000
    a2l = _wrap_single_module(
        "",
        mod_par_body=(
            f'      /begin MEMORY_SEGMENT Over64 "Overflow" DATA FLASH INTERN '
            f"{hex(top_base)} 0x2000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT"
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    diags: list[ParserDiagnostic] = []
    segs = extract_memory_segments(flat, diagnostics=diags)

    assert segs == []
    assert len(diags) == 1
    assert isinstance(diags[0], ParserDiagnostic)
    assert diags[0].code == "MALFORMED_BLOCK"
    assert diags[0].line == _line_of(a2l, "MEMORY_SEGMENT Over64")
    assert diags[0].module_name == "Mod0"


def test_memseg_memory_layout_deterministic_name() -> None:
    """Verify R-VAL-005 (R-VAL-005/3): legacy MEMORY_LAYOUT uses deterministic naming, kind mapping, and source."""
    from folio_a2l.parser import extract_memory_segments

    # T-11 MEMORY_LAYOUT contract across PRG_CODE, PRG_DATA, PRG_RESERVED, and other
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                "      /begin MEMORY_LAYOUT PRG_DATA 0x8000 0x400 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
                "      /begin MEMORY_LAYOUT PRG_CODE 0x4000 0x200 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
                "      /begin MEMORY_LAYOUT PRG_RESERVED 0x10000 0x100 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
                "      /begin MEMORY_LAYOUT PRG_CUSTOM 0x20000 0x100 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    diags: list[Any] = []
    segs = extract_memory_segments(flat, diagnostics=diags)

    assert diags == []
    assert [(s["name"], s["usage"], s["kind"], s["source"]) for s in segs] == [
        ("PRG_CODE_0x4000", "PRG_CODE", "FLASH", "MEMORY_LAYOUT"),
        ("PRG_DATA_0x8000", "PRG_DATA", "FLASH", "MEMORY_LAYOUT"),
        ("PRG_RESERVED_0x10000", "PRG_RESERVED", "RAM", "MEMORY_LAYOUT"),
        ("PRG_CUSTOM_0x20000", "PRG_CUSTOM", "UNKNOWN", "MEMORY_LAYOUT"),
    ]


def test_memseg_address_extension_no_offset_bleed() -> None:
    """Verify R-VAL-005 (R-VAL-005/4): ECU_ADDRESS_EXTENSION parses cleanly without bleeding into offset."""
    from folio_a2l.parser import extract_memory_segments

    # T-11 exact vector + explicit offset + ADDRESS_EXTENSION + MEMORY_LAYOUT
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                '      /begin MEMORY_SEGMENT Seg64 "64-bit" DATA FLASH INTERN 0x100000000 0x1000 -1 -1 ECU_ADDRESS_EXTENSION 3 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT SegWithOff "With offset" DATA FLASH INTERN 0x8000 0x400 0x200 -1 ADDRESS_EXTENSION 5 /end MEMORY_SEGMENT',
                "      /begin MEMORY_LAYOUT PRG_DATA 0x2000 0x400 ECU_ADDRESS_EXTENSION 7 /end MEMORY_LAYOUT",
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    diags: list[Any] = []
    segs = extract_memory_segments(flat, diagnostics=diags)

    assert diags == []
    by_name = {s["name"]: s for s in segs}
    assert by_name["Seg64"]["offset"] is None
    assert by_name["Seg64"]["address_extension"] == 3
    assert by_name["SegWithOff"]["offset"] == 0x200
    assert by_name["SegWithOff"]["address_extension"] == 5
    assert by_name["PRG_DATA_0x2000"]["offset"] is None
    assert by_name["PRG_DATA_0x2000"]["address_extension"] == 7


def test_memseg_module_tagged() -> None:
    """Verify R-VAL-005 (R-VAL-005/5): segments and layouts across two modules carry module_index and module_name."""
    from folio_a2l.parser import extract_memory_segments

    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT TwoModSeg ""\n'
        '  /begin MODULE M0 ""\n'
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT SegM0 "M0" DATA FLASH INTERN 0x1000 0x400 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT\n'
        "    /end MOD_PAR\n"
        "  /end MODULE\n"
        '  /begin MODULE M1 ""\n'
        '    /begin MOD_PAR ""\n'
        "      /begin MEMORY_LAYOUT PRG_DATA 0x2000 0x400 /end MEMORY_LAYOUT\n"
        "    /end MOD_PAR\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)
    segs = extract_memory_segments(flat)

    assert len(segs) == 2
    assert (segs[0]["name"], segs[0]["module_index"], segs[0]["module_name"]) == ("SegM0", 0, "M0")
    assert (segs[1]["name"], segs[1]["module_index"], segs[1]["module_name"]) == (
        "PRG_DATA_0x2000",
        1,
        "M1",
    )


def test_memseg_malformed_diagnostic() -> None:
    """Verify R-VAL-005 (R-VAL-005/6): malformed or invalid-bound segment/layout blocks emit MALFORMED_BLOCK."""
    from folio_a2l.model import ParserDiagnostic
    from folio_a2l.parser import extract_memory_segments

    # T-11 valid + malformed mix
    a2l = _wrap_single_module(
        "",
        mod_par_body="\n".join(
            [
                '      /begin MEMORY_SEGMENT Good64 "Valid" DATA FLASH INTERN 0x100000000 0x1000 -1 -1 ECU_ADDRESS_EXTENSION 3 /end MEMORY_SEGMENT',
                "      /begin MEMORY_LAYOUT PRG_DATA 0x8000 0x400 /end MEMORY_LAYOUT",
                '      /begin MEMORY_SEGMENT BadZero "Zero" DATA FLASH INTERN 0x20000 0x0 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT BadNegBase "Neg" DATA FLASH INTERN -16 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
                '      /begin MEMORY_SEGMENT TruncSeg "Short" DATA /end MEMORY_SEGMENT',
                "      /begin MEMORY_LAYOUT PRG_CODE 0x1000 /end MEMORY_LAYOUT",
            ]
        ),
    )
    flat, _, _ = _parse_pipeline(a2l)
    diags: list[ParserDiagnostic] = []
    segs = extract_memory_segments(flat, diagnostics=diags)

    assert [s["name"] for s in segs] == ["PRG_DATA_0x8000", "Good64"]
    assert len(diags) == 4
    assert all(isinstance(d, ParserDiagnostic) and d.code == "MALFORMED_BLOCK" for d in diags)
    diag_lines = {d.line for d in diags}
    assert diag_lines == {
        _line_of(a2l, "MEMORY_SEGMENT BadZero"),
        _line_of(a2l, "MEMORY_SEGMENT BadNegBase"),
        _line_of(a2l, "MEMORY_SEGMENT TruncSeg"),
        _line_of(a2l, "MEMORY_LAYOUT PRG_CODE 0x1000"),
    }


# ---------------------------------------------------------------------------
# R-VAL-006: Symbol attributes, nested bit ops, and invalid-address rejection (9/9)
# ---------------------------------------------------------------------------


def test_sym_bitmask_and_inline_bitop() -> None:
    """Verify R-VAL-006 (R-VAL-006/1): BIT_MASK and inline BIT_OPERATION are preserved on symbols."""
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Bits "Masked char"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 15
      BIT_MASK 0x0C
      /begin BIT_OPERATION RIGHT_SHIFT 2 /end BIT_OPERATION
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Bits "Masked meas"
      UWORD NO_COMPU_METHOD 1 0 0 255
      ECU_ADDRESS 0x16000
      BIT_MASK 0x00F0
      /begin BIT_OPERATION RIGHT_SHIFT 4 /end BIT_OPERATION
    /end MEASUREMENT
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    k = _sym_by_name(syms, "K_Bits")
    m = _sym_by_name(syms, "M_Bits")
    assert k["bit_mask"] == 0x0C
    assert k["bit_operation"] == "RIGHT_SHIFT 2"
    assert m["bit_mask"] == 0x00F0
    assert m["bit_operation"] == "RIGHT_SHIFT 4"


def test_sym_nested_bitop_subblocks() -> None:
    """Verify R-VAL-006 (R-VAL-006/2): canonical nested BIT_OPERATION sub-blocks are extracted in order."""
    # T-16 exact contract
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_NestedBitOp "Nested bit ops"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 15
      BIT_MASK 0x0C
      /begin BIT_OPERATION
        /begin RIGHT_SHIFT 2 /end RIGHT_SHIFT
        /begin SIGN_EXTEND /end SIGN_EXTEND
      /end BIT_OPERATION
    /end CHARACTERISTIC
    /begin MEASUREMENT M_LeftShift "Left shift"
      UWORD NO_COMPU_METHOD 1 0 0 255
      ECU_ADDRESS 0x16004
      /begin BIT_OPERATION
        /begin LEFT_SHIFT 3 /end LEFT_SHIFT
      /end BIT_OPERATION
    /end MEASUREMENT
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    k = _sym_by_name(syms, "K_NestedBitOp")
    m = _sym_by_name(syms, "M_LeftShift")
    assert k["bit_mask"] == 0x0C
    assert k["bit_operation"] == "RIGHT_SHIFT 2 SIGN_EXTEND"
    assert m["bit_operation"] == "LEFT_SHIFT 3"


def test_sym_address_extension_extracted() -> None:
    """Verify R-VAL-006 (R-VAL-006/3): ECU_ADDRESS_EXTENSION is extracted across symbol kinds with default 0."""
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_AX
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Ext "Char with ext"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
      ECU_ADDRESS_EXTENSION 2
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Ext "Meas with ext"
      UWORD NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS 0x16000
      ECU_ADDRESS_EXTENSION 4
    /end MEASUREMENT
    /begin AXIS_PTS A_Ext "Axis with ext"
      0x810100 X_In RL_AX 0 NO_COMPU_METHOD 4 0 100
      ECU_ADDRESS_EXTENSION 3
    /end AXIS_PTS
    /begin CHARACTERISTIC K_NoExt "Default ext"
      VALUE 0x810200 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    assert _sym_by_name(syms, "K_Ext")["address_extension"] == 2
    assert _sym_by_name(syms, "M_Ext")["address_extension"] == 4
    assert _sym_by_name(syms, "A_Ext")["address_extension"] == 3
    assert _sym_by_name(syms, "K_NoExt")["address_extension"] == 0


def test_sym_address_type_extracted() -> None:
    """Verify R-VAL-006 (R-VAL-006/4): ADDRESS_TYPE is extracted and defaults to DIRECT."""
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Plong "PLONG"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
      ADDRESS_TYPE PLONG
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Pword "PWORD"
      UWORD NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS 0x16000
      ADDRESS_TYPE PWORD
    /end MEASUREMENT
    /begin CHARACTERISTIC K_Direct "Default DIRECT"
      VALUE 0x810010 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    assert _sym_by_name(syms, "K_Plong")["address_type"] == "PLONG"
    assert _sym_by_name(syms, "M_Pword")["address_type"] == "PWORD"
    assert _sym_by_name(syms, "K_Direct")["address_type"] == "DIRECT"


def test_sym_symbol_link_and_offset_extracted() -> None:
    """Verify R-VAL-006 (R-VAL-006/5): SYMBOL_LINK name and integer offset are extracted cleanly."""
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_LinkOff "Offset 4"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
      SYMBOL_LINK "s.x" 4
    /end CHARACTERISTIC
    /begin MEASUREMENT M_LinkZero "Offset 0"
      UWORD NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS 0x16000
      SYMBOL_LINK "g_val" 0
    /end MEASUREMENT
    /begin CHARACTERISTIC K_NoLink "No link"
      VALUE 0x810010 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    k_off = _sym_by_name(syms, "K_LinkOff")
    m_zero = _sym_by_name(syms, "M_LinkZero")
    k_none = _sym_by_name(syms, "K_NoLink")
    assert k_off["symbol_link"] == "s.x"
    assert k_off["symbol_link_offset"] == 4
    assert m_zero["symbol_link"] == "g_val"
    assert m_zero["symbol_link_offset"] == 0
    assert k_none["symbol_link"] == ""
    assert k_none["symbol_link_offset"] is None


def test_sym_dependent_and_virtual_marked() -> None:
    """Verify R-VAL-006 (R-VAL-006/6): VIRTUAL, VIRTUAL_CHARACTERISTIC, and DEPENDENT_CHARACTERISTIC set virtual=True."""
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin MEASUREMENT M_Virt "Virtual meas"
      UWORD NO_COMPU_METHOD 1 0 0 100
      VIRTUAL
    /end MEASUREMENT
    /begin CHARACTERISTIC K_VirtChar "Virtual char"
      VALUE 0x0 RL_U16 0 NO_COMPU_METHOD 0 100
      /begin VIRTUAL_CHARACTERISTIC "X1 + 1" X1 /end VIRTUAL_CHARACTERISTIC
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_DepChar "Dependent char"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
      BIT_MASK 0x0C
      ECU_ADDRESS_EXTENSION 2
      SYMBOL_LINK "s.x" 4
      /begin DEPENDENT_CHARACTERISTIC "X1 * 2" X1 /end DEPENDENT_CHARACTERISTIC
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Real "Regular"
      VALUE 0x810010 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    assert _sym_by_name(syms, "M_Virt")["virtual"] is True
    assert _sym_by_name(syms, "K_VirtChar")["virtual"] is True
    k_dep = _sym_by_name(syms, "K_DepChar")
    assert k_dep["virtual"] is True
    assert k_dep["bit_mask"] == 0x0C
    assert k_dep["address_extension"] == 2
    assert k_dep["symbol_link_offset"] == 4
    assert _sym_by_name(syms, "K_Real")["virtual"] is False


def test_sym_negative_or_overflow_addr_rejected() -> None:
    """Verify R-VAL-006 (R-VAL-006/7): negative, non-int, and >=2**64 addresses fail cleanly with INVALID_ADDR."""
    from folio_a2l.model import ParserDiagnostic

    # T-17 contract + overflow + non-integer + omitted optional measurement addr + valid 64-bit addr
    valid_64 = (1 << 64) - 4
    overflow_64 = 1 << 64
    body = f"""
    /begin RECORD_LAYOUT RL_U32
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Neg "Negative addr"
      VALUE -1 RL_U32 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Over "Overflow addr"
      VALUE {hex(overflow_64)} RL_U32 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin MEASUREMENT M_BadStr "Non-int addr"
      ULONG NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS NOT_A_HEX
    /end MEASUREMENT
    /begin MEASUREMENT M_Omitted "Optional addr omitted"
      ULONG NO_COMPU_METHOD 1 0 0 100
    /end MEASUREMENT
    /begin CHARACTERISTIC K_Valid64 "Valid 64-bit addr"
      VALUE {hex(valid_64)} RL_U32 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    a2l = _wrap_single_module(body)
    syms, diags, _, _ = _extract_all_symbols(a2l)

    k_neg = _sym_by_name(syms, "K_Neg")
    k_over = _sym_by_name(syms, "K_Over")
    m_bad = _sym_by_name(syms, "M_BadStr")
    m_omit = _sym_by_name(syms, "M_Omitted")
    k_ok = _sym_by_name(syms, "K_Valid64")

    assert k_neg["address"] is None and k_neg["address_invalid"] is True
    assert k_over["address"] is None and k_over["address_invalid"] is True
    assert m_bad["address"] is None and m_bad["address_invalid"] is True
    assert m_omit["address"] is None and m_omit["address_invalid"] is False
    assert k_ok["address"] == valid_64 and k_ok["address_invalid"] is False

    invalid_addr_diags = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "INVALID_ADDR"]
    assert {d.symbol for d in invalid_addr_diags} == {"K_Neg", "K_Over", "M_BadStr"}


def test_sym_nonpositive_bitmask_diagnostic() -> None:
    """Verify R-VAL-006 (R-VAL-006/8): zero and negative BIT_MASK set bit_mask=None and emit INVALID_BIT_MASK."""
    from folio_a2l.model import ParserDiagnostic

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_ZeroMask "Zero mask"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
      BIT_MASK 0
    /end CHARACTERISTIC
    /begin MEASUREMENT M_NegMask "Neg mask"
      UWORD NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS 0x16000
      BIT_MASK -4
    /end MEASUREMENT
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))

    assert _sym_by_name(syms, "K_ZeroMask")["bit_mask"] is None
    assert _sym_by_name(syms, "M_NegMask")["bit_mask"] is None
    mask_diags = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "INVALID_BIT_MASK"]
    assert {d.symbol for d in mask_diags} == {"K_ZeroMask", "M_NegMask"}


def test_sym_truncated_header_diagnostic() -> None:
    """Verify R-VAL-006 (R-VAL-006/9): truncated symbol headers emit MALFORMED_BLOCK and keep module tags."""
    from folio_a2l.model import ParserDiagnostic

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Trunc "Short"
      VALUE
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Trunc "Short"
    /end MEASUREMENT
    /begin AXIS_PTS A_Trunc "Short"
    /end AXIS_PTS
    /begin CHARACTERISTIC K_Good "Valid"
      VALUE 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    a2l = _wrap_single_module(body, module_name="ECU_Mod")
    syms, diags, _, _ = _extract_all_symbols(a2l)

    k_good = _sym_by_name(syms, "K_Good")
    assert k_good["module_index"] == 0
    assert k_good["module_name"] == "ECU_Mod"

    malformed = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "MALFORMED_BLOCK"]
    assert len(malformed) >= 3
    malformed_lines = {d.line for d in malformed}
    assert _line_of(a2l, "CHARACTERISTIC K_Trunc") in malformed_lines
    assert _line_of(a2l, "MEASUREMENT M_Trunc") in malformed_lines
    assert _line_of(a2l, "AXIS_PTS A_Trunc") in malformed_lines


# ---------------------------------------------------------------------------
# R-VAL-007: Structured record-layout parsing and aligned byte sizing (7/7)
# ---------------------------------------------------------------------------


def test_sizing_out_of_order_positions_sorted() -> None:
    """Verify R-VAL-007 (R-VAL-007/1): layout components sort by Position index, not source line order."""
    from folio_a2l.parser import compute_symbol_byte_length

    # T-13 exact contract: pos 1 UBYTE (0..1) -> align 2 -> pos 2 UWORD*2 (2..6) -> align 4 -> pos 3 ULONG*2 (8..16)
    # Source-order mutant would produce 8 + 4 + 1 = 13 instead of 16.
    body = """
    /begin RECORD_LAYOUT RL_OutOfOrder
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
      FNC_VALUES 3 ULONG ROW_DIR DIRECT
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      NO_AXIS_PTS_X 1 UBYTE
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Curve "Out-of-order layout"
      CURVE 0x810000 RL_OutOfOrder 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, scoped = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    curve = _sym_by_name(syms, "C_Curve")
    assert curve["length"] == 16
    assert curve["size_unknown"] is False
    assert curve["size_reason"] == ""

    # Direct compute_symbol_byte_length contract verification
    layout_info = scoped["record_layouts"][(0, "RL_OutOfOrder")]
    assert compute_symbol_byte_length(
        "CHARACTERISTIC",
        "CURVE",
        layout_info,
        axis_entries=[("STD_AXIS", 2, "")],
        module_index=0,
        record_layout_name="RL_OutOfOrder",
    ) == (16, False, "")


def test_sizing_layout_alignment_overrides_mod_common() -> None:
    """Verify R-VAL-007 (R-VAL-007/2): RECORD_LAYOUT alignments override MOD_COMMON alignments in both directions."""
    # MOD_COMMON has ALIGNMENT_LONG 2; RL_Align4 overrides to 4 (1 -> 4 + 8 = 12);
    # RL_Align1 overrides to 1 (1 -> 1 + 8 = 9); RL_Inherit omits it and uses MOD_COMMON 2 (1 -> 2 + 8 = 10).
    body = """
    /begin RECORD_LAYOUT RL_Align4
      ALIGNMENT_LONG 4
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_Align1
      ALIGNMENT_LONG 1
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_Inherit
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Ov4 "Override to 4"
      CURVE 0x810000 RL_Align4 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Ov1 "Override to 1"
      CURVE 0x810100 RL_Align1 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Inherit "Inherit 2"
      CURVE 0x810200 RL_Inherit 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    a2l = _wrap_single_module(
        body,
        mod_common_body="      BYTE_ORDER MSB_LAST\n      ALIGNMENT_LONG 2",
    )
    syms, diags, _, _ = _extract_all_symbols(a2l)
    assert diags == []

    assert _sym_by_name(syms, "C_Ov4")["length"] == 12
    assert _sym_by_name(syms, "C_Ov1")["length"] == 9
    assert _sym_by_name(syms, "C_Inherit")["length"] == 10


def test_sizing_invalid_alignment_rejected_safely() -> None:
    """Verify R-VAL-007 (R-VAL-007/3): zero, negative, non-power-of-two, and >64 alignments emit INVALID_ALIGNMENT safely."""
    from folio_a2l.model import MAX_ALIGNMENT_BYTES, ParserDiagnostic

    assert MAX_ALIGNMENT_BYTES == 64

    body = """
    /begin RECORD_LAYOUT RL_BadAlign
      ALIGNMENT_LONG 0
      ALIGNMENT_WORD 3
      ALIGNMENT_BYTE -2
      ALIGNMENT_FLOAT32_IEEE 128
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_MaxAlign64
      ALIGNMENT_LONG 64
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Safe "Must not crash on ALIGNMENT_LONG 0"
      CURVE 0x810000 RL_BadAlign 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 1 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Align64 "Boundary 64 valid"
      CURVE 0x810100 RL_MaxAlign64 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 1 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, scoped = _extract_all_symbols(_wrap_single_module(body))

    # Must not crash (ZeroDivisionError killed) and falls back to packed 1 (1 + 4 = 5)
    c_safe = _sym_by_name(syms, "C_Safe")
    assert c_safe["length"] == 5
    assert c_safe["size_unknown"] is False

    # Valid boundary 64: pos 1 UBYTE (0..1) -> pad to 64 -> ULONG (64..68) = 68 bytes
    c_64 = _sym_by_name(syms, "C_Align64")
    assert c_64["length"] == 68
    assert c_64["size_unknown"] is False

    align_diags = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "INVALID_ALIGNMENT"]
    assert len(align_diags) == 4
    assert scoped["record_layouts"][(0, "RL_BadAlign")]["alignments"] == {}


def test_sizing_packed_default_for_undeclared_class() -> None:
    """Verify R-VAL-007 (R-VAL-007/4): undeclared alignment classes default to packed 1-byte alignment."""
    body = """
    /begin RECORD_LAYOUT RL_PackedDefault
      ALIGNMENT_WORD 2
      NO_AXIS_PTS_X 1 UBYTE
      FNC_VALUES 2 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Packed "ULONG alignment undeclared"
      CURVE 0x810000 RL_PackedDefault 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 1 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    # Packed: 1 (UBYTE) + 4 (ULONG) = 5 bytes (NOT 8 bytes from natural alignment)
    c = _sym_by_name(syms, "C_Packed")
    assert c["length"] == 5
    assert c["size_unknown"] is False


def test_sizing_reserved_and_metadata_fields() -> None:
    """Verify R-VAL-007 (R-VAL-007/5): RESERVED, OFFSET, DIST_OP, SHIFT_OP, IDENTIFICATION, SRC_ADDR, RIP_ADDR, counts sized."""
    body = """
    /begin RECORD_LAYOUT RL_FullMeta
      RESERVED 1 WORD
      OFFSET_X 2 UWORD
      DIST_OP_X 3 UBYTE
      SHIFT_OP_X 4 UBYTE
      IDENTIFICATION 5 UWORD
      SRC_ADDR_X 6 ULONG
      RIP_ADDR_W 7 ULONG
      NO_AXIS_PTS_X 8 UBYTE
      NO_RESCALE_X 9 UBYTE
      FNC_VALUES 10 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ReservedSizes
      RESERVED 1 BYTE
      RESERVED 2 LONG
      FNC_VALUES 3 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Meta "All metadata fields"
      CURVE 0x810000 RL_FullMeta 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Res "Reserved BYTE+LONG"
      VALUE 0x810100 RL_ReservedSizes 0 NO_COMPU_METHOD 0 10
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    expected_meta_bytes = 2 + 2 + 1 + 1 + 2 + 4 + 4 + 1 + 1 + (2 * 2)
    assert _sym_by_name(syms, "C_Meta")["length"] == expected_meta_bytes
    assert _sym_by_name(syms, "K_Res")["length"] == 1 + 4 + 1


def test_sizing_axis_rescale_pair_doubled() -> None:
    """Verify R-VAL-007 (R-VAL-007/6): AXIS_RESCALE_X arity-5 doubles pairs for direct storage and honors pointer AddrType."""
    body = """
    /begin RECORD_LAYOUT RL_RescaleDirect
      NO_RESCALE_X 1 UBYTE
      AXIS_RESCALE_X 2 UWORD 4 INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_RescalePtr
      NO_RESCALE_X 1 UBYTE
      AXIS_RESCALE_X 2 UWORD 4 INDEX_INCR PLONG
    /end RECORD_LAYOUT
    /begin AXIS_PTS A_RescaleDirect "Direct rescale axis"
      0x810000 InX RL_RescaleDirect 0 NO_COMPU_METHOD 4 0 100
    /end AXIS_PTS
    /begin AXIS_PTS A_RescalePtr "Pointer rescale axis"
      0x810100 InX RL_RescalePtr 0 NO_COMPU_METHOD 4 0 100
    /end AXIS_PTS
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    # Direct: 1 B (NO_RESCALE_X) + 4 pairs * 2 * 2 B (UWORD) = 17 B (kills missing x2 mutant -> 9 B)
    a_dir = _sym_by_name(syms, "A_RescaleDirect")
    assert a_dir["length"] == 1 + (4 * 2 * 2)
    assert a_dir["size_unknown"] is False

    # Pointer at arg index 4 (PLONG): 1 B (NO_RESCALE_X) + 4 B (PLONG) = 5 B
    a_ptr = _sym_by_name(syms, "A_RescalePtr")
    assert a_ptr["length"] == 1 + 4
    assert a_ptr["size_unknown"] is False


def test_sizing_std_axis_inline_header_and_points() -> None:
    """Verify R-VAL-007 (R-VAL-007/7): 2D MAP with inline STD_AXIS headers, axes, and grid sizes accurately."""
    body = """
    /begin RECORD_LAYOUT RL_MapStd
      ALIGNMENT_WORD 2
      ALIGNMENT_FLOAT32_IEEE 4
      NO_AXIS_PTS_X 1 UBYTE
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      NO_AXIS_PTS_Y 3 UBYTE
      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT
      FNC_VALUES 5 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC M_StdMap "2D STD_AXIS map"
      MAP 0x810000 RL_MapStd 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 3 0 100 /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS InY NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    # Position order with alignment:
    # pos 1 NO_AXIS_PTS_X UBYTE: 0..1
    # pos 2 AXIS_PTS_X UWORD*3 (align 2): pad 1->2, 2..8
    # pos 3 NO_AXIS_PTS_Y UBYTE: 8..9
    # pos 4 AXIS_PTS_Y UWORD*4 (align 2): pad 9->10, 10..18
    # pos 5 FNC_VALUES FLOAT32*(3*4=12) (align 4): pad 18->20, 20..68
    m_map = _sym_by_name(syms, "M_StdMap")
    assert m_map["length"] == 68
    assert m_map["size_unknown"] is False


# ---------------------------------------------------------------------------
# R-VAL-008: Indirect pointers, fixed axis counts, shared axis refs (6/6)
# ---------------------------------------------------------------------------


def test_sizing_symbol_level_plong_4_bytes() -> None:
    """Verify R-VAL-008 (R-VAL-008/1): symbol-level ADDRESS_TYPE PLONG sizes whole map to 4 bytes."""
    from folio_a2l.parser import compute_symbol_byte_length

    body = """
    /begin RECORD_LAYOUT RL_MapU32
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC M_PlongMap "Indirect 4x4 map"
      MAP 0x810000 RL_MapU32 0 NO_COMPU_METHOD 0 100
      ADDRESS_TYPE PLONG
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS InY NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Pbyte "1-byte ptr"
      VALUE 0x810010 RL_MapU32 0 NO_COMPU_METHOD 0 100
      ADDRESS_TYPE PBYTE
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Plonglong "8-byte ptr"
      VALUE 0x810020 RL_MapU32 0 NO_COMPU_METHOD 0 100
      ADDRESS_TYPE PLONGLONG
    /end CHARACTERISTIC
    """
    syms, diags, _, scoped = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    # Direct element size would be 4*4*4 = 64 bytes; indirect PLONG must be 4 bytes
    m_plong = _sym_by_name(syms, "M_PlongMap")
    assert m_plong["length"] == 4
    assert m_plong["size_unknown"] is False
    assert _sym_by_name(syms, "K_Pbyte")["length"] == 1
    assert _sym_by_name(syms, "K_Plonglong")["length"] == 8

    # Direct call
    rl = scoped["record_layouts"][(0, "RL_MapU32")]
    assert compute_symbol_byte_length(
        "CHARACTERISTIC", "MAP", rl, address_type="PLONG", axis_entries=[("FIX_AXIS", 4, ""), ("FIX_AXIS", 4, "")]
    ) == (4, False, "")


def test_sizing_component_level_plong_with_header() -> None:
    """Verify R-VAL-008 (R-VAL-008/2): component-level PLONG pointer combines with headers in position order."""
    from folio_a2l.parser import compute_symbol_byte_length

    # T-14 exact contract: NO_AXIS_PTS_X 1 UWORD (2 B) + FNC_VALUES 2 UWORD ROW_DIR PLONG (4 B) = 6 B
    body = """
    /begin RECORD_LAYOUT RL_PtrCurve
      NO_AXIS_PTS_X 1 UWORD
      FNC_VALUES 2 UWORD ROW_DIR PLONG
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_PtrMap
      NO_AXIS_PTS_X 1 UBYTE
      AXIS_PTS_X 2 UWORD INDEX_INCR PLONG
      FNC_VALUES 3 FLOAT32_IEEE ROW_DIR PLONG
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_PtrCurve "T-14 curve"
      CURVE 0x810000 RL_PtrCurve 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 10 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC M_PtrMap "All-pointer components"
      MAP 0x810010 RL_PtrMap 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 0 0 100 /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS InY NO_COMPU_METHOD 0 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, scoped = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    c_ptr = _sym_by_name(syms, "C_PtrCurve")
    assert c_ptr["length"] == 6
    assert c_ptr["size_unknown"] is False

    # Pointer components do not require positive element counts: 1 + 4 + 4 = 9 B
    m_ptr = _sym_by_name(syms, "M_PtrMap")
    assert m_ptr["length"] == 9
    assert m_ptr["size_unknown"] is False

    # Direct T-14 call
    assert compute_symbol_byte_length(
        "CHARACTERISTIC",
        "CURVE",
        scoped["record_layouts"][(0, "RL_PtrCurve")],
        axis_entries=[("STD_AXIS", 10, "")],
    ) == (6, False, "")


def test_sizing_pword_pointer_2_bytes() -> None:
    """Verify R-VAL-008 (R-VAL-008/3): symbol-level and component-level PWORD pointers size to 2 bytes."""
    body = """
    /begin RECORD_LAYOUT RL_ValBlkU32
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CompPword
      FNC_VALUES 1 ULONG ROW_DIR PWORD
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_SymPword "Whole-symbol PWORD"
      VAL_BLK 0x810000 RL_ValBlkU32 0 NO_COMPU_METHOD 0 100
      NUMBER 20
      ADDRESS_TYPE PWORD
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_CompPword "Component PWORD"
      VAL_BLK 0x810010 RL_CompPword 0 NO_COMPU_METHOD 0 100
      NUMBER 20
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    assert _sym_by_name(syms, "K_SymPword")["length"] == 2
    assert _sym_by_name(syms, "K_SymPword")["size_unknown"] is False
    assert _sym_by_name(syms, "K_CompPword")["length"] == 2
    assert _sym_by_name(syms, "K_CompPword")["size_unknown"] is False


def test_sizing_fix_no_axis_pts_precedence() -> None:
    """Verify R-VAL-008 (R-VAL-008/4): positive FIX_NO_AXIS_PTS_X overrides descriptor max_pts; <=0 emits MALFORMED_BLOCK."""
    from folio_a2l.model import ParserDiagnostic

    body = """
    /begin RECORD_LAYOUT RL_Fix5
      FIX_NO_AXIS_PTS_X 5
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_FixZero
      FIX_NO_AXIS_PTS_X 0
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_FixOver12 "Descriptor 12 overridden by FIX 5"
      CURVE 0x810000 RL_Fix5 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 12 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_FixOverZero "Descriptor 0 overridden by FIX 5"
      CURVE 0x810100 RL_Fix5 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 0 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_BadFix "Invalid FIX 0 ignored; descriptor 3 used"
      CURVE 0x810200 RL_FixZero 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 3 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))

    # FIX_NO_AXIS_PTS_X 5 -> 5*2 (FNC) + 5*2 (AXIS_PTS_X) = 20 B (NOT 48 B from 12)
    assert _sym_by_name(syms, "C_FixOver12")["length"] == 20
    assert _sym_by_name(syms, "C_FixOverZero")["length"] == 20
    # Invalid FIX_NO_AXIS_PTS_X 0 emits MALFORMED_BLOCK and falls back to descriptor count 3 (3*2 = 6 B)
    assert _sym_by_name(syms, "C_BadFix")["length"] == 6
    assert any(isinstance(d, ParserDiagnostic) and d.code == "MALFORMED_BLOCK" for d in diags)


def test_sizing_com_axis_resolves_same_module_ref() -> None:
    """Verify R-VAL-008 (R-VAL-008/5): COM_AXIS resolves point count from same-module AXIS_PTS_REF across modules."""
    # Curve appears BEFORE AXIS_PTS in M0 to also verify two-pass extraction, and both M0 and M1
    # declare AXIS_PTS SharedX with different sizes (6 vs 10) to prove module isolation.
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT SharedAxisProj ""\n'
        '  /begin MODULE M0 ""\n'
        "    /begin RECORD_LAYOUT RL_FncU16\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_AxU16\n"
        "      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC C_M0 "Forward COM_AXIS ref"\n'
        "      CURVE 0x810000 RL_FncU16 0 NO_COMPU_METHOD 0 100\n"
        "      /begin AXIS_DESCR COM_AXIS InX NO_COMPU_METHOD 0 0 100\n"
        "        AXIS_PTS_REF SharedX\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin AXIS_PTS SharedX "M0 shared axis 6 pts"\n'
        "      0x810100 InX RL_AxU16 0 NO_COMPU_METHOD 6 0 100\n"
        "    /end AXIS_PTS\n"
        "  /end MODULE\n"
        '  /begin MODULE M1 ""\n'
        "    /begin RECORD_LAYOUT RL_FncU16\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_AxU16\n"
        "      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin AXIS_PTS SharedX "M1 shared axis 10 pts"\n'
        "      0x820100 InX RL_AxU16 0 NO_COMPU_METHOD 10 0 100\n"
        "    /end AXIS_PTS\n"
        '    /begin CHARACTERISTIC C_M1 "M1 COM_AXIS ref"\n'
        "      CURVE 0x820000 RL_FncU16 0 NO_COMPU_METHOD 0 100\n"
        "      /begin AXIS_DESCR COM_AXIS InX NO_COMPU_METHOD 2 0 100\n"
        "        AXIS_PTS_REF SharedX\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    syms, diags, _, _ = _extract_all_symbols(a2l)
    assert diags == []

    # Original file order preserved: C_M0 appears before SharedX in M0
    m0_names = [s["name"] for s in syms if s["module_index"] == 0]
    assert m0_names == ["C_M0", "SharedX"]

    c_m0 = _sym_by_name(syms, "C_M0", module_index=0)
    c_m1 = _sym_by_name(syms, "C_M1", module_index=1)
    assert c_m0["length"] == 6 * 2
    assert c_m0["size_unknown"] is False
    assert c_m0["axis_refs"] == ("SharedX",)

    assert c_m1["length"] == 10 * 2
    assert c_m1["size_unknown"] is False
    assert c_m1["axis_refs"] == ("SharedX",)


def test_sizing_res_axis_and_curve_axis_ref() -> None:
    """Verify R-VAL-008 (R-VAL-008/6): RES_AXIS keeps descriptor count for FNC_VALUES and CURVE_AXIS_REF is preserved."""
    body = """
    /begin RECORD_LAYOUT RL_FncU16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ResAxisPts
      AXIS_RESCALE_X 1 UWORD 4 INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ResInline
      AXIS_RESCALE_X 1 UWORD 4 INDEX_INCR DIRECT
      FNC_VALUES 2 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin AXIS_PTS ResX "4 rescale pairs"
      0x810000 InX RL_ResAxisPts 0 NO_COMPU_METHOD 4 0 100
    /end AXIS_PTS
    /begin CHARACTERISTIC C_ResFncOnly "RES_AXIS keeps descriptor count 8"
      CURVE 0x810100 RL_FncU16 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR RES_AXIS InX NO_COMPU_METHOD 8 0 100
        AXIS_PTS_REF ResX
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_ResInline "RES_AXIS inline rescale + 8 FNC values"
      CURVE 0x810200 RL_ResInline 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR RES_AXIS InX NO_COMPU_METHOD 8 0 100
        AXIS_PTS_REF ResX
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_CurvAxisRef "CURVE_AXIS_REF captured"
      CURVE 0x810300 RL_FncU16 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR CURVE_AXIS InX NO_COMPU_METHOD 5 0 100
        CURVE_AXIS_REF RefCurve
      /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    c_res = _sym_by_name(syms, "C_ResFncOnly")
    assert c_res["length"] == 8 * 2
    assert c_res["size_unknown"] is False
    assert c_res["axis_refs"] == ("ResX",)

    c_res_in = _sym_by_name(syms, "C_ResInline")
    assert c_res_in["length"] == (4 * 2 * 2) + (8 * 2)
    assert c_res_in["size_unknown"] is False
    assert c_res_in["axis_refs"] == ("ResX",)

    c_curv = _sym_by_name(syms, "C_CurvAxisRef")
    assert c_curv["length"] == 5 * 2
    assert c_curv["size_unknown"] is False
    assert c_curv["axis_refs"] == ("RefCurve",)


# ---------------------------------------------------------------------------
# R-VAL-009: Explicit unknown-size flagging without silent 1-byte fallback (6/6)
# ---------------------------------------------------------------------------


def test_unknown_size_undefined_layout() -> None:
    """Verify R-VAL-009 (R-VAL-009/1): undefined RECORD_LAYOUT marks length=None, size_unknown=True, non-empty reason."""
    body = """
    /begin CHARACTERISTIC K_MissingRL "Missing layout"
      VALUE 0x810000 RL_DOES_NOT_EXIST 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, _, _, _ = _extract_all_symbols(_wrap_single_module(body))

    k = _sym_by_name(syms, "K_MissingRL")
    assert k["length"] is None
    assert k["size_unknown"] is True
    assert isinstance(k["size_reason"], str) and bool(k["size_reason"].strip())


def test_unknown_size_bare_datatype_without_layout() -> None:
    """Verify R-VAL-009 (R-VAL-009/2): bare datatype name without a RECORD_LAYOUT marks size_unknown=True."""
    from folio_a2l.parser import compute_symbol_byte_length

    body = """
    /begin CHARACTERISTIC K_BareType "Uses ULONG without RECORD_LAYOUT"
      VALUE 0x810000 ULONG 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, _, _, _ = _extract_all_symbols(_wrap_single_module(body))

    k = _sym_by_name(syms, "K_BareType")
    assert k["length"] is None
    assert k["size_unknown"] is True
    assert bool(k["size_reason"].strip())

    length, unknown, reason = compute_symbol_byte_length(
        "CHARACTERISTIC", "VALUE", None, record_layout_name="ULONG"
    )
    assert length is None
    assert unknown is True
    assert bool(reason.strip())


def test_unknown_size_unknown_datatype_and_kind() -> None:
    """Verify R-VAL-009 (R-VAL-009/3): unknown MEASUREMENT datatype and CHARACTERISTIC kind mark size_unknown=True."""
    from folio_a2l.model import ParserDiagnostic

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin MEASUREMENT M_BadType "Unknown datatype"
      CUSTOM_UINT24 NO_COMPU_METHOD 1 0 0 100
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin CHARACTERISTIC K_BadKind "Unknown kind"
      BOGUS_KIND 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))

    m_bad = _sym_by_name(syms, "M_BadType")
    assert m_bad["length"] is None
    assert m_bad["size_unknown"] is True
    assert bool(m_bad["size_reason"].strip())

    k_bad = _sym_by_name(syms, "K_BadKind")
    assert k_bad["length"] is None
    assert k_bad["size_unknown"] is True
    assert bool(k_bad["size_reason"].strip())

    malformed = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "MALFORMED_BLOCK"]
    assert {"M_BadType", "K_BadKind"} <= {d.symbol for d in malformed}


def test_unknown_size_val_blk_and_zero_axis_missing_dim() -> None:
    """Verify R-VAL-009 (R-VAL-009/4): missing VAL_BLK/ASCII dims and 0-point axes flag size_unknown without 1-byte fallback."""
    from folio_a2l.parser import compute_symbol_byte_length

    # T-15 contract + 0-point CURVE + 0-point MAP axis + ASCII missing length + 0-point AXIS_PTS
    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_AxU16
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_ValBlkNoDim "VAL_BLK with no NUMBER or MATRIX_DIM"
      VAL_BLK 0x810000 RL_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_ZeroAxis "CURVE with 0-point axis"
      CURVE 0x810100 RL_U16 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR STD_AXIS InX NO_COMPU_METHOD 0 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC M_ZeroFixAxis "MAP with 0-point FIX_AXIS and 4-point STD_AXIS"
      MAP 0x810200 RL_U16 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR FIX_AXIS InX NO_COMPU_METHOD 0 0 10 /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS InY NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC S_AsciiNoLen "ASCII with no NUMBER or MATRIX_DIM"
      ASCII 0x810300 RL_U16 0 NO_COMPU_METHOD 0 255
    /end CHARACTERISTIC
    /begin AXIS_PTS A_ZeroPts "AXIS_PTS with 0 max_pts"
      0x810400 InX RL_AxU16 0 NO_COMPU_METHOD 0 0 100
    /end AXIS_PTS
    """
    syms, _, _, scoped = _extract_all_symbols(_wrap_single_module(body))

    for name in ("K_ValBlkNoDim", "C_ZeroAxis", "M_ZeroFixAxis", "S_AsciiNoLen", "A_ZeroPts"):
        sym = _sym_by_name(syms, name)
        assert sym["length"] is None, f"{name} must not fall back to non-None length"
        assert sym["size_unknown"] is True, f"{name} must set size_unknown=True"
        assert bool(sym["size_reason"].strip()), f"{name} must populate size_reason"

    # Direct T-15 call
    length, unknown, reason = compute_symbol_byte_length(
        "CHARACTERISTIC",
        "VAL_BLK",
        scoped["record_layouts"][(0, "RL_U16")],
        number_val=None,
        matrix_dims=None,
    )
    assert length is None and unknown is True and bool(reason.strip())


def test_unknown_size_virtual_symbol_false() -> None:
    """Verify R-VAL-009 (R-VAL-009/5): virtual symbols return length=None, size_unknown=False, size_reason=''."""
    from folio_a2l.parser import compute_symbol_byte_length

    body = """
    /begin MEASUREMENT M_Virt "Virtual meas"
      CUSTOM_UNKNOWN NO_COMPU_METHOD 1 0 0 100
      VIRTUAL
    /end MEASUREMENT
    /begin CHARACTERISTIC K_Virt "Virtual char with missing layout"
      VALUE 0x0 RL_MISSING 0 NO_COMPU_METHOD 0 100
      /begin VIRTUAL_CHARACTERISTIC "A + B" A B /end VIRTUAL_CHARACTERISTIC
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Dep "Dependent char with missing layout"
      VALUE 0x0 RL_MISSING 0 NO_COMPU_METHOD 0 100
      /begin DEPENDENT_CHARACTERISTIC "A * 2" A /end DEPENDENT_CHARACTERISTIC
    /end CHARACTERISTIC
    """
    syms, _, _, _ = _extract_all_symbols(_wrap_single_module(body))

    for name in ("M_Virt", "K_Virt", "K_Dep"):
        sym = _sym_by_name(syms, name)
        assert sym["virtual"] is True
        assert sym["length"] is None
        assert sym["size_unknown"] is False
        assert sym["size_reason"] == ""

    assert compute_symbol_byte_length("CHARACTERISTIC", "VALUE", None, virtual=True) == (None, False, "")


def test_unknown_size_valid_symbols_known_false() -> None:
    """Verify R-VAL-009 (R-VAL-009/6): valid VALUE, MEASUREMENT, VAL_BLK, and ASCII have size_unknown=False."""
    body = """
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Scalar "Scalar"
      VALUE 0x810000 RL_F32 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Scalar "Meas"
      SWORD NO_COMPU_METHOD 1 0 -100 100
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin CHARACTERISTIC K_Matrix "2x3 UWORD"
      VAL_BLK 0x810010 RL_U16 0 NO_COMPU_METHOD 0 100
      MATRIX_DIM 2 3
    /end CHARACTERISTIC
    /begin CHARACTERISTIC S_Ascii "16-char ASCII"
      ASCII 0x810030 RL_U16 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC
    """
    syms, diags, _, _ = _extract_all_symbols(_wrap_single_module(body))
    assert diags == []

    expected = {"K_Scalar": 4, "M_Scalar": 2, "K_Matrix": 12, "S_Ascii": 16}
    for name, exp_len in expected.items():
        sym = _sym_by_name(syms, name)
        assert sym["length"] == exp_len
        assert sym["size_unknown"] is False
        assert sym["size_reason"] == ""


# ---------------------------------------------------------------------------
# R-VAL-010: Module-scoped defs, hierarchies, ASAP2 1.7 metadata, JSON (7/7)
# ---------------------------------------------------------------------------


def test_scoped_multi_module_layouts_and_compus_isolated() -> None:
    """Verify R-VAL-010 (R-VAL-010/1): two modules isolate RL_COMMON, CM_COMMON, and VT_SHARED without overwrites."""
    from folio_a2l.parser import (
        extract_compu_and_layouts,
        extract_metadata,
        extract_symbols,
    )

    # T-12 contract: RL_COMMON is UWORD (2 B) in M0 and ULONG (4 B) in M1
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT MultiScope ""\n'
        '  /begin MODULE M0 "Module zero"\n'
        '    /begin COMPU_VTAB VT_SHARED "M0 table"\n'
        '      TAB_VERB 1 0 "M0_OFF"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_COMMON "M0 method"\n'
        '      IDENTICAL "%6.2" "Nm"\n'
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_COMMON\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K0 "In M0"\n'
        "      VALUE 0x810000 RL_COMMON 0 CM_COMMON 0 100\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        '  /begin MODULE M1 "Module one"\n'
        '    /begin COMPU_VTAB VT_SHARED "M1 table"\n'
        '      TAB_VERB 1 0 "M1_OFF"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_COMMON "M1 method"\n'
        '      TAB_VERB "%4.0" ""\n'
        "      COMPU_TAB_REF VT_SHARED\n"
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_COMMON\n"
        "      FNC_VALUES 1 ULONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K1 "In M1"\n'
        "      VALUE 0x820000 RL_COMMON 0 CM_COMMON 0 100\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, file_lines, _ = _parse_pipeline(a2l)
    meta = extract_metadata(a2l, flat)
    diags: list[Any] = []
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    flat_compu, _flat_tabs, flat_layouts = extract_compu_and_layouts(
        flat, file_lines, diagnostics=diags, scoped_out=scoped
    )

    # Distinct modules must NOT emit DUPLICATE_DEFINITION
    assert diags == []

    assert scoped["record_layouts"][(0, "RL_COMMON")]["elem_size"] == 2
    assert scoped["record_layouts"][(0, "RL_COMMON")]["module_name"] == "M0"
    assert scoped["record_layouts"][(1, "RL_COMMON")]["elem_size"] == 4
    assert scoped["record_layouts"][(1, "RL_COMMON")]["module_name"] == "M1"

    assert scoped["compu_methods"][(0, "CM_COMMON")]["unit"] == "Nm"
    assert scoped["compu_methods"][(0, "CM_COMMON")]["module_name"] == "M0"
    assert scoped["compu_methods"][(1, "CM_COMMON")]["conversion_type"] == "TAB_VERB"
    assert scoped["compu_methods"][(1, "CM_COMMON")]["module_name"] == "M1"

    vt0 = scoped["compu_tabs"][(0, "VT_SHARED")]
    vt1 = scoped["compu_tabs"][(1, "VT_SHARED")]
    assert vt0["line_start"] == _line_of(a2l, 'COMPU_VTAB VT_SHARED "M0 table"')
    assert vt1["line_start"] == _line_of(a2l, 'COMPU_VTAB VT_SHARED "M1 table"')
    assert vt0["line_start"] != vt1["line_start"]

    # Flat dict preserves first-seen module 0 (kills overwrite mutant)
    assert flat_layouts["RL_COMMON"]["elem_size"] == 2
    assert flat_compu["CM_COMMON"]["unit"] == "Nm"

    # End-to-end symbol resolution uses per-module scoped layouts
    syms = extract_symbols(
        flat,
        file_lines,
        meta["mod_common"],
        flat_compu,
        flat_layouts,
        diagnostics=diags,
        modules_meta=meta["modules"],
        scoped_compu=scoped["compu_methods"],
        scoped_layouts=scoped["record_layouts"],
    )
    assert _sym_by_name(syms, "K0", module_index=0)["length"] == 2
    assert _sym_by_name(syms, "K1", module_index=1)["length"] == 4


def test_scoped_distinct_compu_tab_and_status_string_ref() -> None:
    """Verify R-VAL-010 (R-VAL-010/2): COMPU_METHOD keeps distinct compu_tab_ref and status_string_ref with table lines."""
    from folio_a2l.parser import extract_compu_and_layouts

    # T-12 COMPU_TAB_REF + STATUS_STRING_REF contract
    body = """
    /begin COMPU_TAB T1 "Numeric lookup"
      TAB_NOINTP 2
      0 0.0
      1 10.0
    /end COMPU_TAB
    /begin COMPU_VTAB S1 "Status strings"
      TAB_VERB 2
      254 "INIT"
      255 "ERROR"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_BOTH "Both table and status ref"
      TAB_NOINTP "%6.1" "deg"
      COMPU_TAB_REF T1
      STATUS_STRING_REF S1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_STATUS_ONLY "Status string ref only"
      LINEAR "%6.2" "V"
      COEFFS_LINEAR 0.01 0.0
      STATUS_STRING_REF S1
    /end COMPU_METHOD
    """
    a2l = _wrap_single_module(body)
    flat, file_lines, _ = _parse_pipeline(a2l)
    diags: list[Any] = []
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    extract_compu_and_layouts(flat, file_lines, diagnostics=diags, scoped_out=scoped)
    assert diags == []

    cm_both = scoped["compu_methods"][(0, "CM_BOTH")]
    assert cm_both["compu_tab_ref"] == "T1"
    assert cm_both["status_string_ref"] == "S1"
    assert cm_both["tab_ref"] == "T1"

    cm_status = scoped["compu_methods"][(0, "CM_STATUS_ONLY")]
    assert cm_status["compu_tab_ref"] == ""
    assert cm_status["status_string_ref"] == "S1"

    t1 = scoped["compu_tabs"][(0, "T1")]
    s1 = scoped["compu_tabs"][(0, "S1")]
    assert t1["line_start"] == _line_of(a2l, "COMPU_TAB T1")
    assert t1["line_end"] >= t1["line_start"]
    assert s1["line_start"] == _line_of(a2l, "COMPU_VTAB S1")
    assert s1["line_end"] >= s1["line_start"]


def test_scoped_duplicate_compu_and_layout_diagnostic() -> None:
    """Verify R-VAL-010 (R-VAL-010/3): per-module duplicate compu/table/layout keeps first-seen and emits DUPLICATE_DEFINITION."""
    from folio_a2l.model import ParserDiagnostic
    from folio_a2l.parser import extract_compu_and_layouts

    body = """
    /begin COMPU_VTAB VT_DUP "First vtab"
      TAB_VERB 1 0 "FIRST"
    /end COMPU_VTAB
    /begin COMPU_VTAB VT_DUP "Second vtab"
      TAB_VERB 1 0 "SECOND"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_DUP "First cm"
      IDENTICAL "%6.2" "Nm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_DUP "Second cm"
      IDENTICAL "%6.2" "rpm"
    /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_DUP
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_DUP
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    """
    a2l = _wrap_single_module(body, module_name="ModDup")
    flat, file_lines, _ = _parse_pipeline(a2l)
    diags: list[ParserDiagnostic] = []
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    extract_compu_and_layouts(flat, file_lines, diagnostics=diags, scoped_out=scoped)

    # First-seen wins within the same module
    assert scoped["compu_tabs"][(0, "VT_DUP")]["entries"] == ("0 = FIRST",)
    assert scoped["compu_methods"][(0, "CM_DUP")]["unit"] == "Nm"
    assert scoped["record_layouts"][(0, "RL_DUP")]["elem_size"] == 2

    dup_diags = [d for d in diags if isinstance(d, ParserDiagnostic) and d.code == "DUPLICATE_DEFINITION"]
    assert {d.symbol for d in dup_diags} == {"VT_DUP", "CM_DUP", "RL_DUP"}
    assert all(d.module_name == "ModDup" and isinstance(d.line, int) and d.line >= 1 for d in dup_diags)


def test_scoped_multi_module_hierarchy_maps_isolated() -> None:
    """Verify R-VAL-010 (R-VAL-010/4): two modules keep GROUP/FUNCTION HierarchyNodes and scoped_maps_out isolated."""
    from folio_a2l.parser import extract_hierarchy

    # T-18 contract
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT MultiHier ""\n'
        '  /begin MODULE M0 ""\n'
        '    /begin GROUP G0 "M0 group"\n'
        "      ROOT\n"
        "      /begin REF_CHARACTERISTIC K_Gain /end REF_CHARACTERISTIC\n"
        "    /end GROUP\n"
        '    /begin FUNCTION F0 "M0 func"\n'
        "      /begin DEF_CHARACTERISTIC K_Gain /end DEF_CHARACTERISTIC\n"
        "    /end FUNCTION\n"
        "  /end MODULE\n"
        '  /begin MODULE M1 ""\n'
        '    /begin GROUP G1 "M1 group"\n'
        "      ROOT\n"
        "      /begin REF_CHARACTERISTIC K_Gain /end REF_CHARACTERISTIC\n"
        "    /end GROUP\n"
        '    /begin FUNCTION F1 "M1 func"\n'
        "      /begin DEF_CHARACTERISTIC K_Gain /end DEF_CHARACTERISTIC\n"
        "    /end FUNCTION\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    flat, _, _ = _parse_pipeline(a2l)
    scoped_maps: dict[str, dict[tuple[int, str], list[str]]] = {}
    groups, funcs, _flat_groups, _flat_funcs = extract_hierarchy(flat, scoped_maps_out=scoped_maps)

    grp_by_name = {g.name: g for g in groups}
    fn_by_name = {f.name: f for f in funcs}
    assert (grp_by_name["G0"].module_index, grp_by_name["G0"].module_name) == (0, "M0")
    assert (grp_by_name["G1"].module_index, grp_by_name["G1"].module_name) == (1, "M1")
    assert (fn_by_name["F0"].module_index, fn_by_name["F0"].module_name) == (0, "M0")
    assert (fn_by_name["F1"].module_index, fn_by_name["F1"].module_name) == (1, "M1")

    assert scoped_maps["sym_groups"][(0, "K_Gain")] == ["G0"]
    assert scoped_maps["sym_groups"][(1, "K_Gain")] == ["G1"]
    assert scoped_maps["sym_funcs"][(0, "K_Gain")] == ["F0"]
    assert scoped_maps["sym_funcs"][(1, "K_Gain")] == ["F1"]


def test_protocol_typedef_structure_and_overwrite_refs() -> None:
    """Verify R-VAL-010 (R-VAL-010/5): TYPEDEF_*, STRUCTURE_COMPONENT, and OVERWRITE refs are captured cleanly."""
    from folio_a2l.parser import extract_protocol

    # T-19 contract (part 1)
    body = """
    /begin TYPEDEF_STRUCTURE TD_Parent "Parent struct"
      0x10
      /begin STRUCTURE_COMPONENT
        CompA TD_ChildA 0x0
      /end STRUCTURE_COMPONENT
      /begin STRUCTURE_COMPONENT
        CompB TD_ChildB 0x8
      /end STRUCTURE_COMPONENT
    /end TYPEDEF_STRUCTURE
    /begin TYPEDEF_CHARACTERISTIC TD_Char "Char td"
      VALUE RL_TD 0 CM_TD 0.0 100.0
    /end TYPEDEF_CHARACTERISTIC
    /begin TYPEDEF_MEASUREMENT TD_Meas "Meas td"
      UWORD CM_MEAS 1 0 0.0 100.0
    /end TYPEDEF_MEASUREMENT
    /begin TYPEDEF_AXIS TD_Axis "Axis td"
      InX RL_AX 0 CM_AX 8 0.0 100.0
    /end TYPEDEF_AXIS
    /begin INSTANCE Inst_WithOverwrite "Inst"
      TD_Parent
      0x810000
      /begin OVERWRITE O1 0
        CONVERSION CM_X
      /end OVERWRITE
    /end INSTANCE
    """
    a2l = _wrap_single_module(body, module_name="ModProto")
    flat, _, counts = _parse_pipeline(a2l)
    proto = extract_protocol(flat, counts)

    by_name = {item["name"]: item for item in proto.advanced_items}
    td_parent = by_name["TD_Parent"]
    assert td_parent["module_index"] == 0
    assert td_parent["module_name"] == "ModProto"
    assert td_parent["typedef_refs"] == ("TD_ChildA", "TD_ChildB")
    assert td_parent["typedef_ref"] == "TD_ChildA"
    assert td_parent["size"] == 0x10

    assert "RL_TD" in by_name["TD_Char"]["layout_refs"]
    assert "CM_TD" in by_name["TD_Char"]["compu_refs"]
    assert "CM_MEAS" in by_name["TD_Meas"]["compu_refs"]
    assert "RL_AX" in by_name["TD_Axis"]["layout_refs"]
    assert "CM_AX" in by_name["TD_Axis"]["compu_refs"]

    overwrite = by_name["O1"]
    assert overwrite["kind"] == "OVERWRITE"
    assert overwrite["compu_refs"] == ("CM_X",)
    assert overwrite["description"] == ""


def test_protocol_instance_and_blob_metadata() -> None:
    """Verify R-VAL-010 (R-VAL-010/6): INSTANCE and BLOB capture bounded 64-bit address, size, refs, and module tags."""
    from folio_a2l.parser import extract_protocol

    # T-19 contract (part 2) + negative/overflow bounds check
    overflow_64 = 1 << 64
    body = f"""
    /begin INSTANCE Inst_64 "64-bit instance"
      TD_Parent
      0x100000010
    /end INSTANCE
    /begin INSTANCE Inst_NegAddr "Negative addr"
      TD_Parent
      -4
    /end INSTANCE
    /begin INSTANCE Inst_OverAddr "Overflow addr"
      TD_Parent
      {hex(overflow_64)}
    /end INSTANCE
    /begin BLOB Blob_Cal "Cal blob"
      0x810F00
      64
    /end BLOB
    /begin BLOB Blob_BadSize "Negative size"
      0x810F80
      -8
    /end BLOB
    /begin BLOB Blob_OverSize "Overflow size"
      0x810F90
      {hex(overflow_64 + 1)}
    /end BLOB
    /begin BLOB Blob_NegAddr "Neg addr"
      -4
      16
    /end BLOB
    /begin BLOB Blob_OverAddr "Over addr"
      {hex(overflow_64)}
      16
    /end BLOB
    """
    a2l = _wrap_single_module(body, module_name="ModBlob")
    flat, _, counts = _parse_pipeline(a2l)
    proto = extract_protocol(flat, counts)

    by_name = {item["name"]: item for item in proto.advanced_items}
    inst = by_name["Inst_64"]
    assert inst["kind"] == "INSTANCE"
    assert inst["module_index"] == 0
    assert inst["module_name"] == "ModBlob"
    assert inst["typedef_ref"] == "TD_Parent"
    assert "TD_Parent" in inst["typedef_refs"]
    assert inst["address"] == 0x100000010

    assert by_name["Inst_NegAddr"]["address"] is None
    assert by_name["Inst_OverAddr"]["address"] is None

    blob = by_name["Blob_Cal"]
    assert blob["kind"] == "BLOB"
    assert blob["module_index"] == 0
    assert blob["module_name"] == "ModBlob"
    assert blob["address"] == 0x810F00
    assert blob["size"] == 64

    assert by_name["Blob_BadSize"]["size"] is None
    assert by_name["Blob_OverSize"]["size"] is None
    assert by_name["Blob_NegAddr"]["address"] is None
    assert by_name["Blob_OverAddr"]["address"] is None


def test_report_extended_to_dict_strict_json_roundtrip() -> None:
    """Verify R-VAL-010 (R-VAL-010/7): extended A2LReport.to_dict round-trips strict RFC 8259 JSON and ParserDiagnostic is frozen."""
    from folio_a2l.model import (
        A2LReport,
        AuditFinding,
        CompuMethodReport,
        HierarchyNode,
        MemorySegmentReport,
        ParserDiagnostic,
        ProtocolReport,
        RecordLayoutReport,
        SymbolReport,
    )

    # ParserDiagnostic frozen + slots contract
    diag = ParserDiagnostic(
        code="INVALID_ADDR",
        line=12,
        symbol="K_Bad",
        module_name="M0",
        message="ECU address is out of 64-bit range.",
    )
    assert not hasattr(diag, "__dict__")
    with pytest.raises(FrozenInstanceError):
        diag.code = "OTHER"  # type: ignore[misc]

    # T-1 contract: extended fields across all dataclasses + uncapped A2LReport totals
    sym = SymbolReport(
        name="K_Extended",
        section="CHARACTERISTIC",
        kind="CURVE",
        address=0x0000_0001_0000_0000,
        length=None,
        datatype="UWORD",
        unit="Nm",
        lower_limit="0.0",
        upper_limit="100.0",
        compu_method="CM_T",
        record_layout="RL_Missing",
        memory_region="flash",
        segment_name="Seg64",
        endian="MSB_LAST",
        access="RW",
        virtual=False,
        symbol_link="g_ext",
        display_identifier="DISP_EXT",
        description="Extended symbol",
        axes=("STD_AXIS InX (8)",),
        axis_compu_refs=("CM_AX",),
        groups=("G0",),
        functions=("F0",),
        overlap_count=1,
        overlap_with=("K_Peer",),
        issue_codes=("ADDR_OVERLAP",),
        line_start=40,
        line_end=50,
        raw_snippet="/begin CHARACTERISTIC K_Extended\n/end CHARACTERISTIC",
        module_name="M0",
        address_extension=1,
        bit_mask=0x04,
        bit_operation="RIGHT_SHIFT 2 SIGN_EXTEND",
        address_type="PLONG",
        symbol_link_offset=8,
        axis_refs=("SharedX",),
        overlap_severity="WARNING",
        size_unknown=True,
        size_reason="Record layout RL_Missing is not defined.",
    )
    seg = MemorySegmentReport(
        name="PRG_DATA_0x8000",
        usage="PRG_DATA",
        kind="FLASH",
        base=0x8000,
        size=0x400,
        end=0x8400,
        offset=None,
        tag_count=1,
        occupied_bytes=4,
        occupancy_pct=0.39,
        overlap_count=0,
        line_start=10,
        line_end=12,
        module_name="M0",
        address_extension=3,
        source="MEMORY_LAYOUT",
    )
    grp = HierarchyNode(
        kind="GROUP",
        name="G0",
        description="Root",
        is_root=True,
        children=(),
        def_chars=(),
        ref_chars=("K_Extended",),
        in_meas=(),
        out_meas=(),
        ref_meas=(),
        line_start=60,
        line_end=64,
        module_name="M0",
        module_index=0,
    )
    cm = CompuMethodReport(
        name="CM_T",
        conversion_type="IDENTICAL",
        format_str="%6.2",
        unit="Nm",
        formula_summary="phys = raw",
        tab_ref="",
        tab_entries=(),
        ref_count=1,
        unused=False,
        line_start=20,
        line_end=24,
        raw_snippet="",
        module_name="M0",
    )
    rl = RecordLayoutReport(
        name="RL_U16",
        deposit_summary="FNC_VALUES UWORD",
        byte_order="MSB_LAST",
        fields=("FNC_VALUES",),
        ref_count=1,
        unused=False,
        line_start=25,
        line_end=28,
        raw_snippet="",
        module_name="M0",
    )
    proto = ProtocolReport(
        has_a2ml=False,
        if_data_count=0,
        protocol_layer="",
        xcp_can={},
        daq_summary="",
        events=(),
        typedef_count=0,
        instance_count=0,
        blob_count=0,
        transformer_count=0,
        advanced_items=(),
    )
    report = A2LReport(
        filename="v12_ext.a2l",
        path="/workspace/v12_ext.a2l",
        size_bytes=2048,
        line_count=100,
        parse_ms=3.5,
        asap2_version="1.71",
        project_name="ProjExt",
        project_comment="Extended JSON roundtrip",
        header_comment="",
        header_version="",
        project_no="",
        module_name="M0",
        mod_common={"BYTE_ORDER": "MSB_LAST"},
        mod_par={"system_constants": []},
        section_counts={"CHARACTERISTIC": 1},
        kind_counts={"CURVE": 1},
        region_counts={"flash": 1},
        segments=[seg],
        unmapped_ranges=[],
        symbols=[sym],
        groups=[grp],
        functions=[],
        compu_methods=[cm],
        record_layouts=[rl],
        protocol=proto,
        findings=[
            AuditFinding(
                severity="WARNING",
                code="ADDR_OVERLAP",
                symbol="K_Extended",
                address=0x0000_0001_0000_0000,
                line=40,
                message="Overlap warning",
            )
        ],
        total_overlap_pairs=5,
        total_alias_pairs=2,
        total_parse_errors=250,
        actionable_overlap_symbols=3,
        alias_overlap_symbols=1,
    )

    payload = report.to_dict()
    _assert_json_safe_tree(payload)
    raw_json = json.dumps(payload, allow_nan=False)
    decoded = json.loads(raw_json)

    d_sym = decoded["symbols"][0]
    assert d_sym["module_name"] == "M0"
    assert d_sym["address_extension"] == 1
    assert d_sym["bit_mask"] == 4
    assert d_sym["bit_operation"] == "RIGHT_SHIFT 2 SIGN_EXTEND"
    assert d_sym["address_type"] == "PLONG"
    assert d_sym["symbol_link_offset"] == 8
    assert d_sym["axis_refs"] == ["SharedX"]
    assert d_sym["overlap_severity"] == "WARNING"
    assert d_sym["size_unknown"] is True
    assert d_sym["size_reason"] == "Record layout RL_Missing is not defined."

    d_seg = decoded["segments"][0]
    assert d_seg["module_name"] == "M0"
    assert d_seg["address_extension"] == 3
    assert d_seg["source"] == "MEMORY_LAYOUT"

    assert decoded["groups"][0]["module_name"] == "M0"
    assert decoded["groups"][0]["module_index"] == 0
    assert decoded["compu_methods"][0]["module_name"] == "M0"
    assert decoded["record_layouts"][0]["module_name"] == "M0"

    assert decoded["total_overlap_pairs"] == 5
    assert decoded["total_alias_pairs"] == 2
    assert decoded["total_parse_errors"] == 250
    assert decoded["actionable_overlap_symbols"] == 3
    assert decoded["alias_overlap_symbols"] == 1


# ---------------------------------------------------------------------------
# E5 Review Regression Tests (F-12 through F-18)
# ---------------------------------------------------------------------------


def test_e5_f12_axis_rescale_missing_axis_not_sized() -> None:
    """Verify R-VAL-007 (F-12): shared 2D AXIS_RESCALE layout does not add nonexistent Y axis bytes to VALUE or 1D CURVE."""
    from folio_a2l.parser import extract_compu_and_layouts, extract_symbols

    body = """
    /begin RECORD_LAYOUT RL_Res2D
      AXIS_RESCALE_X 1 UWORD 4 INDEX_INCR DIRECT
      AXIS_RESCALE_Y 2 UWORD 4 INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_Res2D_ZeroY
      AXIS_RESCALE_X 1 UWORD 4 INDEX_INCR DIRECT
      AXIS_RESCALE_Y 2 UWORD 0 INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Val "Scalar"
      VALUE 0x1000 RL_Res2D 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_1D "1D curve"
      CURVE 0x1100 RL_Res2D 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR RES_AXIS InX NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_1D_ZeroY "1D curve zero Y"
      CURVE 0x1200 RL_Res2D_ZeroY 0 NO_COMPU_METHOD 0 100
      /begin AXIS_DESCR RES_AXIS InX NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    a2l = _wrap_single_module(body)
    flat, file_lines, _ = _parse_pipeline(a2l)
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    cm, _, rl = extract_compu_and_layouts(flat, file_lines, scoped_out=scoped)
    syms = extract_symbols(
        flat, file_lines, {}, cm, rl,
        scoped_compu=scoped["compu_methods"], scoped_layouts=scoped["record_layouts"],
    )
    by_name = {s["name"]: s for s in syms}
    assert by_name["K_Val"]["length"] == 2 and by_name["K_Val"]["size_unknown"] is False
    # 4 rescale pairs * 2 * 2B = 16B + 4 FNC * 2B = 8B -> 24B
    assert by_name["C_1D"]["length"] == 24 and by_name["C_1D"]["size_unknown"] is False
    assert by_name["C_1D_ZeroY"]["length"] == 24 and by_name["C_1D_ZeroY"]["size_unknown"] is False


def test_e5_f13_invalid_matrix_dim_and_array_size_mark_size_unknown() -> None:
    """Verify R-VAL-009 (F-13): explicit zero/negative/non-int/overflow MATRIX_DIM or ARRAY_SIZE marks size_unknown=True."""
    from folio_a2l.parser import extract_compu_and_layouts, extract_symbols

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin MEASUREMENT M_MatZero "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1000 MATRIX_DIM 0 /end MEASUREMENT
    /begin MEASUREMENT M_MatNeg "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1010 MATRIX_DIM -5 /end MEASUREMENT
    /begin MEASUREMENT M_MatBad "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1020 MATRIX_DIM BOGUS /end MEASUREMENT
    /begin MEASUREMENT M_MatOver "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1030 MATRIX_DIM 99999999999999999999999999999999999 /end MEASUREMENT
    /begin MEASUREMENT M_ArrBad "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1040 ARRAY_SIZE BOGUS /end MEASUREMENT
    /begin MEASUREMENT M_ArrOver "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1050 ARRAY_SIZE 99999999999999999999999999999999999 /end MEASUREMENT
    /begin MEASUREMENT M_TrailZero "" UWORD NO_COMPU_METHOD 1 0 0 100 ECU_ADDRESS 0x1060 MATRIX_DIM 4 1 0 /end MEASUREMENT
    /begin CHARACTERISTIC K_ValNeg "" VAL_BLK 0x2000 RL_U16 0 NO_COMPU_METHOD 0 100 MATRIX_DIM 2 -3 /end CHARACTERISTIC
    """
    a2l = _wrap_single_module(body)
    flat, file_lines, _ = _parse_pipeline(a2l)
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    cm, _, rl = extract_compu_and_layouts(flat, file_lines, scoped_out=scoped)
    syms = extract_symbols(
        flat, file_lines, {}, cm, rl,
        scoped_compu=scoped["compu_methods"], scoped_layouts=scoped["record_layouts"],
    )
    by_name = {s["name"]: s for s in syms}
    for bad_name in ("M_MatZero", "M_MatNeg", "M_MatBad", "M_MatOver", "M_ArrBad", "M_ArrOver", "K_ValNeg"):
        assert by_name[bad_name]["length"] is None, f"{bad_name} should have length=None"
        assert by_name[bad_name]["size_unknown"] is True, f"{bad_name} should have size_unknown=True"
    # Trailing-zero ASAP2 1.6 MATRIX_DIM 4 1 0 remains valid -> 4 * 1 * 2 = 8 bytes
    assert by_name["M_TrailZero"]["length"] == 8 and by_name["M_TrailZero"]["size_unknown"] is False


def test_e5_f14_record_layout_diagnostics_bound_token_length() -> None:
    """Verify R-VAL-007 (F-14): oversized ALIGNMENT_* and FIX_NO_AXIS_PTS_* tokens are bounded in diagnostics."""
    from folio_a2l.model import ParserDiagnostic
    from folio_a2l.parser import extract_compu_and_layouts

    huge_tok = "9" * 5000
    body = f"""
    /begin RECORD_LAYOUT RL_Huge
      ALIGNMENT_LONG {huge_tok}
      FIX_NO_AXIS_PTS_X {huge_tok}
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    """
    a2l = _wrap_single_module(body)
    flat, file_lines, _ = _parse_pipeline(a2l)
    diags: list[ParserDiagnostic] = []
    extract_compu_and_layouts(flat, file_lines, diagnostics=diags)
    assert len(diags) == 2
    assert all(len(d.message) <= 256 for d in diags)


def test_e5_f15_detect_binary_rejects_int_input() -> None:
    """Verify R-VAL-001 (F-15): detect_binary_or_utf16 rejects non-bytes-like int inputs with TypeError."""
    from folio_a2l.parser import detect_binary_or_utf16

    with pytest.raises(TypeError):
        detect_binary_or_utf16(1024)  # type: ignore[arg-type]


def test_e5_f16_bit_mask_rejects_65bit_value() -> None:
    """Verify R-VAL-006 (F-16): BIT_MASK == 2**64 is rejected with INVALID_BIT_MASK."""
    from folio_a2l.model import ParserDiagnostic
    from folio_a2l.parser import extract_compu_and_layouts, extract_symbols

    body = f"""
    /begin RECORD_LAYOUT RL_U64
      FNC_VALUES 1 A_UINT64 ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Over64 "" VALUE 0x1000 RL_U64 0 NO_COMPU_METHOD 0 10 BIT_MASK {hex(1 << 64)} /end CHARACTERISTIC
    /begin MEASUREMENT M_Over64 "" A_UINT64 NO_COMPU_METHOD 1 0 0 10 ECU_ADDRESS 0x1010 BIT_MASK {hex(1 << 64)} /end MEASUREMENT
    """
    a2l = _wrap_single_module(body)
    flat, file_lines, _ = _parse_pipeline(a2l)
    diags: list[ParserDiagnostic] = []
    cm, _, rl = extract_compu_and_layouts(flat, file_lines, diagnostics=diags)
    syms = extract_symbols(flat, file_lines, {}, cm, rl, diagnostics=diags)
    assert all(s["bit_mask"] is None for s in syms)
    bm_diags = [d for d in diags if d.code == "INVALID_BIT_MASK"]
    assert {d.symbol for d in bm_diags} == {"K_Over64", "M_Over64"}


def test_e5_f17_multi_module_byte_order_does_not_leak() -> None:
    """Verify R-VAL-004 (F-17): Module 1 MOD_COMMON BYTE_ORDER does not leak into Module 0 lacking MOD_COMMON."""
    from folio_a2l.parser import extract_compu_and_layouts, extract_metadata, extract_symbols

    a2l = """\
ASAP2_VERSION 1 71
/begin PROJECT P ""
  /begin MODULE M0 ""
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC K0 "" VALUE 0x1000 RL_U16 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
  /end MODULE
  /begin MODULE M1 ""
    /begin MOD_COMMON "" BYTE_ORDER MSB_FIRST /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC K1 "" VALUE 0x2000 RL_U16 0 NO_COMPU_METHOD 0 10 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    flat, file_lines, _ = _parse_pipeline(a2l)
    meta = extract_metadata(a2l, flat)
    scoped: dict[str, dict[tuple[int, str], dict[str, Any]]] = {}
    cm, _, rl = extract_compu_and_layouts(flat, file_lines, scoped_out=scoped)
    syms = extract_symbols(
        flat, file_lines, meta["mod_common"], cm, rl,
        modules_meta=meta["modules"],
        scoped_compu=scoped["compu_methods"], scoped_layouts=scoped["record_layouts"],
    )
    by_name = {s["name"]: s for s in syms}
    assert by_name["K0"]["endian"] == ""
    assert by_name["K1"]["endian"] == "MSB_FIRST"


def test_e5_f18_instance_keyword_ecu_address_parsed() -> None:
    """Verify R-VAL-010 (F-18): INSTANCE using keyword ECU_ADDRESS at token index 3 parses address."""
    from folio_a2l.parser import extract_protocol

    body = """
    /begin INSTANCE I_KwAddr "Instance with keyword addr"
      TD_Struct
      ECU_ADDRESS 0x5000
    /end INSTANCE
    """
    a2l = _wrap_single_module(body, module_name="ModInst")
    flat, _, counts = _parse_pipeline(a2l)
    proto = extract_protocol(flat, counts)
    inst = next(item for item in proto.advanced_items if item["name"] == "I_KwAddr")
    assert inst["address"] == 0x5000
