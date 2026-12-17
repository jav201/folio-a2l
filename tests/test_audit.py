"""Group B (`audit`) unit tests and black-box end-to-end acceptance tests for folio_a2l.

Covers:
- Group B requirements: R-A2L-003, R-A2L-009, R-A2L-010, R-A2L-011, R-A2L-012.
- End-to-end black-box acceptance via `analyze_a2l`: R-A2L-001 through R-A2L-016.
"""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from folio_a2l.audit import analyze_a2l, audit_a2l_data
from folio_a2l.model import (
    DEFAULT_MAX_A2L_BYTES,
    MAX_ADDRESS_SPACE,
    MAX_OVERLAP_FINDINGS,
    MAX_OVERLAP_PEERS,
    MAX_PARSE_ERRORS,
    MAX_SNIPPET_CHARS,
    MAX_SNIPPET_LINES,
    SEVERITY_RANK,
    UNMAPPED_CLUSTER_GAP,
    AuditFinding,
    HierarchyNode,
)


# ---------------------------------------------------------------------------
# Helpers matching pinned schemas in interfaces.md
# ---------------------------------------------------------------------------


def _make_seg(
    name: str,
    base: int,
    size: int,
    *,
    kind: str = "FLASH",
    usage: str = "DATA",
    offset: int | None = None,
    line_start: int = 1,
    line_end: int = 4,
) -> dict[str, Any]:
    return {
        "name": name,
        "usage": usage,
        "kind": kind,
        "base": base,
        "size": size,
        "end": base + size,
        "offset": offset,
        "line_start": line_start,
        "line_end": line_end,
    }


def _make_sym(
    name: str,
    *,
    section: str = "CHARACTERISTIC",
    kind: str = "VALUE",
    address: int | None = 0x00810000,
    length: int | None = 4,
    datatype: str = "ULONG",
    unit: str = "",
    lower_limit: str = "0",
    upper_limit: str = "100",
    compu_method: str = "NO_COMPU_METHOD",
    record_layout: str = "",
    endian: str = "MSB_LAST",
    access: str = "RW",
    virtual: bool = False,
    symbol_link: str = "",
    display_identifier: str = "",
    description: str = "",
    axes: tuple[str, ...] = (),
    axis_compu_refs: tuple[str, ...] = (),
    line_start: int = 10,
    line_end: int = 15,
    raw_snippet: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "section": section,
        "kind": kind,
        "address": address,
        "length": length,
        "datatype": datatype,
        "unit": unit,
        "lower_limit": lower_limit,
        "upper_limit": upper_limit,
        "compu_method": compu_method,
        "record_layout": record_layout,
        "endian": endian,
        "access": access,
        "virtual": virtual,
        "symbol_link": symbol_link,
        "display_identifier": display_identifier,
        "description": description,
        "axes": axes,
        "axis_compu_refs": axis_compu_refs,
        "line_start": line_start,
        "line_end": line_end,
        "raw_snippet": raw_snippet,
    }


def _make_compu(
    name: str,
    *,
    conversion_type: str = "IDENTICAL",
    format_str: str = "%6.2",
    unit: str = "",
    formula_summary: str = "phys = raw",
    tab_ref: str = "",
    tab_entries: tuple[str, ...] = (),
    line_start: int = 5,
    line_end: int = 8,
    raw_snippet: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "conversion_type": conversion_type,
        "format_str": format_str,
        "unit": unit,
        "formula_summary": formula_summary,
        "tab_ref": tab_ref,
        "tab_entries": tab_entries,
        "line_start": line_start,
        "line_end": line_end,
        "raw_snippet": raw_snippet,
    }


def _make_layout(
    name: str,
    *,
    deposit_summary: str = "FNC_VALUES ULONG",
    byte_order: str = "MSB_LAST",
    fields: tuple[str, ...] = ("FNC_VALUES 1 ULONG COLUMN_DIR DIRECT",),
    elem_size: int | None = 4,
    line_start: int = 5,
    line_end: int = 8,
    raw_snippet: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "deposit_summary": deposit_summary,
        "byte_order": byte_order,
        "fields": fields,
        "elem_size": elem_size,
        "line_start": line_start,
        "line_end": line_end,
        "raw_snippet": raw_snippet,
    }


def _interval_union_len(intervals: list[tuple[int, int]], lo: int, hi: int) -> int:
    """Reference interval-union byte length clamped to [lo, hi)."""
    clamped = sorted(
        (max(start, lo), min(end, hi))
        for start, end in intervals
        if end > lo and start < hi and end > start
    )
    if not clamped:
        return 0
    total = 0
    cur_s, cur_e = clamped[0]
    for s, e in clamped[1:]:
        if s <= cur_e:
            cur_e = max(cur_e, e)
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return total


def _is_truncation_notice(finding: AuditFinding) -> bool:
    msg = finding.message.lower()
    code = finding.code.upper()
    return (
        "TRUNCAT" in code
        or any(
            tok in msg
            for tok in ("truncat", "omitted", "more ", "cap", "limit", "exceed", "suppress")
        )
    )


def _iter_strings(obj: Any) -> list[str]:
    """Recursively collect every string key and string value in a JSON-like payload."""
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


# ---------------------------------------------------------------------------
# R-A2L-003: Memory segment extraction and interval-union occupancy
# ---------------------------------------------------------------------------


def test_segment_single_occupancy_and_region() -> None:
    """R-A2L-003: Single valid segment computes tag_count, occupied_bytes, occupancy_pct, and memory_region."""
    base = 0x00810000
    size = 256
    seg_defs = [_make_seg("CalFlash", base, size, kind="FLASH", usage="DATA")]
    raw_syms = [
        _make_sym("SymA", address=base, length=32, line_start=10),
        _make_sym("SymB", address=base + 64, length=32, line_start=20),
    ]

    segments, unmapped, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    assert len(segments) == 1
    seg = segments[0]
    expected_bytes = 32 + 32
    expected_pct = (expected_bytes / size) * 100.0
    assert seg.name == "CalFlash"
    assert seg.base == base
    assert seg.size == size
    assert seg.end == base + size
    assert seg.tag_count == len(raw_syms)
    assert seg.occupied_bytes == expected_bytes
    assert seg.occupancy_pct == pytest.approx(expected_pct, abs=0.05)
    assert 0.0 <= seg.occupancy_pct <= 100.0
    assert seg.overlap_count == 0
    assert unmapped == []
    assert [f for f in findings if f.code in {"UNMAPPED_ADDR", "ADDR_OVERLAP"}] == []
    for sym in symbols:
        assert sym.segment_name == "CalFlash"
        assert sym.memory_region == "flash"


def test_segment_interval_union_overlapping_symbols() -> None:
    """R-A2L-003: Overlapping and nested symbols compute clamped interval-union occupancy, not summed lengths."""
    base = 0x00810000
    size = 0x100
    seg_defs = [_make_seg("CalFlash", base, size, kind="FLASH")]
    spans = [
        (base, 4),          # [0x810000, 0x810004)
        (base + 2, 4),      # [0x810002, 0x810006) -> overlaps first, union = 6
        (base + 0x10, 16),  # [0x810010, 0x810020)
        (base + 0x14, 4),   # [0x810014, 0x810018) -> nested inside third, union = 16
    ]
    raw_syms = [
        _make_sym(f"S{i}", address=addr, length=length, line_start=10 + i * 5)
        for i, (addr, length) in enumerate(spans)
    ]

    segments, _, _, _, _, _ = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    expected_union = _interval_union_len(
        [(a, a + n) for a, n in spans], base, base + size
    )
    naive_sum = sum(n for _, n in spans)
    assert expected_union < naive_sum

    seg = segments[0]
    assert seg.tag_count == len(spans)
    assert seg.occupied_bytes == expected_union
    assert seg.occupied_bytes < naive_sum
    assert seg.occupancy_pct == pytest.approx((expected_union / size) * 100.0, abs=0.05)


def test_segment_straddling_clamped_to_100pct() -> None:
    """R-A2L-003: Symbols straddling segment end clamp occupied_bytes <= size and occupancy_pct <= 100.0."""
    seg_a_base, seg_a_size = 0x00810000, 16
    seg_b_base, seg_b_size = 0x00820000, 16
    seg_defs = [
        _make_seg("SmallHalf", seg_a_base, seg_a_size, kind="FLASH"),
        _make_seg("SmallFull", seg_b_base, seg_b_size, kind="RAM"),
    ]
    raw_syms = [
        _make_sym("StraddleHalf", address=seg_a_base + 8, length=64, line_start=10),
        _make_sym("StraddleFull", address=seg_b_base, length=64, line_start=20),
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


def test_segment_multi_sorted_and_region_counts(tmp_path: Path) -> None:
    """R-A2L-003: Multi-segment A2L sorts segments by base address and tallies lowercase region_counts."""
    a2l_text = """\
ASAP2_VERSION 1 71
/begin PROJECT MultiSeg "Multi segment test"
  /begin MODULE ECU "ECU"
    /begin MOD_PAR "Params"
      /begin MEMORY_SEGMENT SegFlash "Flash" DATA FLASH INTERN 0x00810000 0x00010000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT SegRam "RAM" VARIABLES RAM INTERN 0x00016000 0x00000800 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT SegEeprom "EEPROM" DATA EEPROM INTERN 0x00200000 0x00001000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT SegRom "ROM" CODE ROM INTERN 0x00004000 0x00002000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT SegOff "Offline" DATA NOT_IN_ECU INTERN 0x01000000 0x00001000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC C_Flash "In flash" VALUE 0x00810000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Ram "In ram" VALUE 0x00016000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Eeprom "In eeprom" VALUE 0x00200000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Rom "In rom" VALUE 0x00004000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Off "Offline" VALUE 0x01000000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Unk "Unmapped" VALUE 0x02000000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    p = tmp_path / "multi_seg.a2l"
    p.write_text(a2l_text, encoding="utf-8")

    report = analyze_a2l(p)

    bases = [s.base for s in report.segments]
    assert bases == sorted(bases)
    assert [s.name for s in report.segments] == [
        "SegRom",
        "SegRam",
        "SegEeprom",
        "SegFlash",
        "SegOff",
    ]

    sym_by_name = {s.name: s for s in report.symbols}
    expected_regions = {
        "C_Flash": ("SegFlash", "flash"),
        "C_Ram": ("SegRam", "ram"),
        "C_Eeprom": ("SegEeprom", "eeprom"),
        "C_Rom": ("SegRom", "rom"),
        "C_Off": ("SegOff", "not_in_ecu"),
        "C_Unk": ("(unmapped)", "unknown"),
    }
    for name, (seg_name, region) in expected_regions.items():
        assert sym_by_name[name].segment_name == seg_name
        assert sym_by_name[name].memory_region == region

    for region in ("flash", "ram", "eeprom", "rom", "not_in_ecu", "unknown"):
        assert report.region_counts.get(region) == 1
    assert sum(report.region_counts.values()) == len(report.symbols)


def test_segment_invalid_bounds_ignored_and_4gib_boundary(tmp_path: Path) -> None:
    """R-A2L-003: Segments with size <= 0, base < 0, or base + size > 2**64 are ignored; base + size == 2**64 is valid."""
    a2l_text = """\
ASAP2_VERSION 1 71
/begin PROJECT SegBounds "Segment bounds test"
  /begin MODULE ECU "ECU"
    /begin MOD_PAR "Params"
      /begin MEMORY_SEGMENT BadZero "Zero size" DATA FLASH INTERN 0x00020000 0x0 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT BadNegSize "Neg size" DATA FLASH INTERN 0x00030000 -16 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT BadNegBase "Neg base" DATA FLASH INTERN -16 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT BadOver64 "Overflow" DATA FLASH INTERN 0xFFFFFFFFFFFFF000 0x00002000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT ValidTop "Exact 64-bit" DATA ROM INTERN 0xFFFFFFFFFFFFF000 0x00001000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT ValidLow "Valid low" DATA FLASH INTERN 0x00010000 0x00001000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
  /end MODULE
/end PROJECT
"""
    p = tmp_path / "seg_bounds.a2l"
    p.write_text(a2l_text, encoding="utf-8")

    report = analyze_a2l(p)

    assert [s.name for s in report.segments] == ["ValidLow", "ValidTop"]
    assert report.segments[0].base == 0x00010000
    assert report.segments[1].base == 0xFFFFFFFFFFFFF000
    assert report.segments[1].end == MAX_ADDRESS_SPACE


# ---------------------------------------------------------------------------
# R-A2L-009: Address overlap detection
# ---------------------------------------------------------------------------


def test_overlap_identical_address_and_distinct_segment_count() -> None:
    """R-A2L-009: Identical positive addresses trigger ADDR_OVERLAP and segment overlap_count counts distinct symbols."""
    seg_defs = [
        _make_seg("SegPair", 0x00810000, 0x100, kind="FLASH"),
        _make_seg("SegQuad", 0x00820000, 0x100, kind="FLASH"),
    ]
    raw_syms = [
        _make_sym("PairA", address=0x00810000, length=4, line_start=10),
        _make_sym("PairB", address=0x00810000, length=4, line_start=20),
        _make_sym("Quad1", address=0x00820000, length=4, line_start=30),
        _make_sym("Quad2", address=0x00820000, length=4, line_start=40),
        _make_sym("Quad3", address=0x00820000, length=4, line_start=50),
        _make_sym("Quad4", address=0x00820000, length=4, line_start=60),
    ]

    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    overlap_findings = [f for f in findings if f.code == "ADDR_OVERLAP_CAL_EXACT"]
    assert len(overlap_findings) >= 1
    assert all(f.severity == "WARNING" for f in overlap_findings)

    sym_by_name = {s.name: s for s in symbols}
    assert "ADDR_OVERLAP_CAL_EXACT" in sym_by_name["PairA"].issue_codes
    assert "ADDR_OVERLAP_CAL_EXACT" in sym_by_name["PairB"].issue_codes
    assert sym_by_name["PairA"].overlap_count == 1
    assert "PairB" in sym_by_name["PairA"].overlap_with
    assert sym_by_name["PairB"].overlap_count == 1
    assert "PairA" in sym_by_name["PairB"].overlap_with

    quad_names = {"Quad1", "Quad2", "Quad3", "Quad4"}
    for name in quad_names:
        sym = sym_by_name[name]
        assert "ADDR_OVERLAP_CAL_EXACT" in sym.issue_codes
        assert sym.overlap_count == 3
        assert set(sym.overlap_with) == quad_names - {name}

    seg_by_name = {s.name: s for s in segments}
    assert seg_by_name["SegPair"].overlap_count == 2
    # 4 distinct overlapping symbols (not 6 pairwise overlaps)
    assert seg_by_name["SegQuad"].overlap_count == 4


def test_overlap_partial_span() -> None:
    """R-A2L-009: Partial span overlap [0x810000..0x810004) vs [0x810002..0x810006) emits ADDR_OVERLAP and peers."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x100, kind="FLASH")]
    raw_syms = [
        _make_sym("SymA", address=0x00810000, length=4, line_start=10),
        _make_sym("SymB", address=0x00810002, length=4, line_start=20),
    ]

    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    overlap_findings = [f for f in findings if f.code == "ADDR_OVERLAP_PARTIAL"]
    assert len(overlap_findings) >= 1
    assert all(f.severity == "ERROR" for f in overlap_findings)

    sym_by_name = {s.name: s for s in symbols}
    assert "ADDR_OVERLAP_PARTIAL" in sym_by_name["SymA"].issue_codes
    assert "ADDR_OVERLAP_PARTIAL" in sym_by_name["SymB"].issue_codes
    assert "SymB" in sym_by_name["SymA"].overlap_with
    assert "SymA" in sym_by_name["SymB"].overlap_with
    assert segments[0].occupied_bytes == 6
    assert segments[0].overlap_count == 2


def test_overlap_adjacent_non_overlapping_clean() -> None:
    """R-A2L-009: Adjacent half-open intervals [0x1000..0x1004) and [0x1004..0x1008) must NOT overlap."""
    seg_defs = [_make_seg("RamSeg", 0x00001000, 0x100, kind="RAM")]
    raw_syms = [
        _make_sym("AdjA", address=0x00001000, length=4, line_start=10),
        _make_sym("AdjB", address=0x00001004, length=4, line_start=20),
    ]

    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    assert [f for f in findings if f.code == "ADDR_OVERLAP"] == []
    for sym in symbols:
        assert "ADDR_OVERLAP" not in sym.issue_codes
        assert sym.overlap_count == 0
        assert sym.overlap_with == ()
    assert segments[0].overlap_count == 0
    assert segments[0].occupied_bytes == 8


def test_overlap_zero_address_exempt() -> None:
    """R-A2L-009: Unmapped symbols at address == 0 emit UNLINKED_ZERO_ADDR and are exempt from overlap detection."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x100, kind="FLASH")]
    raw_syms = [
        _make_sym("ZeroA", address=0, length=4, line_start=10),
        _make_sym("ZeroB", address=0, length=4, line_start=20),
    ]

    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    assert [f for f in findings if "OVERLAP" in f.code] == []
    assert len([f for f in findings if f.code == "UNLINKED_ZERO_ADDR"]) == 2
    for sym in symbols:
        assert "UNLINKED_ZERO_ADDR" in sym.issue_codes
        assert sym.overlap_count == 0
        assert sym.overlap_with == ()
    assert segments[0].overlap_count == 0


def test_overlap_high_multiplicity_caps_and_speed() -> None:
    """R-A2L-009: High-multiplicity overlaps cap findings at 200 plus truncation notice, cap peers at 16, and run < 1s."""
    count = 50
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x100, kind="FLASH")]
    raw_syms = [
        _make_sym(f"OverlapSym_{i:02d}", address=0x00810000, length=4, line_start=10 + i)
        for i in range(count)
    ]

    t0 = time.perf_counter()
    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 1.0, f"Sweep-line overlap detection took {elapsed:.3f}s (>= 1.0s)"

    overlap_related = [f for f in findings if "OVERLAP" in f.code]
    trunc_notices = [f for f in findings if _is_truncation_notice(f)]
    non_trunc_overlaps = [f for f in overlap_related if not _is_truncation_notice(f)]

    assert len(trunc_notices) >= 1, "Expected a truncation notice when overlaps exceed 200"
    assert len(non_trunc_overlaps) <= MAX_OVERLAP_FINDINGS
    assert MAX_OVERLAP_FINDINGS <= len(overlap_related) <= MAX_OVERLAP_FINDINGS + 1

    assert len(symbols) == count
    for sym in symbols:
        assert "ADDR_OVERLAP_CAL_EXACT" in sym.issue_codes
        assert len(sym.overlap_with) <= MAX_OVERLAP_PEERS
        assert sym.overlap_count >= len(sym.overlap_with)
    assert max(len(sym.overlap_with) for sym in symbols) == MAX_OVERLAP_PEERS
    assert segments[0].overlap_count == count


# ---------------------------------------------------------------------------
# R-A2L-010: Unmapped and missing address detection
# ---------------------------------------------------------------------------


def test_unmapped_addresses_clustered_by_4096_gap() -> None:
    """R-A2L-010: Out-of-segment symbols merge within 4096-byte gap and split beyond 4096 bytes in ascending order."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    base_c1 = 0x00900000
    # Gap between [base_c1, base_c1+4) and [base_c1+4092, base_c1+4096) is 4088 <= 4096 (merges)
    addr_c1_second = base_c1 + (UNMAPPED_CLUSTER_GAP - 4)
    # Gap after base_c1+4096 to addr_c2 is 4097 > 4096 (splits into second cluster)
    addr_c2 = addr_c1_second + 4 + UNMAPPED_CLUSTER_GAP + 1

    # Deliberately out of address order to verify ordered output
    raw_syms = [
        _make_sym("InSeg", address=0x00810010, length=4, line_start=10),
        _make_sym("UnmFar", address=addr_c2, length=4, line_start=20),
        _make_sym("UnmA", address=base_c1, length=4, line_start=30),
        _make_sym("UnmB", address=addr_c1_second, length=4, line_start=40),
    ]

    _, unmapped_ranges, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    unmapped_findings = [f for f in findings if f.code == "UNMAPPED_ADDR"]
    assert len(unmapped_findings) == 3
    assert all(f.severity == "WARNING" for f in unmapped_findings)
    assert {f.symbol for f in unmapped_findings} == {"UnmA", "UnmB", "UnmFar"}

    sym_by_name = {s.name: s for s in symbols}
    assert sym_by_name["InSeg"].segment_name == "CalFlash"
    assert "UNMAPPED_ADDR" not in sym_by_name["InSeg"].issue_codes
    for name in ("UnmA", "UnmB", "UnmFar"):
        assert sym_by_name[name].segment_name == "(unmapped)"
        assert sym_by_name[name].memory_region == "unknown"
        assert "UNMAPPED_ADDR" in sym_by_name[name].issue_codes

    assert len(unmapped_ranges) == 2
    assert unmapped_ranges[0]["start"] == base_c1
    assert unmapped_ranges[0]["end"] == addr_c1_second + 4
    assert unmapped_ranges[0]["count"] == 2
    assert {"UnmA", "UnmB"}.issubset(set(unmapped_ranges[0]["sample"]))

    assert unmapped_ranges[1]["start"] == addr_c2
    assert unmapped_ranges[1]["end"] == addr_c2 + 4
    assert unmapped_ranges[1]["count"] == 1
    assert "UnmFar" in unmapped_ranges[1]["sample"]
    assert unmapped_ranges[0]["start"] < unmapped_ranges[1]["start"]


def test_unmapped_zero_segments_all_unmapped(tmp_path: Path) -> None:
    """R-A2L-010: File with zero memory segments emits a single INFO NO_MEMORY_SEGMENTS without UNMAPPED_ADDR spam."""
    a2l_text = """\
ASAP2_VERSION 1 71
/begin PROJECT NoSegs "Zero segments"
  /begin MODULE ECU "ECU"
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC Sym1 "First" VALUE 0x00001000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC Sym2 "Second" VALUE 0x00008000 RL_U32 0 NO_COMPU_METHOD 0 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    p = tmp_path / "no_segs.a2l"
    p.write_text(a2l_text, encoding="utf-8")

    report = analyze_a2l(p)

    assert report.segments == []
    assert len(report.symbols) == 2
    for sym in report.symbols:
        assert sym.segment_name == "(unmapped)"
        assert sym.memory_region == "unknown"
        assert "UNMAPPED_ADDR" not in sym.issue_codes

    no_seg_findings = [f for f in report.findings if f.code == "NO_MEMORY_SEGMENTS"]
    assert len(no_seg_findings) == 1
    assert no_seg_findings[0].severity == "INFO"
    assert [f for f in report.findings if f.code == "UNMAPPED_ADDR"] == []
    assert report.unmapped_ranges == []


def test_unmapped_in_segment_clean() -> None:
    """R-A2L-010: Addressed symbols enclosed in a declared segment produce zero UNMAPPED_ADDR or MISSING_ADDR."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    raw_syms = [
        _make_sym("CleanA", address=0x00810000, length=4, line_start=10),
        _make_sym("CleanB", address=0x00810100, length=4, line_start=20),
    ]

    _, unmapped_ranges, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    assert unmapped_ranges == []
    assert [f for f in findings if f.code in {"UNMAPPED_ADDR", "MISSING_ADDR"}] == []
    for sym in symbols:
        assert sym.segment_name == "CalFlash"
        assert "UNMAPPED_ADDR" not in sym.issue_codes
        assert "MISSING_ADDR" not in sym.issue_codes


def test_missing_address_emits_warning() -> None:
    """R-A2L-010: Symbol without ECU address emits MISSING_ADDR warning and is excluded from unmapped_ranges."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    raw_syms = [
        _make_sym(
            "MeasNoAddr",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            address=None,
            length=2,
            datatype="UWORD",
            line_start=15,
        ),
    ]

    _, unmapped_ranges, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    missing_findings = [f for f in findings if f.code == "MISSING_ADDR"]
    assert len(missing_findings) == 1
    assert missing_findings[0].severity == "WARNING"
    assert missing_findings[0].symbol == "MeasNoAddr"

    assert [f for f in findings if f.code == "UNMAPPED_ADDR"] == []
    assert unmapped_ranges == []
    assert symbols[0].segment_name == "(no address)"
    assert "MISSING_ADDR" in symbols[0].issue_codes


# ---------------------------------------------------------------------------
# R-A2L-011: Duplicate symbol and broken reference detection
# ---------------------------------------------------------------------------


def test_duplicate_symbol_case_insensitive() -> None:
    """R-A2L-011: Exact duplicates emit ERROR DUPLICATE_SYMBOL and case-only collisions emit WARNING CASE_COLLISION_SYMBOL."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    raw_syms = [
        _make_sym("EngineRpm", address=0x00810000, length=4, line_start=10),
        _make_sym("EngineRpm", address=0x00810008, length=4, line_start=15),
        _make_sym("enginerpm", address=0x00810010, length=4, line_start=20),
        _make_sym("UniqueSig", address=0x00810020, length=4, line_start=30),
    ]

    _, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    dup_findings = [f for f in findings if f.code == "DUPLICATE_SYMBOL"]
    assert len(dup_findings) == 1
    assert dup_findings[0].severity == "ERROR"

    case_findings = [f for f in findings if f.code == "CASE_COLLISION_SYMBOL"]
    assert len(case_findings) == 1
    assert case_findings[0].severity == "WARNING"

    sym_by_name = {s.name: s for s in symbols}
    assert "CASE_COLLISION_SYMBOL" in sym_by_name["enginerpm"].issue_codes
    assert "DUPLICATE_SYMBOL" not in sym_by_name["enginerpm"].issue_codes
    assert "DUPLICATE_SYMBOL" not in sym_by_name["UniqueSig"].issue_codes


def test_broken_group_and_function_refs() -> None:
    """R-A2L-011: Undefined symbol refs in GROUP and FUNCTION emit WARNING BROKEN_REF while valid refs stay clean."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    raw_syms = [
        _make_sym("RealChar", address=0x00810000, length=4, line_start=10),
        _make_sym(
            "RealMeas",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            address=0x00810010,
            length=2,
            line_start=20,
        ),
    ]
    groups = [
        HierarchyNode(
            kind="GROUP",
            name="G_Main",
            description="Main",
            is_root=True,
            children=(),
            def_chars=(),
            ref_chars=("RealChar", "GhostGroupChar"),
            in_meas=(),
            out_meas=(),
            ref_meas=("RealMeas", "GhostGroupMeas"),
            line_start=30,
            line_end=38,
        )
    ]
    functions = [
        HierarchyNode(
            kind="FUNCTION",
            name="F_Main",
            description="Func",
            is_root=False,
            children=(),
            def_chars=("RealChar", "GhostFuncDef"),
            ref_chars=("GhostFuncRef",),
            in_meas=("RealMeas", "GhostFuncIn"),
            out_meas=("GhostFuncOut",),
            ref_meas=(),
            line_start=40,
            line_end=50,
        )
    ]

    _, _, _, _, _, findings = audit_a2l_data(
        raw_syms,
        seg_defs,
        groups,
        functions,
        {"RealChar": ["G_Main"], "RealMeas": ["G_Main"]},
        {"RealChar": ["F_Main"], "RealMeas": ["F_Main"]},
        {},
        {},
        [],
    )

    broken = [f for f in findings if f.code == "BROKEN_REF"]
    assert all(f.severity == "WARNING" for f in broken)
    expected_ghosts = {
        "GhostGroupChar",
        "GhostGroupMeas",
        "GhostFuncDef",
        "GhostFuncRef",
        "GhostFuncIn",
        "GhostFuncOut",
    }
    broken_text = "\n".join(f"{f.symbol} {f.message}" for f in broken)
    for ghost in expected_ghosts:
        assert ghost in broken_text, f"Expected BROKEN_REF mentioning {ghost}"
    assert len(broken) >= len(expected_ghosts)
    for valid_name in ("RealChar", "RealMeas"):
        assert all(
            f.symbol != valid_name and valid_name not in f.message for f in broken
        )


def test_missing_compu_method_emits_error() -> None:
    """R-A2L-011: Undefined non-sentinel COMPU_METHOD emits ERROR MISSING_COMPU and records issue_code on symbol."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    compus = {"CM_VALID": _make_compu("CM_VALID")}
    raw_syms = [
        _make_sym("SymOk", address=0x00810000, length=4, compu_method="CM_VALID", line_start=10),
        _make_sym("SymBad", address=0x00810010, length=4, compu_method="CM_MISSING", line_start=20),
    ]

    _, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, compus, {}, []
    )

    missing_compu = [f for f in findings if f.code == "MISSING_COMPU"]
    assert len(missing_compu) == 1
    assert missing_compu[0].severity == "ERROR"
    assert missing_compu[0].symbol == "SymBad"

    sym_by_name = {s.name: s for s in symbols}
    assert "MISSING_COMPU" in sym_by_name["SymBad"].issue_codes
    assert "MISSING_COMPU" not in sym_by_name["SymOk"].issue_codes


def test_no_compu_method_and_empty_refs_exempt() -> None:
    """R-A2L-011: NO_COMPU_METHOD sentinel and empty compu/layout refs emit zero MISSING_COMPU or MISSING_LAYOUT."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    raw_syms = [
        _make_sym(
            "SymSentinel",
            address=0x00810000,
            length=4,
            compu_method="NO_COMPU_METHOD",
            record_layout="",
            axis_compu_refs=("NO_COMPU_METHOD", ""),
            line_start=10,
        ),
        _make_sym(
            "SymEmpty",
            address=0x00810010,
            length=4,
            compu_method="",
            record_layout="",
            line_start=20,
        ),
    ]

    _, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )

    assert [f for f in findings if f.code in {"MISSING_COMPU", "MISSING_LAYOUT"}] == []
    for sym in symbols:
        assert "MISSING_COMPU" not in sym.issue_codes
        assert "MISSING_LAYOUT" not in sym.issue_codes


def test_missing_record_layout_emits_error() -> None:
    """R-A2L-011: Undefined non-empty RECORD_LAYOUT emits ERROR MISSING_LAYOUT and records issue_code on symbol."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    layouts = {"RL_VALID": _make_layout("RL_VALID")}
    raw_syms = [
        _make_sym("SymOk", address=0x00810000, length=4, record_layout="RL_VALID", line_start=10),
        _make_sym("SymBad", address=0x00810010, length=4, record_layout="RL_NONE", line_start=20),
    ]

    _, _, symbols, _, layout_reports, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, layouts, []
    )

    missing_layout = [f for f in findings if f.code == "MISSING_LAYOUT"]
    assert len(missing_layout) == 1
    assert missing_layout[0].severity == "ERROR"
    assert missing_layout[0].symbol == "SymBad"

    sym_by_name = {s.name: s for s in symbols}
    assert "MISSING_LAYOUT" in sym_by_name["SymBad"].issue_codes
    assert "MISSING_LAYOUT" not in sym_by_name["SymOk"].issue_codes

    valid_rl = next(r for r in layout_reports if r.name == "RL_VALID")
    assert valid_rl.ref_count == 1
    assert valid_rl.unused is False


# ---------------------------------------------------------------------------
# R-A2L-012: Orphan definitions and deterministic audit ordering
# ---------------------------------------------------------------------------


def test_orphan_compu_and_axis_ref_not_orphan() -> None:
    """R-A2L-012: Unreferenced COMPU_METHOD emits INFO ORPHAN_COMPU; AXIS_DESCR compu ref is counted and not orphan."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    compus = {
        "CM_DIRECT": _make_compu("CM_DIRECT", line_start=2),
        "CM_AXIS_ONLY": _make_compu("CM_AXIS_ONLY", line_start=5),
        "CM_ORPHAN": _make_compu("CM_ORPHAN", line_start=8),
    }
    raw_syms = [
        _make_sym(
            "CurveSym",
            kind="CURVE",
            address=0x00810000,
            length=16,
            compu_method="CM_DIRECT",
            axes=("STD_AXIS 4 pts",),
            axis_compu_refs=("CM_AXIS_ONLY",),
            line_start=20,
        )
    ]

    _, _, _, compu_reports, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, compus, {}, []
    )

    by_name = {c.name: c for c in compu_reports}
    assert by_name["CM_DIRECT"].ref_count == 1
    assert by_name["CM_DIRECT"].unused is False
    assert by_name["CM_AXIS_ONLY"].ref_count == 1
    assert by_name["CM_AXIS_ONLY"].unused is False
    assert by_name["CM_ORPHAN"].ref_count == 0
    assert by_name["CM_ORPHAN"].unused is True

    orphan_findings = [f for f in findings if f.code == "ORPHAN_COMPU"]
    assert len(orphan_findings) == 1
    assert orphan_findings[0].severity == "INFO"
    assert orphan_findings[0].symbol == "CM_ORPHAN"


def test_orphan_record_layout() -> None:
    """R-A2L-012: Unreferenced RECORD_LAYOUT emits INFO ORPHAN_LAYOUT while referenced layouts stay clean."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    layouts = {
        "RL_USED": _make_layout("RL_USED", line_start=3),
        "RL_ORPHAN": _make_layout("RL_ORPHAN", line_start=7),
    }
    raw_syms = [
        _make_sym("SymUsing", address=0x00810000, length=4, record_layout="RL_USED", line_start=20)
    ]

    _, _, _, _, layout_reports, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, layouts, []
    )

    by_name = {r.name: r for r in layout_reports}
    assert by_name["RL_USED"].ref_count == 1
    assert by_name["RL_USED"].unused is False
    assert by_name["RL_ORPHAN"].ref_count == 0
    assert by_name["RL_ORPHAN"].unused is True

    orphan_findings = [f for f in findings if f.code == "ORPHAN_LAYOUT"]
    assert len(orphan_findings) == 1
    assert orphan_findings[0].severity == "INFO"
    assert orphan_findings[0].symbol == "RL_ORPHAN"


def test_deterministic_five_tuple_finding_sort() -> None:
    """R-A2L-012: Audit findings sort deterministically by (severity_rank, code, symbol, line or 0, message)."""
    seg_defs = [_make_seg("CalFlash", 0x00810000, 0x1000, kind="FLASH")]
    compus = {
        "CM_Z_ORPHAN": _make_compu("CM_Z_ORPHAN", line_start=40),
        "CM_A_ORPHAN": _make_compu("CM_A_ORPHAN", line_start=10),
    }
    layouts = {
        "RL_ORPHAN": _make_layout("RL_ORPHAN", line_start=5),
    }
    raw_syms = [
        _make_sym(
            "SymZ",
            address=0x00810000,
            length=4,
            compu_method="CM_MISS_Z",
            record_layout="RL_MISS_Z",
            line_start=50,
        ),
        _make_sym(
            "SymA",
            address=0x00810000,
            length=4,
            compu_method="CM_MISS_A",
            record_layout="RL_MISS_A",
            line_start=15,
        ),
        _make_sym(
            "SymUnm",
            address=0x00900000,
            length=4,
            line_start=60,
        ),
        _make_sym(
            "SymNoAddr",
            address=None,
            length=4,
            line_start=70,
        ),
    ]
    parse_errors: list[tuple[int | None, str]] = [
        (10, "Zebra parse error"),
        (10, "Alpha parse error"),
        (None, "Line-none parse error"),
        (2, "Early line parse error"),
    ]

    _, _, _, _, _, findings_fwd = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, compus, layouts, parse_errors
    )

    # Reverse input order to verify deterministic output independent of input sequence
    _, _, _, _, _, findings_rev = audit_a2l_data(
        list(reversed(raw_syms)),
        seg_defs,
        [],
        [],
        {},
        {},
        dict(reversed(list(compus.items()))),
        layouts,
        list(reversed(parse_errors)),
    )

    sort_key = lambda f: (SEVERITY_RANK[f.severity], f.code, f.symbol, f.line or 0, f.message)
    assert findings_fwd == sorted(findings_fwd, key=sort_key)
    assert findings_rev == sorted(findings_rev, key=sort_key)

    # Ensure sort test is non-vacuous across all 3 severities, line None/int, and same-line message tiebreak
    severities_present = {f.severity for f in findings_fwd}
    assert severities_present == {"ERROR", "WARNING", "INFO"}

    # Verify ERROR comes strictly before WARNING, which comes strictly before INFO
    ranks = [SEVERITY_RANK[f.severity] for f in findings_fwd]
    assert ranks == sorted(ranks)

    parse_findings = [f for f in findings_fwd if f.code == "PARSE_ERROR"]
    assert [(f.line, f.message) for f in parse_findings] == [
        (None, "Line-none parse error"),
        (2, "Early line parse error"),
        (10, "Alpha parse error"),
        (10, "Zebra parse error"),
    ]

    # Orphan INFO findings sorted by code then symbol
    info_findings = [f for f in findings_fwd if f.severity == "INFO"]
    assert [(f.code, f.symbol) for f in info_findings] == [
        ("ORPHAN_COMPU", "CM_A_ORPHAN"),
        ("ORPHAN_COMPU", "CM_Z_ORPHAN"),
        ("ORPHAN_LAYOUT", "RL_ORPHAN"),
    ]


# ---------------------------------------------------------------------------
# Black-box End-to-End Acceptance Tests (analyze_a2l): R-A2L-001 .. R-A2L-016
# ---------------------------------------------------------------------------


def test_at_analyze_a2l_full_asap2_171_report(tmp_path: Path) -> None:
    """R-A2L-001 R-A2L-002 R-A2L-003 R-A2L-004 R-A2L-005 R-A2L-006 R-A2L-007 R-A2L-008 R-A2L-009 R-A2L-010 R-A2L-011 R-A2L-012:
    Full black-box acceptance test of analyze_a2l on a realistic BOM-prefixed ASAP2 1.71 file.
    """
    a2l_body = """\
/* Block header comment with fake /end MODULE inside */
ASAP2_VERSION 1 71 // inline comment
/begin PROJECT DemoProj "Demo \\"Project\\" Comment"
  /begin HEADER "ECU Header Comment"
    VERSION "V1.2"
    PROJECT_NO PRJ_42
  /end HEADER
  /begin MODULE EngineECU "Engine Module"
    /begin A2ML
      struct Protocol_Layer { uint; };
    /end A2ML
    /begin MOD_COMMON "Common defaults"
      BYTE_ORDER MSB_LAST
      DEPOSIT ABSOLUTE
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin MOD_PAR "Module parameters"
      SYSTEM_CONSTANT "K_PI" "3.14"
      SYSTEM_CONSTANT "NUM_CYL" "4"
      /begin MEMORY_SEGMENT
        CalFlash "Calibration Flash"
        DATA FLASH INTERN 0x00810000 0x00010000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
        RamVars "Measurement RAM"
        VARIABLES RAM INTERN 0x00016000 0x00000800 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
        InvalidZero "Zero size ignored"
        DATA FLASH INTERN 0x00850000 0x0 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
        InvalidOver64 "Overflow ignored"
        DATA ROM INTERN 0xFFFFFFFFFFFFF000 0x00002000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin IF_DATA XCP
      /begin PROTOCOL_LAYER
        0x0100 0x07D0 0x2710 0x0000 0x0000 0x0000 0x0000 0x0000
        0x08 0x08 BYTE_ORDER_MSB_LAST ADDRESS_GRANULARITY_BYTE
      /end PROTOCOL_LAYER
      /begin DAQ
        DYNAMIC 0x00 0x02 0x00 OPTIMISATION_TYPE_DEFAULT
        ADDRESS_EXTENSION_FREE IDENTIFICATION_FIELD_TYPE_ABSOLUTE
        GRANULARITY_ODT_ENTRY_SIZE_DAQ_BYTE 0x07 OVERLOAD_INDICATION_EVENT
        /begin EVENT "10ms" "10ms" 0x00 DAQ 0x01 0x0A 0x06 0x00 /end EVENT
        /begin EVENT "100ms" "100ms" 0x01 DAQ 0x01 0x64 0x06 0x00 /end EVENT
      /end DAQ
      /begin XCP_ON_CAN
        0x0100
        CAN_ID_MASTER 0x0200
        CAN_ID_SLAVE 0x0201
        BAUDRATE 0x7A120
      /end XCP_ON_CAN
    /end IF_DATA
    /begin TYPEDEF_STRUCTURE TdCtrl "Typedef desc" 16 /end TYPEDEF_STRUCTURE
    /begin INSTANCE InstCtrl "Inst desc" TdCtrl 0x00810500 /end INSTANCE
    /begin BLOB BlobCal "Blob desc" 0x00810600 64 /end BLOB
    /begin TRANSFORMER XformDemo "1.0" "lib.dll" "" REVERSE 0 /end TRANSFORMER
    /begin COMPU_METHOD CM_IDENT "Identical" IDENTICAL "%6.0" "cnt" /end COMPU_METHOD
    /begin COMPU_METHOD CM_LIN "Linear" LINEAR "%6.2" "Nm"
      COEFFS_LINEAR 2.5 -10
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_RAT "Rational" RAT_FUNC "%6.2" "V"
      COEFFS 0 1 0 0 0 10
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_FORM "Formula" FORM "%6.2" "km/h"
      /begin FORMULA "X1 * 0.5" /end FORMULA
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_MODE "Mode enum" TAB_VERB "%6.0" ""
      COMPU_TAB_REF VT_MODE
    /end COMPU_METHOD
    /begin COMPU_VTAB VT_MODE "Modes" TAB_VERB 2
      0 "OFF"
      1 "ON"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_RPM "RPM axis only" LINEAR "%6.1" "rpm"
      COEFFS_LINEAR 0.25 0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_ORPHAN "Unused compu" IDENTICAL "%6.0" "" /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ULONG
      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CURVE
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ORPHAN
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Gain "Gain /* keep */ and /end MODULE"
      VALUE 0x00810000 RL_ULONG 0 CM_LIN 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Overlap "Overlaps K_Gain"
      VALUE 0x00810002 RL_ULONG 0 CM_IDENT 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Curve "Torque curve"
      CURVE 0x00810100 RL_CURVE 0 CM_RAT 0 500
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_RPM 4 0 8000
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Map "Fuel map"
      MAP 0x00810140 RL_UWORD 0 CM_IDENT 0 100
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_RPM 2 0 8000 /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 100 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Array "Array block"
      VAL_BLK 0x00810180 RL_UWORD 0 CM_IDENT 0 100
      NUMBER 8
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Text "ECU banner"
      ASCII 0x008101C0 RL_UBYTE 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Unmapped "Outside flash"
      VALUE 0x00900000 RL_UWORD 0 NO_COMPU_METHOD 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_BadRefs "Missing compu and layout"
      VALUE 0x00810200 RL_MISSING 0 CM_MISSING 0 10
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Speed "Vehicle speed"
      UWORD CM_FORM 1 0 0 300
      ECU_ADDRESS 0x00016000
      MATRIX_DIM 4 2
    /end MEASUREMENT
    /begin MEASUREMENT M_Mode "Operating mode"
      UBYTE CM_MODE 1 0 0 1
      ECU_ADDRESS 0x00016020
    /end MEASUREMENT
    /begin MEASUREMENT M_NoAddr "Missing address"
      UBYTE NO_COMPU_METHOD 1 0 0 255
    /end MEASUREMENT
    /begin AXIS_PTS AX_Rpm "Shared RPM axis"
      0x00810300 NO_INPUT_QUANTITY RL_UWORD 0 CM_IDENT 4 0 8000
    /end AXIS_PTS
    /begin GROUP G_Root "Root group"
      ROOT
      /begin SUB_GROUP G_Sub /end SUB_GROUP
      /begin REF_CHARACTERISTIC K_Gain MissingGhost /end REF_CHARACTERISTIC
    /end GROUP
    /begin GROUP G_Sub "Sub group"
      /begin REF_MEASUREMENT M_Speed /end REF_MEASUREMENT
    /end GROUP
    /begin FUNCTION F_Ctrl "Control func"
      /begin DEF_CHARACTERISTIC K_Gain /end DEF_CHARACTERISTIC
      /begin IN_MEASUREMENT M_Speed /end IN_MEASUREMENT
      /begin OUT_MEASUREMENT M_Mode /end OUT_MEASUREMENT
    /end FUNCTION
  /end MODULE
/end PROJECT
"""
    p = tmp_path / "ecu_demo.a2l"
    p.write_bytes(b"\xef\xbb\xbf" + a2l_body.encode("utf-8"))

    report = analyze_a2l(p)

    # R-A2L-001: Header, BOM stripped, comments/escaped quotes, MOD_COMMON, MOD_PAR
    assert report.asap2_version == "1.71"
    assert report.project_name == "DemoProj"
    assert "Demo" in report.project_comment
    assert "Project" in report.project_comment
    assert "Comment" in report.project_comment
    assert report.header_comment == "ECU Header Comment"
    assert report.header_version == "V1.2"
    assert report.project_no == "PRJ_42"
    assert report.module_name == "EngineECU"
    assert report.mod_common.get("BYTE_ORDER") == "MSB_LAST"
    assert report.mod_common.get("DEPOSIT") == "ABSOLUTE"
    assert "K_PI = 3.14" in report.mod_par.get("system_constants", [])
    assert "NUM_CYL = 4" in report.mod_par.get("system_constants", [])

    # R-A2L-002: Section counts preserve nesting and ignore quoted /end MODULE
    assert report.section_counts.get("PROJECT") == 1
    assert report.section_counts.get("MODULE") == 1
    assert report.section_counts.get("CHARACTERISTIC") == 8
    assert report.section_counts.get("MEASUREMENT") == 3
    assert report.section_counts.get("AXIS_PTS") == 1

    # R-A2L-003: Segments sorted, invalid bounds ignored, interval-union occupancy
    assert [s.name for s in report.segments] == ["RamVars", "CalFlash"]
    assert [s.base for s in report.segments] == [0x00016000, 0x00810000]
    seg_by_name = {s.name: s for s in report.segments}
    flash_seg = seg_by_name["CalFlash"]
    assert flash_seg.overlap_count == 2
    flash_syms = [s for s in report.symbols if s.segment_name == "CalFlash" and s.length]
    assert flash_seg.occupied_bytes < sum(s.length for s in flash_syms if s.length)
    assert report.region_counts.get("flash", 0) >= 1
    assert report.region_counts.get("ram", 0) >= 1

    # R-A2L-004 & R-A2L-005: Characteristics, Measurements (MATRIX_DIM), AXIS_PTS, snippets bounded
    sym_by_name = {s.name: s for s in report.symbols}
    assert sym_by_name["K_Gain"].kind == "VALUE"
    assert "/* keep */" in sym_by_name["K_Gain"].description
    assert "/end MODULE" in sym_by_name["K_Gain"].description
    assert sym_by_name["K_Curve"].kind == "CURVE"
    assert "CM_RPM" in sym_by_name["K_Curve"].axis_compu_refs
    assert len(sym_by_name["K_Curve"].axes) >= 1
    assert sym_by_name["K_Map"].kind == "MAP"
    assert sym_by_name["K_Array"].kind == "VAL_BLK"
    assert sym_by_name["K_Text"].kind == "ASCII"
    assert sym_by_name["M_Speed"].section == "MEASUREMENT"
    assert sym_by_name["M_Speed"].length == 16  # UWORD (2) * 4 * 2
    assert sym_by_name["M_Speed"].segment_name == "RamVars"
    assert sym_by_name["M_Speed"].memory_region == "ram"
    assert sym_by_name["AX_Rpm"].section == "AXIS_PTS"
    assert sym_by_name["AX_Rpm"].address == 0x00810300
    for sym in report.symbols:
        assert len(sym.raw_snippet) <= MAX_SNIPPET_CHARS
        assert len(sym.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES

    # R-A2L-006: Group & function reverse linking
    assert "G_Root" in sym_by_name["K_Gain"].groups
    assert "F_Ctrl" in sym_by_name["K_Gain"].functions
    assert "G_Sub" in sym_by_name["M_Speed"].groups
    assert "F_Ctrl" in sym_by_name["M_Speed"].functions
    assert "F_Ctrl" in sym_by_name["M_Mode"].functions
    root_group = next(g for g in report.groups if g.name == "G_Root")
    assert root_group.is_root is True
    assert "G_Sub" in root_group.children

    # R-A2L-007: Conversions, tables, layouts, and ref_counts (including AXIS_DESCR)
    compu_by_name = {c.name: c for c in report.compu_methods}
    assert compu_by_name["CM_IDENT"].conversion_type == "IDENTICAL"
    assert compu_by_name["CM_IDENT"].formula_summary
    assert compu_by_name["CM_LIN"].conversion_type == "LINEAR"
    assert "2.5" in compu_by_name["CM_LIN"].formula_summary
    assert compu_by_name["CM_RAT"].conversion_type == "RAT_FUNC"
    assert compu_by_name["CM_RAT"].formula_summary
    assert compu_by_name["CM_FORM"].conversion_type == "FORM"
    assert compu_by_name["CM_FORM"].formula_summary
    assert compu_by_name["CM_MODE"].conversion_type == "TAB_VERB"
    assert len(compu_by_name["CM_MODE"].tab_entries) >= 2
    assert compu_by_name["CM_RPM"].ref_count >= 1
    assert compu_by_name["CM_RPM"].unused is False
    assert compu_by_name["CM_ORPHAN"].ref_count == 0
    assert compu_by_name["CM_ORPHAN"].unused is True

    layout_by_name = {r.name: r for r in report.record_layouts}
    assert layout_by_name["RL_ULONG"].ref_count >= 2
    assert layout_by_name["RL_ULONG"].unused is False
    assert layout_by_name["RL_ORPHAN"].ref_count == 0
    assert layout_by_name["RL_ORPHAN"].unused is True

    # R-A2L-008: Protocol, A2ML, XCP-on-CAN baudrate, DAQ events, ASAP2 1.7 advanced blocks
    proto = report.protocol
    assert proto.has_a2ml is True
    assert proto.if_data_count >= 1
    assert proto.xcp_can.get("BAUDRATE") == "500,000 bps (0x7A120)"
    assert len(proto.events) == 2
    assert proto.typedef_count == 1
    assert proto.instance_count == 1
    assert proto.blob_count == 1
    assert proto.transformer_count == 1

    # R-A2L-009 .. R-A2L-012: Audit findings coverage & deterministic 5-tuple sort
    finding_codes = {f.code for f in report.findings}
    assert {
        "ADDR_OVERLAP_PARTIAL",
        "UNMAPPED_ADDR",
        "MISSING_ADDR",
        "BROKEN_REF",
        "MISSING_COMPU",
        "MISSING_LAYOUT",
        "ORPHAN_COMPU",
        "ORPHAN_LAYOUT",
    }.issubset(finding_codes)
    assert "ADDR_OVERLAP_PARTIAL" in sym_by_name["K_Gain"].issue_codes
    assert "ADDR_OVERLAP_PARTIAL" in sym_by_name["K_Overlap"].issue_codes
    assert "UNMAPPED_ADDR" in sym_by_name["K_Unmapped"].issue_codes
    assert "MISSING_ADDR" in sym_by_name["M_NoAddr"].issue_codes
    assert "MISSING_COMPU" in sym_by_name["K_BadRefs"].issue_codes
    assert "MISSING_LAYOUT" in sym_by_name["K_BadRefs"].issue_codes
    assert "MISSING_COMPU" not in sym_by_name["K_Unmapped"].issue_codes

    sort_key = lambda f: (SEVERITY_RANK[f.severity], f.code, f.symbol, f.line or 0, f.message)
    assert report.findings == sorted(report.findings, key=sort_key)

    # R-A2L-001: Strict RFC 8259 JSON serialization roundtrip
    payload = report.to_dict()
    encoded = json.dumps(payload, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["project_name"] == "DemoProj"
    assert decoded["asap2_version"] == "1.71"


def test_at_analyze_a2l_hostile_paths_rejected(tmp_path: Path) -> None:
    """R-A2L-013: analyze_a2l rejects non-path types, bytes, control chars, missing files, dirs, and FIFOs."""
    for bad_type in (None, 123, ["a.a2l"]):
        with pytest.raises(ValueError):
            analyze_a2l(bad_type)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        analyze_a2l(b"sample.a2l")  # type: ignore[arg-type]

    for bad_ctrl in ("bad\x00.a2l", "bad\x07.a2l", "bad\x7f.a2l", "bad\x9b.a2l"):
        with pytest.raises(ValueError) as exc_info:
            analyze_a2l(bad_ctrl)
        msg = str(exc_info.value)
        assert "\x00" not in msg
        assert "\x07" not in msg
        assert "\x7f" not in msg
        assert "\x9b" not in msg

    with pytest.raises(FileNotFoundError):
        analyze_a2l(tmp_path / "does_not_exist.a2l")

    with pytest.raises(ValueError):
        analyze_a2l(tmp_path)

    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "named_pipe.a2l"
        os.mkfifo(fifo_path)
        with pytest.raises(ValueError):
            analyze_a2l(fifo_path)


def test_at_analyze_a2l_size_guard_stat_and_bounds(tmp_path: Path) -> None:
    """R-A2L-014: analyze_a2l enforces max_bytes at stat time, rejects bool/non-positive caps, and accepts exact cap."""
    minimal = b'ASAP2_VERSION 1 71\n/begin PROJECT ExactCap "ok"\n/end PROJECT\n'
    exact_file = tmp_path / "exact.a2l"
    exact_file.write_bytes(minimal)

    # Exact cap accepted
    report = analyze_a2l(exact_file, max_bytes=len(minimal))
    assert report.project_name == "ExactCap"
    assert DEFAULT_MAX_A2L_BYTES == 67_108_864

    # Oversize rejected with exact required message
    limit = len(minimal) - 1
    with pytest.raises(ValueError, match=rf"^A2L file exceeds size limit of {limit} bytes$"):
        analyze_a2l(exact_file, max_bytes=limit)

    # Boolean and non-positive max_bytes rejected
    for bad_limit in (True, False, 0, -1):
        with pytest.raises(ValueError):
            analyze_a2l(exact_file, max_bytes=bad_limit)


def test_at_analyze_a2l_bounded_read_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-A2L-014: Bounded read catches a file exceeding max_bytes even when stat and fstat report st_size == 0."""
    target = tmp_path / "toctou.a2l"
    limit = 100
    payload = b'ASAP2_VERSION 1 71\n/begin PROJECT Grow "p"\n' + (b" " * 400) + b"\n/end PROJECT\n"
    target.write_bytes(payload)
    real_stat = os.stat(target)

    def _zero_size_result(st: os.stat_result) -> os.stat_result:
        return os.stat_result(
            (
                stat.S_IFREG | stat.S_IMODE(st.st_mode),
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                0,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    orig_os_stat = os.stat
    orig_os_fstat = os.fstat

    def _fake_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = orig_os_stat(path, *args, **kwargs)
        if st.st_ino == real_stat.st_ino and st.st_dev == real_stat.st_dev:
            return _zero_size_result(st)
        return st

    def _fake_fstat(fd: int) -> os.stat_result:
        st = orig_os_fstat(fd)
        if st.st_ino == real_stat.st_ino and st.st_dev == real_stat.st_dev:
            return _zero_size_result(st)
        return st

    monkeypatch.setattr(os, "stat", _fake_stat)
    monkeypatch.setattr(os, "fstat", _fake_fstat)

    with pytest.raises(ValueError, match=rf"^A2L file exceeds size limit of {limit} bytes$"):
        analyze_a2l(target, max_bytes=limit)


def test_at_analyze_a2l_hostile_nesting_and_malformed_syntax(tmp_path: Path) -> None:
    """R-A2L-015: Deep nesting (>32), unmatched /begin, stray /end, unterminated comment, and >200 parse errors."""
    # 1. Deep nesting (35 levels > MAX_SECTION_DEPTH=32) without RecursionError
    depth = 35
    deep_lines = [f"/begin LVL_{i}" for i in range(depth)] + [
        f"/end LVL_{i}" for i in reversed(range(depth))
    ]
    deep_file = tmp_path / "deep.a2l"
    deep_file.write_text("\n".join(deep_lines) + "\n", encoding="utf-8")
    deep_report = analyze_a2l(deep_file)
    deep_errs = [f for f in deep_report.findings if f.code == "PARSE_ERROR"]
    assert len(deep_errs) >= 1
    assert all(f.severity == "ERROR" for f in deep_errs)
    assert any(f.line is not None and f.line >= 1 for f in deep_errs)

    # 2. Unmatched /begin with 1-based line number
    unmatched_file = tmp_path / "unmatched.a2l"
    unmatched_file.write_text(
        'ASAP2_VERSION 1 71\n/begin PROJECT P "p"\n/begin MODULE M "m"\n',
        encoding="utf-8",
    )
    unmatched_report = analyze_a2l(unmatched_file)
    unmatched_errs = [f for f in unmatched_report.findings if f.code == "PARSE_ERROR"]
    assert len(unmatched_errs) >= 1
    assert all(f.severity == "ERROR" for f in unmatched_errs)
    assert any(f.line is not None and f.line >= 1 for f in unmatched_errs)

    # 3. Stray /end with 1-based line number
    stray_file = tmp_path / "stray.a2l"
    stray_file.write_text("ASAP2_VERSION 1 71\n/end STRAY_BLOCK\n", encoding="utf-8")
    stray_report = analyze_a2l(stray_file)
    stray_errs = [f for f in stray_report.findings if f.code == "PARSE_ERROR"]
    assert len(stray_errs) >= 1
    assert any(f.line == 2 for f in stray_errs)

    # 4. Unterminated block comment with exact 1-based line number
    comment_file = tmp_path / "unterminated.a2l"
    comment_file.write_text(
        'ASAP2_VERSION 1 71\n/begin PROJECT P "p"\n/* unterminated comment\n',
        encoding="utf-8",
    )
    comment_report = analyze_a2l(comment_file)
    comment_errs = [f for f in comment_report.findings if f.code == "PARSE_ERROR"]
    assert len(comment_errs) >= 1
    assert any(f.line == 3 for f in comment_errs)

    # 5. Parse error cap (>200 errors capped at MAX_PARSE_ERRORS plus truncation notice)
    flood_file = tmp_path / "flood.a2l"
    flood_file.write_text(
        "".join(f"/end STRAY_{i}\n" for i in range(MAX_PARSE_ERRORS + 50)),
        encoding="utf-8",
    )
    flood_report = analyze_a2l(flood_file)
    parse_related = [f for f in flood_report.findings if "PARSE" in f.code]
    trunc_notices = [f for f in flood_report.findings if _is_truncation_notice(f)]
    non_trunc_parse = [f for f in parse_related if not _is_truncation_notice(f)]
    assert len(trunc_notices) >= 1
    assert len(non_trunc_parse) <= MAX_PARSE_ERRORS
    assert MAX_PARSE_ERRORS <= len(parse_related) <= MAX_PARSE_ERRORS + 1


def test_at_analyze_a2l_hostile_encoding_and_sanitization(tmp_path: Path) -> None:
    """R-A2L-016: Invalid UTF-8 decoded with replacement; ANSI/C0/C1/DEL/bidi stripped across all extracted fields."""
    raw_bytes = (
        'ASAP2_VERSION 1 71\r\n'
        '/begin PROJECT Demo "\x1b[31mSAFE_PROJ\x1b]0;evil\x07\u202e\x7f"\r\n'
        '  /begin HEADER "HDR_'
    ).encode("utf-8") + b"\xff\xfe" + (
        '_END"\r\n'
        '  /end HEADER\r\n'
        '  /begin MODULE ECU "ECU"\r\n'
        '    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT\r\n'
        '    /begin CHARACTERISTIC K_Evil "\x1b[31m\x9b31m\x07\x7f\u202e\u2066\u200fSAFE_DESC\x1b[0m"\r\n'
        '\tVALUE 0x00810000 RL_U32 0 NO_COMPU_METHOD 0 100\r\n'
        '    /end CHARACTERISTIC\r\n'
        '  /end MODULE\r\n'
        '/end PROJECT\r\n'
    ).encode("utf-8")
    p = tmp_path / "hostile_utf8.a2l"
    p.write_bytes(raw_bytes)

    report = analyze_a2l(p)

    # Invalid UTF-8 bytes decoded with U+FFFD replacement
    assert "\ufffd" in report.header_comment
    assert "HDR_" in report.header_comment and "_END" in report.header_comment

    sym = next(s for s in report.symbols if s.name == "K_Evil")
    assert sym.description == "SAFE_DESC"
    assert report.project_comment == "SAFE_PROJ"

    # Multiline raw_snippet normalizes CRLF -> LF, expands tabs, and strips CSI/C1/bidi sequences
    assert "\n" in sym.raw_snippet
    assert "\r" not in sym.raw_snippet
    assert "\t" not in sym.raw_snippet
    assert "31m" not in sym.raw_snippet
    assert "SAFE_DESC" in sym.raw_snippet

    # Strict JSON serialization + zero escape/control/bidi chars across EVERY extracted string
    payload = report.to_dict()
    json.dumps(payload, allow_nan=False)

    forbidden = ("\x1b", "\x9b", "\x7f", "\x00", "\x07", "\x01", "\u202e", "\u2066", "\u200f", "\r")
    all_strings = _iter_strings(payload)
    assert all_strings, "Expected extracted strings in report payload"
    for text in all_strings:
        for ch in forbidden:
            assert ch not in text, f"Forbidden char {ch!r} leaked into {text!r}"


# ── E5 security & scalability regression tests (F-12, F-14, F-15) ─────────────


def test_e5_f12_overlapping_memory_segments_sweep_line_performance() -> None:
    """Verify R-A2L-003 assigns enclosing lowest-base overlapping segments in O((S+N) log S) time."""
    import time
    from folio_a2l.audit import audit_a2l_data

    n = 4000
    seg_defs = [
        {
            "name": f"SEG_{i}",
            "usage": "DATA",
            "kind": "FLASH",
            "base": 0x1000 + i * 4,
            "size": 8,
            "end": 0x1000 + i * 4 + 8,
            "offset": None,
            "line_start": i + 1,
            "line_end": i + 1,
        }
        for i in range(n)
    ]
    raw_syms = [
        {
            "name": f"SYM_{i}",
            "section": "CHARACTERISTIC",
            "kind": "VALUE",
            "address": 0x1000 + i * 4 + 5,
            "length": 1,
            "datatype": "UBYTE",
            "unit": "",
            "lower_limit": "0",
            "upper_limit": "255",
            "compu_method": "NO_COMPU_METHOD",
            "record_layout": "",
            "endian": "",
            "access": "",
            "virtual": False,
            "symbol_link": "",
            "display_identifier": "",
            "description": "",
            "axes": (),
            "axis_compu_refs": (),
            "line_start": i + 1,
            "line_end": i + 1,
            "raw_snippet": "",
        }
        for i in range(n)
    ]
    t0 = time.perf_counter()
    segs, _unm, syms, _cms, _rls, _findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, []
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.20, f"Quadratic O(S*N) segment lookup regression: {elapsed:.3f}s"
    assert syms[0].segment_name == "SEG_0"
    assert syms[-1].segment_name == f"SEG_{n - 1}"
    assert segs[-1].tag_count == 1


def test_e5_f14_post_open_fstat_non_regular_rejected_and_truncation_requires_none_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R-A2L-013 post-open fstat rejects swapped non-regular descriptors and R-A2L-015 truncation check."""
    import stat as stat_mod
    from folio_a2l.audit import analyze_a2l, audit_a2l_data
    from folio_a2l.model import MAX_PARSE_ERRORS

    p = tmp_path / "swap.a2l"
    p.write_text('ASAP2_VERSION 1 71\n/begin PROJECT P "" /end PROJECT\n', encoding="utf-8")
    real_fstat = os.fstat

    def _fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        return os.stat_result(
            (
                stat_mod.S_IFIFO | 0o644,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                0,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    monkeypatch.setattr(os, "fstat", _fake_fstat)
    with pytest.raises(ValueError):
        analyze_a2l(p)

    # A 201st real line-numbered parse error mentioning "truncated" must still be capped at 200 plus INFO FINDINGS_TRUNCATED
    errs = [(i + 1, f"Syntax error {i}") for i in range(MAX_PARSE_ERRORS)] + [
        (201, "Field truncated unexpectedly")
    ]
    _segs, _unm, _syms, _cms, _rls, findings = audit_a2l_data(
        [], [], [], [], {}, {}, {}, {}, errs
    )
    pe = [f for f in findings if f.code == "PARSE_ERROR"]
    trunc = [f for f in findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(pe) == MAX_PARSE_ERRORS
    assert len(trunc) == 1 and trunc[0].severity == "INFO" and trunc[0].line is None
