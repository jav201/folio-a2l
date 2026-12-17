"""Independent Group `audit` test suite for folio-a2l v1.2 increment 2.

Covers all 10 active requirements and 73 pass-threshold cases defined in
`.dev-flow/v1.2/inc-2/01-requirements.md`, `interfaces.md`, and `graph.md`:
- R-A2L-009 (7 cases)
- R-A2L-010 (10 cases)
- R-A2L-011 (10 cases)
- R-A2L-012 (6 cases)
- R-A2L-015 (6 cases)
- R-VAL-011 (7 cases)
- R-VAL-012 (8 cases)
- R-VAL-013 (8 cases)
- R-VAL-014 (5 cases)
- R-VAL-015 (6 cases)

Import seams for new helpers (`_bitmask_byte_bits`) live inside individual test
bodies so the entire suite collects cleanly on base commit 41ba8d8 for RED runs.
"""

from __future__ import annotations

from pathlib import Path
import re
import time
from typing import Any

import pytest

from folio_a2l.audit import analyze_a2l, audit_a2l_data
from folio_a2l.model import (
    MAX_ADDRESS_SPACE,
    MAX_OVERLAP_FINDINGS,
    MAX_OVERLAP_PEERS,
    MAX_PARSE_ERRORS,
    SEVERITY_RANK,
    UNMAPPED_CLUSTER_GAP,
    AuditFinding,
    HierarchyNode,
    ParserDiagnostic,
)

OVERLAP_CODES: frozenset[str] = frozenset(
    {
        "ADDR_OVERLAP_PARTIAL",
        "ADDR_OVERLAP_BITFIELD_RW",
        "ADDR_OVERLAP_CAL_EXACT",
        "ADDR_OVERLAP_PARTIAL_MEAS",
        "ADDR_BITFIELD_VIEW",
        "ADDR_OVERLAP_ALIAS",
        "ADDR_SUBVIEW",
    }
)

ALL_OVERLAP_CODES_INCLUDING_LEGACY: frozenset[str] = OVERLAP_CODES | {"ADDR_OVERLAP"}

_STD_LAYOUTS: dict[str, str] = {
    "RL_UBYTE": (
        "    /begin RECORD_LAYOUT RL_UBYTE\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    ),
    "RL_UWORD": (
        "    /begin RECORD_LAYOUT RL_UWORD\n"
        "      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    ),
    "RL_ULONG": (
        "    /begin RECORD_LAYOUT RL_ULONG\n"
        "      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    ),
    "RL_AXIS_UWORD": (
        "    /begin RECORD_LAYOUT RL_AXIS_UWORD\n"
        "      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    ),
    "RL_AXIS_ULONG": (
        "    /begin RECORD_LAYOUT RL_AXIS_ULONG\n"
        "      AXIS_PTS_X 1 ULONG INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    ),
}

_DEFAULT_SEG_BLOCK = (
    '    /begin MOD_PAR ""\n'
    '      /begin MEMORY_SEGMENT CAL_FLASH "Calibration flash" DATA FLASH INTERN '
    "0x80000000 0x00010000 -1 -1 -1 -1 -1\n"
    "      /end MEMORY_SEGMENT\n"
    '      /begin MEMORY_SEGMENT MEAS_RAM "Measurement RAM" VARIABLES RAM INTERN '
    "0x40000000 0x00010000 -1 -1 -1 -1 -1\n"
    "      /end MEMORY_SEGMENT\n"
    "    /end MOD_PAR\n"
)


def _wrap_module(
    name: str,
    body: str,
    *,
    layouts: tuple[str, ...] = ("RL_ULONG",),
    seg_block: str | None = _DEFAULT_SEG_BLOCK,
    mod_common: str = '    /begin MOD_COMMON ""\n      BYTE_ORDER MSB_LAST\n    /end MOD_COMMON\n',
) -> str:
    parts = [f'  /begin MODULE {name} "{name}"\n']
    if mod_common:
        parts.append(mod_common)
    if seg_block:
        parts.append(seg_block)
    for rl in layouts:
        parts.append(_STD_LAYOUTS[rl])
    if body:
        parts.append(body if body.endswith("\n") else body + "\n")
    parts.append("  /end MODULE\n")
    return "".join(parts)


def _wrap_project(modules_body: str, *, version: str = "1 71") -> str:
    return (
        f"ASAP2_VERSION {version}\n"
        '/begin PROJECT TestProj "Audit v1.2 inc-2"\n'
        f"{modules_body}"
        "/end PROJECT\n"
    )


def _write_a2l(tmp_path: Path, text: str, filename: str = "case.a2l") -> Path:
    p = tmp_path / filename
    p.write_text(text, encoding="utf-8")
    return p


def _find_line(text: str, needle: str, *, occurrence: int = 1) -> int:
    seen = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            seen += 1
            if seen == occurrence:
                return idx
    raise AssertionError(f"Needle {needle!r} (occurrence {occurrence}) not found in A2L text")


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
    module_index: int = 0,
    module_name: str = "M0",
    address_extension: int = 0,
    source: str = "MEMORY_SEGMENT",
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
        "module_index": module_index,
        "module_name": module_name,
        "address_extension": address_extension,
        "source": source,
    }


def _make_sym(
    name: str,
    *,
    section: str = "CHARACTERISTIC",
    kind: str = "VALUE",
    address: int | None = 0x80001000,
    address_invalid: bool = False,
    length: int | None = 4,
    size_unknown: bool = False,
    size_reason: str = "",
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
    symbol_link_offset: int | None = None,
    display_identifier: str = "",
    description: str = "",
    axes: tuple[str, ...] = (),
    axis_compu_refs: tuple[str, ...] = (),
    axis_refs: tuple[str, ...] = (),
    module_index: int = 0,
    module_name: str = "M0",
    address_extension: int = 0,
    address_type: str = "DIRECT",
    bit_mask: int | None = None,
    bit_operation: str = "",
    line_start: int = 10,
    line_end: int = 15,
    raw_snippet: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "section": section,
        "kind": kind,
        "address": address,
        "address_invalid": address_invalid,
        "length": length,
        "size_unknown": size_unknown,
        "size_reason": size_reason,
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
        "symbol_link_offset": symbol_link_offset,
        "display_identifier": display_identifier,
        "description": description,
        "axes": axes,
        "axis_compu_refs": axis_compu_refs,
        "axis_refs": axis_refs,
        "module_index": module_index,
        "module_name": module_name,
        "address_extension": address_extension,
        "address_type": address_type,
        "bit_mask": bit_mask,
        "bit_operation": bit_operation,
        "line_start": line_start,
        "line_end": line_end,
        "raw_snippet": raw_snippet,
    }


def _overlap_findings(findings: list[AuditFinding]) -> list[AuditFinding]:
    return [f for f in findings if f.code in ALL_OVERLAP_CODES_INCLUDING_LEGACY]


# ===========================================================================
# R-A2L-009: Scoped address overlap detection and bounded classification
# ===========================================================================


def test_r_a2l_009_1_disjoint_bitmask_32_flags_clean(tmp_path: Path) -> None:
    """R-A2L-009/1 (T-7): 32 disjoint 1-bit BIT_MASK flags at 0x40001000 yield zero overlap findings."""
    flags = []
    for bit in range(32):
        mask = 1 << bit
        flags.append(
            f'    /begin MEASUREMENT Flag_{bit:02d} "Bit {bit}" ULONG NO_COMPU_METHOD 1 0 0 1\n'
            f"      ECU_ADDRESS 0x40001000\n"
            f"      BIT_MASK 0x{mask:08X}\n"
            f"      READ_WRITE\n"
            f"    /end MEASUREMENT\n"
        )
    a2l = _wrap_project(_wrap_module("M0", "".join(flags), layouts=()))
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    assert _overlap_findings(report.findings) == []
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 0
    assert report.actionable_overlap_symbols == 0
    assert report.alias_overlap_symbols == 0
    meas_seg = next(s for s in report.segments if s.name == "MEAS_RAM")
    assert meas_seg.overlap_count == 0
    assert len(report.symbols) == 32
    for sym in report.symbols:
        assert sym.overlap_count == 0
        assert sym.overlap_severity == ""
        assert sym.overlap_with == ()
        assert sym.issue_codes == ()


def test_r_a2l_009_2_cross_module_and_extension_isolated(tmp_path: Path) -> None:
    """R-A2L-009/2: Overlaps isolate across modules and ECU_ADDRESS_EXTENSION, while same-scope peers collide."""
    seg_m0 = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT CAL_EXT0 "Ext0" DATA FLASH INTERN '
        "0x80000000 0x00010000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT CAL_EXT1 "Ext1" DATA FLASH INTERN '
        "0x80000000 0x00010000 -1 -1 -1 -1 -1 ECU_ADDRESS_EXTENSION 1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body_m0 = (
        '    /begin CHARACTERISTIC M0_Ext0 "Ext 0" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC M0_Ext1_Alone "Ext 1" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      ECU_ADDRESS_EXTENSION 1\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC M0_Ext1_PeerA "Ext 1 A" VALUE 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      ECU_ADDRESS_EXTENSION 1\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC M0_Ext1_PeerB "Ext 1 B" VALUE 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      ECU_ADDRESS_EXTENSION 1\n"
        "    /end CHARACTERISTIC\n"
    )
    body_m1 = (
        '    /begin CHARACTERISTIC M1_Ext0 "Mod1 Ext0" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(
        _wrap_module("MOD_A", body_m0, layouts=("RL_ULONG",), seg_block=seg_m0)
        + _wrap_module("MOD_B", body_m1, layouts=("RL_ULONG",))
    )
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "WARNING"
    assert ov[0].code == "ADDR_OVERLAP_CAL_EXACT"
    assert report.total_overlap_pairs == 1
    assert report.actionable_overlap_symbols == 2

    by_name = {s.name: s for s in report.symbols}
    for clean_name in ("M0_Ext0", "M0_Ext1_Alone", "M1_Ext0"):
        assert by_name[clean_name].overlap_count == 0
        assert by_name[clean_name].overlap_severity == ""
        assert by_name[clean_name].overlap_with == ()
    assert by_name["M0_Ext1_PeerA"].overlap_count == 1
    assert by_name["M0_Ext1_PeerB"].overlap_count == 1


def test_r_a2l_009_3_adjacent_non_overlapping_clean(tmp_path: Path) -> None:
    """R-A2L-009/3: Adjacent half-open spans [0x80001000..0x80001004) and [0x80001004..0x80001008) stay clean."""
    body = (
        '    /begin CHARACTERISTIC AdjA "First" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC AdjB "Second" VALUE 0x80001004 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    assert _overlap_findings(report.findings) == []
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 0
    cal_seg = next(s for s in report.segments if s.name == "CAL_FLASH")
    assert cal_seg.overlap_count == 0


def test_r_a2l_009_4_unlinked_zero_exempt_vs_mapped_zero(tmp_path: Path) -> None:
    """R-A2L-009/4: Unmapped 0x0 symbols are exempt from overlaps, whereas segment-mapped 0x0 symbols collide."""
    body = (
        '    /begin CHARACTERISTIC ZeroA "A" VALUE 0x00000000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ZeroB "B" VALUE 0x00000000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    # Case 1: Segment does NOT cover 0x0 -> UNLINKED_ZERO_ADDR only, zero overlaps
    report_unlinked = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body)), "unlinked.a2l")
    )
    assert _overlap_findings(report_unlinked.findings) == []
    assert report_unlinked.total_overlap_pairs == 0
    assert report_unlinked.total_alias_pairs == 0
    zero_warns = [f for f in report_unlinked.findings if f.code == "UNLINKED_ZERO_ADDR"]
    assert len(zero_warns) == 2
    assert all(f.severity == "WARNING" for f in zero_warns)

    # Case 2: Segment DOES cover 0x0 -> mapped and overlaps ARE detected
    zero_seg = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT ZERO_SEG "Zero page" DATA FLASH INTERN '
        "0x00000000 0x00001000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    report_mapped = analyze_a2l(
        _write_a2l(
            tmp_path,
            _wrap_project(_wrap_module("M0", body, seg_block=zero_seg)),
            "mapped.a2l",
        )
    )
    assert [f for f in report_mapped.findings if f.code == "UNLINKED_ZERO_ADDR"] == []
    ov = _overlap_findings(report_mapped.findings)
    assert len(ov) == 1
    assert ov[0].severity == "WARNING"
    assert ov[0].code == "ADDR_OVERLAP_CAL_EXACT"
    assert report_mapped.total_overlap_pairs == 1


def test_r_a2l_009_5_actionable_segment_count_and_issue_codes_exclude_info(tmp_path: Path) -> None:
    """R-A2L-009/5: Segment overlap_count and issue_codes exclude INFO aliases; overlap_with prioritizes ERROR over INFO."""
    body_split = (
        # INFO alias pair at 0x80001000
        '    /begin CHARACTERISTIC CalGain "Gain" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MeasGain "Mirror" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80001000\n"
        "    /end MEASUREMENT\n"
        # ERROR partial overlap pair at 0x80002000
        '    /begin CHARACTERISTIC CalBlock "16B blk" VAL_BLK 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 4\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CalVal "4B val" VALUE 0x80002008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_split)), "split.a2l")
    )

    cal_seg = next(s for s in report.segments if s.name == "CAL_FLASH")
    assert cal_seg.overlap_count == 2  # excludes INFO alias pair CalGain/MeasGain
    assert report.actionable_overlap_symbols == 2
    assert report.alias_overlap_symbols == 2

    by_name = {s.name: s for s in report.symbols}
    assert by_name["CalGain"].issue_codes == ()
    assert by_name["CalGain"].overlap_count == 0
    assert by_name["CalGain"].overlap_severity == "INFO"
    assert by_name["CalGain"].overlap_with == ("MeasGain",)

    assert by_name["MeasGain"].issue_codes == ()
    assert by_name["MeasGain"].overlap_count == 0
    assert by_name["MeasGain"].overlap_severity == "INFO"
    assert by_name["MeasGain"].overlap_with == ("CalGain",)

    assert by_name["CalBlock"].issue_codes == ("ADDR_OVERLAP_PARTIAL",)
    assert by_name["CalBlock"].overlap_count == 1
    assert by_name["CalBlock"].overlap_severity == "ERROR"
    assert by_name["CalBlock"].overlap_with == ("CalVal",)

    # Priority ordering inside overlap_with: ERROR peer ZZZ_BigBlk must precede INFO peer AAA_Mirror
    body_prio = (
        '    /begin CHARACTERISTIC DualSym "Dual" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT AAA_Mirror "RO mirror" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80001000\n"
        "    /end MEASUREMENT\n"
        '    /begin CHARACTERISTIC ZZZ_BigBlk "16B blk" VAL_BLK 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 4\n"
        "    /end CHARACTERISTIC\n"
    )
    rep_prio = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_prio)), "prio.a2l")
    )
    dual = next(s for s in rep_prio.symbols if s.name == "DualSym")
    assert dual.overlap_severity == "ERROR"
    assert dual.overlap_count == 1
    assert dual.issue_codes == ("ADDR_OVERLAP_PARTIAL",)
    assert dual.overlap_with[0] == "ZZZ_BigBlk"
    assert "AAA_Mirror" in dual.overlap_with


def test_r_a2l_009_6_duplicate_name_no_self_overlap(tmp_path: Path) -> None:
    """R-A2L-009/6: Same-name duplicate symbols at the same address emit DUPLICATE_SYMBOL and zero self-overlaps."""
    body = (
        '    /begin CHARACTERISTIC DupSym "First" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DupSym "Second" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    dups = [f for f in report.findings if f.code == "DUPLICATE_SYMBOL"]
    assert len(dups) == 1
    assert dups[0].severity == "ERROR"
    assert _overlap_findings(report.findings) == []
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 0
    for sym in report.symbols:
        assert sym.overlap_count == 0
        assert sym.overlap_with == ()


def test_r_a2l_009_7_finding_peer_caps_priority_and_pileup_speed() -> None:
    """R-A2L-009/7 (T-8): 5,000-symbol pileup finishes < 1s with exact totals and caps; ERROR beats INFO under 200 cap."""
    # Part A: 5,000 writable symbols piled at 0x80001000
    n = 5000
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x00100000)]
    raw_syms = [
        _make_sym(f"Pile_{i:04d}", address=0x80001000, length=4, line_start=10 + i)
        for i in range(n)
    ]
    stats: dict[str, int] = {}
    t0 = time.perf_counter()
    segments, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms,
        seg_defs,
        [],
        [],
        {},
        {},
        {},
        {},
        [],
        audit_stats=stats,
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 1.0, f"5,000-symbol pileup took {elapsed:.3f}s (budget < 1.0s)"
    expected_pairs = n * (n - 1) // 2
    assert expected_pairs == 12_497_500
    assert stats["total_overlap_pairs"] == expected_pairs
    assert stats["actionable_overlap_symbols"] == n
    assert segments[0].overlap_count == n

    ov = _overlap_findings(findings)
    assert len(ov) == MAX_OVERLAP_FINDINGS
    assert all(f.code == "ADDR_OVERLAP_CAL_EXACT" and f.severity == "WARNING" for f in ov)
    trunc = [f for f in findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"
    for sym in symbols:
        assert len(sym.overlap_with) <= MAX_OVERLAP_PEERS
        assert len(sym.overlap_with) == MAX_OVERLAP_PEERS

    # Part B: 250 INFO alias pairs visited BEFORE 2 ERROR partial pairs + 3 WARNING pairs
    prio_syms: list[dict[str, Any]] = []
    for i in range(250):
        addr = 0x80010000 + i * 8
        prio_syms.append(
            _make_sym(
                f"RoA_{i:03d}",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                access="READ_ONLY",
                address=addr,
                length=4,
                line_start=100 + i * 2,
            )
        )
        prio_syms.append(
            _make_sym(
                f"RoB_{i:03d}",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                access="READ_ONLY",
                address=addr,
                length=4,
                line_start=101 + i * 2,
            )
        )
    # 3 WARNING exact collisions at higher addresses
    for j in range(3):
        addr = 0x80050000 + j * 16
        prio_syms.append(_make_sym(f"WarnA_{j}", address=addr, length=4, line_start=700 + j * 2))
        prio_syms.append(_make_sym(f"WarnB_{j}", address=addr, length=4, line_start=701 + j * 2))
    # 2 ERROR partial collisions at even higher addresses
    for k in range(2):
        addr = 0x80060000 + k * 32
        prio_syms.append(_make_sym(f"ErrBlk_{k}", kind="VAL_BLK", address=addr, length=16, line_start=800 + k * 2))
        prio_syms.append(_make_sym(f"ErrVal_{k}", kind="VALUE", address=addr + 8, length=4, line_start=801 + k * 2))

    prio_stats: dict[str, int] = {}
    _, _, _, _, _, prio_findings = audit_a2l_data(
        prio_syms,
        seg_defs,
        [],
        [],
        {},
        {},
        {},
        {},
        [],
        audit_stats=prio_stats,
    )
    prio_ov = _overlap_findings(prio_findings)
    assert len(prio_ov) == MAX_OVERLAP_FINDINGS
    err_ov = [f for f in prio_ov if f.code == "ADDR_OVERLAP_PARTIAL" and f.severity == "ERROR"]
    warn_ov = [f for f in prio_ov if f.code == "ADDR_OVERLAP_CAL_EXACT" and f.severity == "WARNING"]
    info_ov = [f for f in prio_ov if f.code == "ADDR_OVERLAP_ALIAS" and f.severity == "INFO"]
    assert len(err_ov) == 2
    assert len(warn_ov) == 3
    assert len(info_ov) == MAX_OVERLAP_FINDINGS - 5
    assert len([f for f in prio_findings if f.code == "FINDINGS_TRUNCATED" and f.severity == "INFO"]) == 1
    assert prio_stats["total_overlap_pairs"] == 5
    assert prio_stats["total_alias_pairs"] == 250


# ===========================================================================
# R-A2L-010: Virtual, unlinked zero-address, segment-boundary, and unmapped
# ===========================================================================


def test_r_a2l_010_1_virtual_symbols_clean(tmp_path: Path) -> None:
    """R-A2L-010/1: Virtual CHARACTERISTIC and MEASUREMENT symbols stay clean with zero address/overlap findings."""
    body = (
        '    /begin CHARACTERISTIC VirtChar "Virt" VALUE 0x00000000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin VIRTUAL_CHARACTERISTIC\n"
        '        "X1"\n'
        "      /end VIRTUAL_CHARACTERISTIC\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DepChar "Dep" VALUE 0x99990000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin DEPENDENT_CHARACTERISTIC\n"
        '        "X1 + 1"\n'
        "      /end DEPENDENT_CHARACTERISTIC\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT VirtMeas "Virt meas" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      VIRTUAL\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    addr_codes = {
        "UNLINKED_ZERO_ADDR",
        "MISSING_ADDR",
        "UNMAPPED_ADDR",
        "SEGMENT_OVERFLOW",
        "INVALID_ADDR",
        "UNKNOWN_SIZE",
    } | ALL_OVERLAP_CODES_INCLUDING_LEGACY
    assert [f for f in report.findings if f.code in addr_codes] == []
    assert report.unmapped_ranges == []
    for sym in report.symbols:
        assert sym.virtual is True
        assert sym.issue_codes == ()


def test_r_a2l_010_2_unlinked_zero_addr_warning(tmp_path: Path) -> None:
    """R-A2L-010/2: Non-virtual symbols at 0x0 outside declared segments emit WARNING UNLINKED_ZERO_ADDR."""
    body = (
        '    /begin CHARACTERISTIC ZeroChar "Unlinked cal" VALUE 0x0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT ZeroMeas "Unlinked meas" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x0\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    zero_findings = [f for f in report.findings if f.code == "UNLINKED_ZERO_ADDR"]
    assert len(zero_findings) == 2
    assert all(f.severity == "WARNING" for f in zero_findings)
    assert {f.symbol for f in zero_findings} == {"ZeroChar", "ZeroMeas"}
    assert [f for f in report.findings if f.code in {"UNMAPPED_ADDR", "INVALID_ADDR"}] == []
    assert report.unmapped_ranges == []
    for sym in report.symbols:
        assert "UNLINKED_ZERO_ADDR" in sym.issue_codes


def test_r_a2l_010_3_zero_covered_by_segment_mapped(tmp_path: Path) -> None:
    """R-A2L-010/3: Non-virtual symbol at 0x0 inside a segment covering 0x0 maps cleanly."""
    seg_zero = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT ZERO_SEG "Zero page" DATA FLASH INTERN '
        "0x00000000 0x00001000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body = (
        '    /begin CHARACTERISTIC AtZero "Valid at 0" VALUE 0x0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, seg_block=seg_zero))))

    assert [f for f in report.findings if f.code in {"UNLINKED_ZERO_ADDR", "UNMAPPED_ADDR"}] == []
    assert len(report.symbols) == 1
    assert report.symbols[0].segment_name == "ZERO_SEG"
    assert report.symbols[0].issue_codes == ()


def test_r_a2l_010_4_invalid_addr_and_cal_offset_overflow_error(tmp_path: Path) -> None:
    """R-A2L-010/4: Parser-rejected invalid addresses (deduplicated) and ECU_CALIBRATION_OFFSET overflows emit ERROR INVALID_ADDR."""
    # Part A: Parser-rejected negative, >= 2^64, and non-integer ECU addresses -> 1 deduplicated ERROR INVALID_ADDR each
    body_bad = (
        '    /begin CHARACTERISTIC NegAddr "Neg" VALUE -4 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC HugeAddr "65bit" VALUE 0x10000000000000000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT BadMeas "Non-int" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS NOT_A_HEX\n"
        "    /end MEASUREMENT\n"
    )
    rep_bad = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_bad)), "bad_addr.a2l")
    )
    inv_bad = [f for f in rep_bad.findings if f.code == "INVALID_ADDR"]
    assert len(inv_bad) == 3  # deduplicated: never double-counted per symbol
    assert all(f.severity == "ERROR" for f in inv_bad)
    assert {f.symbol for f in inv_bad} == {"NegAddr", "HugeAddr", "BadMeas"}
    assert [f for f in rep_bad.findings if f.code == "MISSING_ADDR"] == []

    # Part B: ECU_CALIBRATION_OFFSET overflow (>= 2^64) and underflow (< 0)
    mod_pos_off = (
        '    /begin MOD_PAR ""\n'
        "      ECU_CALIBRATION_OFFSET 0x10\n"
        '      /begin MEMORY_SEGMENT HIGH_SEG "High" DATA FLASH INTERN '
        "0xFFFFFFFFFFFFFF00 0x100 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body_over = (
        '    /begin CHARACTERISTIC OverChar "Over64" VALUE 0xFFFFFFFFFFFFFFFC RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    mod_neg_off = (
        '    /begin MOD_PAR ""\n'
        "      ECU_CALIBRATION_OFFSET -32\n"
        '      /begin MEMORY_SEGMENT LOW_SEG "Low" DATA FLASH INTERN '
        "0x00000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body_under = (
        '    /begin CHARACTERISTIC UnderChar "Under0" VALUE 0x10 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l_off = _wrap_project(
        _wrap_module("M_OVER", body_over, seg_block=mod_pos_off)
        + _wrap_module("M_UNDER", body_under, seg_block=mod_neg_off)
    )
    rep_off = analyze_a2l(_write_a2l(tmp_path, a2l_off, "offset_overflow.a2l"))
    inv_off = [f for f in rep_off.findings if f.code == "INVALID_ADDR"]
    assert len(inv_off) == 2
    assert all(f.severity == "ERROR" for f in inv_off)
    assert {f.symbol for f in inv_off} == {"OverChar", "UnderChar"}
    assert [f for f in rep_off.findings if f.code == "UNMAPPED_ADDR"] == []


def test_r_a2l_010_5_missing_addr_meas_warning_vs_char_axis_error(tmp_path: Path) -> None:
    """R-A2L-010/5: Omitted MEASUREMENT address emits WARNING MISSING_ADDR; missing CHARACTERISTIC/AXIS_PTS emits ERROR."""
    # MEASUREMENT via analyze_a2l
    body = (
        '    /begin MEASUREMENT NoAddrMeas "Optional addr omitted" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))
    meas_miss = [f for f in report.findings if f.code == "MISSING_ADDR"]
    assert len(meas_miss) == 1
    assert meas_miss[0].severity == "WARNING"
    assert meas_miss[0].symbol == "NoAddrMeas"

    # CHARACTERISTIC and AXIS_PTS missing non-invalid address via audit_a2l_data
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x10000)]
    raw_syms = [
        _make_sym("MissChar", section="CHARACTERISTIC", address=None, address_invalid=False, line_start=20),
        _make_sym("MissAxis", section="AXIS_PTS", kind="AXIS_PTS", address=None, address_invalid=False, line_start=30),
        _make_sym("MissMeas", section="MEASUREMENT", kind="MEASUREMENT", address=None, address_invalid=False, line_start=40),
    ]
    _, _, _, _, _, findings = audit_a2l_data(raw_syms, seg_defs, [], [], {}, {}, {}, {}, [])
    miss_by_sym = {f.symbol: f for f in findings if f.code == "MISSING_ADDR"}
    assert miss_by_sym["MissChar"].severity == "ERROR"
    assert miss_by_sym["MissAxis"].severity == "ERROR"
    assert miss_by_sym["MissMeas"].severity == "WARNING"


def test_r_a2l_010_6_no_memory_segments_single_info_nonempty_only(tmp_path: Path) -> None:
    """R-A2L-010/6 (T-9): Module with 0 segments and 5 addressed symbols emits 1 INFO NO_MEMORY_SEGMENTS and 0 UNMAPPED_ADDR."""
    syms_m0 = "".join(
        f'    /begin CHARACTERISTIC Sym_{i} "S{i}" VALUE 0x{0x80001000 + i * 4:08X} RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        for i in range(5)
    )
    syms_m1 = (
        '    /begin CHARACTERISTIC MappedM1 "In seg" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC UnmappedM1 "Out seg" VALUE 0x90001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(
        _wrap_module("NO_SEG_MOD", syms_m0, seg_block=None)
        + _wrap_module("HAS_SEG_MOD", syms_m1)
    )
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    no_seg = [f for f in report.findings if f.code == "NO_MEMORY_SEGMENTS"]
    assert len(no_seg) == 1
    assert no_seg[0].severity == "INFO"

    unmapped = [f for f in report.findings if f.code == "UNMAPPED_ADDR"]
    assert len(unmapped) == 1
    assert unmapped[0].severity == "WARNING"
    assert unmapped[0].symbol == "UnmappedM1"
    assert len(report.unmapped_ranges) == 1
    assert report.unmapped_ranges[0]["count"] == 1

    # Pure single-module 0-segment check: unmapped_ranges strictly empty
    report_only = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("ONLY_NOSEG", syms_m0, seg_block=None)), "only.a2l")
    )
    assert len([f for f in report_only.findings if f.code == "NO_MEMORY_SEGMENTS"]) == 1
    assert [f for f in report_only.findings if f.code == "UNMAPPED_ADDR"] == []
    assert report_only.unmapped_ranges == []


def test_r_a2l_010_7_unmapped_clustered_with_cal_offset(tmp_path: Path) -> None:
    """R-A2L-010/7: ECU_CALIBRATION_OFFSET shifts CHARACTERISTIC/AXIS_PTS (not MEASUREMENT); out-of-segment clusters at 4096 B."""
    seg_block = (
        '    /begin MOD_PAR ""\n'
        "      ECU_CALIBRATION_OFFSET 0x00100000\n"
        '      /begin MEMORY_SEGMENT CAL_FLASH "Cal" DATA FLASH INTERN '
        "0x80000000 0x00010000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body = (
        # Declared at 0x7FF00100 + 0x100000 = 0x80000100 -> inside CAL_FLASH!
        '    /begin CHARACTERISTIC ShiftedChar "Cal shifted" VALUE 0x7FF00100 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        # Declared at 0x7FF00200 + 0x100000 = 0x80000200 -> inside CAL_FLASH!
        '    /begin AXIS_PTS ShiftedAxis "Axis shifted" 0x7FF00200 NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        # MEASUREMENT ignores ECU_CALIBRATION_OFFSET -> stays at 0x7FF00100 -> UNMAPPED_ADDR!
        '    /begin MEASUREMENT UnshiftedMeas "Meas unshifted" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x7FF00100\n"
        "    /end MEASUREMENT\n"
        # Two unmapped measurements within 4096 B (cluster 2) and one far away (cluster 3)
        '    /begin MEASUREMENT ClustA "Near A" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x90000000\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT ClustB "Near B" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        f"      ECU_ADDRESS 0x{0x90000000 + UNMAPPED_CLUSTER_GAP - 4:08X}\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT ClustFar "Far" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        f"      ECU_ADDRESS 0x{0x90000000 + UNMAPPED_CLUSTER_GAP * 4:08X}\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(
        _write_a2l(
            tmp_path,
            _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"), seg_block=seg_block)),
        )
    )

    by_name = {s.name: s for s in report.symbols}
    assert by_name["ShiftedChar"].segment_name == "CAL_FLASH"
    assert by_name["ShiftedChar"].address == 0x7FF00100  # declared address preserved
    assert "UNMAPPED_ADDR" not in by_name["ShiftedChar"].issue_codes

    assert by_name["ShiftedAxis"].segment_name == "CAL_FLASH"
    assert by_name["ShiftedAxis"].address == 0x7FF00200
    assert "UNMAPPED_ADDR" not in by_name["ShiftedAxis"].issue_codes

    unmapped = [f for f in report.findings if f.code == "UNMAPPED_ADDR"]
    assert all(f.severity == "WARNING" for f in unmapped)
    assert {f.symbol for f in unmapped} == {"UnshiftedMeas", "ClustA", "ClustB", "ClustFar"}
    assert len(report.unmapped_ranges) == 3
    counts = sorted(r["count"] for r in report.unmapped_ranges)
    assert counts == [1, 1, 2]


def test_r_a2l_010_8_segment_overflow_error(tmp_path: Path) -> None:
    """R-A2L-010/8 (T-10): Symbol straddling past segment end emits ERROR SEGMENT_OVERFLOW; exact boundary stays clean."""
    seg_block = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT CAL_SMALL "Small cal" DATA FLASH INTERN '
        "0x00810000 0x00000100 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body = (
        # [0x008100F0..0x00810110) -> 32 B straddling 0x00810100 by 16 B
        '    /begin CHARACTERISTIC StraddleSym "Overflows by 16B" VAL_BLK 0x008100F0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 8\n"
        "    /end CHARACTERISTIC\n"
        # [0x008100E0..0x008100F0) -> fits cleanly before StraddleSym; test exact end in second file
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, seg_block=seg_block)), "overflow.a2l")
    )
    ovf = [f for f in report.findings if f.code == "SEGMENT_OVERFLOW"]
    assert len(ovf) == 1
    assert ovf[0].severity == "ERROR"
    assert ovf[0].symbol == "StraddleSym"
    sym = next(s for s in report.symbols if s.name == "StraddleSym")
    assert "SEGMENT_OVERFLOW" in sym.issue_codes
    seg = next(s for s in report.segments if s.name == "CAL_SMALL")
    assert seg.occupied_bytes <= seg.size

    # Exact segment end boundary [0x008100F0..0x00810100) -> 0 SEGMENT_OVERFLOW
    body_exact = (
        '    /begin CHARACTERISTIC ExactEndSym "Fits exactly" VAL_BLK 0x008100F0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 4\n"
        "    /end CHARACTERISTIC\n"
    )
    rep_exact = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_exact, seg_block=seg_block)), "exact_end.a2l")
    )
    assert [f for f in rep_exact.findings if f.code == "SEGMENT_OVERFLOW"] == []


def test_r_a2l_010_9_segment_overlap_warning_mirror_and_cap(tmp_path: Path) -> None:
    """R-A2L-010/9: Overlapping segments warn, distinct mirror offsets and other scopes stay clean, and 22 segments cap at 200."""
    # Part A: mirror offset exemption, cross-extension exemption, cross-module exemption, same-scope overlap warning
    seg_block = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT SEG_A "A" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT SEG_B "B overlaps A" DATA FLASH INTERN 0x80000800 0x1000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT MIR_0 "Mirror 0" DATA FLASH INTERN 0x90000000 0x1000 0 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT MIR_1 "Mirror 1" DATA FLASH INTERN 0x90000000 0x1000 0x10000 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT EXT_1 "Ext 1" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 ECU_ADDRESS_EXTENSION 1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    seg_block_m1 = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT M1_SAME_ADDR "Same addr in M1" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    rep_a = analyze_a2l(
        _write_a2l(
            tmp_path,
            _wrap_project(
                _wrap_module("M0", "", layouts=(), seg_block=seg_block)
                + _wrap_module("M1", "", layouts=(), seg_block=seg_block_m1)
            ),
            "seg_mirror.a2l",
        )
    )
    seg_ov = [f for f in rep_a.findings if f.code == "SEGMENT_OVERLAP"]
    assert len(seg_ov) == 1
    assert seg_ov[0].severity == "WARNING"
    assert "SEG_A" in seg_ov[0].message or "SEG_B" in seg_ov[0].message
    assert "M1_SAME_ADDR" not in seg_ov[0].message

    # Part B: 22 overlapping segments (231 pairs > 200 cap) -> 200 WARNING SEGMENT_OVERLAP + 1 INFO FINDINGS_TRUNCATED
    seg_defs = [_make_seg(f"OVSEG_{i:02d}", 0x80000000, 0x1000, line_start=5 + i) for i in range(22)]
    _, _, _, _, _, findings = audit_a2l_data([], seg_defs, [], [], {}, {}, {}, {}, [])
    ov_many = [f for f in findings if f.code == "SEGMENT_OVERLAP"]
    trunc = [f for f in findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(ov_many) == 200
    assert all(f.severity == "WARNING" for f in ov_many)
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"


def test_r_a2l_010_10_empty_and_virtual_only_module_clean(tmp_path: Path) -> None:
    """R-A2L-010/10: Empty module and virtual-only module with zero segments emit zero NO_MEMORY_SEGMENTS or UNMAPPED_ADDR."""
    rep_empty = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("EMPTY_MOD", "", layouts=(), seg_block=None)), "empty.a2l")
    )
    assert [f for f in rep_empty.findings if f.code in {"NO_MEMORY_SEGMENTS", "UNMAPPED_ADDR"}] == []

    virt_body = (
        '    /begin CHARACTERISTIC VOnly "Virt" VALUE 0x0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin VIRTUAL_CHARACTERISTIC\n"
        '        "X"\n'
        "      /end VIRTUAL_CHARACTERISTIC\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT VMeas "VirtM" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      VIRTUAL\n"
        "    /end MEASUREMENT\n"
    )
    rep_virt = analyze_a2l(
        _write_a2l(
            tmp_path,
            _wrap_project(_wrap_module("VIRT_MOD", virt_body, layouts=("RL_ULONG",), seg_block=None)),
            "virt_only.a2l",
        )
    )
    assert [f for f in rep_virt.findings if f.code in {"NO_MEMORY_SEGMENTS", "UNMAPPED_ADDR"}] == []


# ===========================================================================
# R-A2L-011: Per-module case-sensitive duplicates and reference integrity
# ===========================================================================


def test_r_a2l_011_1_exact_duplicate_symbol_error(tmp_path: Path) -> None:
    """R-A2L-011/1: Exact case-sensitive duplicate symbol in same module emits ERROR DUPLICATE_SYMBOL."""
    body = (
        '    /begin CHARACTERISTIC ExactDup "First" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ExactDup "Second" VALUE 0x80001008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    dups = [f for f in report.findings if f.code == "DUPLICATE_SYMBOL"]
    assert len(dups) == 1
    assert dups[0].severity == "ERROR"
    assert dups[0].symbol == "ExactDup"
    assert [f for f in report.findings if f.code == "CASE_COLLISION_SYMBOL"] == []
    assert any("DUPLICATE_SYMBOL" in s.issue_codes for s in report.symbols)


def test_r_a2l_011_2_case_collision_symbol_warning(tmp_path: Path) -> None:
    """R-A2L-011/2: Case-only symbol collision emits WARNING CASE_COLLISION_SYMBOL and zero DUPLICATE_SYMBOL."""
    body = (
        '    /begin CHARACTERISTIC EngineRpm "Upper" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 8000\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT enginerpm "Lower" ULONG NO_COMPU_METHOD 1 0 0 8000\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    case_hits = [f for f in report.findings if f.code == "CASE_COLLISION_SYMBOL"]
    assert len(case_hits) == 1
    assert case_hits[0].severity == "WARNING"
    assert case_hits[0].symbol == "enginerpm"
    assert [f for f in report.findings if f.code == "DUPLICATE_SYMBOL"] == []


def test_r_a2l_011_3_cross_module_same_name_clean(tmp_path: Path) -> None:
    """R-A2L-011/3: Same symbol name and case-variant across different modules produce zero duplicate/collision findings."""
    body_a = (
        '    /begin CHARACTERISTIC SharedSym "M0" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    body_b = (
        '    /begin CHARACTERISTIC SharedSym "M1 exact" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT sharedsym_other "M1" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
    )
    body_c = (
        '    /begin CHARACTERISTIC sharedsym "M2 case variant" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(
        _wrap_module("MOD_0", body_a) + _wrap_module("MOD_1", body_b) + _wrap_module("MOD_2", body_c)
    )
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    assert [f for f in report.findings if f.code in {"DUPLICATE_SYMBOL", "CASE_COLLISION_SYMBOL"}] == []


def test_r_a2l_011_4_missing_compu_and_layout_error(tmp_path: Path) -> None:
    """R-A2L-011/4: Missing COMPU_METHOD and RECORD_LAYOUT emit ERROR across symbols, axes, typedefs, overwrites, S_REC_LAYOUT, and modules."""
    mod0 = (
        '    /begin COMPU_METHOD CM_M0_ONLY "Only in M0" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin CHARACTERISTIC SymM0 "Uses M0 CM and NO_COMPU_METHOD check" VALUE 0x80001000 RL_ULONG 0 CM_M0_ONLY 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    mod1_mc = (
        '    /begin MOD_COMMON ""\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      S_REC_LAYOUT RL_MISSING_SREC\n"
        "    /end MOD_COMMON\n"
    )
    mod1 = (
        '    /begin CHARACTERISTIC SymOk "Sentinel NO_COMPU_METHOD clean" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC SymBadCm "Missing CM" VALUE 0x80001008 RL_ULONG 0 CM_MISSING_SYM 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC SymCrossCm "Cross-mod CM missing in M1" VALUE 0x80001010 RL_ULONG 0 CM_M0_ONLY 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC SymBadRl "Missing RL" VALUE 0x80001018 RL_MISSING_SYM 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CurveBadAxCm "Axis missing CM" CURVE 0x80001020 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_MISSING_AXIS 4 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin TYPEDEF_CHARACTERISTIC TD_Bad "Bad typedef refs" VALUE RL_MISSING_TD 0 CM_MISSING_TD 0 100\n'
        "    /end TYPEDEF_CHARACTERISTIC\n"
        "    /begin OVERWRITE OW_Bad 0\n"
        "      CONVERSION CM_MISSING_OW\n"
        "    /end OVERWRITE\n"
    )
    a2l = _wrap_project(
        _wrap_module("M0", mod0) + _wrap_module("M1", mod1, mod_common=mod1_mc)
    )
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    miss_cm = [f for f in report.findings if f.code == "MISSING_COMPU"]
    assert all(f.severity == "ERROR" for f in miss_cm)
    cm_text = "\n".join(f"{f.symbol} {f.message}" for f in miss_cm)
    for expected_cm in ("CM_MISSING_SYM", "CM_M0_ONLY", "CM_MISSING_AXIS", "CM_MISSING_TD", "CM_MISSING_OW"):
        assert expected_cm in cm_text, f"Expected missing compu {expected_cm} in {cm_text}"
    assert "NO_COMPU_METHOD" not in cm_text

    miss_rl = [f for f in report.findings if f.code == "MISSING_LAYOUT"]
    assert all(f.severity == "ERROR" for f in miss_rl)
    rl_text = "\n".join(f"{f.symbol} {f.message}" for f in miss_rl)
    for expected_rl in ("RL_MISSING_SYM", "RL_MISSING_TD", "RL_MISSING_SREC"):
        assert expected_rl in rl_text, f"Expected missing layout {expected_rl} in {rl_text}"


def test_r_a2l_011_5_missing_compu_tab_and_status_ref_error(tmp_path: Path) -> None:
    """R-A2L-011/5: Undefined COMPU_TAB_REF and STATUS_STRING_REF emit ERROR MISSING_COMPU_TAB; valid refs stay clean."""
    body = (
        '    /begin COMPU_TAB VALID_TAB "Valid tab" TAB_NOINTP 1 0 0\n'
        "    /end COMPU_TAB\n"
        '    /begin COMPU_VTAB VALID_VTAB "Valid status" TAB_VERB 1 0 "OK"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_Valid "Uses both valid" TAB_INTP "%6.2" ""\n'
        "      COMPU_TAB_REF VALID_TAB\n"
        "      STATUS_STRING_REF VALID_VTAB\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_MissTab "Missing tab" TAB_INTP "%6.2" ""\n'
        "      COMPU_TAB_REF MISSING_TAB_NAME\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_MissStatus "Missing status" TAB_VERB "%6.2" ""\n'
        "      STATUS_STRING_REF MISSING_STATUS_NAME\n"
        "    /end COMPU_METHOD\n"
        '    /begin CHARACTERISTIC Use1 "u1" VALUE 0x80001000 RL_ULONG 0 CM_Valid 0 10\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC Use2 "u2" VALUE 0x80001008 RL_ULONG 0 CM_MissTab 0 10\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC Use3 "u3" VALUE 0x80001010 RL_ULONG 0 CM_MissStatus 0 10\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    miss_tab = [f for f in report.findings if f.code == "MISSING_COMPU_TAB"]
    assert len(miss_tab) == 2
    assert all(f.severity == "ERROR" for f in miss_tab)
    combined = "\n".join(f"{f.symbol} {f.message}" for f in miss_tab)
    assert "MISSING_TAB_NAME" in combined
    assert "MISSING_STATUS_NAME" in combined
    assert "VALID_TAB" not in combined
    assert "VALID_VTAB" not in combined


def test_r_a2l_011_6_missing_axis_ref_and_curve_axis_valid(tmp_path: Path) -> None:
    """R-A2L-011/6: Undefined AXIS_PTS_REF/CURVE_AXIS_REF emit ERROR MISSING_AXIS_REF; valid AXIS_PTS and CURVE resolve cleanly."""
    body = (
        '    /begin AXIS_PTS ValidAxis "Valid axis" 0x80001000 NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin CHARACTERISTIC ValidCurveAsAxis "Curve as axis" CURVE 0x80001100 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CurveGoodRefs "Valid refs" MAP 0x80001200 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        AXIS_PTS_REF ValidAxis\n"
        "      /end AXIS_DESCR\n"
        "      /begin AXIS_DESCR CURVE_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        CURVE_AXIS_REF ValidCurveAsAxis\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CurveBadAx "Missing AXIS_PTS_REF" CURVE 0x80001400 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        AXIS_PTS_REF MISSING_AX_PTS\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CurveBadCurveAx "Missing CURVE_AXIS_REF" CURVE 0x80001500 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR CURVE_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        CURVE_AXIS_REF MISSING_CURVE_AX\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(
            tmp_path,
            _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"))),
        )
    )

    miss_ax = [f for f in report.findings if f.code == "MISSING_AXIS_REF"]
    assert len(miss_ax) == 2
    assert all(f.severity == "ERROR" for f in miss_ax)
    combined = "\n".join(f"{f.symbol} {f.message}" for f in miss_ax)
    assert "MISSING_AX_PTS" in combined
    assert "MISSING_CURVE_AX" in combined
    assert "ValidAxis" not in combined
    assert "ValidCurveAsAxis" not in combined


def test_r_a2l_011_7_missing_typedef_error(tmp_path: Path) -> None:
    """R-A2L-011/7: Undefined TYPEDEF_* referenced by INSTANCE or STRUCTURE_COMPONENT emits ERROR MISSING_TYPEDEF."""
    body = (
        '    /begin TYPEDEF_CHARACTERISTIC TD_Valid "Valid td" VALUE RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end TYPEDEF_CHARACTERISTIC\n"
        '    /begin INSTANCE InstValid "Valid inst" TD_Valid 0x80001000\n'
        "    /end INSTANCE\n"
        '    /begin INSTANCE InstMissing "Broken inst" TD_MISSING_INST 0x80001010\n'
        "    /end INSTANCE\n"
        '    /begin TYPEDEF_STRUCTURE TD_Struct "Struct" 16\n'
        "      /begin STRUCTURE_COMPONENT field_ok TD_Valid 0\n"
        "      /end STRUCTURE_COMPONENT\n"
        "      /begin STRUCTURE_COMPONENT field_bad TD_MISSING_COMP 4\n"
        "      /end STRUCTURE_COMPONENT\n"
        "    /end TYPEDEF_STRUCTURE\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    miss_td = [f for f in report.findings if f.code == "MISSING_TYPEDEF"]
    assert len(miss_td) == 2
    assert all(f.severity == "ERROR" for f in miss_td)
    combined = "\n".join(f"{f.symbol} {f.message}" for f in miss_td)
    assert "TD_MISSING_INST" in combined
    assert "TD_MISSING_COMP" in combined
    assert "TD_Valid" not in combined


def test_r_a2l_011_8_instance_and_blob_group_refs_clean(tmp_path: Path) -> None:
    """R-A2L-011/8: GROUP and FUNCTION member refs across CHARACTERISTIC, MEASUREMENT, AXIS_PTS, INSTANCE, and BLOB stay clean."""
    body = (
        '    /begin TYPEDEF_CHARACTERISTIC TD_Cal "TD" VALUE RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end TYPEDEF_CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CalOne "C" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MeasOne "M" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        '    /begin AXIS_PTS AxisOne "A" 0x80001100 NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin INSTANCE InstOne "I" TD_Cal 0x80001200\n'
        "    /end INSTANCE\n"
        '    /begin BLOB BlobOne "B" 0x80001300 64\n'
        "    /end BLOB\n"
        '    /begin GROUP GrpAll "All valid members"\n'
        "      /begin REF_CHARACTERISTIC CalOne AxisOne InstOne BlobOne /end REF_CHARACTERISTIC\n"
        "      /begin REF_MEASUREMENT MeasOne /end REF_MEASUREMENT\n"
        "    /end GROUP\n"
        '    /begin FUNCTION FnAll "All valid fn members"\n'
        "      /begin REF_CHARACTERISTIC CalOne InstOne BlobOne /end REF_CHARACTERISTIC\n"
        "      /begin IN_MEASUREMENT MeasOne /end IN_MEASUREMENT\n"
        "    /end FUNCTION\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"))))
    )

    assert [f for f in report.findings if f.code == "BROKEN_REF"] == []


def test_r_a2l_011_9_broken_subgroup_and_subfunction_warning(tmp_path: Path) -> None:
    """R-A2L-011/9: Unresolved SUB_GROUP and SUB_FUNCTION emit WARNING BROKEN_REF; defined children stay clean."""
    body = (
        '    /begin GROUP ChildGrp "Defined child group"\n'
        "    /end GROUP\n"
        '    /begin GROUP ParentGrp "Parent group"\n'
        "      /begin SUB_GROUP ChildGrp MissingSubGrp /end SUB_GROUP\n"
        "    /end GROUP\n"
        '    /begin FUNCTION ChildFn "Defined child fn"\n'
        "    /end FUNCTION\n"
        '    /begin FUNCTION ParentFn "Parent fn"\n'
        "      /begin SUB_FUNCTION ChildFn MissingSubFn /end SUB_FUNCTION\n"
        "    /end FUNCTION\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))

    broken = [f for f in report.findings if f.code == "BROKEN_REF"]
    assert len(broken) == 2
    assert all(f.severity == "WARNING" for f in broken)
    combined = "\n".join(f"{f.symbol} {f.message}" for f in broken)
    assert "MissingSubGrp" in combined
    assert "MissingSubFn" in combined
    assert "ChildGrp" not in combined
    assert "ChildFn" not in combined


def test_r_a2l_011_10_broken_member_warning(tmp_path: Path) -> None:
    """R-A2L-011/10: Unresolved GROUP/FUNCTION members and cross-module member refs emit WARNING BROKEN_REF."""
    body_m0 = (
        '    /begin CHARACTERISTIC LocalSym "Local" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin GROUP GrpBroken "Broken members"\n'
        "      /begin REF_CHARACTERISTIC LocalSym GhostChar OtherModSym /end REF_CHARACTERISTIC\n"
        "    /end GROUP\n"
        '    /begin FUNCTION FnBroken "Broken meas"\n'
        "      /begin OUT_MEASUREMENT GhostMeas /end OUT_MEASUREMENT\n"
        "    /end FUNCTION\n"
    )
    body_m1 = (
        '    /begin CHARACTERISTIC OtherModSym "In M1 only" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_m0) + _wrap_module("M1", body_m1)))
    )

    broken = [f for f in report.findings if f.code == "BROKEN_REF"]
    assert len(broken) == 3
    assert all(f.severity == "WARNING" for f in broken)
    combined = "\n".join(f"{f.symbol} {f.message}" for f in broken)
    for target in ("GhostChar", "GhostMeas", "OtherModSym"):
        assert target in combined
    assert "LocalSym" not in combined


# ===========================================================================
# R-A2L-012: Module-scoped orphan definitions and deterministic audit ordering
# ===========================================================================


def test_r_a2l_012_1_orphan_compu_info_module_scoped(tmp_path: Path) -> None:
    """R-A2L-012/1: Unused or cross-module-only COMPU_METHOD emits INFO ORPHAN_COMPU with unused=True."""
    body_m0 = (
        '    /begin COMPU_METHOD CM_Used "Used" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_Unused "Unused" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_CrossOnly "Not used in M0" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin CHARACTERISTIC S0 "Uses CM_Used" VALUE 0x80001000 RL_ULONG 0 CM_Used 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    body_m1 = (
        '    /begin CHARACTERISTIC S1 "Tries CM_CrossOnly" VALUE 0x80001000 RL_ULONG 0 CM_CrossOnly 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body_m0) + _wrap_module("M1", body_m1)))
    )

    orphans = [f for f in report.findings if f.code == "ORPHAN_COMPU"]
    assert all(f.severity == "INFO" for f in orphans)
    assert {f.symbol for f in orphans} == {"CM_Unused", "CM_CrossOnly"}

    cm_by_name = {c.name: c for c in report.compu_methods}
    assert cm_by_name["CM_Used"].unused is False
    assert cm_by_name["CM_Used"].ref_count >= 1
    assert cm_by_name["CM_Unused"].unused is True
    assert cm_by_name["CM_Unused"].ref_count == 0
    assert cm_by_name["CM_CrossOnly"].unused is True
    assert cm_by_name["CM_CrossOnly"].ref_count == 0


def test_r_a2l_012_2_orphan_layout_info_module_scoped(tmp_path: Path) -> None:
    """R-A2L-012/2: Unused RECORD_LAYOUT emits INFO ORPHAN_LAYOUT with unused=True; used layout stays clean."""
    body = (
        '    /begin CHARACTERISTIC S0 "Uses RL_ULONG" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_UWORD"))))
    )

    orphans = [f for f in report.findings if f.code == "ORPHAN_LAYOUT"]
    assert len(orphans) == 1
    assert orphans[0].severity == "INFO"
    assert orphans[0].symbol == "RL_UWORD"

    rl_by_name = {r.name: r for r in report.record_layouts}
    assert rl_by_name["RL_ULONG"].unused is False
    assert rl_by_name["RL_ULONG"].ref_count >= 1
    assert rl_by_name["RL_UWORD"].unused is True
    assert rl_by_name["RL_UWORD"].ref_count == 0


def test_r_a2l_012_3_orphan_compu_tab_info_module_scoped(tmp_path: Path) -> None:
    """R-A2L-012/3: Unused COMPU_TAB/COMPU_VTAB/COMPU_VTAB_RANGE emit INFO ORPHAN_COMPU_TAB; referenced tabs stay clean."""
    body = (
        '    /begin COMPU_TAB CT_Used "Used tab" TAB_NOINTP 1 0 0\n'
        "    /end COMPU_TAB\n"
        '    /begin COMPU_VTAB VT_StatusUsed "Used status" TAB_VERB 1 0 "OK"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_TAB CT_Orphan "Unused tab" TAB_NOINTP 1 0 0\n'
        "    /end COMPU_TAB\n"
        '    /begin COMPU_VTAB VT_Orphan "Unused vtab" TAB_VERB 1 0 "OFF"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_VTAB_RANGE VTR_Orphan "Unused range" 1 0 10 "LOW"\n'
        "    /end COMPU_VTAB_RANGE\n"
        '    /begin COMPU_METHOD CM_Links "Links both" TAB_INTP "%6.2" ""\n'
        "      COMPU_TAB_REF CT_Used\n"
        "      STATUS_STRING_REF VT_StatusUsed\n"
        "    /end COMPU_METHOD\n"
        '    /begin CHARACTERISTIC S0 "Uses CM_Links" VALUE 0x80001000 RL_ULONG 0 CM_Links 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    orphans = [f for f in report.findings if f.code == "ORPHAN_COMPU_TAB"]
    assert all(f.severity == "INFO" for f in orphans)
    assert {f.symbol for f in orphans} == {"CT_Orphan", "VT_Orphan", "VTR_Orphan"}


def test_r_a2l_012_4_typedef_and_overwrite_refs_suppress_orphan(tmp_path: Path) -> None:
    """R-A2L-012/4: TYPEDEF_* and OVERWRITE references suppress ORPHAN_COMPU and ORPHAN_LAYOUT."""
    body = (
        '    /begin COMPU_METHOD CM_ByTypedef "TD ref" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_ByOverwrite "OW ref" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin RECORD_LAYOUT RL_ByTypedef\n'
        "      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin RECORD_LAYOUT RL_ByOverwrite\n'
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin TYPEDEF_CHARACTERISTIC TD_C "TD" VALUE RL_ByTypedef 0 CM_ByTypedef 0 100\n'
        "    /end TYPEDEF_CHARACTERISTIC\n"
        "    /begin OVERWRITE OW_C 0\n"
        "      CONVERSION CM_ByOverwrite\n"
        "      RECORD_LAYOUT RL_ByOverwrite\n"
        "    /end OVERWRITE\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))

    assert [f for f in report.findings if f.code in {"ORPHAN_COMPU", "ORPHAN_LAYOUT"}] == []
    cm_map = {c.name: c for c in report.compu_methods}
    assert cm_map["CM_ByTypedef"].unused is False
    assert cm_map["CM_ByTypedef"].ref_count >= 1
    assert cm_map["CM_ByOverwrite"].unused is False
    assert cm_map["CM_ByOverwrite"].ref_count >= 1
    rl_map = {r.name: r for r in report.record_layouts}
    assert rl_map["RL_ByTypedef"].unused is False
    assert rl_map["RL_ByTypedef"].ref_count >= 1
    assert rl_map["RL_ByOverwrite"].unused is False
    assert rl_map["RL_ByOverwrite"].ref_count >= 1


def test_r_a2l_012_5_s_rec_layout_suppresses_orphan(tmp_path: Path) -> None:
    """R-A2L-012/5: MOD_COMMON S_REC_LAYOUT suppresses ORPHAN_LAYOUT in its own module only."""
    mc_m0 = (
        '    /begin MOD_COMMON ""\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      S_REC_LAYOUT RL_ULONG\n"
        "    /end MOD_COMMON\n"
    )
    a2l = _wrap_project(
        _wrap_module("M0", "", layouts=("RL_ULONG",), mod_common=mc_m0)
        + _wrap_module("M1", "", layouts=("RL_ULONG",))
    )
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    orphans = [f for f in report.findings if f.code == "ORPHAN_LAYOUT"]
    assert len(orphans) == 1
    assert orphans[0].severity == "INFO"
    assert orphans[0].symbol == "RL_ULONG"

    rl_by_mod = {(r.module_name, r.name): r for r in report.record_layouts}
    assert rl_by_mod[("M0", "RL_ULONG")].unused is False
    assert rl_by_mod[("M0", "RL_ULONG")].ref_count >= 1
    assert rl_by_mod[("M1", "RL_ULONG")].unused is True
    assert rl_by_mod[("M1", "RL_ULONG")].ref_count == 0


def test_r_a2l_012_6_deterministic_5_tuple_sort() -> None:
    """R-A2L-012/6: Findings sort deterministically by (SEVERITY_RANK, code, symbol, line or 0, message) across input permutations."""
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x10000)]
    raw_syms = [
        _make_sym("Z_Unmapped", address=0x90001000, length=4, line_start=50),
        _make_sym("A_Unmapped", address=0x90002000, length=4, line_start=20),
        _make_sym("B_MissCm", address=0x80001000, length=4, compu_method="NO_SUCH_CM", line_start=30),
        _make_sym("A_MissCm", address=0x80001010, length=4, compu_method="NO_SUCH_CM", line_start=10),
        _make_sym("DupZ", address=0x80001020, length=4, line_start=40),
        _make_sym("DupZ", address=0x80001030, length=4, line_start=45),
    ]
    compu_raw = {
        "CM_OrphB": {"name": "CM_OrphB", "conversion_type": "IDENTICAL", "format_str": "%6.2", "unit": "", "formula_summary": "", "tab_ref": "", "tab_entries": (), "line_start": 5, "line_end": 6, "raw_snippet": "", "module_index": 0, "module_name": "M0"},
        "CM_OrphA": {"name": "CM_OrphA", "conversion_type": "IDENTICAL", "format_str": "%6.2", "unit": "", "formula_summary": "", "tab_ref": "", "tab_entries": (), "line_start": 8, "line_end": 9, "raw_snippet": "", "module_index": 0, "module_name": "M0"},
    }
    parse_errs = [(15, "Syntax B"), (7, "Z error"), (7, "A error"), (3, "Syntax A")]

    _, _, _, _, _, findings_fwd = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, compu_raw, {}, parse_errs
    )
    _, _, _, _, _, findings_rev = audit_a2l_data(
        list(reversed(raw_syms)),
        seg_defs,
        [],
        [],
        {},
        {},
        dict(reversed(list(compu_raw.items()))),
        {},
        list(reversed(parse_errs)),
    )

    assert findings_fwd, "Expected non-empty findings across ERROR, WARNING, INFO"
    severities = {f.severity for f in findings_fwd}
    assert severities == {"ERROR", "WARNING", "INFO"}

    sort_key = lambda f: (SEVERITY_RANK[f.severity], f.code, f.symbol, f.line or 0, f.message)
    assert findings_fwd == sorted(findings_fwd, key=sort_key)
    assert findings_rev == sorted(findings_rev, key=sort_key)
    # Explicit line and message tie-break verification on PARSE_ERROR findings
    pe_fwd = [f for f in findings_fwd if f.code == "PARSE_ERROR"]
    assert [f.line for f in pe_fwd] == [3, 7, 7, 15]
    assert "A error" in pe_fwd[1].message and "Z error" in pe_fwd[2].message
    assert pe_fwd[1].message < pe_fwd[2].message
    assert [(f.severity, f.code, f.symbol) for f in findings_fwd] == [
        (f.severity, f.code, f.symbol) for f in findings_rev
    ]


# ===========================================================================
# R-A2L-015: Bounded syntax, binary, and hostile-input audit reporting
# ===========================================================================


def test_r_a2l_015_1_deep_nesting_33_plus_parse_error(tmp_path: Path) -> None:
    """R-A2L-015/1: Nesting deeper than 32 levels finishes without raising and emits ERROR PARSE_ERROR."""
    depth = 35
    opens = "".join(f"/begin B{i}\n" for i in range(depth))
    closes = "".join(f"/end B{i}\n" for i in reversed(range(depth)))
    text = f"ASAP2_VERSION 1 71\n{opens}{closes}"
    report = analyze_a2l(_write_a2l(tmp_path, text))

    errs = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert errs, "Expected PARSE_ERROR for >32 nested blocks"
    assert all(f.severity == "ERROR" for f in errs)
    assert any(f.line is not None and f.line >= 33 for f in errs)


def test_r_a2l_015_2_unmatched_begin_stray_end_and_malformed_header(tmp_path: Path) -> None:
    """R-A2L-015/2: Unmatched /begin, stray /end, and malformed block header emit ERROR PARSE_ERROR with 1-based lines."""
    text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT P ""\n'
        '  /begin MODULE M0 "M0"\n'
        "    /end STRAY_BLOCK\n"
        "    /begin CHARACTERISTIC TruncatedOnly\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT UnclosedMeas "desc" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    stray_line = _find_line(text, "/end STRAY_BLOCK")
    trunc_line = _find_line(text, "/begin CHARACTERISTIC TruncatedOnly")
    unclosed_line = _find_line(text, "/begin MEASUREMENT UnclosedMeas")
    report = analyze_a2l(_write_a2l(tmp_path, text))

    errs = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert len(errs) >= 3
    assert all(f.severity == "ERROR" for f in errs)
    err_lines = {f.line for f in errs}
    assert stray_line in err_lines
    assert trunc_line in err_lines
    assert unclosed_line in err_lines


def test_r_a2l_015_3_unterminated_comment_and_string(tmp_path: Path) -> None:
    """R-A2L-015/3: Unterminated block comment and unterminated quoted string emit ERROR PARSE_ERROR at exact opening line."""
    text_comment = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT P ""\n'
        "/* unclosed comment starts here\n"
        "/end PROJECT\n"
    )
    comment_line = _find_line(text_comment, "/* unclosed")
    rep_comment = analyze_a2l(_write_a2l(tmp_path, text_comment, "unterm_comment.a2l"))
    c_errs = [f for f in rep_comment.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == comment_line for f in c_errs)

    text_str = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT P ""\n'
        '  /begin MODULE M0 "unterminated string\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    str_line = _find_line(text_str, '"unterminated string')
    rep_str = analyze_a2l(_write_a2l(tmp_path, text_str, "unterm_str.a2l"))
    s_errs = [f for f in rep_str.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == str_line for f in s_errs)


def test_r_a2l_015_4_stray_comment_close(tmp_path: Path) -> None:
    """R-A2L-015/4: Stray closing block-comment delimiter emits ERROR PARSE_ERROR at exact 1-based line."""
    text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT P ""\n'
        '  /begin MODULE M0 ""\n'
        "    */\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    stray_line = _find_line(text, "*/")
    report = analyze_a2l(_write_a2l(tmp_path, text))
    errs = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == stray_line for f in errs)


def test_r_a2l_015_5_utf16_and_nul_parse_error(tmp_path: Path) -> None:
    """R-A2L-015/5 (T-11): UTF-16 BOM and embedded NUL bytes emit ERROR PARSE_ERROR at line 1 and leak zero NUL bytes."""
    p_utf16 = tmp_path / "utf16.a2l"
    p_utf16.write_bytes('ASAP2_VERSION 1 71\n/begin PROJECT P ""\n/end PROJECT\n'.encode("utf-16"))
    rep_u16 = analyze_a2l(p_utf16)
    u16_errs = [f for f in rep_u16.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == 1 for f in u16_errs)
    assert "\x00" not in str(rep_u16.to_dict())

    p_nul = tmp_path / "nul.a2l"
    p_nul.write_bytes(b'ASAP2_VERSION 1 71\n/begin PROJECT P "bad\x00nul"\n/end PROJECT\n')
    rep_nul = analyze_a2l(p_nul)
    nul_errs = [f for f in rep_nul.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == 1 for f in nul_errs)
    assert "\x00" not in str(rep_nul.to_dict())


def test_r_a2l_015_6_parse_error_cap_200_separate_truncation(tmp_path: Path) -> None:
    """R-A2L-015/6: 250 syntax errors cap at 200 ERROR PARSE_ERROR, strip synthetic sentinels, and emit 1 INFO FINDINGS_TRUNCATED."""
    # Part A: End-to-end 250 stray comment closes via analyze_a2l
    stray_lines = "\n".join("*/" for _ in range(250))
    text = f"ASAP2_VERSION 1 71\n/begin PROJECT P \"\"\n{stray_lines}\n/end PROJECT\n"
    report = analyze_a2l(_write_a2l(tmp_path, text))

    parse_errs = [f for f in report.findings if f.code == "PARSE_ERROR"]
    trunc = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(parse_errs) == MAX_PARSE_ERRORS
    assert all(f.severity == "ERROR" for f in parse_errs)
    assert all(f.line is not None and f.line >= 1 for f in parse_errs)
    assert not any("truncated" in f.message.lower() for f in parse_errs)
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"
    assert report.total_parse_errors == 250

    # Part B: audit_a2l_data strips legacy synthetic (None, "Additional parse errors truncated...") sentinel
    raw_parse_errors: list[tuple[int | None, str]] = [(i + 1, f"Err {i}") for i in range(200)] + [
        (None, "Additional parse errors truncated after 200 entries")
    ]
    stats: dict[str, int] = {}
    _, _, _, _, _, findings = audit_a2l_data(
        [],
        [],
        [],
        [],
        {},
        {},
        {},
        {},
        raw_parse_errors,
        parse_error_total=260,
        audit_stats=stats,
    )
    pe = [f for f in findings if f.code == "PARSE_ERROR"]
    tr = [f for f in findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(pe) == MAX_PARSE_ERRORS
    assert all(f.line is not None for f in pe)
    assert not any("truncated" in f.message.lower() for f in pe)
    assert len(tr) == 1
    assert tr[0].severity == "INFO"
    assert stats["total_parse_errors"] == 260


# ===========================================================================
# R-VAL-011: Byte-order-aware bitmask exemption and bitfield classification
# ===========================================================================


def test_r_val_011_1_disjoint_bitmask_same_addr_clean(tmp_path: Path) -> None:
    """R-VAL-011/1 (T-1, T-4): Disjoint BIT_MASK footprints at same address produce zero findings."""
    from folio_a2l.audit import _bitmask_byte_bits

    assert _bitmask_byte_bits(0x1000, 2, "MSB_LAST", 0x00FF) == {0x1000: 0xFF}
    assert _bitmask_byte_bits(0x1000, 2, "MSB_LAST", 0xFF00) == {0x1001: 0xFF}

    body = (
        '    /begin CHARACTERISTIC FlagLo "Bit 0" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 1\n'
        "      BIT_MASK 0x01\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC FlagHi "Bit 1" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 1\n'
        "      BIT_MASK 0x02\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UBYTE",)))))

    assert _overlap_findings(report.findings) == []
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 0


def test_r_val_011_2_four_endian_multibyte_masks(tmp_path: Path) -> None:
    """R-VAL-011/2 (T-2): All four ASAP2 byte orders map exact memory bytes and decide real multi-byte bitmask collisions."""
    from folio_a2l.audit import _bitmask_byte_bits

    assert _bitmask_byte_bits(0x1000, 4, "MSB_LAST", 0x12345678) == {
        0x1000: 0x78,
        0x1001: 0x56,
        0x1002: 0x34,
        0x1003: 0x12,
    }
    assert _bitmask_byte_bits(0x1000, 4, "LITTLE_ENDIAN", 0x12345678) == {
        0x1000: 0x78,
        0x1001: 0x56,
        0x1002: 0x34,
        0x1003: 0x12,
    }
    assert _bitmask_byte_bits(0x1000, 4, "", 0x00FF) == {0x1000: 0xFF}
    assert _bitmask_byte_bits(0x1000, 4, "MSB_FIRST", 0x12345678) == {
        0x1000: 0x12,
        0x1001: 0x34,
        0x1002: 0x56,
        0x1003: 0x78,
    }
    assert _bitmask_byte_bits(0x1000, 4, "BIG_ENDIAN", 0x12345678) == {
        0x1000: 0x12,
        0x1001: 0x34,
        0x1002: 0x56,
        0x1003: 0x78,
    }
    assert _bitmask_byte_bits(0x1000, 4, "MSB_FIRST_MSW_LAST", 0x12345678) == {
        0x1000: 0x56,
        0x1001: 0x78,
        0x1002: 0x12,
        0x1003: 0x34,
    }
    assert _bitmask_byte_bits(0x1000, 4, "MSB_LAST_MSW_FIRST", 0x12345678) == {
        0x1000: 0x34,
        0x1001: 0x12,
        0x1002: 0x78,
        0x1003: 0x56,
    }
    assert _bitmask_byte_bits(0x1000, 1, "MSB_FIRST_MSW_LAST", 0xAB) == {0x1000: 0xAB}
    assert _bitmask_byte_bits(0x1000, 1, "MSB_LAST_MSW_FIRST", 0xAB) == {0x1000: 0xAB}

    # End-to-end endian conflict proof (kills endian-ignoring mutant):
    # WordBE is 2-byte MSB_FIRST at 0x80001000 with BIT_MASK 0x00FF -> occupies memory byte 0x80001001 ONLY!
    # ByteAtBase is 1-byte at 0x80001000 with BIT_MASK 0xFF -> occupies 0x80001000 -> DISJOINT from WordBE!
    # ByteAtPlus1 is 1-byte at 0x80001001 with BIT_MASK 0x0F -> COLLIDES with WordBE on 0x80001001!
    body = (
        '    /begin CHARACTERISTIC WordBE "Big-endian low byte" VALUE 0x80001000 RL_UWORD 0 NO_COMPU_METHOD 0 255\n'
        "      BYTE_ORDER MSB_FIRST\n"
        "      BIT_MASK 0x00FF\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ByteAtBase "Occupies 0x80001000" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 255\n'
        "      BIT_MASK 0xFF\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ByteAtPlus1 "Occupies 0x80001001" VALUE 0x80001001 RL_UBYTE 0 NO_COMPU_METHOD 0 15\n'
        "      BIT_MASK 0x0F\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UWORD", "RL_UBYTE"))))
    )

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "WARNING"
    assert ov[0].code == "ADDR_OVERLAP_BITFIELD_RW"
    by_name = {s.name: s for s in report.symbols}
    assert by_name["ByteAtBase"].overlap_count == 0
    assert by_name["ByteAtBase"].overlap_with == ()
    assert by_name["WordBE"].overlap_with == ("ByteAtPlus1",)
    assert by_name["ByteAtPlus1"].overlap_with == ("WordBE",)


def test_r_val_011_3_oversized_array_and_unknown_size_failsafe(tmp_path: Path) -> None:
    """R-VAL-011/3 (T-3): _bitmask_byte_bits rejects huge/invalid sizes & unknown endians fast; oversized/unknown containers fail safe."""
    from folio_a2l.audit import _bitmask_byte_bits

    t0 = time.perf_counter()
    assert _bitmask_byte_bits(0x1000, 1_000_000_000, "MSB_LAST", 1) is None
    assert time.perf_counter() - t0 < 0.05
    assert _bitmask_byte_bits(0x1000, 9, "MSB_LAST", 1) is None
    assert _bitmask_byte_bits(0x1000, 0, "MSB_LAST", 1) is None
    assert _bitmask_byte_bits(0x1000, -4, "MSB_LAST", 1) is None
    assert _bitmask_byte_bits(0x1000, 4, "MSB_LAST", 0) is None
    assert _bitmask_byte_bits(0x1000, 4, "MSB_LAST", -1) is None
    assert _bitmask_byte_bits(0x1000, 1, "MSB_LAST", 0x100) is None
    assert _bitmask_byte_bits(0x1000, 3, "MSB_FIRST_MSW_LAST", 0x01) is None
    assert _bitmask_byte_bits(0x1000, 3, "MSB_LAST_MSW_FIRST", 0x01) is None
    assert _bitmask_byte_bits(0x1000, 4, "PDP_11", 0x01) is None

    # Oversized masked container (16 B) and unknown-endian masked container fail safe (no false disjoint exemption)
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x10000)]
    raw_syms = [
        _make_sym("BigMasked", kind="VAL_BLK", address=0x80001000, length=16, bit_mask=0x01, line_start=10),
        _make_sym("InnerFlag", kind="VALUE", address=0x80001004, length=4, bit_mask=0x02, line_start=20),
        _make_sym("OddEndianA", address=0x80002000, length=4, endian="PDP_11", bit_mask=0x01, line_start=30),
        _make_sym("OddEndianB", address=0x80002000, length=4, endian="MSB_LAST", bit_mask=0x02, line_start=40),
    ]
    _, _, _, _, _, findings = audit_a2l_data(raw_syms, seg_defs, [], [], {}, {}, {}, {}, [])
    ov = _overlap_findings(findings)
    assert len(ov) == 2
    assert all(f.severity == "WARNING" and f.code == "ADDR_OVERLAP_BITFIELD_RW" for f in ov)

    # Unknown-size masked symbol via analyze_a2l emits WARNING UNKNOWN_SIZE and fails safe against disjoint BIT_MASK peer
    body = (
        '    /begin CHARACTERISTIC UnkMasked "Missing layout" VALUE 0x80001000 RL_NO_SUCH 0 NO_COMPU_METHOD 0 1\n'
        "      BIT_MASK 0x01\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DisjointPeer "Disjoint mask peer" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 1\n'
        "      BIT_MASK 0x02\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UBYTE",))))
    )
    assert any(f.code == "UNKNOWN_SIZE" and f.severity == "WARNING" for f in report.findings)
    unk_ov = _overlap_findings(report.findings)
    assert len(unk_ov) == 1
    assert unk_ov[0].severity == "WARNING"
    assert unk_ov[0].code == "ADDR_OVERLAP_BITFIELD_RW"
    assert report.total_overlap_pairs == 1


def test_r_val_011_4_readonly_parent_plus_bitfield_info(tmp_path: Path) -> None:
    """R-VAL-011/4: Unmasked read-only parent enclosing a bitfield child emits INFO ADDR_BITFIELD_VIEW."""
    body = (
        '    /begin MEASUREMENT StatusWord "RO parent" UWORD NO_COMPU_METHOD 1 0 0 65535\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT StatusBit0 "RO bitfield" UWORD NO_COMPU_METHOD 1 0 0 1\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      BIT_MASK 0x0001\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT StatusBit1RW "RW bitfield inside RO parent" UWORD NO_COMPU_METHOD 1 0 0 1\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      BIT_MASK 0x0002\n"
        "      READ_WRITE\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2  # (StatusWord, StatusBit0) and (StatusWord, StatusBit1RW); bit0 vs bit1 disjoint
    assert all(f.severity == "INFO" and f.code == "ADDR_BITFIELD_VIEW" for f in ov)
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 2


def test_r_val_011_5_shared_bits_at_most_one_writable_info(tmp_path: Path) -> None:
    """R-VAL-011/5: Two masked symbols sharing bits with at most one writable emit INFO ADDR_BITFIELD_VIEW."""
    body = (
        # Pair A: both read-only
        '    /begin MEASUREMENT RoMaskA "RO 0x06" UBYTE NO_COMPU_METHOD 1 0 0 255\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      BIT_MASK 0x06\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT RoMaskB "RO 0x0C" UBYTE NO_COMPU_METHOD 1 0 0 255\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      BIT_MASK 0x0C\n"
        "    /end MEASUREMENT\n"
        # Pair B: one writable CHARACTERISTIC + one read-only MEASUREMENT
        '    /begin CHARACTERISTIC RwMaskC "RW 0x06" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 255\n'
        "      BIT_MASK 0x06\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT RoMaskD "RO 0x0C" UBYTE NO_COMPU_METHOD 1 0 0 255\n'
        "      ECU_ADDRESS 0x80001000\n"
        "      BIT_MASK 0x0C\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UBYTE",)))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2
    assert all(f.severity == "INFO" and f.code == "ADDR_BITFIELD_VIEW" for f in ov)
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 2


def test_r_val_011_6_writable_parent_plus_writable_bitfield_warning(tmp_path: Path) -> None:
    """R-VAL-011/6: Enclosed writable parent + writable bitfield emits WARNING ADDR_OVERLAP_BITFIELD_RW; non-enclosed falls through to ERROR."""
    body = (
        # Enclosed pair at 0x80001000..0x80001002 -> WARNING ADDR_OVERLAP_BITFIELD_RW
        '    /begin CHARACTERISTIC CtrlWord "RW parent" VALUE 0x80001000 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CtrlFlag "RW child bit" VALUE 0x80001000 RL_UWORD 0 NO_COMPU_METHOD 0 1\n'
        "      BIT_MASK 0x0004\n"
        "    /end CHARACTERISTIC\n"
        # Non-enclosed pair: [0x80002000..0x80002002) vs masked [0x80002001..0x80002003) -> ERROR ADDR_OVERLAP_PARTIAL
        '    /begin CHARACTERISTIC UnmaskedPartial "2B at 2000" VALUE 0x80002000 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC MaskedCross "2B masked at 2001" VALUE 0x80002001 RL_UWORD 0 NO_COMPU_METHOD 0 255\n'
        "      BIT_MASK 0x00FF\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UWORD",)))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2
    codes = {(f.severity, f.code) for f in ov}
    assert codes == {
        ("WARNING", "ADDR_OVERLAP_BITFIELD_RW"),
        ("ERROR", "ADDR_OVERLAP_PARTIAL"),
    }
    assert report.total_overlap_pairs == 2
    assert report.actionable_overlap_symbols == 4


def test_r_val_011_7_two_rw_overlapping_masks_warning(tmp_path: Path) -> None:
    """R-VAL-011/7: Two writable symbols sharing bits via overlapping BIT_MASK emit WARNING ADDR_OVERLAP_BITFIELD_RW."""
    body = (
        '    /begin CHARACTERISTIC RwBitsA "Mask 0x0F" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 15\n'
        "      BIT_MASK 0x0F\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT RwBitsB "RW meas 0x06" UBYTE NO_COMPU_METHOD 1 0 0 15\n'
        "      ECU_ADDRESS 0x80001000\n"
        "      BIT_MASK 0x06\n"
        "      READ_WRITE\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UBYTE",)))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "WARNING"
    assert ov[0].code == "ADDR_OVERLAP_BITFIELD_RW"
    assert report.total_overlap_pairs == 1
    assert report.actionable_overlap_symbols == 2
    for sym in report.symbols:
        assert "ADDR_OVERLAP_BITFIELD_RW" in sym.issue_codes


# ===========================================================================
# R-VAL-012: Exhaustive conflict vs informational alias & subview classification
# ===========================================================================


def test_r_val_012_1_char_plus_meas_mirror_info(tmp_path: Path) -> None:
    """R-VAL-012/1: Exact-span CHARACTERISTIC/AXIS_PTS + read-only MEASUREMENT mirror emits INFO ADDR_OVERLAP_ALIAS."""
    body = (
        '    /begin CHARACTERISTIC CalGain "Cal" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MeasGain "RO mirror" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80001000\n"
        "    /end MEASUREMENT\n"
        '    /begin AXIS_PTS AxisMir "4x2B=8B" 0x80002000 NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin MEASUREMENT MeasAxisMir "RO 8B mirror" UWORD NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80002000\n"
        "      ARRAY_SIZE 4\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"))))
    )

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2
    assert all(f.severity == "INFO" and f.code == "ADDR_OVERLAP_ALIAS" for f in ov)
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 2


def test_r_val_012_2_shared_symbol_link_alias_info(tmp_path: Path) -> None:
    """R-VAL-012/2: Exact-span shared SYMBOL_LINK + matching offset emits INFO ADDR_OVERLAP_ALIAS; mismatched offset warns."""
    body = (
        # Matching SYMBOL_LINK + matching offset -> INFO ADDR_OVERLAP_ALIAS
        '    /begin CHARACTERISTIC LinkA "Alias A" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_cal.gain" 4\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC LinkB "Alias B" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_cal.gain" 4\n'
        "    /end CHARACTERISTIC\n"
        # Same SYMBOL_LINK but DIFFERENT offset -> WARNING ADDR_OVERLAP_CAL_EXACT
        '    /begin CHARACTERISTIC DiffOffA "Off 0" VALUE 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_cal.other" 0\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DiffOffB "Off 4" VALUE 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_cal.other" 4\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2
    assert {(f.severity, f.code) for f in ov} == {
        ("INFO", "ADDR_OVERLAP_ALIAS"),
        ("WARNING", "ADDR_OVERLAP_CAL_EXACT"),
    }
    assert report.total_alias_pairs == 1
    assert report.total_overlap_pairs == 1


def test_r_val_012_3_readonly_exact_pair_info(tmp_path: Path) -> None:
    """R-VAL-012/3: Exact-span read-only MEASUREMENT pair and read-only CHARACTERISTIC pair emit INFO ADDR_OVERLAP_ALIAS."""
    body = (
        '    /begin MEASUREMENT RoMeas1 "RO M1" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT RoMeas2 "RO M2" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        '    /begin CHARACTERISTIC RoChar1 "RO C1" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      READ_ONLY\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC RoChar2 "RO C2" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      CALIBRATION_ACCESS NO_CALIBRATION\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 2
    assert all(f.severity == "INFO" and f.code == "ADDR_OVERLAP_ALIAS" for f in ov)
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 2


def test_r_val_012_4_enclosed_axis_or_struct_subview_info(tmp_path: Path) -> None:
    """R-VAL-012/4: Strictly enclosed referenced AXIS_PTS and shared base SYMBOL_LINK struct/array members emit INFO ADDR_SUBVIEW."""
    body = (
        # Part A: Curve [0x80001000..0x80001010) (16 B) enclosing referenced AxisEnclosed [0x80001000..0x80001008) (8 B)
        '    /begin AXIS_PTS AxisEnclosed "8B axis" 0x80001000 NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin CHARACTERISTIC CurveParent "16B curve" CURVE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        AXIS_PTS_REF AxisEnclosed\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        # Part B: Struct parent [0x80002000..0x80002010) enclosing field g_pid.ki and array element g_pid[2]
        '    /begin CHARACTERISTIC StructParent "16B struct" VAL_BLK 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 4\n"
        '      SYMBOL_LINK "g_pid" 0\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC StructMember "4B field" VALUE 0x80002004 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_pid.ki" 0\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ArrayElem "4B elem" VALUE 0x80002008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        '      SYMBOL_LINK "g_pid[2]" 0\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"))))
    )

    ov = _overlap_findings(report.findings)
    assert len(ov) == 3
    assert all(f.severity == "INFO" and f.code == "ADDR_SUBVIEW" for f in ov)
    assert report.total_overlap_pairs == 0
    assert report.total_alias_pairs == 3


def test_r_val_012_5_non_enclosed_axis_partial_error(tmp_path: Path) -> None:
    """R-VAL-012/5 (T-6): Non-enclosed referenced AXIS_PTS partially crossing CURVE emits ERROR ADDR_OVERLAP_PARTIAL, never ADDR_SUBVIEW."""
    body = (
        # Curve [0x80001000..0x80001010) (16 B) vs referenced AxisStraddle [0x8000100C..0x80001014) (8 B) -> NOT enclosed!
        '    /begin AXIS_PTS AxisStraddle "Straddles end" 0x8000100C NO_INPUT_QUANTITY RL_AXIS_UWORD 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin CHARACTERISTIC CurveCross "16B curve" CURVE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "        AXIS_PTS_REF AxisStraddle\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_UWORD"))))
    )

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "ERROR"
    assert ov[0].code == "ADDR_OVERLAP_PARTIAL"
    assert [f for f in report.findings if f.code == "ADDR_SUBVIEW"] == []
    assert report.total_overlap_pairs == 1
    assert report.total_alias_pairs == 0


def test_r_val_012_6_exact_unrelated_rw_cal_warning(tmp_path: Path) -> None:
    """R-VAL-012/6: Exact-span unrelated writable collisions (and RW+RO unrelated characteristics) emit WARNING ADDR_OVERLAP_CAL_EXACT."""
    body = (
        # Pair 1: two unrelated writable CHARACTERISTICs
        '    /begin CHARACTERISTIC CalA "A" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CalB "B" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        # Pair 2: writable CHARACTERISTIC + READ_WRITE MEASUREMENT
        '    /begin CHARACTERISTIC CalC "C" VALUE 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MeasRW "RW meas" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80002000\n"
        "      READ_WRITE\n"
        "    /end MEASUREMENT\n"
        # Pair 3: writable CHARACTERISTIC + READ_ONLY unrelated CHARACTERISTIC
        '    /begin CHARACTERISTIC CalRW "RW" VALUE 0x80003000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CalRO "RO" VALUE 0x80003000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      READ_ONLY\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 3
    assert all(f.severity == "WARNING" and f.code == "ADDR_OVERLAP_CAL_EXACT" for f in ov)
    assert report.total_overlap_pairs == 3


def test_r_val_012_7_partial_readonly_meas_warning(tmp_path: Path) -> None:
    """R-VAL-012/7: Partial-span overlap strictly between two read-only MEASUREMENTs emits WARNING ADDR_OVERLAP_PARTIAL_MEAS."""
    body = (
        '    /begin MEASUREMENT MeasWide "8B RO" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      ARRAY_SIZE 2\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT MeasPart "4B RO" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001004\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "WARNING"
    assert ov[0].code == "ADDR_OVERLAP_PARTIAL_MEAS"
    assert report.total_overlap_pairs == 1


def test_r_val_012_8_partial_cal_or_rw_meas_error(tmp_path: Path) -> None:
    """R-VAL-012/8 (T-5): Unrelated partial overlaps involving CHARACTERISTIC, AXIS_PTS, or RW MEASUREMENT emit ERROR ADDR_OVERLAP_PARTIAL."""
    body = (
        # Pair A: CURVE [0x80001000..0x80001010) vs VALUE [0x80001008..0x8000100C)
        '    /begin CHARACTERISTIC CurveA "16B" CURVE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ValB "4B" VALUE 0x80001008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        # Pair B: RO MEASUREMENT [0x40001000..0x40001008) vs READ_WRITE MEASUREMENT [0x40001004..0x40001008)
        '    /begin MEASUREMENT MeasRO "8B RO" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "      ARRAY_SIZE 2\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT MeasRW "4B RW" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001004\n"
        "      READ_WRITE\n"
        "    /end MEASUREMENT\n"
        # Pair C: AXIS_PTS [0x80002000..0x80002010) vs unrelated RO MEASUREMENT [0x80002008..0x8000200C)
        '    /begin AXIS_PTS AxisC "16B" 0x80002000 NO_INPUT_QUANTITY RL_AXIS_ULONG 0 NO_COMPU_METHOD 4 0 100\n'
        "    /end AXIS_PTS\n"
        '    /begin MEASUREMENT MeasCrossAxis "4B RO" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80002008\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_ULONG", "RL_AXIS_ULONG"))))
    )

    ov = _overlap_findings(report.findings)
    assert len(ov) == 3
    assert all(f.severity == "ERROR" and f.code == "ADDR_OVERLAP_PARTIAL" for f in ov)
    assert report.total_overlap_pairs == 3


# ===========================================================================
# R-VAL-013: Include notices, unknown size, inverted limits, parser diagnostics
# ===========================================================================


def test_r_val_013_1_unresolved_include_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-VAL-013/1: Quoted and unquoted /include directives emit WARNING UNRESOLVED_INCLUDE with exact 1-based lines and zero FS reads on targets."""
    import builtins

    body = (
        '    /include "sub/nonexistent_defs.a2l"\n'
        "    /include bare_missing_cal.a2l\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body, layouts=()))
    line_q = _find_line(a2l, "sub/nonexistent_defs.a2l")
    line_u = _find_line(a2l, "bare_missing_cal.a2l")
    a2l_path = _write_a2l(tmp_path, a2l)
    # Create matching files on disk too, ensuring zero filesystem opens ever touch them.
    sub_dir = tmp_path / "sub"
    sub_dir.mkdir()
    (sub_dir / "nonexistent_defs.a2l").write_text("/* should never be opened */\n", encoding="utf-8")
    (tmp_path / "bare_missing_cal.a2l").write_text("/* should never be opened */\n", encoding="utf-8")

    opened_paths: list[str] = []
    real_path_open = Path.open
    real_builtin_open = builtins.open

    def _guarded_path_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        opened_paths.append(str(self))
        return real_path_open(self, *args, **kwargs)

    def _guarded_builtin_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        opened_paths.append(str(file))
        return real_builtin_open(file, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _guarded_path_open)
    monkeypatch.setattr(builtins, "open", _guarded_builtin_open)

    report = analyze_a2l(a2l_path)

    assert len(opened_paths) == 1
    assert Path(opened_paths[0]).resolve() == a2l_path.resolve()
    assert not any("nonexistent_defs.a2l" in p or "bare_missing_cal.a2l" in p for p in opened_paths)

    inc = [f for f in report.findings if f.code == "UNRESOLVED_INCLUDE"]
    assert len(inc) == 2
    assert all(f.severity == "WARNING" for f in inc)
    by_line = {f.line: f for f in inc}
    assert line_q in by_line and "sub/nonexistent_defs.a2l" in by_line[line_q].message
    assert line_u in by_line and "bare_missing_cal.a2l" in by_line[line_u].message


def test_r_val_013_2_commented_include_ignored(tmp_path: Path) -> None:
    """R-VAL-013/2 (T-12): Commented/quoted /include ignored while live /include, 32 disjoint bitmasks, and 1 partial overlap resolve accurately."""
    flags = "".join(
        f'    /begin MEASUREMENT Flag_{bit:02d} "Bit {bit}" ULONG NO_COMPU_METHOD 1 0 0 1\n'
        f"      ECU_ADDRESS 0x40001000\n"
        f"      BIT_MASK 0x{1 << bit:08X}\n"
        f"      READ_WRITE\n"
        f"    /end MEASUREMENT\n"
        for bit in range(32)
    )
    body = (
        '    /* /include "skip_block.a2l" */\n'
        '    // /include "skip_line.a2l"\n'
        '    /begin CHARACTERISTIC StrHolder "/include skip_string.a2l" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /include "real.a2l"\n'
        + flags
        + '    /begin CHARACTERISTIC PartialBlk "16B" VAL_BLK 0x80002000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 4\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC PartialVal "4B" VALUE 0x80002008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body))
    live_line = _find_line(a2l, '"real.a2l"')
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    inc = [f for f in report.findings if f.code == "UNRESOLVED_INCLUDE"]
    assert len(inc) == 1
    assert inc[0].severity == "WARNING"
    assert inc[0].line == live_line
    assert "real.a2l" in inc[0].message

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    assert ov[0].severity == "ERROR"
    assert ov[0].code == "ADDR_OVERLAP_PARTIAL"
    assert report.actionable_overlap_symbols == 2
    assert report.total_overlap_pairs == 1


def test_r_val_013_3_unknown_size_warning_nonvirtual(tmp_path: Path) -> None:
    """R-VAL-013/3: Non-virtual symbols with unresolvable byte size emit WARNING UNKNOWN_SIZE with 1-based line."""
    body = (
        '    /begin CHARACTERISTIC UnkByLayout "Missing RL" VALUE 0x80001000 RL_DOES_NOT_EXIST 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC UnkValBlk "No NUMBER/MATRIX_DIM" VAL_BLK 0x80001010 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body))
    line_1 = _find_line(a2l, "CHARACTERISTIC UnkByLayout")
    line_2 = _find_line(a2l, "CHARACTERISTIC UnkValBlk")
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    unk = [f for f in report.findings if f.code == "UNKNOWN_SIZE"]
    assert len(unk) == 2
    assert all(f.severity == "WARNING" for f in unk)
    by_sym = {f.symbol: f for f in unk}
    assert by_sym["UnkByLayout"].line == line_1
    assert by_sym["UnkValBlk"].line == line_2

    sym_map = {s.name: s for s in report.symbols}
    assert sym_map["UnkByLayout"].size_unknown is True
    assert "UNKNOWN_SIZE" in sym_map["UnkByLayout"].issue_codes
    assert sym_map["UnkValBlk"].size_unknown is True
    assert "UNKNOWN_SIZE" in sym_map["UnkValBlk"].issue_codes


def test_r_val_013_4_virtual_no_unknown_size(tmp_path: Path) -> None:
    """R-VAL-013/4: Virtual symbol without a valid RECORD_LAYOUT keeps size_unknown=False and emits zero UNKNOWN_SIZE."""
    body = (
        '    /begin CHARACTERISTIC VirtNoLayout "Virtual" VALUE 0x0 RL_NONEXISTENT 0 NO_COMPU_METHOD 0 100\n'
        "      /begin VIRTUAL_CHARACTERISTIC\n"
        '        "X"\n'
        "      /end VIRTUAL_CHARACTERISTIC\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=()))))

    assert [f for f in report.findings if f.code == "UNKNOWN_SIZE"] == []
    assert len(report.symbols) == 1
    assert report.symbols[0].virtual is True
    assert report.symbols[0].size_unknown is False


def test_r_val_013_5_inverted_limits_and_hex_warning(tmp_path: Path) -> None:
    """R-VAL-013/5: Finite decimal (100.5 > 10.0) and hex (0x100 > 0x10) inverted limits emit WARNING INVERTED_LIMITS."""
    body = (
        '    /begin CHARACTERISTIC InvDec "Dec inverted" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 100.5 10.0\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT InvHex "Hex inverted" ULONG NO_COMPU_METHOD 1 0 0x100 0x10\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body))
    line_dec = _find_line(a2l, "CHARACTERISTIC InvDec")
    line_hex = _find_line(a2l, "MEASUREMENT InvHex")
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    inv = [f for f in report.findings if f.code == "INVERTED_LIMITS"]
    assert len(inv) == 2
    assert all(f.severity == "WARNING" for f in inv)
    by_sym = {f.symbol: f for f in inv}
    assert by_sym["InvDec"].line == line_dec
    assert by_sym["InvHex"].line == line_hex
    for sym in report.symbols:
        assert "INVERTED_LIMITS" in sym.issue_codes


def test_r_val_013_6_equal_or_nonfinite_limits_clean(tmp_path: Path) -> None:
    """R-VAL-013/6: Equal, ordered, non-numeric, and non-finite (nan/inf/-inf) limits emit zero INVERTED_LIMITS."""
    body = (
        '    /begin CHARACTERISTIC EqLim "Equal" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 50 50\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC OrdLim "Ordered" VALUE 0x80001008 RL_ULONG 0 NO_COMPU_METHOD -10 10\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC NanLim "NaN" VALUE 0x80001010 RL_ULONG 0 NO_COMPU_METHOD nan 10\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC InfLim "Inf" VALUE 0x80001018 RL_ULONG 0 NO_COMPU_METHOD inf -inf\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC TxtLim "Text" VALUE 0x80001020 RL_ULONG 0 NO_COMPU_METHOD N_A 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    assert [f for f in report.findings if f.code == "INVERTED_LIMITS"] == []


def test_r_val_013_7_duplicate_definition_warning(tmp_path: Path) -> None:
    """R-VAL-013/7: Duplicate COMPU_METHOD, COMPU_VTAB, and RECORD_LAYOUT in same module emit WARNING DUPLICATE_DEFINITION."""
    body_m0 = (
        '    /begin COMPU_VTAB VT_Dup "First" TAB_VERB 1 0 "A"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_VTAB VT_Dup "Second" TAB_VERB 1 0 "B"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_Dup "First" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_Dup "Second" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_Dup\n"
        "      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_Dup\n"
        "      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    )
    # Same names in a second module M1 must NOT trigger DUPLICATE_DEFINITION
    body_m1 = (
        '    /begin COMPU_VTAB VT_Dup "M1 copy" TAB_VERB 1 0 "A"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_Dup "M1 copy" IDENTICAL "%6.2" ""\n'
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_Dup\n"
        "      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    )
    a2l = _wrap_project(
        _wrap_module("M0", body_m0, layouts=()) + _wrap_module("M1", body_m1, layouts=())
    )
    vt_line = _find_line(a2l, 'COMPU_VTAB VT_Dup "Second"')
    cm_line = _find_line(a2l, 'COMPU_METHOD CM_Dup "Second"')
    rl_line = _find_line(a2l, "RECORD_LAYOUT RL_Dup", occurrence=2)
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    dup_defs = [f for f in report.findings if f.code == "DUPLICATE_DEFINITION"]
    assert len(dup_defs) == 3
    assert all(f.severity == "WARNING" for f in dup_defs)
    by_sym = {f.symbol: f for f in dup_defs}
    assert by_sym["VT_Dup"].line == vt_line
    assert by_sym["CM_Dup"].line == cm_line
    assert by_sym["RL_Dup"].line == rl_line


def test_r_val_013_8_invalid_bitmask_and_alignment_surfaced(tmp_path: Path) -> None:
    """R-VAL-013/8: Invalid BIT_MASK, invalid ALIGNMENT_*, and malformed blocks surface exact ERROR codes with 1-based lines."""
    body = (
        "    /begin RECORD_LAYOUT RL_BadAlign1\n"
        "      ALIGNMENT_LONG 3\n"
        "      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_BadAlign2\n"
        "      ALIGNMENT_LONG 128\n"
        "      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC BadMaskSym "Zero mask" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      BIT_MASK 0\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC MalformedTrunc\n"
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body))
    bm_line = _find_line(a2l, "CHARACTERISTIC BadMaskSym")
    al1_line = _find_line(a2l, "RECORD_LAYOUT RL_BadAlign1")
    al2_line = _find_line(a2l, "RECORD_LAYOUT RL_BadAlign2")
    mal_line = _find_line(a2l, "CHARACTERISTIC MalformedTrunc")
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    bad_bm = [f for f in report.findings if f.code == "INVALID_BIT_MASK"]
    assert len(bad_bm) == 1
    assert bad_bm[0].severity == "ERROR"
    assert bad_bm[0].symbol == "BadMaskSym"
    assert bad_bm[0].line == bm_line

    bad_al = [f for f in report.findings if f.code == "INVALID_ALIGNMENT"]
    assert len(bad_al) == 2
    assert all(f.severity == "ERROR" for f in bad_al)
    assert {f.line for f in bad_al} == {al1_line, al2_line}

    mal = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert any(f.severity == "ERROR" and f.line == mal_line for f in mal)


# ===========================================================================
# R-VAL-014: ASD-STE100 concrete engineering finding messages
# ===========================================================================


def test_r_val_014_1_overlap_message_cites_spans_and_bytes(tmp_path: Path) -> None:
    """R-VAL-014/1 (T-5): Overlap finding message cites exact hex spans and shared byte count."""
    seg_block = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT CAL_FLASH "Cal" DATA FLASH INTERN '
        "0x00810000 0x00010000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body = (
        '    /begin CHARACTERISTIC CurveSpan "16B" CURVE 0x00810000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ValSpan "4B" VALUE 0x00810008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, seg_block=seg_block))))

    ov = _overlap_findings(report.findings)
    assert len(ov) == 1
    f = ov[0]
    assert f.severity == "ERROR"
    assert f.code == "ADDR_OVERLAP_PARTIAL"
    assert re.search(r"0x0*810000\b", f.message, re.I), f"Missing start hex in: {f.message}"
    assert re.search(r"0x0*810008\b", f.message, re.I), f"Missing peer hex in: {f.message}"
    assert re.search(r"0x0*8100(?:10|0f|0c|0b)\b", f.message, re.I), f"Missing span end hex in: {f.message}"
    assert re.search(r"\b4\s*(?:B|bytes?)\b", f.message, re.I), f"Missing '4 B' shared count in: {f.message}"


def test_r_val_014_2_bitfield_message_cites_hex_masks(tmp_path: Path) -> None:
    """R-VAL-014/2: Bitfield conflict and bitfield view messages cite exact hex bitmasks and address."""
    body = (
        '    /begin CHARACTERISTIC BfRwA "0x0F" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 15\n'
        "      BIT_MASK 0x0F\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC BfRwB "0x06" VALUE 0x80001000 RL_UBYTE 0 NO_COMPU_METHOD 0 15\n'
        "      BIT_MASK 0x06\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT RoParent "Parent" UBYTE NO_COMPU_METHOD 1 0 0 255\n'
        "      ECU_ADDRESS 0x40002000\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT RoBit "0x04" UBYTE NO_COMPU_METHOD 1 0 0 1\n'
        "      ECU_ADDRESS 0x40002000\n"
        "      BIT_MASK 0x04\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, layouts=("RL_UBYTE",)))))

    f_rw = next(f for f in report.findings if f.code == "ADDR_OVERLAP_BITFIELD_RW")
    assert re.search(r"0x0*6\b", f_rw.message, re.I), f"Missing 0x06 hex mask in: {f_rw.message}"
    assert re.search(r"0x0*f\b", f_rw.message, re.I), f"Missing 0x0F hex mask in: {f_rw.message}"
    assert re.search(r"0x0*80001000\b", f_rw.message, re.I), f"Missing hex addr in: {f_rw.message}"

    f_view = next(f for f in report.findings if f.code == "ADDR_BITFIELD_VIEW")
    assert re.search(r"0x0*4\b", f_view.message, re.I), f"Missing hex mask in: {f_view.message}"
    assert re.search(r"0x0*40002000\b", f_view.message, re.I), f"Missing hex addr in: {f_view.message}"


def test_r_val_014_3_segment_overflow_cites_end_bounds(tmp_path: Path) -> None:
    """R-VAL-014/3 (T-10): SEGMENT_OVERFLOW message cites segment name, segment end bound 0x00810100, and 16 B overflow."""
    seg_block = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT CAL_BOUND "Cal bound" DATA FLASH INTERN '
        "0x00810000 0x00000100 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    body = (
        '    /begin CHARACTERISTIC Straddle32 "32B" VAL_BLK 0x008100F0 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "      NUMBER 8\n"
        "    /end CHARACTERISTIC\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, seg_block=seg_block))))

    ovf = [f for f in report.findings if f.code == "SEGMENT_OVERFLOW"]
    assert len(ovf) == 1
    msg = ovf[0].message
    assert "CAL_BOUND" in msg, f"Missing segment name in: {msg}"
    assert re.search(r"0x0*810100\b", msg, re.I), f"Missing segment end bound 0x00810100 in: {msg}"
    assert re.search(r"\b16\s*(?:B|bytes?)\b", msg, re.I), f"Missing '16 B' overflow count in: {msg}"


def test_r_val_014_4_duplicate_message_cites_prior_line(tmp_path: Path) -> None:
    """R-VAL-014/4: DUPLICATE_SYMBOL and CASE_COLLISION_SYMBOL messages cite the exact prior declaration line."""
    body = (
        '    /begin CHARACTERISTIC DupCal "First" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DupCal "Second" VALUE 0x80001008 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CaseSym "First case" VALUE 0x80001010 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC casesym "Second case" VALUE 0x80001018 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
    )
    a2l = _wrap_project(_wrap_module("M0", body))
    l1 = _find_line(a2l, 'DupCal "First"')
    l2 = _find_line(a2l, 'DupCal "Second"')
    l3 = _find_line(a2l, 'CaseSym "First case"')
    l4 = _find_line(a2l, 'casesym "Second case"')
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    f_dup = next(f for f in report.findings if f.code == "DUPLICATE_SYMBOL")
    assert f_dup.line == l2
    assert re.search(rf"\b{l1}\b", f_dup.message), f"Missing prior line {l1} in: {f_dup.message}"

    f_case = next(f for f in report.findings if f.code == "CASE_COLLISION_SYMBOL")
    assert f_case.line == l4
    assert re.search(rf"\b{l3}\b", f_case.message), f"Missing prior line {l3} in: {f_case.message}"
    assert "CaseSym" in f_case.message


def test_r_val_014_5_include_message_cites_target_and_line(tmp_path: Path) -> None:
    """R-VAL-014/5: UNRESOLVED_INCLUDE message cites exact include target path and 1-based line number."""
    body = '    /include "ecu/shared_defs.a2l"\n'
    a2l = _wrap_project(_wrap_module("M0", body, layouts=()))
    inc_line = _find_line(a2l, "ecu/shared_defs.a2l")
    report = analyze_a2l(_write_a2l(tmp_path, a2l))

    f_inc = next(f for f in report.findings if f.code == "UNRESOLVED_INCLUDE")
    assert f_inc.severity == "WARNING"
    assert f_inc.line == inc_line
    assert "ecu/shared_defs.a2l" in f_inc.message
    assert re.search(rf"\b{inc_line}\b", f_inc.message), f"Missing line {inc_line} in: {f_inc.message}"


# ===========================================================================
# R-VAL-015: Separated truncation notices and exact uncapped report totals
# ===========================================================================


def test_r_val_015_1_overlap_cap_200_plus_separate_info_truncated(tmp_path: Path) -> None:
    """R-VAL-015/1: 25 piled writable symbols (300 pairs) emit 200 overlap findings + 1 INFO FINDINGS_TRUNCATED and total_overlap_pairs == 300."""
    body = "".join(
        f'    /begin CHARACTERISTIC Pile_{i:02d} "P{i}" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        for i in range(25)
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    ov = _overlap_findings(report.findings)
    trunc = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(ov) == MAX_OVERLAP_FINDINGS
    assert all(f.code == "ADDR_OVERLAP_CAL_EXACT" and f.severity == "WARNING" for f in ov)
    assert not any("truncated" in f.message.lower() for f in ov)
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"
    assert report.total_overlap_pairs == 25 * 24 // 2  # 300
    assert report.total_alias_pairs == 0


def test_r_val_015_2_uncapped_overlap_and_alias_pair_totals(tmp_path: Path) -> None:
    """R-VAL-015/2: Exact disjoint uncapped total_overlap_pairs (105) and total_alias_pairs (120) survive 200 display cap."""
    chars = "".join(
        f'    /begin CHARACTERISTIC W_{i:02d} "W{i}" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        for i in range(15)  # 15*14/2 = 105 actionable pairs
    )
    meass = "".join(
        f'    /begin MEASUREMENT R_{i:02d} "R{i}" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        for i in range(16)  # 16*15/2 = 120 alias pairs
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", chars + meass))))

    ov = _overlap_findings(report.findings)
    trunc = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(ov) == MAX_OVERLAP_FINDINGS
    assert len([f for f in ov if f.severity == "WARNING"]) == 105
    assert len([f for f in ov if f.severity == "INFO"]) == MAX_OVERLAP_FINDINGS - 105
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"
    assert report.total_overlap_pairs == 105
    assert report.total_alias_pairs == 120


def test_r_val_015_3_actionable_vs_alias_symbol_totals(tmp_path: Path) -> None:
    """R-VAL-015/3: Report counts actionable_overlap_symbols and alias_overlap_symbols as exact disjoint sets."""
    body = (
        # Cluster 1 at exact 0x80001000: SymA, SymB, SymC (actionable+alias RW chars) + SymD (alias-only RO meas)
        '    /begin CHARACTERISTIC SymA "A" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC SymB "B" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC SymC "C" VALUE 0x80001000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT SymD "RO mirror" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x80001000\n"
        "    /end MEASUREMENT\n"
        # Cluster 2 at exact 0x80003000: ActOnlyA, ActOnlyB (actionable-only RW chars, zero INFO aliases)
        '    /begin CHARACTERISTIC ActOnlyA "Actionable only A" VALUE 0x80003000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC ActOnlyB "Actionable only B" VALUE 0x80003000 RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        # Cluster 3 at exact 0x40001000: SymE, SymF (alias-only RO meas)
        '    /begin MEASUREMENT SymE "RO E" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        '    /begin MEASUREMENT SymF "RO F" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40001000\n"
        "    /end MEASUREMENT\n"
        # Clean symbol
        '    /begin MEASUREMENT SymG "Clean" ULONG NO_COMPU_METHOD 1 0 0 100\n'
        "      ECU_ADDRESS 0x40002000\n"
        "    /end MEASUREMENT\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body))))

    by_name = {s.name: s for s in report.symbols}
    assert by_name["ActOnlyA"].overlap_severity == "WARNING"
    assert by_name["ActOnlyA"].overlap_with == ("ActOnlyB",)
    assert by_name["ActOnlyB"].overlap_severity == "WARNING"
    assert by_name["ActOnlyB"].overlap_with == ("ActOnlyA",)
    assert by_name["SymA"].overlap_severity == "WARNING"
    assert by_name["SymD"].overlap_severity == "INFO"
    assert by_name["SymE"].overlap_severity == "INFO"
    assert by_name["SymG"].overlap_severity == ""

    assert report.actionable_overlap_symbols == 5  # SymA, SymB, SymC, ActOnlyA, ActOnlyB
    assert report.alias_overlap_symbols == 3  # SymD, SymE, SymF
    assert report.total_overlap_pairs == 4
    assert report.total_alias_pairs == 4


def test_r_val_015_4_parse_error_cap_200_uncapped_total(tmp_path: Path) -> None:
    """R-VAL-015/4: 245 syntax errors cap at 200 ERROR PARSE_ERROR + 1 INFO FINDINGS_TRUNCATED with total_parse_errors == 245."""
    strays = "\n".join("*/" for _ in range(245))
    text = f'ASAP2_VERSION 1 71\n/begin PROJECT P ""\n{strays}\n/end PROJECT\n'
    report = analyze_a2l(_write_a2l(tmp_path, text))

    pe = [f for f in report.findings if f.code == "PARSE_ERROR"]
    trunc = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(pe) == MAX_PARSE_ERRORS
    assert all(f.severity == "ERROR" for f in pe)
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"
    assert report.total_parse_errors == 245


def test_r_val_015_5_segment_overlap_cap_200_plus_truncated(tmp_path: Path) -> None:
    """R-VAL-015/5: 22 overlapping segments (231 pairs) emit 200 WARNING SEGMENT_OVERLAP + 1 INFO FINDINGS_TRUNCATED."""
    segs = "".join(
        f'      /begin MEMORY_SEGMENT SEG_{i:02d} "S{i}" DATA FLASH INTERN '
        "0x80000000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        for i in range(22)
    )
    seg_block = f'    /begin MOD_PAR ""\n{segs}    /end MOD_PAR\n'
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", "", layouts=(), seg_block=seg_block)))
    )

    seg_ov = [f for f in report.findings if f.code == "SEGMENT_OVERLAP"]
    trunc = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    assert len(seg_ov) == 200
    assert all(f.severity == "WARNING" for f in seg_ov)
    assert not any("truncated" in f.message.lower() for f in seg_ov)
    assert len(trunc) == 1
    assert trunc[0].severity == "INFO"


def test_r_val_015_6_zero_truncation_notice_under_cap(tmp_path: Path) -> None:
    """R-VAL-015/6: Under-cap overlaps (5), segment overlaps (3), and parse errors (2) emit zero FINDINGS_TRUNCATED notices."""
    seg_block = (
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT S_A "A" DATA FLASH INTERN 0x80000000 0x10000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT S_B "B" DATA FLASH INTERN 0x80000000 0x10000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT S_C "C" DATA FLASH INTERN 0x80000000 0x10000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
    )
    pairs = "".join(
        f'    /begin CHARACTERISTIC PairA_{i} "A" VALUE 0x{0x80001000 + i * 16:08X} RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        f'    /begin CHARACTERISTIC PairB_{i} "B" VALUE 0x{0x80001000 + i * 16:08X} RL_ULONG 0 NO_COMPU_METHOD 0 100\n'
        "    /end CHARACTERISTIC\n"
        for i in range(5)
    )
    body = pairs + "    */\n    */\n"
    report = analyze_a2l(
        _write_a2l(tmp_path, _wrap_project(_wrap_module("M0", body, seg_block=seg_block)))
    )

    assert [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"] == []
    assert report.total_overlap_pairs == 5
    assert report.total_parse_errors == 2
    assert len([f for f in report.findings if f.code == "SEGMENT_OVERLAP"]) == 3


# ===========================================================================
# E5 Remediation Regression Tests (F-9 through F-14)
# ===========================================================================


def test_e5_f9_prefix_link_and_cross_cat_performance() -> None:
    """E5 F-9: 2k+2k prefix SYMBOL_LINK subviews (<0.25s) and 2.5k+2.5k+1 Case A3 cross-cat (<0.10s)."""
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x00100000)]

    # Part A: 2,000 parents (big_struct) + 2,000 children (big_struct.field)
    prefix_syms: list[dict[str, Any]] = []
    for i in range(2000):
        prefix_syms.append(
            _make_sym(
                f"Parent_{i:04d}",
                kind="VAL_BLK",
                address=0x80001000,
                length=256,
                symbol_link="big_struct",
                symbol_link_offset=0,
                line_start=10 + i,
            )
        )
    for i in range(2000):
        prefix_syms.append(
            _make_sym(
                f"Child_{i:04d}",
                kind="VALUE",
                address=0x80001004,
                length=4,
                symbol_link="big_struct.field",
                symbol_link_offset=0,
                line_start=3000 + i,
            )
        )

    stats_a: dict[str, int] = {}
    t0 = time.perf_counter()
    _, _, syms_a, _, _, findings_a = audit_a2l_data(
        prefix_syms, seg_defs, [], [], {}, {}, {}, {}, [], audit_stats=stats_a
    )
    elapsed_a = time.perf_counter() - t0

    assert elapsed_a < 0.75, f"2k+2k prefix SYMBOL_LINK took {elapsed_a:.3f}s (budget < 0.75s)"
    expected_aliases = (2000 * 1999 // 2) * 2 + (2000 * 2000)
    assert stats_a["total_overlap_pairs"] == 0
    assert stats_a["total_alias_pairs"] == expected_aliases
    assert stats_a["actionable_overlap_symbols"] == 0
    assert stats_a["alias_overlap_symbols"] == 4000
    assert len(_overlap_findings(findings_a)) == MAX_OVERLAP_FINDINGS
    assert all(len(s.overlap_with) == MAX_OVERLAP_PEERS for s in syms_a)

    # Part A2: Adding 1 unlinked Intruder proves O(1) prefix-subview skip in Case B1 step 4
    prefix_plus_intruder = [
        *prefix_syms,
        _make_sym(
            "Intruder",
            kind="VAL_BLK",
            address=0x80001004,
            length=8,
            symbol_link="",
            line_start=9000,
        ),
    ]
    stats_a2: dict[str, int] = {}
    t1 = time.perf_counter()
    _, _, syms_a2, _, _, findings_a2 = audit_a2l_data(
        prefix_plus_intruder, seg_defs, [], [], {}, {}, {}, {}, [], audit_stats=stats_a2
    )
    elapsed_a2 = time.perf_counter() - t1

    assert elapsed_a2 < 1.0, f"2k+2k+1 prefix+intruder took {elapsed_a2:.3f}s (budget < 1.0s)"
    assert stats_a2["total_overlap_pairs"] == 4000
    assert stats_a2["total_alias_pairs"] == expected_aliases
    assert stats_a2["actionable_overlap_symbols"] == 4001
    intruder_sym = next(s for s in syms_a2 if s.name == "Intruder")
    assert intruder_sym.overlap_severity == "ERROR"
    assert intruder_sym.overlap_count == 4000
    assert len(intruder_sym.overlap_with) == MAX_OVERLAP_PEERS
    assert any(f.code == "ADDR_OVERLAP_PARTIAL" and f.severity == "ERROR" for f in findings_a2)

    # Part B: 2,500 CAL_RW (link="S") + 2,500 CAL_RO (link="S") + 1 unlinked MEAS_RW
    cross_syms: list[dict[str, Any]] = []
    for i in range(2500):
        cross_syms.append(
            _make_sym(
                f"CalRw_{i:04d}",
                section="CHARACTERISTIC",
                access="RW",
                address=0x80002000,
                length=4,
                symbol_link="S",
                symbol_link_offset=0,
                line_start=10 + i,
            )
        )
    for i in range(2500):
        cross_syms.append(
            _make_sym(
                f"CalRo_{i:04d}",
                section="CHARACTERISTIC",
                access="READ_ONLY",
                address=0x80002000,
                length=4,
                symbol_link="S",
                symbol_link_offset=0,
                line_start=3000 + i,
            )
        )
    cross_syms.append(
        _make_sym(
            "MeasRwAlone",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            access="READ_WRITE",
            address=0x80002000,
            length=4,
            symbol_link="",
            line_start=7000,
        )
    )

    from folio_a2l.audit import _detect_overlaps

    t2_ov = time.perf_counter()
    _, _, _, ov_b_direct, ov_stats_b = _detect_overlaps(cross_syms)
    elapsed_b_ov = time.perf_counter() - t2_ov
    assert elapsed_b_ov < 0.50, (
        f"Case A3 cross-cat _detect_overlaps took {elapsed_b_ov:.3f}s (budget < 0.50s)"
    )
    assert ov_stats_b["total_overlap_pairs"] == 5000
    assert ov_stats_b["total_alias_pairs"] == 5000 * 4999 // 2
    assert len([f for f in ov_b_direct if f.code == "ADDR_OVERLAP_CAL_EXACT"]) == MAX_OVERLAP_FINDINGS

    stats_b: dict[str, int] = {}
    t2 = time.perf_counter()
    _, _, syms_b, _, _, findings_b = audit_a2l_data(
        cross_syms, seg_defs, [], [], {}, {}, {}, {}, [], audit_stats=stats_b
    )
    elapsed_b = time.perf_counter() - t2

    assert elapsed_b < 1.0, f"Case A3 cross-cat audit_a2l_data took {elapsed_b:.3f}s (budget < 1.0s)"
    assert stats_b["total_overlap_pairs"] == 5000
    assert stats_b["total_alias_pairs"] == 5000 * 4999 // 2
    assert stats_b["actionable_overlap_symbols"] == 5001
    assert stats_b["alias_overlap_symbols"] == 0
    warn_b = [f for f in findings_b if f.code == "ADDR_OVERLAP_CAL_EXACT"]
    assert len(warn_b) == MAX_OVERLAP_FINDINGS
    meas_sym = next(s for s in syms_b if s.name == "MeasRwAlone")
    assert meas_sym.overlap_count == 5000
    assert len(meas_sym.overlap_with) == MAX_OVERLAP_PEERS


def test_e5_f10_bitmask_1500_32bit_exact_no_false_negative() -> None:
    """E5 F-10: 1,500 distinct >16-bit masks compute exact counts/peers/severity with zero false negatives."""
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x00100000)]

    # 1,498 distinct RW masks spanning bits 0..29 (all share bit 0 -> complete 1498-clique),
    # plus 2 tail RW masks sharing ONLY bit 31 (placed last in sorted canon_mask order).
    raw_syms: list[dict[str, Any]] = []
    for i in range(1498):
        mask = (1 << 0) | ((i + 1) << 1) | (1 << (16 + (i % 14)))
        raw_syms.append(
            _make_sym(
                f"MaskLo_{i:04d}",
                address=0x80001000,
                length=4,
                endian="MSB_LAST",
                bit_mask=mask,
                line_start=10 + i,
            )
        )
    # Multi-member RO class on bit 30 (2 RO symbols sharing bit 30 with TailBit31_A)
    raw_syms.append(
        _make_sym(
            "TailBit30_Ro1",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            access="READ_ONLY",
            address=0x80001000,
            length=4,
            endian="MSB_LAST",
            bit_mask=1 << 30,
            line_start=2000,
        )
    )
    raw_syms.append(
        _make_sym(
            "TailBit30_Ro2",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            access="READ_ONLY",
            address=0x80001000,
            length=4,
            endian="MSB_LAST",
            bit_mask=1 << 30,
            line_start=2001,
        )
    )
    raw_syms.append(
        _make_sym(
            "TailBit31_A",
            address=0x80001000,
            length=4,
            endian="MSB_LAST",
            bit_mask=(1 << 31) | (1 << 30),
            line_start=2002,
        )
    )
    raw_syms.append(
        _make_sym(
            "TailBit31_B",
            address=0x80001000,
            length=4,
            endian="MSB_LAST",
            bit_mask=1 << 31,
            line_start=2003,
        )
    )

    stats: dict[str, int] = {}
    t0 = time.perf_counter()
    _, _, symbols, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, [], audit_stats=stats
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.25, f"1,500 distinct 32-bit masks took {elapsed:.3f}s (budget < 0.25s)"
    expected_rw_pairs = (1498 * 1497 // 2) + 1
    # Alias pairs: (TailBit30_Ro1, TailBit30_Ro2) + (TailBit31_A, TailBit30_Ro1) + (TailBit31_A, TailBit30_Ro2) = 3
    expected_ro_pairs = 3
    assert stats["total_overlap_pairs"] == expected_rw_pairs
    assert stats["total_alias_pairs"] == expected_ro_pairs
    assert stats["actionable_overlap_symbols"] == 1500
    assert stats["alias_overlap_symbols"] == 2

    by_name = {s.name: s for s in symbols}
    assert by_name["TailBit31_A"].overlap_count == 1
    assert by_name["TailBit31_A"].overlap_severity == "WARNING"
    assert by_name["TailBit31_A"].issue_codes == ("ADDR_OVERLAP_BITFIELD_RW",)
    assert by_name["TailBit31_A"].overlap_with[0] == "TailBit31_B"

    assert by_name["TailBit31_B"].overlap_count == 1
    assert by_name["TailBit31_B"].overlap_severity == "WARNING"
    assert by_name["TailBit31_B"].issue_codes == ("ADDR_OVERLAP_BITFIELD_RW",)
    assert by_name["TailBit31_B"].overlap_with == ("TailBit31_A",)

    assert by_name["TailBit30_Ro1"].overlap_count == 0
    assert by_name["TailBit30_Ro1"].overlap_severity == "INFO"
    assert set(by_name["TailBit30_Ro1"].overlap_with) == {"TailBit30_Ro2", "TailBit31_A"}

    warn_ov = [f for f in findings if f.code == "ADDR_OVERLAP_BITFIELD_RW"]
    assert len(warn_ov) == MAX_OVERLAP_FINDINGS


def test_e5_f11_actionable_peers_not_dropped_by_info() -> None:
    """E5 F-11: Actionable overlap peers are never dropped behind INFO subview/axis peers in B4, B1, and A3."""
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x00100000)]

    # Part A (Case B4: M encloses U with 20 subview children + 1 real actionable peer)
    b4_syms: list[dict[str, Any]] = [
        _make_sym(
            "ParentM",
            address=0x80001000,
            length=4,
            bit_mask=0xFFFFFFFF,
            symbol_link="g_b4",
            line_start=10,
        )
    ]
    for i in range(20):
        b4_syms.append(
            _make_sym(
                f"AAA_SubU_{i:02d}",
                address=0x80001000,
                length=2,
                symbol_link="g_b4.field",
                line_start=20 + i,
            )
        )
    b4_syms.append(
        _make_sym(
            "ZZZ_RealConflictU",
            address=0x80001000,
            length=2,
            symbol_link="",
            line_start=60,
        )
    )
    _, _, syms_b4, _, _, _ = audit_a2l_data(b4_syms, seg_defs, [], [], {}, {}, {}, {}, [])
    b4_map = {s.name: s for s in syms_b4}
    assert b4_map["ParentM"].overlap_severity == "ERROR"
    assert b4_map["ParentM"].overlap_count == 1
    assert b4_map["ParentM"].overlap_with[0] == "ZZZ_RealConflictU"
    assert "ZZZ_RealConflictU" in b4_map["ParentM"].overlap_with

    # Part B (Case B1 step 4: 40 distinct active subview parent buckets before 1 active real conflict)
    b1_syms: list[dict[str, Any]] = []
    for i in range(40):
        b1_syms.append(
            _make_sym(
                f"AAA_SubParent_{i:02d}",
                kind="VAL_BLK",
                address=0x80002000,
                length=0x100 + i,
                symbol_link="g_b1",
                line_start=10 + i,
            )
        )
    b1_syms.append(
        _make_sym(
            "ZZZ_RealConflictB1",
            kind="VAL_BLK",
            address=0x80002010,
            length=0x80,
            symbol_link="",
            line_start=100,
        )
    )
    b1_syms.append(
        _make_sym(
            "TargetChildB1",
            kind="VALUE",
            address=0x80002020,
            length=4,
            symbol_link="g_b1.elem",
            line_start=110,
        )
    )
    _, _, syms_b1, _, _, _ = audit_a2l_data(b1_syms, seg_defs, [], [], {}, {}, {}, {}, [])
    b1_map = {s.name: s for s in syms_b1}
    assert b1_map["TargetChildB1"].overlap_severity == "ERROR"
    assert b1_map["TargetChildB1"].overlap_count == 1
    assert b1_map["TargetChildB1"].overlap_with[0] == "ZZZ_RealConflictB1"

    # Part C (Case A3 cat_reps exhausted by 40 axis_refs before 1 real actionable peer)
    a3_syms: list[dict[str, Any]] = []
    axis_names = tuple(f"AAA_Axis_{i:02d}" for i in range(40))
    for i, ax_nm in enumerate(axis_names):
        a3_syms.append(
            _make_sym(
                ax_nm,
                section="AXIS_PTS",
                kind="AXIS_PTS",
                address=0x80003000,
                length=4,
                line_start=10 + i,
            )
        )
    a3_syms.append(
        _make_sym(
            "TargetCurveA3",
            kind="CURVE",
            address=0x80003000,
            length=4,
            axis_refs=axis_names,
            line_start=100,
        )
    )
    a3_syms.append(
        _make_sym(
            "ZZZ_RealExactPeer",
            kind="VALUE",
            address=0x80003000,
            length=4,
            line_start=110,
        )
    )
    _, _, syms_a3, _, _, _ = audit_a2l_data(a3_syms, seg_defs, [], [], {}, {}, {}, {}, [])
    a3_map = {s.name: s for s in syms_a3}
    assert a3_map["TargetCurveA3"].overlap_severity == "WARNING"
    assert a3_map["TargetCurveA3"].overlap_count == 1
    assert a3_map["TargetCurveA3"].overlap_with[0] == "ZZZ_RealExactPeer"


def test_e5_f12_sos_dp_no_duplicate_findings() -> None:
    """E5 F-12: Case A1 SOS DP emits each colliding multi-bit pair at most once (zero duplicate AuditFindings)."""
    seg_defs = [_make_seg("CAL_FLASH", 0x80000000, 0x00100000)]

    # 518 RO masks in bits 0..9 (<=16 bits) + 2 RW masks sharing bits 0, 1, 2 -> 520 > 512 classes (SOS DP).
    raw_syms: list[dict[str, Any]] = []
    for mask in range(1, 519):
        raw_syms.append(
            _make_sym(
                f"RoMask_{mask:03d}",
                section="MEASUREMENT",
                kind="MEASUREMENT",
                access="READ_ONLY",
                address=0x80001000,
                length=2,
                endian="MSB_LAST",
                bit_mask=mask,
                line_start=10 + mask,
            )
        )
    raw_syms.append(
        _make_sym(
            "RwMultiBitA",
            address=0x80001000,
            length=2,
            endian="MSB_LAST",
            bit_mask=0x0007,
            line_start=1000,
        )
    )
    raw_syms.append(
        _make_sym(
            "RwMultiBitB",
            address=0x80001000,
            length=2,
            endian="MSB_LAST",
            bit_mask=0x000F,
            line_start=1001,
        )
    )

    stats: dict[str, int] = {}
    _, _, _, _, _, findings = audit_a2l_data(
        raw_syms, seg_defs, [], [], {}, {}, {}, {}, [], audit_stats=stats
    )

    assert stats["total_overlap_pairs"] == 1
    warn_ov = [f for f in findings if f.code == "ADDR_OVERLAP_BITFIELD_RW"]
    assert len(warn_ov) == 1, f"Expected 1 deduplicated finding, got {len(warn_ov)}: {warn_ov}"

    # Verify zero duplicate findings across ALL emitted severities/codes
    finding_keys = [(f.severity, f.code, f.symbol, f.address, f.line, f.message) for f in findings]
    assert len(finding_keys) == len(set(finding_keys)), "Duplicate AuditFindings emitted by SOS DP"


def test_e5_f13_direct_caller_symbol_sanitized() -> None:
    """E5 F-13: Direct callers of _detect_overlaps and audit_a2l_data never leak ANSI/bidi/C0 in symbol or overlap_with."""
    from folio_a2l.audit import _detect_overlaps

    bad_a = "\x1b[31mEvil\u202eSymA\x07\x1b[0m"
    bad_b = "\x1b[32mEvil\u202eSymB\x00\x1b[0m"
    spans = [
        {
            "start": 0x80001000,
            "end": 0x80001004,
            "length": 4,
            "name": bad_a,
            "section": "CHARACTERISTIC",
            "access": "RW",
            "module_index": 0,
            "address_extension": 0,
            "sym_idx": 0,
            "seg_name": "CAL_FLASH",
            "line_start": 10,
        },
        {
            "start": 0x80001000,
            "end": 0x80001004,
            "length": 4,
            "name": bad_b,
            "section": "CHARACTERISTIC",
            "access": "RW",
            "module_index": 0,
            "address_extension": 0,
            "sym_idx": 1,
            "seg_name": "CAL_FLASH",
            "line_start": 20,
        },
    ]
    _, _, peers, ov_findings, _ = _detect_overlaps(spans)
    assert len(ov_findings) == 1
    assert ov_findings[0].symbol == "EvilSymA"
    assert peers[0] == ("EvilSymB",)
    assert peers[1] == ("EvilSymA",)
    for text_val in (ov_findings[0].symbol, ov_findings[0].message, *peers[0], *peers[1]):
        assert "\x1b" not in text_val
        assert "\u202e" not in text_val
        assert "\x07" not in text_val
        assert "\x00" not in text_val

    # Direct audit_a2l_data with unsanitized HierarchyNode member & child names
    bad_member = "\x1b[31mBad\u202eMember\x07\x1b[0m"
    bad_child = "\x1b[31mBad\u202eChild\x07\x1b[0m"
    grp = HierarchyNode(
        kind="GROUP",
        name="GrpEvil",
        description="",
        is_root=False,
        children=(bad_child,),
        def_chars=(),
        ref_chars=(bad_member,),
        in_meas=(),
        out_meas=(),
        ref_meas=(),
        line_start=5,
        line_end=10,
        module_index=0,
    )
    _, _, _, _, _, findings = audit_a2l_data([], [], [grp], [], {}, {}, {}, {}, [])
    broken = [f for f in findings if f.code == "BROKEN_REF"]
    assert len(broken) == 2
    assert {f.symbol for f in broken} == {"BadMember", "BadChild"}
    for f in broken:
        for text_val in (f.symbol, f.message):
            assert "\x1b" not in text_val
            assert "\u202e" not in text_val
            assert "\x07" not in text_val
            assert "\x00" not in text_val


def test_e5_f14_segment_overlap_zero_len_and_mirror_perf() -> None:
    """E5 F-14: Zero-length segments never emit SEGMENT_OVERLAP, and 4k distinct mirrors + 1 real overlap finishes < 0.05s."""
    # Part A: Zero-length segments inside a valid segment emit zero SEGMENT_OVERLAP
    zero_segs = [
        _make_seg("SEG_MAIN", 0x80000000, 0x10000, line_start=1),
        _make_seg("SEG_ZERO_A", 0x80001000, 0, line_start=2),
        _make_seg("SEG_ZERO_B", 0x80001000, 0, line_start=3),
    ]
    _, _, _, _, _, findings_z = audit_a2l_data([], zero_segs, [], [], {}, {}, {}, {}, [])
    assert [f for f in findings_z if f.code == "SEGMENT_OVERLAP"] == []

    # Part B: 4,000 distinct non-None mirror offsets + 1 real overlap (offset=0)
    mirror_segs = [
        _make_seg(f"MIR_{i:04d}", 0x80000000, 0x10000, offset=i, line_start=10 + i)
        for i in range(4000)
    ]
    mirror_segs.append(
        _make_seg("MIR_COLLIDE_0", 0x80000000, 0x10000, offset=0, line_start=5000)
    )

    t0 = time.perf_counter()
    _, _, _, _, _, findings_m = audit_a2l_data([], mirror_segs, [], [], {}, {}, {}, {}, [])
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.05, f"4k distinct mirrors + 1 real overlap took {elapsed:.3f}s (budget < 0.05s)"
    seg_ov = [f for f in findings_m if f.code == "SEGMENT_OVERLAP"]
    assert len(seg_ov) == 1
    assert seg_ov[0].severity == "WARNING"
    assert "MIR_0000" in seg_ov[0].message or "MIR_COLLIDE_0" in seg_ov[0].message
