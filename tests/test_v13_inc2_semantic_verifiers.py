"""Tests for v1.3 Increment 2: A2L semantic & layout verifiers
(AXIS_COUNT_MISMATCH, FIX_AXIS_WITH_NO_AXIS_PTS, LIMIT_EXCEEDS_DATATYPE,
RAT_FUNC_ZERO_DENOM, UNALIGNED_ADDRESS, and INSTANCE/BLOB span auditing)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from folio_a2l.audit import analyze_a2l
from folio_a2l.cache import clear_memory_cache


def _build_a2l(
    body: str,
    *,
    mod_common: str = (
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_BYTE 1\n"
        "      ALIGNMENT_WORD 2\n"
        "      ALIGNMENT_LONG 4\n"
        "      ALIGNMENT_FLOAT32_IEEE 4\n"
    ),
    extra_layouts: str = "",
    extra_compus: str = "",
    segments: str = (
        '      /begin MEMORY_SEGMENT FLASH_CAL "Cal" DATA FLASH INTERN 0x80000000 0x00010000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT RAM_MEAS "Meas" VARIABLES RAM INTERN 0x20000000 0x00010000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
    ),
) -> str:
    mc_block = (
        f'    /begin MOD_COMMON "Common"\n{mod_common}    /end MOD_COMMON\n'
        if mod_common
        else ""
    )
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT Inc2Test "Semantic Verifiers Fixture"\n'
        '  /begin MODULE ECU_MAIN "Main"\n'
        f"{mc_block}"
        '    /begin MOD_PAR "Par"\n'
        f"{segments}"
        "    /end MOD_PAR\n"
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_S8\n"
        "      FNC_VALUES 1 SBYTE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U16\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_S16\n"
        "      FNC_VALUES 1 SWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U32\n"
        "      FNC_VALUES 1 ULONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_S32\n"
        "      FNC_VALUES 1 SLONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_F32\n"
        "      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_MAP_HDR\n"
        "      NO_AXIS_PTS_X 1 ULONG\n"
        "      NO_AXIS_PTS_Y 2 ULONG\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        f"{extra_layouts}"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%6.0" "-"\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_LIN "Scaled" LINEAR "%6.2" "degC"\n'
        "      COEFFS_LINEAR 2.0 -40.0\n"
        "    /end COMPU_METHOD\n"
        f"{extra_compus}"
        f"{body}\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def test_axis_count_mismatch_catches_missing_too_few_and_too_many_axes(tmp_path: Path) -> None:
    """AXIS_COUNT_MISMATCH (ERROR) fires for CURVE(1)/MAP(2)/CUBOID(3)/CUBE_4(4)/CUBE_5(5)
    with wrong or missing AXIS_DESCR count, while valid and virtual symbols stay clean."""
    body = """
    /begin CHARACTERISTIC CurveOk "Valid 1-axis curve" CURVE 0x80000100 RL_U16 0 CM_ID 0 100
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CurveZero "Missing axis" CURVE 0x80000200 RL_U16 0 CM_ID 0 100
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CurveTwo "Extra axis" CURVE 0x80000300 RL_U16 0 CM_ID 0 100
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC MapOne "Only 1 axis on MAP" MAP 0x80000400 RL_U16 0 CM_ID 0 100
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CuboidTwo "Only 2 axes on CUBOID" CUBOID 0x80000500 RL_U16 0 CM_ID 0 100
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 2 0 1 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 2 0 1 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC MapVirtual "Virtual exempt" MAP 0x80000600 RL_U16 0 CM_ID 0 100
      /begin VIRTUAL_CHARACTERISTIC "x" /end VIRTUAL_CHARACTERISTIC
    /end CHARACTERISTIC
    """
    p = tmp_path / "axis_mismatch.a2l"
    p.write_text(_build_a2l(body), encoding="utf-8")
    report = analyze_a2l(p, use_cache=False)

    mismatches = [f for f in report.findings if f.code == "AXIS_COUNT_MISMATCH"]
    assert {f.symbol for f in mismatches} == {"CurveZero", "CurveTwo", "MapOne", "CuboidTwo"}
    assert all(f.severity == "ERROR" for f in mismatches)

    sym_map = {s.name: s for s in report.symbols}
    assert "AXIS_COUNT_MISMATCH" not in sym_map["CurveOk"].issue_codes
    assert "AXIS_COUNT_MISMATCH" not in sym_map["MapVirtual"].issue_codes
    for bad in ("CurveZero", "CurveTwo", "MapOne", "CuboidTwo"):
        assert "AXIS_COUNT_MISMATCH" in sym_map[bad].issue_codes

    assert report.audit_summary is not None
    assert report.audit_summary.overall_verdict == "BLOCK"
    gates = {g.domain: g for g in report.audit_summary.gates}
    assert gates["A2L_STRUCTURE"].status == "BLOCK"
    assert gates["A2L_STRUCTURE"].error_count >= 4


def test_fix_axis_with_no_axis_pts_advisory_and_controls(tmp_path: Path) -> None:
    """FIX_AXIS_WITH_NO_AXIS_PTS (INFO) flags all-FIX_AXIS characteristics using a NO_AXIS_PTS_*
    layout without polluting SymbolReport.issue_codes or failing PASS gates."""
    body = """
    /begin CHARACTERISTIC MapFixHdr "FIX_AXIS + NO_AXIS_PTS layout" MAP 0x80000100 RL_MAP_HDR 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC MapFixPlain "FIX_AXIS + plain FNC_VALUES" MAP 0x80000200 RL_U16 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC MapMixedHdr "Mixed FIX_AXIS + STD_AXIS + header" MAP 0x80000300 RL_MAP_HDR 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    p = tmp_path / "fix_axis_hdr.a2l"
    p.write_text(_build_a2l(body), encoding="utf-8")
    report = analyze_a2l(p, use_cache=False)

    notices = [f for f in report.findings if f.code == "FIX_AXIS_WITH_NO_AXIS_PTS"]
    assert len(notices) == 1
    assert notices[0].severity == "INFO"
    assert notices[0].symbol == "MapFixHdr"

    sym_map = {s.name: s for s in report.symbols}
    assert "FIX_AXIS_WITH_NO_AXIS_PTS" not in sym_map["MapFixHdr"].issue_codes

    assert report.audit_summary is not None
    assert report.audit_summary.overall_verdict == "PASS"
    assert report.audit_summary.raw_counts_by_code["FIX_AXIS_WITH_NO_AXIS_PTS"] == 1


def test_limit_exceeds_datatype_and_scaled_compu_exempt(tmp_path: Path) -> None:
    """LIMIT_EXCEEDS_DATATYPE (WARNING) catches out-of-range limits for identity/NO_COMPU_METHOD
    integer symbols, while scaled conversions, exact bounds, and inverted limits stay exempt."""
    body = """
    /begin CHARACTERISTIC U8_Over "UBYTE upper 300 > 255" VALUE 0x80000100 RL_U8 0 NO_COMPU_METHOD 0 300
    /end CHARACTERISTIC
    /begin CHARACTERISTIC S8_Under "SBYTE lower -129 < -128" VALUE 0x80000110 RL_S8 0 CM_ID -129 127
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U16_Over "UWORD upper 70000 > 65535" VALUE 0x80000120 RL_U16 0 CM_ID 0 70000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC S16_Over "SWORD upper 32768 > 32767" VALUE 0x80000130 RL_S16 0 CM_ID -32768 32768
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U32_Neg "ULONG lower -1 < 0" VALUE 0x80000140 RL_U32 0 NO_COMPU_METHOD -1 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC S32_Under "SLONG lower -3e9" VALUE 0x80000150 RL_S32 0 CM_ID -3000000000 0
    /end CHARACTERISTIC
    /begin MEASUREMENT M_U8_Over "Meas UBYTE 0..500" UBYTE CM_ID 1 0 0 500
      ECU_ADDRESS 0x20000100
    /end MEASUREMENT

    /begin CHARACTERISTIC U8_Exact "Exact UBYTE 0..255" VALUE 0x80000200 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U8_Scaled "Scaled LINEAR -40..470 ok" VALUE 0x80000210 RL_U8 0 CM_LIN -40 470
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U8_Inverted "Inverted handled separately" VALUE 0x80000220 RL_U8 0 CM_ID 300 0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Str_Ascii "ASCII exempt" ASCII 0x80000230 RL_U8 0 NO_COMPU_METHOD 0 999
      NUMBER 8
    /end CHARACTERISTIC
    """
    p = tmp_path / "limits.a2l"
    p.write_text(_build_a2l(body), encoding="utf-8")
    report = analyze_a2l(p, use_cache=False)

    lim_findings = [f for f in report.findings if f.code == "LIMIT_EXCEEDS_DATATYPE"]
    assert {f.symbol for f in lim_findings} == {
        "U8_Over",
        "S8_Under",
        "U16_Over",
        "S16_Over",
        "U32_Neg",
        "S32_Under",
        "M_U8_Over",
    }
    assert all(f.severity == "WARNING" for f in lim_findings)

    sym_map = {s.name: s for s in report.symbols}
    assert "LIMIT_EXCEEDS_DATATYPE" not in sym_map["U8_Exact"].issue_codes
    assert "LIMIT_EXCEEDS_DATATYPE" not in sym_map["U8_Scaled"].issue_codes
    assert "LIMIT_EXCEEDS_DATATYPE" not in sym_map["Str_Ascii"].issue_codes
    assert "INVERTED_LIMITS" in sym_map["U8_Inverted"].issue_codes
    assert "LIMIT_EXCEEDS_DATATYPE" not in sym_map["U8_Inverted"].issue_codes


def test_rat_func_zero_denominator_error(tmp_path: Path) -> None:
    """RAT_FUNC_ZERO_DENOM (ERROR) fires when COEFFS has d=e=f=0, blocking A2L_STRUCTURE."""
    extra_compus = (
        '    /begin COMPU_METHOD CM_ZeroDenom "Broken rational" RAT_FUNC "%6.2" "Nm"\n'
        "      COEFFS 0 1 0 0 0 0\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_ValidRat "Valid rational" RAT_FUNC "%6.2" "Nm"\n'
        "      COEFFS 0 2 0 0 0 1\n"
        "    /end COMPU_METHOD\n"
    )
    body = (
        '/begin CHARACTERISTIC C_UseBad "Uses zero denom" VALUE 0x80000100 RL_U16 0 CM_ZeroDenom 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_UseOk "Uses valid rat" VALUE 0x80000110 RL_U16 0 CM_ValidRat 0 100\n'
        "/end CHARACTERISTIC"
    )
    p = tmp_path / "rat_zero.a2l"
    p.write_text(_build_a2l(body, extra_compus=extra_compus), encoding="utf-8")
    report = analyze_a2l(p, use_cache=False)

    rat_errs = [f for f in report.findings if f.code == "RAT_FUNC_ZERO_DENOM"]
    assert len(rat_errs) == 1
    assert rat_errs[0].severity == "ERROR"
    assert rat_errs[0].symbol == "CM_ZeroDenom"

    assert report.audit_summary is not None
    assert report.audit_summary.overall_verdict == "BLOCK"
    gates = {g.domain: g for g in report.audit_summary.gates}
    assert gates["A2L_STRUCTURE"].status == "BLOCK"


def test_unaligned_address_respects_mod_common_and_layout_overrides(tmp_path: Path) -> None:
    """UNALIGNED_ADDRESS (WARNING) enforces RECORD_LAYOUT > MOD_COMMON > ASAM default 1."""
    extra_layouts = (
        "    /begin RECORD_LAYOUT RL_U32_PACKED\n"
        "      ALIGNMENT_LONG 1\n"
        "      FNC_VALUES 1 ULONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U32_STRICT\n"
        "      ALIGNMENT_LONG 4\n"
        "      FNC_VALUES 1 ULONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    )
    body = """
    /begin CHARACTERISTIC U32_Bad "Unaligned 4B at +2" VALUE 0x80000102 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U16_Bad "Unaligned 2B at +1" VALUE 0x80000111 RL_U16 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC F32_Bad "Unaligned F32 at +2" VALUE 0x80000122 RL_F32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U32_PackedOk "Layout overrides ALIGNMENT_LONG 1" VALUE 0x80000132 RL_U32_PACKED 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U8_OddOk "UBYTE 1B aligned" VALUE 0x80000141 RL_U8 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U32_AlignedOk "4B aligned" VALUE 0x80000150 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U32_BitMaskExempt "Masked exempt" VALUE 0x80000162 RL_U32 0 CM_ID 0 1
      BIT_MASK 0x0001
    /end CHARACTERISTIC
    """
    p = tmp_path / "aligned.a2l"
    p.write_text(_build_a2l(body, extra_layouts=extra_layouts), encoding="utf-8")
    report = analyze_a2l(p, use_cache=False)

    unaligned = [f for f in report.findings if f.code == "UNALIGNED_ADDRESS"]
    assert {f.symbol for f in unaligned} == {"U32_Bad", "U16_Bad", "F32_Bad"}
    assert all(f.severity == "WARNING" for f in unaligned)

    # Without MOD_COMMON: ASAM default is 1, EXCEPT explicit layout ALIGNMENT_LONG 4 still fires!
    body_no_mc = """
    /begin CHARACTERISTIC U32_DefaultOk "No MOD_COMMON -> align 1" VALUE 0x80000102 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC U32_StrictLayoutBad "Layout forces align 4" VALUE 0x80000122 RL_U32_STRICT 0 CM_ID 0 100
    /end CHARACTERISTIC
    """
    p2 = tmp_path / "no_mod_common.a2l"
    p2.write_text(
        _build_a2l(body_no_mc, mod_common="", extra_layouts=extra_layouts),
        encoding="utf-8",
    )
    report2 = analyze_a2l(p2, use_cache=False)
    unaligned2 = [f for f in report2.findings if f.code == "UNALIGNED_ADDRESS"]
    assert [f.symbol for f in unaligned2] == ["U32_StrictLayoutBad"]


def test_instance_and_blob_spans_overlaps_overflow_unmapped_and_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """INSTANCE and BLOB spans participate in overlap detection, SEGMENT_OVERFLOW,
    UNMAPPED_ADDR, AuditSummaryV2 clustering, and cache v2 round-trip."""
    cache_dir = tmp_path / "cache_inc2"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.delenv("FOLIO_A2L_NO_CACHE", raising=False)
    clear_memory_cache()

    body = """
    /begin TYPEDEF_STRUCTURE TD_CtrlBlock "16-byte struct" 16 /end TYPEDEF_STRUCTURE
    /begin TYPEDEF_CHARACTERISTIC TD_ArrU16 "8-elem U16 array" VAL_BLK RL_U16 0 CM_ID 0 65535
      MATRIX_DIM 8 1 1
    /end TYPEDEF_CHARACTERISTIC
    /begin TYPEDEF_MEASUREMENT TD_Meas4 "4x ULONG" ULONG CM_ID 1 0 0 100
      ARRAY_SIZE 4
    /end TYPEDEF_MEASUREMENT

    /begin CHARACTERISTIC Cal_HitByBlob "Collides with Blob_Partial" VALUE 0x80001008 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin BLOB Blob_Partial "32B blob overrunning Cal_HitByBlob" 0x80001000 32
    /end BLOB

    /begin CHARACTERISTIC Cal_HitByInst "Collides with Inst_Struct" VALUE 0x80002004 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin INSTANCE Inst_Struct "16B struct instance" TD_CtrlBlock 0x80002000
    /end INSTANCE

    /begin INSTANCE Inst_Arr "16B VAL_BLK x2 array = 32B" TD_ArrU16 0x80003000
      MATRIX_DIM 2
    /end INSTANCE
    /begin CHARACTERISTIC Cal_HitByArrInst "Inside 2nd array element at +24" VALUE 0x80003018 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC

    /begin INSTANCE Inst_Meas "16B meas typedef" TD_Meas4 0x20001000
    /end INSTANCE
    /begin MEASUREMENT Meas_HitByInst "Read-write meas inside Inst_Meas" ULONG CM_ID 1 0 0 100
      ECU_ADDRESS 0x20001004
      READ_WRITE
    /end MEASUREMENT

    /begin BLOB Blob_Overflow "Overflows FLASH_CAL end 0x80010000" 0x8000FFF0 64
    /end BLOB
    /begin BLOB Blob_Unmapped "Outside all segments" 0x90000000 16
    /end BLOB
    /begin BLOB Blob_Ext1 "Different address extension 1 -> no overlap with Blob_Partial" 0x80001000 32
      ECU_ADDRESS_EXTENSION 1
    /end BLOB
    """
    p = tmp_path / "instance_blob_spans.a2l"
    p.write_text(_build_a2l(body), encoding="utf-8")

    report = analyze_a2l(p)

    # 1. Exact overlap findings involving BLOB and INSTANCE
    partial_ovls = [f for f in report.findings if f.code == "ADDR_OVERLAP_PARTIAL"]
    assert len(partial_ovls) == 4
    assert report.total_error_overlap_pairs == 4
    assert report.total_overlap_pairs == 4

    sym_map = {s.name: s for s in report.symbols}
    assert "Blob_Partial" in sym_map["Cal_HitByBlob"].overlap_with
    assert "Inst_Struct" in sym_map["Cal_HitByInst"].overlap_with
    assert "Inst_Arr" in sym_map["Cal_HitByArrInst"].overlap_with
    assert "Inst_Meas" in sym_map["Meas_HitByInst"].overlap_with

    # 2. Segment overflow & unmapped address on BLOB
    ovf = [f for f in report.findings if f.code == "SEGMENT_OVERFLOW"]
    assert [f.symbol for f in ovf] == ["Blob_Overflow"]
    assert ovf[0].severity == "ERROR"

    unm = [f for f in report.findings if f.code == "UNMAPPED_ADDR"]
    assert "Blob_Unmapped" in {f.symbol for f in unm}
    assert "Blob_Ext1" not in {f.symbol for f in partial_ovls}

    # 3. AuditSummaryV2 clusters all 4 INSTANCE/BLOB overlap islands cleanly
    summary = report.audit_summary
    assert summary is not None
    assert summary.overall_verdict == "BLOCK"
    ovl_err_clusters = [
        c
        for c in summary.island_clusters
        if c.code == "ADDR_OVERLAP_PARTIAL" and c.severity == "ERROR"
    ]
    assert len(ovl_err_clusters) == 4
    all_cluster_syms = {s for c in ovl_err_clusters for s in c.affected_symbols}
    assert {"Blob_Partial", "Inst_Struct", "Inst_Arr", "Inst_Meas"} <= all_cluster_syms

    # 4. Strict RFC 8259 JSON & disk cache v2 round-trip
    live_json = json.dumps(report.to_dict(), allow_nan=False)
    clear_memory_cache()
    r_disk = analyze_a2l(p)
    disk_json = json.dumps(r_disk.to_dict(), allow_nan=False)
    d_live = json.loads(live_json)
    d_disk = json.loads(disk_json)
    d_live.pop("parse_ms", None)
    d_disk.pop("parse_ms", None)
    assert d_disk == d_live
