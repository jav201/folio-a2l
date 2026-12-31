"""Tests for v1.3 Increment 3: S19/HEX hygiene, A2L x S19/HEX content-aware verifiers,
live S19 linker-gap proofs, cached-report preservation, and idempotent re-pairing."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import struct

import pytest

from folio_a2l.audit import analyze_a2l
from folio_a2l.cache import clear_memory_cache
from folio_a2l.firmware import (
    FirmwareImage,
    FirmwareSegment,
    attach_firmware,
    parse_firmware_file,
)
from folio_a2l.model import AUDIT_DOMAIN_ORDER, A2LReport


def _make_s19_text(
    chunks: list[tuple[int, bytes]],
    *,
    start_addr: int = 0,
    corrupt_first_checksum: bool = False,
) -> str:
    """Generate a Motorola S3/S7 S-record file with optional bad checksum on record 0."""

    def _rec(rtype: str, addr: int, data: bytes, *, corrupt: bool = False) -> str:
        addr_b = addr.to_bytes(4, "big")
        cnt = len(addr_b) + len(data) + 1
        body = bytes([cnt]) + addr_b + data
        ck = (~sum(body)) & 0xFF
        if corrupt:
            ck ^= 0xFF
        return f"S{rtype}" + (body + bytes([ck])).hex().upper()

    lines = ["S00600004844521B"]
    for idx, (addr, data) in enumerate(chunks):
        lines.append(_rec("3", addr, data, corrupt=(corrupt_first_checksum and idx == 0)))
    lines.append(_rec("7", start_addr, b""))
    return "\n".join(lines) + "\n"


def _build_a2l(
    body: str,
    *,
    extra_layouts: str = "",
    extra_compus: str = "",
) -> str:
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT Inc3Test "Firmware Forensics Fixture"\n'
        '  /begin MODULE ECU_MAIN "Main"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_BYTE 1\n"
        "      ALIGNMENT_WORD 2\n"
        "      ALIGNMENT_LONG 4\n"
        "      ALIGNMENT_FLOAT32_IEEE 4\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par"\n'
        '      /begin MEMORY_SEGMENT FLASH_CAL "Cal" DATA FLASH INTERN 0xA0300000 0x00200000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT RAM_MEAS "Meas" VARIABLES RAM INTERN 0x70000000 0x00100000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U16\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U32\n"
        "      FNC_VALUES 1 ULONG ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_F32\n"
        "      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_MAP_HDR_U16\n"
        "      NO_AXIS_PTS_X 1 ULONG\n"
        "      NO_AXIS_PTS_Y 2 ULONG\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_MAP_TRAILER_U16\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "      NO_AXIS_PTS_X 2 ULONG\n"
        "      NO_AXIS_PTS_Y 3 ULONG\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_AXIS_HDR_U16\n"
        "      NO_AXIS_PTS_X 1 UWORD\n"
        "      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_AXIS_PLAIN_U16\n"
        "      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        f"{extra_layouts}"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%6.0" "-"\n'
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_LIN "Scaled" LINEAR "%6.2" "Nm"\n'
        "      COEFFS_LINEAR 0.5 0.0\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_VTAB VT_MODE "Mode enum" TAB_VERB 2\n'
        '      0 "OFF"\n'
        '      1 "ON"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_MODE "Mode" TAB_VERB "%3.0" "-"\n'
        "      COMPU_TAB_REF VT_MODE\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_VTAB VT_MODE_DEF "Mode with default" TAB_VERB 2\n'
        '      0 "OFF"\n'
        '      1 "ON"\n'
        '      DEFAULT_VALUE "UNKNOWN"\n'
        "    /end COMPU_VTAB\n"
        '    /begin COMPU_METHOD CM_MODE_DEF "Mode def" TAB_VERB "%3.0" "-"\n'
        "      COMPU_TAB_REF VT_MODE_DEF\n"
        "    /end COMPU_METHOD\n"
        f"{extra_compus}"
        f"{body}\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def _assert_paired_conservation(report: A2LReport) -> None:
    """Assert every exact conservation law on a paired A2LReport."""
    summary = report.audit_summary
    assert summary is not None
    sentinels = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    non_sent = [f for f in report.findings if f.code != "FINDINGS_TRUNCATED"]
    assert summary.truncated_sentinel_count == len(sentinels)
    assert "FINDINGS_TRUNCATED" not in summary.raw_counts_by_code

    emitted_by_sev = Counter(f.severity for f in non_sent)
    for sev in ("ERROR", "WARNING", "INFO"):
        assert summary.raw_counts_by_severity[sev] == (
            emitted_by_sev.get(sev, 0) + summary.truncated_by_severity[sev]
        )

    assert tuple(g.domain for g in summary.gates) == AUDIT_DOMAIN_ORDER
    assert sum(g.error_count for g in summary.gates) == summary.raw_counts_by_severity["ERROR"]
    assert sum(g.warning_count for g in summary.gates) == summary.raw_counts_by_severity["WARNING"]
    assert sum(g.info_count for g in summary.gates) == summary.raw_counts_by_severity["INFO"]
    assert sum(g.truncated_detail_rows for g in summary.gates) == sum(
        summary.truncated_by_severity.values()
    )


def test_firmware_hygiene_gate_checksum_overlap_and_start_address(tmp_path: Path) -> None:
    """FIRMWARE gate catches FW_CHECKSUM_ERROR, FW_OVERLAP_CONFLICT, and non-zero
    FW_START_ADDR_UNMAPPED while treating S7=0x00000000 as a valid calibration sentinel."""
    a2l_path = tmp_path / "fw_hygiene.a2l"
    a2l_path.write_text(
        _build_a2l(
            '/begin CHARACTERISTIC C_Ok "Clean" VALUE 0xA0300000 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC'
        ),
        encoding="utf-8",
    )
    base = analyze_a2l(a2l_path, use_cache=False)

    # 1. Bad checksum (dropped) + two valid overlapping S3 records + unmapped non-zero start_address
    s19_bad = tmp_path / "bad.s19"
    s19_bad.write_text(
        _make_s19_text(
            [
                (0xA0300010, struct.pack("<H", 7)),   # corrupt checksum -> checksum_errors=1
                (0xA0300000, struct.pack("<H", 42)),
                (0xA0300000, struct.pack("<H", 99)),  # overlaps record 1 -> overlap_count=1
            ],
            start_addr=0xDEADBEEF,
            corrupt_first_checksum=True,
        ),
        encoding="utf-8",
    )
    img_bad = parse_firmware_file(s19_bad, strict_checksum=False)
    paired_bad = attach_firmware(base, img_bad)
    _assert_paired_conservation(paired_bad)

    codes = {f.code for f in paired_bad.findings}
    assert {"FW_CHECKSUM_ERROR", "FW_OVERLAP_CONFLICT", "FW_START_ADDR_UNMAPPED"} <= codes
    assert paired_bad.audit_summary is not None
    assert paired_bad.audit_summary.overall_verdict == "BLOCK"
    gates_bad = {g.domain: g for g in paired_bad.audit_summary.gates}
    assert gates_bad["FIRMWARE"].status == "BLOCK"
    assert gates_bad["FIRMWARE"].error_count == 2
    assert gates_bad["FIRMWARE"].warning_count == 1

    # 2. Clean calibration S19 with S7 start_address=0x00000000 -> PASS (zero false positive!)
    s19_ok = tmp_path / "ok.s19"
    s19_ok.write_text(
        _make_s19_text([(0xA0300000, struct.pack("<H", 42))], start_addr=0),
        encoding="utf-8",
    )
    img_ok = parse_firmware_file(s19_ok)
    paired_ok = attach_firmware(base, img_ok)
    _assert_paired_conservation(paired_ok)
    assert paired_ok.audit_summary is not None
    gates_ok = {g.domain: g for g in paired_ok.audit_summary.gates}
    assert gates_ok["FIRMWARE"].status == "PASS"
    assert gates_ok["FIRMWARE"].error_count == 0
    assert gates_ok["FIRMWARE"].warning_count == 0


def test_live_s19_linker_gap_proofs_for_cause1_cause2_cause3_and_trailer(tmp_path: Path) -> None:
    """Live S19 byte probing attaches PROVEN_DATATYPE_1B, PROVEN_AXIS_DIM,
    PROVEN_NO_INLINE_HEADER, and trailer-layout proofs onto ADDR_OVERLAP_PARTIAL islands."""
    # Exact production geometry: 0xA03ED80C (1736 B = 8B hdr + 36x24xUWORD) vs peer at 0xA03EDB74 (gap = 872 B)
    body_2x = """
    /begin CHARACTERISTIC P_Map2x "2x mismatch map" MAP 0xA03ED80C RL_MAP_HDR_U16 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 36 0 35
        FIX_AXIS_PAR_DIST 0 1 36
      /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 24 0 23
        FIX_AXIS_PAR_DIST 0 1 24
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_Peer "Neighbor table" VAL_BLK 0xA03EDB74 RL_U16 0 CM_ID 0 65535
      MATRIX_DIM 864 1 1
    /end CHARACTERISTIC
    """
    a2l_path = tmp_path / "map2x.a2l"
    a2l_path.write_text(_build_a2l(body_2x), encoding="utf-8")
    base = analyze_a2l(a2l_path, use_cache=False)

    # Case 1: S19 stores (36, 24) -> proves real element width is 1 B (UBYTE instead of UWORD!)
    img_c1 = FirmwareImage(
        path=str(tmp_path / "cause1.s19"),
        filename="cause1.s19",
        fmt="srec",
        size_bytes=4096,
        segments=(
            FirmwareSegment(
                0xA03ED80C,
                struct.pack("<II", 36, 24) + bytes([0x11] * 864) + bytes([0x22] * 1728),
            ),
        ),
    )
    p_c1 = attach_firmware(base, img_c1)
    _assert_paired_conservation(p_c1)
    assert p_c1.audit_summary is not None
    cl_c1 = next(
        c for c in p_c1.audit_summary.island_clusters if c.code == "ADDR_OVERLAP_PARTIAL"
    )
    assert cl_c1.root_cause_tag == "PROVEN_DATATYPE_1B"
    assert any("S19 PROVES Cause 1 (Datatype)" in h and "real element width is 1 B" in h for h in cl_c1.forensics_summary)
    # Pattern cluster also receives the live S19 proof
    pat_c1 = next(
        c for c in p_c1.audit_summary.pattern_clusters if c.code == "ADDR_OVERLAP_PARTIAL"
    )
    assert pat_c1.root_cause_tag == "PROVEN_DATATYPE_1B"

    # Case 2: S19 stores (36, 12) -> proves Cause 2 (Axis Dim 2x) AND emits CROSS_S19_AXIS_COUNT_MISMATCH!
    img_c2 = FirmwareImage(
        path=str(tmp_path / "cause2.s19"),
        filename="cause2.s19",
        fmt="srec",
        size_bytes=4096,
        segments=(
            FirmwareSegment(
                0xA03ED80C,
                struct.pack("<II", 36, 12) + bytes([0x11] * 864) + bytes([0x22] * 1728),
            ),
        ),
    )
    p_c2 = attach_firmware(base, img_c2)
    _assert_paired_conservation(p_c2)
    assert p_c2.audit_summary is not None
    cl_c2 = next(
        c for c in p_c2.audit_summary.island_clusters if c.code == "ADDR_OVERLAP_PARTIAL"
    )
    assert cl_c2.root_cause_tag == "PROVEN_AXIS_DIM_(36, 12)"
    assert any("S19 PROVES Cause 2 (Axis Dim 2x)" in h for h in cl_c2.forensics_summary)
    assert any(f.code == "CROSS_S19_AXIS_COUNT_MISMATCH" and f.symbol == "P_Map2x" for f in p_c2.findings)

    # Case 3: Overrun == 8B header, gap == payload (32B = 4x4xUWORD), S19 starts with cal data (not 4,4)
    body_no_hdr = """
    /begin CHARACTERISTIC P_NoHdr "No inline hdr in C" MAP 0xA0301000 RL_MAP_HDR_U16 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_Next "Immediate neighbor at +32B" VALUE 0xA0301020 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    """
    p_nh = tmp_path / "no_hdr.a2l"
    p_nh.write_text(_build_a2l(body_no_hdr), encoding="utf-8")
    base_nh = analyze_a2l(p_nh, use_cache=False)
    img_nh = FirmwareImage(
        path=str(tmp_path / "no_hdr.s19"),
        filename="no_hdr.s19",
        fmt="srec",
        size_bytes=256,
        segments=(FirmwareSegment(0xA0301000, struct.pack("<II", 1234, 5678) + bytes(64)),),
    )
    paired_nh = attach_firmware(base_nh, img_nh)
    assert paired_nh.audit_summary is not None
    cl_nh = next(
        c for c in paired_nh.audit_summary.island_clusters if c.code == "ADDR_OVERLAP_PARTIAL"
    )
    assert cl_nh.root_cause_tag == "PROVEN_NO_INLINE_HEADER"

    # Case 4: Trailer layout (FNC_VALUES first, NO_AXIS_PTS_X/Y at trailer) proves Cause 1 at second.address - 8
    body_tr = """
    /begin CHARACTERISTIC P_MapTr "Trailer map" MAP 0xA0302000 RL_MAP_TRAILER_U16 0 CM_ID 0 65535
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 4 0 3 /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_TrPeer "Neighbor at +24B (16B UBYTE + 8B trailer)" VALUE 0xA0302018 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    """
    p_tr = tmp_path / "trailer.a2l"
    p_tr.write_text(_build_a2l(body_tr), encoding="utf-8")
    base_tr = analyze_a2l(p_tr, use_cache=False)
    img_tr = FirmwareImage(
        path=str(tmp_path / "trailer.s19"),
        filename="trailer.s19",
        fmt="srec",
        size_bytes=256,
        segments=(
            FirmwareSegment(
                0xA0302000,
                bytes([0x05] * 16) + struct.pack("<II", 4, 4) + struct.pack("<I", 99),
            ),
        ),
    )
    paired_tr = attach_firmware(base_tr, img_tr)
    assert paired_tr.audit_summary is not None
    cl_tr = next(
        c for c in paired_tr.audit_summary.island_clusters if c.code == "ADDR_OVERLAP_PARTIAL"
    )
    assert cl_tr.root_cause_tag == "PROVEN_DATATYPE_1B"
    assert any("trailer @" in h for h in cl_tr.forensics_summary)


def test_cross_forensics_and_cal_sanity_all_verifiers_and_controls(tmp_path: Path) -> None:
    """Verify CROSS_S19_PARTIAL_OUT_OF_RANGE, CROSS_S19_ALL_FF_ERASED, CROSS_S19_FLOAT_NAN_INF
    (scalar + array), CROSS_S19_INVALID_ENUM, CROSS_S19_VALUE_OUT_OF_LIMITS, and
    CROSS_S19_AXIS_NOT_MONOTONIC with strict negative controls."""
    body = """
    /begin CHARACTERISTIC C_Partial "16B array partially covered (8/16B)" VAL_BLK 0xA0300000 RL_U32 0 CM_ID 0 100
      MATRIX_DIM 4 1 1
    /end CHARACTERISTIC
    /begin MEASUREMENT M_RamMissing "0/4B in RAM -> MISSING, not PARTIAL" ULONG CM_ID 1 0 0 100
      ECU_ADDRESS 0x70001000
    /end MEASUREMENT

    /begin CHARACTERISTIC C_Erased4B "4B all 0xFF -> erased warning" VALUE 0xA0300100 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_ByteFF "1B 0xFF = 255 -> valid byte, NOT erased!" VALUE 0xA0300104 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_NanScalar "NaN scalar" VALUE 0xA0300110 RL_F32 0 CM_ID -100 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_InfScalar "+Inf scalar" VALUE 0xA0300114 RL_F32 0 CM_ID -100 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_NanArray "NaN at elem [2]" VAL_BLK 0xA0300120 RL_F32 0 CM_ID -100 100
      MATRIX_DIM 4 1 1
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BadEnum "Raw 7 not in VT_MODE" VALUE 0xA0300140 RL_U8 0 CM_MODE 0 10
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_OkEnum "Raw 1 in VT_MODE" VALUE 0xA0300141 RL_U8 0 CM_MODE 0 10
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_DefEnum "Raw 7 covered by DEFAULT_VALUE" VALUE 0xA0300142 RL_U8 0 CM_MODE_DEF 0 10
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_OutOfLim "raw=400 -> phys=200 > upper 100" VALUE 0xA0300150 RL_U16 0 CM_LIN 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_InLim "raw=100 -> phys=50 in [0..100]" VALUE 0xA0300152 RL_U16 0 CM_LIN 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_MaskExempt "BIT_MASK exempt from unmasked scalar limit" VALUE 0xA0300154 RL_U16 0 CM_ID 0 1
      BIT_MASK 0x0001
    /end CHARACTERISTIC

    /begin AXIS_PTS AX_NonMono "Non-monotonic [10, 30, 20, 40]" 0xA0300200 NO_INPUT_QUANTITY RL_AXIS_PLAIN_U16 0 CM_ID 4 0 100
    /end AXIS_PTS
    /begin AXIS_PTS AX_AscOk "Ascending [10, 20, 30, 40]" 0xA0300210 NO_INPUT_QUANTITY RL_AXIS_PLAIN_U16 0 CM_ID 4 0 100
    /end AXIS_PTS
    /begin AXIS_PTS AX_DescOk "Descending [40, 30, 20, 10]" 0xA0300220 NO_INPUT_QUANTITY RL_AXIS_PLAIN_U16 0 CM_ID 4 0 100
    /end AXIS_PTS
    /begin AXIS_PTS AX_HdrBad "Stored NO_AXIS_PTS_X=9 > 4" 0xA0300230 NO_INPUT_QUANTITY RL_AXIS_HDR_U16 0 CM_ID 4 0 100
    /end AXIS_PTS
    """
    a2l_path = tmp_path / "cal_sanity.a2l"
    a2l_path.write_text(_build_a2l(body), encoding="utf-8")
    base = analyze_a2l(a2l_path, use_cache=False)

    # Build sparse segments: only 8 bytes at 0xA0300000 so C_Partial (16B) is 8/16 PARTIAL.
    seg1 = FirmwareSegment(0xA0300000, struct.pack("<II", 1, 2))
    buf2 = bytearray(0x200)
    # 0xA0300100: erased 4B + 1B 0xFF
    buf2[0x00:0x04] = b"\xFF\xFF\xFF\xFF"
    buf2[0x04] = 0xFF
    # 0xA0300110: NaN, +Inf
    buf2[0x10:0x14] = struct.pack("<f", float("nan"))
    buf2[0x14:0x18] = struct.pack("<f", float("inf"))
    # 0xA0300120: [1.0, 2.0, NaN, 4.0]
    buf2[0x20:0x30] = struct.pack("<4f", 1.0, 2.0, float("nan"), 4.0)
    # 0xA0300140..142: enums
    buf2[0x40] = 7
    buf2[0x41] = 1
    buf2[0x42] = 7
    # 0xA0300150..155: limits + masked
    buf2[0x50:0x52] = struct.pack("<H", 400)
    buf2[0x52:0x54] = struct.pack("<H", 100)
    buf2[0x54:0x56] = struct.pack("<H", 0xFF01)
    # 0xA0300200..23A: axes
    buf2[0x100:0x108] = struct.pack("<4H", 10, 30, 20, 40)
    buf2[0x110:0x118] = struct.pack("<4H", 10, 20, 30, 40)
    buf2[0x120:0x128] = struct.pack("<4H", 40, 30, 20, 10)
    buf2[0x130:0x13A] = struct.pack("<5H", 9, 10, 20, 30, 40)
    seg2 = FirmwareSegment(0xA0300100, bytes(buf2))

    img = FirmwareImage(
        path=str(tmp_path / "cal_sanity.s19"),
        filename="cal_sanity.s19",
        fmt="srec",
        size_bytes=1024,
        segments=(seg1, seg2),
    )

    paired = attach_firmware(base, img)
    _assert_paired_conservation(paired)

    by_code: dict[str, set[str]] = {}
    for f in paired.findings:
        by_code.setdefault(f.code, set()).add(f.symbol)

    assert by_code.get("CROSS_S19_PARTIAL_OUT_OF_RANGE") == {"C_Partial"}
    assert by_code.get("CROSS_S19_ALL_FF_ERASED") == {"C_Erased4B"}
    assert by_code.get("CROSS_S19_FLOAT_NAN_INF") == {"C_NanScalar", "C_InfScalar", "C_NanArray"}
    assert by_code.get("CROSS_S19_INVALID_ENUM") == {"C_BadEnum"}
    assert by_code.get("CROSS_S19_VALUE_OUT_OF_LIMITS") == {"C_OutOfLim"}
    assert by_code.get("CROSS_S19_AXIS_NOT_MONOTONIC") == {"AX_NonMono"}
    assert by_code.get("CROSS_S19_AXIS_COUNT_MISMATCH") == {"AX_HdrBad"}

    assert paired.audit_summary is not None
    gates = {g.domain: g for g in paired.audit_summary.gates}
    assert gates["FIRMWARE"].status == "PASS"
    assert gates["CROSS_FORENSICS"].status == "BLOCK"
    assert gates["CROSS_FORENSICS"].error_count == 2
    assert gates["CAL_SANITY"].status == "BLOCK"
    assert gates["CAL_SANITY"].error_count == 4
    assert gates["CAL_SANITY"].warning_count == 3

    # Strict RFC 8259 JSON serialization succeeds (zero NaN/Inf in output)
    encoded = json.dumps(paired.to_dict(), allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["audit_summary"]["overall_verdict"] == "BLOCK"


def test_cached_report_preserves_untruncated_counts_capped_fw_warnings_and_idempotent_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pairing a disk-cached report with >200 truncated A2L overlaps AND >200 erased flash
    symbols preserves 100% of untruncated counts, never mutates base, and re-pairs idempotently."""
    cache_dir = tmp_path / "cache_inc3"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.delenv("FOLIO_A2L_NO_CACHE", raising=False)
    clear_memory_cache()

    blocks: list[str] = []
    # 15 switch words x 16 writable flags = 240 ADDR_OVERLAP_BITFIELD_RW warnings (>200 cap)
    for w in range(15):
        addr = 0xA0310000 + w * 0x10
        blocks.append(
            f'/begin CHARACTERISTIC Sw_{w:02d} "Sw" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 65535 /end CHARACTERISTIC'
        )
        for bit in range(16):
            blocks.append(
                f'/begin CHARACTERISTIC Sw_{w:02d}_B{bit:02d} "B" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 1 '
                f"BIT_MASK 0x{1 << bit:04X} /end CHARACTERISTIC"
            )
    # 230 standalone 4B flash values that will all be 0xFF in S19 (>200 CROSS_S19_ALL_FF_ERASED cap)
    for k in range(230):
        addr = 0xA0350000 + k * 4
        blocks.append(
            f'/begin CHARACTERISTIC Er_{k:03d} "Erased" VALUE 0x{addr:08X} RL_U32 0 CM_ID 0 100 /end CHARACTERISTIC'
        )

    a2l_path = tmp_path / "cached_pair.a2l"
    a2l_path.write_text(_build_a2l("\n".join(blocks)), encoding="utf-8")

    # Populate disk cache, clear RAM, and load from disk cache v2
    analyze_a2l(a2l_path)
    clear_memory_cache()
    r_cached = analyze_a2l(a2l_path)
    before_cached = r_cached.to_dict()

    img_erased = FirmwareImage(
        path=str(tmp_path / "erased.s19"),
        filename="erased.s19",
        fmt="srec",
        size_bytes=2048,
        segments=(FirmwareSegment(0xA0350000, b"\xFF" * (230 * 4)),),
    )

    paired = attach_firmware(r_cached, img_erased)

    # 1. Input cached report untouched
    assert r_cached.to_dict() == before_cached
    assert r_cached.firmware is None

    # 2. Both untruncated A2L overlaps (240) AND untruncated erased flash (230) preserved exactly!
    _assert_paired_conservation(paired)
    assert paired.audit_summary is not None
    assert paired.audit_summary.raw_counts_by_code["ADDR_OVERLAP_BITFIELD_RW"] == 240
    assert paired.audit_summary.truncated_by_code["ADDR_OVERLAP_BITFIELD_RW"] == 40
    assert paired.audit_summary.raw_counts_by_code["CROSS_S19_ALL_FF_ERASED"] == 230
    assert paired.audit_summary.truncated_by_code["CROSS_S19_ALL_FF_ERASED"] == 30
    assert paired.audit_summary.truncated_sentinel_count == 2  # 1 A2L overlap + 1 FW/cross
    gates = {g.domain: g for g in paired.audit_summary.gates}
    assert gates["A2L_OVERLAPS"].warning_count == 240
    assert gates["A2L_OVERLAPS"].truncated_detail_rows == 40
    assert gates["CAL_SANITY"].warning_count == 230
    assert gates["CAL_SANITY"].truncated_detail_rows == 30

    # 3. Idempotent re-pairing with a clean programmed image clears CAL_SANITY back to PASS
    img_clean = FirmwareImage(
        path=str(tmp_path / "clean.s19"),
        filename="clean.s19",
        fmt="srec",
        size_bytes=2048,
        segments=(FirmwareSegment(0xA0350000, struct.pack("<I", 50) * 230),),
    )
    repaired = attach_firmware(paired, img_clean)
    _assert_paired_conservation(repaired)
    assert repaired.audit_summary is not None
    assert "CROSS_S19_ALL_FF_ERASED" not in repaired.audit_summary.raw_counts_by_code
    assert repaired.audit_summary.raw_counts_by_code["ADDR_OVERLAP_BITFIELD_RW"] == 240
    assert repaired.audit_summary.truncated_sentinel_count == 1
    gates_re = {g.domain: g for g in repaired.audit_summary.gates}
    assert gates_re["CAL_SANITY"].status == "PASS"
    assert gates_re["CAL_SANITY"].warning_count == 0
    assert gates_re["CAL_SANITY"].truncated_detail_rows == 0
