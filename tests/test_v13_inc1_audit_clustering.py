"""Tests for v1.3 Increment 1: untruncated audit accounting, root-cause clustering,
5-domain verification gates, and cache schema v2 round-trip fidelity."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from typing import Any
import zlib

import pytest

from folio_a2l.audit import analyze_a2l, audit_a2l_data
from folio_a2l.cache import (
    CACHE_SCHEMA_VERSION,
    _deserialize_report,
    _serialize_report,
    cache_stats,
    clear_memory_cache,
    compute_content_hash,
)
from folio_a2l.clustering import (
    OVERLAP_CODE_SEVERITY,
    build_audit_summary_v2,
    classify_finding_domain,
)
from folio_a2l.model import (
    AUDIT_DOMAIN_ORDER,
    MAX_OVERLAP_FINDINGS,
    MAX_PARSE_ERRORS,
    A2LReport,
    AuditFinding,
    AuditSummaryV2,
)


def _a2l_header(body: str, *, extra_segments: str = "") -> str:
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT AuditV2Test "Synthetic Audit v2 Fixture"\n'
        '  /begin MODULE ECU_MAIN "Main"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_BYTE 1\n"
        "      ALIGNMENT_WORD 2\n"
        "      ALIGNMENT_LONG 4\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par"\n'
        '      /begin MEMORY_SEGMENT FLASH_CAL "Cal" DATA FLASH INTERN 0xA0300000 0x00200000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT RAM_MEAS "Meas" VARIABLES RAM INTERN 0x70000000 0x00100000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        f"{extra_segments}"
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
        "    /begin RECORD_LAYOUT RL_MAP_HDR_U16\n"
        "      NO_AXIS_PTS_X 1 ULONG\n"
        "      NO_AXIS_PTS_Y 2 ULONG\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%6.0" "-"\n'
        "    /end COMPU_METHOD\n"
        f"{body}\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def _assert_conservation_laws(report: A2LReport) -> None:
    """Assert every exact mathematical invariant between report.findings and report.audit_summary."""
    summary = report.audit_summary
    assert summary is not None

    sentinels = [f for f in report.findings if f.code == "FINDINGS_TRUNCATED"]
    non_sentinels = [f for f in report.findings if f.code != "FINDINGS_TRUNCATED"]
    assert summary.truncated_sentinel_count == len(sentinels)
    assert "FINDINGS_TRUNCATED" not in summary.raw_counts_by_code
    assert "FINDINGS_TRUNCATED" not in summary.truncated_by_code

    emitted_by_sev = Counter(f.severity for f in non_sentinels)
    for sev in ("ERROR", "WARNING", "INFO"):
        assert summary.raw_counts_by_severity[sev] == (
            emitted_by_sev.get(sev, 0) + summary.truncated_by_severity[sev]
        )

    assert sum(summary.raw_counts_by_severity.values()) == sum(summary.raw_counts_by_code.values())
    assert sum(summary.truncated_by_severity.values()) == sum(summary.truncated_by_code.values())

    assert tuple(g.domain for g in summary.gates) == AUDIT_DOMAIN_ORDER
    assert sum(g.error_count for g in summary.gates) == summary.raw_counts_by_severity["ERROR"]
    assert sum(g.warning_count for g in summary.gates) == summary.raw_counts_by_severity["WARNING"]
    assert sum(g.info_count for g in summary.gates) == summary.raw_counts_by_severity["INFO"]
    assert sum(g.truncated_detail_rows for g in summary.gates) == sum(
        summary.truncated_by_severity.values()
    )

    # Overlap pair conservation laws
    assert report.total_overlap_pairs == (
        report.total_error_overlap_pairs + report.total_warning_overlap_pairs
    )
    assert report.total_error_overlap_pairs == summary.raw_counts_by_code.get(
        "ADDR_OVERLAP_PARTIAL", 0
    )
    warn_ovl_sum = sum(
        summary.raw_counts_by_code.get(c, 0)
        for c, sev in OVERLAP_CODE_SEVERITY.items()
        if sev == "WARNING"
    )
    info_ovl_sum = sum(
        summary.raw_counts_by_code.get(c, 0)
        for c, sev in OVERLAP_CODE_SEVERITY.items()
        if sev == "INFO"
    )
    assert report.total_warning_overlap_pairs == warn_ovl_sum
    assert report.total_alias_pairs == info_ovl_sum


def test_untruncated_accounting_and_clustering_under_heavy_truncation(tmp_path: Path) -> None:
    """289 mixed overlaps (>200 cap) preserve 0-dropped ERRORs, exact per-code totals,
    and discover every bitfield/error island while pattern mode collapses noise cleanly."""
    blocks: list[str] = []

    # ERROR Island #1 (2x payload mismatch): 8B header + 36x24xUWORD = 1736B at 0xA03ED80C
    # Peer at 0xA03EDB74 -> linker gap = 872B (8B hdr + 864B actual payload vs 1728B A2L payload = exact 2x!)
    blocks.append(
        '/begin CHARACTERISTIC P_Map2xMismatch "Oversized map" MAP 0xA03ED80C RL_MAP_HDR_U16 0 CM_ID 0 65535\n'
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 36 0 35\n"
        "    FIX_AXIS_PAR_DIST 0 1 36\n"
        "  /end AXIS_DESCR\n"
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 24 0 23\n"
        "    FIX_AXIS_PAR_DIST 0 1 24\n"
        "  /end AXIS_DESCR\n"
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC P_Map2xPeer "Neighbor table" VAL_BLK 0xA03EDB74 RL_U16 0 CM_ID 0 65535\n'
        "  MATRIX_DIM 864 1 1\n"
        "/end CHARACTERISTIC"
    )

    # ERROR Island #2 (1 oversized array colliding with 3 consecutive scalar peers -> 3 ERROR pairs, 1 island!)
    blocks.append(
        '/begin CHARACTERISTIC P_BigOverrun "Overruns 3 peers" VAL_BLK 0xA03F0000 RL_U32 0 CM_ID 0 100\n'
        "  MATRIX_DIM 16 1 1\n"
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC P_Victim1 "Victim 1" VALUE 0xA03F0010 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC P_Victim2 "Victim 2" VALUE 0xA03F0018 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC P_Victim3 "Victim 3" VALUE 0xA03F0020 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC"
    )

    # WARNING Bitfields: 15 switch words x 16 writable 1-bit flags = 240 ADDR_OVERLAP_BITFIELD_RW pairs
    # (15 distinct islands, 240 > MAX_OVERLAP_FINDINGS = 200 so last islands exceed findings cap!)
    for w in range(15):
        addr = 0xA0310000 + w * 0x10
        blocks.append(
            f'/begin CHARACTERISTIC C_SwWord_{w:02d} "Switch word {w}" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 65535\n'
            "/end CHARACTERISTIC"
        )
        for bit in range(16):
            mask = 1 << bit
            blocks.append(
                f'/begin CHARACTERISTIC C_SwWord_{w:02d}_B{bit:02d} "Bit {bit}" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 1\n'
                f"  BIT_MASK 0x{mask:04X}\n"
                "/end CHARACTERISTIC"
            )

    # WARNING Exact cal collisions: 25 disjoint pairs -> 25 ADDR_OVERLAP_CAL_EXACT pairs
    for k in range(25):
        addr = 0xA0320000 + k * 0x10
        blocks.append(
            f'/begin CHARACTERISTIC C_DupA_{k:02d} "Dup A" VALUE 0x{addr:08X} RL_U32 0 CM_ID 0 100\n'
            "/end CHARACTERISTIC\n"
            f'/begin CHARACTERISTIC C_DupB_{k:02d} "Dup B" VALUE 0x{addr:08X} RL_U32 0 CM_ID 0 100\n'
            "/end CHARACTERISTIC"
        )

    # INFO Aliases: 20 read-only measurement pairs -> 20 ADDR_OVERLAP_ALIAS pairs
    for m in range(20):
        addr = 0x70010000 + m * 0x10
        blocks.append(
            f'/begin MEASUREMENT M_AliasA_{m:02d} "Alias A" UWORD CM_ID 0 0 0 65535\n'
            f"  ECU_ADDRESS 0x{addr:08X}\n"
            "/end MEASUREMENT\n"
            f'/begin MEASUREMENT M_AliasB_{m:02d} "Alias B" UWORD CM_ID 0 0 0 65535\n'
            f"  ECU_ADDRESS 0x{addr:08X}\n"
            "/end MEASUREMENT"
        )

    a2l_path = tmp_path / "heavy_mixed.a2l"
    a2l_path.write_text(_a2l_header("\n".join(blocks)), encoding="utf-8")

    report = analyze_a2l(a2l_path, use_cache=False)
    _assert_conservation_laws(report)

    # Legacy v1.2 contracts preserved intact
    overlap_findings = [f for f in report.findings if f.code in OVERLAP_CODE_SEVERITY]
    assert len(overlap_findings) == MAX_OVERLAP_FINDINGS
    assert any(f.code == "FINDINGS_TRUNCATED" for f in report.findings)
    assert report.total_overlap_pairs == 269
    assert report.total_error_overlap_pairs == 4
    assert report.total_warning_overlap_pairs == 265
    assert report.total_alias_pairs == 20

    summary = report.audit_summary
    assert summary is not None
    assert summary.overall_verdict == "BLOCK"
    assert summary.raw_counts_by_code["ADDR_OVERLAP_PARTIAL"] == 4
    assert summary.raw_counts_by_code["ADDR_OVERLAP_BITFIELD_RW"] == 240
    assert summary.raw_counts_by_code["ADDR_OVERLAP_CAL_EXACT"] == 25
    assert summary.raw_counts_by_code["ADDR_OVERLAP_ALIAS"] == 20

    # Zero ERRORs dropped; exact WARNING and INFO omissions tracked
    assert summary.truncated_by_severity["ERROR"] == 0
    assert summary.truncated_by_severity["WARNING"] == 69  # 265 - (200 - 4)
    assert summary.truncated_by_severity["INFO"] == 20     # all 20 INFO aliases pushed past cap

    # Island clustering: 2 ERROR islands, 15 bitfield islands (even past 200 cap!), 25 exact cal islands
    err_islands = [c for c in summary.island_clusters if c.severity == "ERROR"]
    assert len(err_islands) == 2
    assert summary.error_cluster_count == 2
    by_primary = {c.primary_symbol: c for c in err_islands}
    assert by_primary["P_BigOverrun"].raw_finding_count == 3
    assert set(by_primary["P_BigOverrun"].affected_symbols) == {
        "P_BigOverrun",
        "P_Victim1",
        "P_Victim2",
        "P_Victim3",
    }
    assert by_primary["P_Map2xMismatch"].raw_finding_count == 1
    assert any("EXACT 2x payload mismatch" in h for h in by_primary["P_Map2xMismatch"].forensics_summary)

    bf_islands = [c for c in summary.island_clusters if c.code == "ADDR_OVERLAP_BITFIELD_RW"]
    assert len(bf_islands) == 15
    assert all(c.raw_finding_count == 16 for c in bf_islands)
    assert sum(c.raw_finding_count for c in bf_islands) == 240

    cal_islands = [c for c in summary.island_clusters if c.code == "ADDR_OVERLAP_CAL_EXACT"]
    assert len(cal_islands) == 25
    assert sum(c.raw_finding_count for c in cal_islands) == 25

    # Pattern clustering: ERROR islands stay completely separate (2), WARNING/INFO collapse to 1 bucket per code
    pat_errors = [c for c in summary.pattern_clusters if c.severity == "ERROR"]
    assert len(pat_errors) == 2
    pat_bf = [c for c in summary.pattern_clusters if c.code == "ADDR_OVERLAP_BITFIELD_RW"]
    assert len(pat_bf) == 1
    assert pat_bf[0].raw_finding_count == 240
    assert pat_bf[0].root_cause_tag == "PATTERN:ADDR_OVERLAP_BITFIELD_RW"
    pat_cal = [c for c in summary.pattern_clusters if c.code == "ADDR_OVERLAP_CAL_EXACT"]
    assert len(pat_cal) == 1
    assert pat_cal[0].raw_finding_count == 25
    pat_alias = [c for c in summary.pattern_clusters if c.code == "ADDR_OVERLAP_ALIAS"]
    assert len(pat_alias) == 1
    assert pat_alias[0].raw_finding_count == 20

    # Domain gates
    gate_by_dom = {g.domain: g for g in summary.gates}
    assert gate_by_dom["A2L_OVERLAPS"].status == "BLOCK"
    assert gate_by_dom["A2L_OVERLAPS"].error_count == 4
    assert gate_by_dom["A2L_OVERLAPS"].warning_count == 265
    assert gate_by_dom["A2L_OVERLAPS"].info_count == 20
    assert gate_by_dom["A2L_OVERLAPS"].truncated_detail_rows == 89
    assert gate_by_dom["FIRMWARE"].status == "PASS"
    assert gate_by_dom["CROSS_FORENSICS"].status == "PASS"
    assert gate_by_dom["CAL_SANITY"].status == "PASS"


def test_more_than_200_error_islands_discovered_beyond_detail_cap(tmp_path: Path) -> None:
    """When >200 independent ERROR partial overlaps exist, legacy findings stays capped at 200
    while AuditSummaryV2 discovers all 220 ERROR islands via err_extra_edges."""
    blocks: list[str] = []
    for i in range(220):
        base = 0xA0300000 + i * 0x20
        blocks.append(
            f'/begin CHARACTERISTIC C_ErrA_{i:03d} "A" VALUE 0x{base:08X} RL_U32 0 CM_ID 0 100\n'
            "/end CHARACTERISTIC\n"
            f'/begin CHARACTERISTIC C_ErrB_{i:03d} "B" VALUE 0x{base + 2:08X} RL_U32 0 CM_ID 0 100\n'
            "/end CHARACTERISTIC"
        )
    a2l_path = tmp_path / "many_errors.a2l"
    a2l_path.write_text(_a2l_header("\n".join(blocks)), encoding="utf-8")

    report = analyze_a2l(a2l_path, use_cache=False)
    _assert_conservation_laws(report)

    assert report.total_error_overlap_pairs == 220
    assert report.total_warning_overlap_pairs == 0
    assert report.total_overlap_pairs == 220
    emitted_err = [f for f in report.findings if f.code == "ADDR_OVERLAP_PARTIAL"]
    assert len(emitted_err) == MAX_OVERLAP_FINDINGS

    summary = report.audit_summary
    assert summary is not None
    assert summary.raw_counts_by_code["ADDR_OVERLAP_PARTIAL"] == 220
    assert summary.truncated_by_severity["ERROR"] == 20
    assert summary.truncated_by_code["ADDR_OVERLAP_PARTIAL"] == 20
    assert summary.error_cluster_count == 220


def test_all_seven_overlap_codes_exact_accounting(tmp_path: Path) -> None:
    """Simultaneously trigger all 7 overlap codes (including Case A3 exact AXIS_PTS_REF
    ADDR_SUBVIEW vs SYMBOL_LINK ADDR_OVERLAP_ALIAS) and verify 100% exact per-code totals."""
    body = """
    /begin AXIS_PTS AX_Exact "Axis exact" 0xA0301000 NO_INPUT_QUANTITY RL_U32 0 CM_ID 1 0 100
    /end AXIS_PTS
    /begin CHARACTERISTIC C_RefExact "Exact axis ref" CURVE 0xA0301000 RL_U32 0 CM_ID 0 100
      /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_ID 1 0 100
        AXIS_PTS_REF AX_Exact
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_PartialA "Partial A" VALUE 0xA0302000 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_PartialB "Partial B" VALUE 0xA0302002 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_CalExactA "Exact A" VALUE 0xA0303000 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_CalExactB "Exact B" VALUE 0xA0303000 RL_U32 0 CM_ID 0 100
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BfRwA "BF RW A" VALUE 0xA0304000 RL_U16 0 CM_ID 0 1
      BIT_MASK 0x0003
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_BfRwB "BF RW B" VALUE 0xA0304000 RL_U16 0 CM_ID 0 1
      BIT_MASK 0x0002
    /end CHARACTERISTIC

    /begin MEASUREMENT M_PartialA "Meas partial A" ULONG CM_ID 0 0 0 100
      ECU_ADDRESS 0x70001000
    /end MEASUREMENT
    /begin MEASUREMENT M_PartialB "Meas partial B" ULONG CM_ID 0 0 0 100
      ECU_ADDRESS 0x70001002
    /end MEASUREMENT

    /begin MEASUREMENT M_BfViewA "BF view A" UWORD CM_ID 0 0 0 1
      ECU_ADDRESS 0x70002000
      BIT_MASK 0x0003
    /end MEASUREMENT
    /begin MEASUREMENT M_BfViewB "BF view B" UWORD CM_ID 0 0 0 1
      ECU_ADDRESS 0x70002000
      BIT_MASK 0x0002
    /end MEASUREMENT

    /begin CHARACTERISTIC C_LinkA "Link A" VALUE 0xA0305000 RL_U32 0 CM_ID 0 100
      SYMBOL_LINK "g_shared_var" 0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_LinkB "Link B" VALUE 0xA0305000 RL_U32 0 CM_ID 0 100
      SYMBOL_LINK "g_shared_var" 0
    /end CHARACTERISTIC
    """
    a2l_path = tmp_path / "all_seven_codes.a2l"
    a2l_path.write_text(_a2l_header(body), encoding="utf-8")

    report = analyze_a2l(a2l_path, use_cache=False)
    _assert_conservation_laws(report)

    summary = report.audit_summary
    assert summary is not None
    for code in OVERLAP_CODE_SEVERITY:
        assert summary.raw_counts_by_code.get(code) == 1, (
            f"Expected exact count 1 for {code}, got {summary.raw_counts_by_code}"
        )
    assert report.total_error_overlap_pairs == 1
    assert report.total_warning_overlap_pairs == 3
    assert report.total_overlap_pairs == 4
    assert report.total_alias_pairs == 3


def test_clean_warning_and_capped_non_overlap_gates(tmp_path: Path) -> None:
    """Verify PASS, WARN, and capped PARSE_ERROR / SEGMENT_OVERLAP BLOCK gates."""
    # 1. Clean A2L -> PASS across all 5 domains
    clean_body = (
        '/begin CHARACTERISTIC C_Clean "Clean" VALUE 0xA0300000 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Clean2 "Clean 2" VALUE 0xA0300010 RL_U8 0 CM_ID 0 10\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Clean3 "Clean 3" VALUE 0xA0300020 RL_U16 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_CleanMap "Clean map" MAP 0xA0301000 RL_MAP_HDR_U16 0 CM_ID 0 100\n'
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 2 0 1\n"
        "    FIX_AXIS_PAR_DIST 0 1 2\n"
        "  /end AXIS_DESCR\n"
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 2 0 1\n"
        "    FIX_AXIS_PAR_DIST 0 1 2\n"
        "  /end AXIS_DESCR\n"
        "/end CHARACTERISTIC"
    )
    clean_path = tmp_path / "clean.a2l"
    clean_path.write_text(_a2l_header(clean_body), encoding="utf-8")
    r_clean = analyze_a2l(clean_path, use_cache=False)
    _assert_conservation_laws(r_clean)
    assert r_clean.audit_summary is not None
    assert r_clean.audit_summary.overall_verdict == "PASS"
    assert all(g.status == "PASS" for g in r_clean.audit_summary.gates)

    # 2. Warning-only A2L -> WARN verdict
    warn_body = (
        '/begin CHARACTERISTIC C_Unmapped "Unmapped" VALUE 0xB0000000 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC"
    )
    warn_path = tmp_path / "warn_only.a2l"
    warn_path.write_text(_a2l_header(warn_body), encoding="utf-8")
    r_warn = analyze_a2l(warn_path, use_cache=False)
    _assert_conservation_laws(r_warn)
    assert r_warn.audit_summary is not None
    assert r_warn.audit_summary.overall_verdict == "WARN"
    gates_warn = {g.domain: g for g in r_warn.audit_summary.gates}
    assert gates_warn["A2L_STRUCTURE"].status == "WARN"
    assert gates_warn["A2L_OVERLAPS"].status == "PASS"

    # 3. Capped PARSE_ERROR (215) + capped SEGMENT_OVERLAP (231 pairs from 22 identical segments)
    seg_defs = [
        {
            "name": f"SEG_{i:02d}",
            "usage": "DATA",
            "kind": "FLASH",
            "base": 0xA0300000,
            "size": 0x1000,
            "line_start": i + 1,
            "line_end": i + 2,
        }
        for i in range(22)
    ]
    parse_errs = [(i + 1, f"Synthetic parse error {i}") for i in range(215)]
    stats: dict[str, int] = {}
    summary_out: dict[str, Any] = {}
    audit_a2l_data(
        raw_symbols=[],
        seg_defs=seg_defs,
        groups=[],
        functions=[],
        sym_groups={},
        sym_funcs={},
        compu_methods_raw={},
        record_layouts_raw={},
        parse_errors=parse_errs,
        parse_error_total=215,
        audit_stats=stats,
        summary_out=summary_out,
    )
    syn_summary: AuditSummaryV2 = summary_out["audit_summary"]
    assert syn_summary.overall_verdict == "BLOCK"
    assert syn_summary.raw_counts_by_code["PARSE_ERROR"] == 215
    assert syn_summary.truncated_by_code["PARSE_ERROR"] == 215 - MAX_PARSE_ERRORS
    assert syn_summary.raw_counts_by_code["SEGMENT_OVERLAP"] == 231  # C(22, 2)
    assert syn_summary.truncated_by_code["SEGMENT_OVERLAP"] == 231 - MAX_OVERLAP_FINDINGS
    assert syn_summary.truncated_sentinel_count == 2
    assert "FINDINGS_TRUNCATED" not in syn_summary.raw_counts_by_code
    parse_clusters = [c for c in syn_summary.island_clusters if c.code == "PARSE_ERROR"]
    assert sum(c.raw_finding_count for c in parse_clusters) == 215
    seg_clusters = [c for c in syn_summary.island_clusters if c.code == "SEGMENT_OVERLAP"]
    assert sum(c.raw_finding_count for c in seg_clusters) == 231


def test_cache_v2_ram_disk_roundtrip_and_corrupt_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cache schema v2 round-trips AuditSummaryV2 + error/warning overlap counters losslessly,
    isolates RAM callers from mutation, and fail-soft rejects stale v1 or corrupt payloads."""
    assert CACHE_SCHEMA_VERSION == 2
    cache_dir = tmp_path / "cache_v2"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.delenv("FOLIO_A2L_NO_CACHE", raising=False)
    clear_memory_cache()

    body = (
        '/begin CHARACTERISTIC C_Err1 "E1" VALUE 0xA0300000 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Err2 "E2" VALUE 0xA0300002 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Warn1 "W1" VALUE 0xA0300100 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Warn2 "W2" VALUE 0xA0300100 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC"
    )
    a2l_path = tmp_path / "cache_roundtrip.a2l"
    a2l_path.write_text(_a2l_header(body), encoding="utf-8")

    # 1. Cold parse -> populates RAM + disk v2 cache
    r_live = analyze_a2l(a2l_path)
    assert r_live.audit_summary is not None
    assert r_live.total_error_overlap_pairs == 1
    assert r_live.total_warning_overlap_pairs == 1
    assert cache_stats()["misses"] == 1

    # Strict RFC 8259 JSON round-trip check
    encoded_json = json.dumps(r_live.to_dict(), allow_nan=False)
    decoded_json = json.loads(encoded_json)
    assert decoded_json["audit_summary"]["overall_verdict"] == "BLOCK"
    assert decoded_json["total_error_overlap_pairs"] == 1
    assert decoded_json["total_warning_overlap_pairs"] == 1

    # 2. RAM hit + caller mutation isolation
    r_ram = analyze_a2l(a2l_path)
    assert cache_stats()["ram_hits"] == 1
    assert replace(r_ram, parse_ms=0.0) == replace(r_live, parse_ms=0.0)
    assert r_ram.audit_summary is not None
    r_ram.audit_summary.raw_counts_by_severity["ERROR"] = 9999
    r_ram2 = analyze_a2l(a2l_path)
    assert r_ram2.audit_summary is not None
    assert r_ram2.audit_summary.raw_counts_by_severity["ERROR"] == 1

    # 3. Disk hit after RAM clear
    clear_memory_cache()
    r_disk = analyze_a2l(a2l_path)
    assert cache_stats()["disk_hits"] == 1
    assert replace(r_disk, parse_ms=0.0) == replace(r_live, parse_ms=0.0)

    # 4. Corrupt / stale schema payloads rejected cleanly by _deserialize_report
    digest = compute_content_hash(a2l_path.read_bytes())
    valid_bytes = _serialize_report(r_live, digest)
    valid_obj = json.loads(zlib.decompress(valid_bytes).decode("utf-8"))

    # Stale v1 schema version rejected
    stale_v1 = dict(valid_obj, v=1)
    assert _deserialize_report(
        zlib.compress(json.dumps(stale_v1).encode("utf-8")), digest
    ) is None

    # Bool disguised as int in total_error_overlap_pairs rejected
    bool_err = dict(valid_obj, total_error_overlap_pairs=True)
    assert _deserialize_report(
        zlib.compress(json.dumps(bool_err).encode("utf-8")), digest
    ) is None

    # Malformed audit_summary list length rejected
    bad_summary = dict(valid_obj, audit_summary=["BLOCK"])
    assert _deserialize_report(
        zlib.compress(json.dumps(bad_summary).encode("utf-8")), digest
    ) is None

    # Bool inside raw_counts_by_severity rejected
    bad_sev_summary = list(valid_obj["audit_summary"])
    bad_sev_summary[1] = {"ERROR": True, "WARNING": 0, "INFO": 0}
    bad_sev_payload = dict(valid_obj, audit_summary=bad_sev_summary)
    assert _deserialize_report(
        zlib.compress(json.dumps(bad_sev_payload).encode("utf-8")), digest
    ) is None


def test_classify_finding_domain_covers_all_five_domains() -> None:
    """classify_finding_domain deterministically maps existing and upcoming codes into 5 domains."""
    assert classify_finding_domain("FW_CHECKSUM_ERROR") == "FIRMWARE"
    assert classify_finding_domain("PARSE_ERROR") == "A2L_STRUCTURE"
    assert classify_finding_domain("MISSING_COMPU") == "A2L_STRUCTURE"
    assert classify_finding_domain("SEGMENT_OVERLAP") == "A2L_STRUCTURE"
    assert classify_finding_domain("ADDR_OVERLAP_PARTIAL") == "A2L_OVERLAPS"
    assert classify_finding_domain("ADDR_OVERLAP_BITFIELD_RW") == "A2L_OVERLAPS"
    assert classify_finding_domain("ADDR_SUBVIEW") == "A2L_OVERLAPS"
    assert classify_finding_domain("ADDR_BITFIELD_VIEW") == "A2L_OVERLAPS"
    assert classify_finding_domain("CROSS_S19_AXIS_COUNT_MISMATCH") == "CROSS_FORENSICS"
    assert classify_finding_domain("CROSS_S19_PARTIAL_OUT_OF_RANGE") == "CROSS_FORENSICS"
    assert classify_finding_domain("CROSS_S19_ALL_FF_ERASED") == "CAL_SANITY"
    assert classify_finding_domain("CROSS_S19_FLOAT_NAN_INF") == "CAL_SANITY"
    assert classify_finding_domain("CROSS_S19_INVALID_ENUM") == "CAL_SANITY"
    assert classify_finding_domain("CROSS_S19_VALUE_OUT_OF_LIMITS") == "CAL_SANITY"
    assert classify_finding_domain("CROSS_S19_AXIS_NOT_MONOTONIC") == "CAL_SANITY"


def test_build_audit_summary_v2_fallback_without_overlap_detail() -> None:
    """Direct call to build_audit_summary_v2 without overlap_detail still clusters findings safely."""
    findings = [
        AuditFinding(
            severity="ERROR",
            code="ADDR_OVERLAP_PARTIAL",
            symbol="SymA",
            address=0xA0300000,
            line=10,
            message="Symbol 'SymA' [0xA0300000..0xA0300010) partially overlaps 'SymB' [0xA0300008..0xA0300018) by 8 B in FLASH.",
        ),
        AuditFinding(
            severity="INFO",
            code="FINDINGS_TRUNCATED",
            symbol="",
            address=None,
            line=None,
            message="Overlap findings truncated.",
        ),
    ]
    summary = build_audit_summary_v2(findings, symbols=[], record_layouts=[])
    assert summary.overall_verdict == "BLOCK"
    assert summary.raw_counts_by_severity == {"ERROR": 1, "WARNING": 0, "INFO": 0}
    assert summary.truncated_sentinel_count == 1
    assert summary.error_cluster_count == 1
    assert summary.island_clusters[0].affected_symbols == ("SymA", "SymB")
