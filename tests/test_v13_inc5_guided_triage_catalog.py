"""Tests for folio-a2l Inc 5: 33-Rule Criticality Map (P0-P3), Guided Triage 4-Step
HTML layout (Side-by-Side VS cards, Block-Delimited Memory Regions, P3 rollup,
33-Rule Coverage Matrix, Compact Step 4 Quick Guide with Details deploy button),
and Markdown/JSON criticality enrichment.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

from folio_a2l.audit import analyze_a2l
from folio_a2l.export_html import render_html_report
from folio_a2l.export_text import render_json_report, render_markdown_report
from folio_a2l.firmware import attach_firmware, parse_firmware_file
from folio_a2l.rule_catalog import (
    CRITICALITY_ORDER,
    RULE_BY_ID,
    RULE_CATALOG,
    build_rule_coverage,
    resolve_rule,
)


def _srec(rtype: str, addr: int, data: bytes) -> str:
    ab = addr.to_bytes(2 if rtype == "S0" else 4, "big")
    body = bytes([len(ab) + len(data) + 1]) + ab + data
    return f"{rtype}{body.hex().upper()}{(~sum(body)) & 0xFF:02X}"


def test_rule_catalog_integrity_and_unique_ids() -> None:
    """All 33 rules have unique IDs, valid P0-P3 criticality, and non-empty handbook fields."""
    assert len(RULE_CATALOG) == 33
    ids = [r.rule_id for r in RULE_CATALOG]
    assert len(ids) == len(set(ids))
    for r in RULE_CATALOG:
        assert r.criticality in CRITICALITY_ORDER
        assert r.title and r.quick and r.meaning and r.risk and r.action
        assert len(r.codes) >= 1
        for code in r.codes:
            assert resolve_rule(code).rule_id == r.rule_id

    # Key criticality pins
    assert resolve_rule("ADDR_OVERLAP_PARTIAL").rule_id == "OVL-001"
    assert resolve_rule("ADDR_OVERLAP_PARTIAL").criticality == "P0"
    assert resolve_rule("FIX_AXIS_WITH_NO_AXIS_PTS").rule_id == "SEM-001"
    assert resolve_rule("FIX_AXIS_WITH_NO_AXIS_PTS").criticality == "P0"
    assert resolve_rule("CROSS_S19_ALL_FF_ERASED").rule_id == "CAL-003"
    assert resolve_rule("CROSS_S19_ALL_FF_ERASED").criticality == "P1"
    assert resolve_rule("UNALIGNED_ADDRESS").rule_id == "STR-008"
    assert resolve_rule("UNALIGNED_ADDRESS").criticality == "P2"
    assert resolve_rule("ADDR_OVERLAP_ALIAS").rule_id == "OVL-005"
    assert resolve_rule("ADDR_OVERLAP_ALIAS").criticality == "P3"


def test_guided_triage_html_md_json_and_node_deploy_verification(tmp_path: Path) -> None:
    """Verify 4-step Guided Triage HTML (VS cards, delimited blocks, P3 rollup,
    33-rule matrix, compact Quick Guide + Node.js JS verification), MD, and JSON."""
    fw_path = tmp_path / "ecu.s19"
    lines = [_srec("S0", 0x0000, b"TEST")]
    payload = b"\x64\x00\xFA\x00\x90\x01\x26\x02" + (b"\x11" * (1728 + 1728))
    for off in range(0, len(payload), 32):
        lines.append(_srec("S3", 0xA03EDB74 + off, payload[off : off + 32]))
    lines.append(_srec("S3", 0xA03EF000, b"\xFF\xFF\xFF\xFF"))
    lines.append(_srec("S7", 0xA03EDB74, b""))
    fw_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Include 10 benign RAM aliases (P3) + P0 overlap + P1 erased + P2 unaligned
    ram_lines = []
    for i in range(10):
        a = 0x10000000 + i * 4
        ram_lines.append(
            f'/begin MEASUREMENT M_A_{i:02d} "" UWORD NO_COMPU_METHOD 0 0 0 65535 ECU_ADDRESS 0x{a:08X} /end MEASUREMENT'
        )
        ram_lines.append(
            f'/begin MEASUREMENT M_B_{i:02d} "" UWORD NO_COMPU_METHOD 0 0 0 65535 ECU_ADDRESS 0x{a:08X} /end MEASUREMENT'
        )

    a2l_path = tmp_path / "ecu.a2l"
    a2l_path.write_text(
        """/begin PROJECT ECU ""
/begin MODULE M0 ""
/begin MOD_COMMON ""
  BYTE_ORDER MSB_LAST
/end MOD_COMMON
/begin MOD_PAR ""
  /begin MEMORY_SEGMENT _RAM "" DATA RAM INTERN 0x10000000 0x1000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
  /begin MEMORY_SEGMENT _CAL "" DATA FLASH INTERN 0xA03E0000 0x20000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
/end MOD_PAR
/begin RECORD_LAYOUT RL_FIX_HDR
  NO_AXIS_PTS_X 1 ULONG
  NO_AXIS_PTS_Y 2 ULONG
  FNC_VALUES 3 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin RECORD_LAYOUT RL_U16
  FNC_VALUES 1 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin RECORD_LAYOUT RL_U32
  FNC_VALUES 1 ULONG ROW_DIR DIRECT
/end RECORD_LAYOUT
"""
        + "\n".join(ram_lines)
        + """
/begin CHARACTERISTIC P_MatA "" MAP 0xA03EDB74 RL_FIX_HDR 0 NO_COMPU_METHOD 0 65535
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 36 0 35
  /end AXIS_DESCR
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 24 0 23
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_MatB "" MAP 0xA03EE234 RL_U16 0 NO_COMPU_METHOD 0 65535
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 36 0 35
  /end AXIS_DESCR
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 24 0 23
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_Erased "" VALUE 0xA03EF000 RL_U32 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/begin CHARACTERISTIC P_Odd "" VALUE 0xA03EF011 RL_U16 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )

    rep = analyze_a2l(a2l_path)
    fw = parse_firmware_file(fw_path)
    rep = attach_firmware(rep, fw)

    html_doc = render_html_report(rep)
    md_doc = render_markdown_report(rep)
    json_doc = render_json_report(rep)

    # 1. HTML checks: 4-step Guided Triage, VS cards, delimited memory blocks, P3 rollup, 33 rules
    assert 'id="sec-triage"' in html_doc
    assert 'id="gt-step2"' in html_doc
    assert 'id="gt-step3"' in html_doc
    assert 'id="gt-step4"' in html_doc
    assert "gt-vs-grid" in html_doc
    assert "gt-mem-ruler" in html_doc
    assert "gt-fence" in html_doc
    assert "gt-mblk ov" in html_doc
    assert "gt-p3-rollup" in html_doc
    assert "gtDeployAllBtn" in html_doc
    assert "http://" not in html_doc.lower() and "https://" not in html_doc.lower()
    assert not re.search(r"<[^>]+\bon[a-z]+\s*=", html_doc.lower())

    # Every href="#rule-..." resolves to an id="rule-..."
    hrefs = set(re.findall(r'href="#(rule-[A-Z0-9-]+)"', html_doc))
    ids = set(re.findall(r'id="(rule-[A-Z0-9-]+)"', html_doc))
    assert len(ids) == 33
    assert hrefs and not (hrefs - ids)

    # 2. Markdown checks
    assert "### Criticality Summary (P0–P3)" in md_doc
    assert "OVL-001" in md_doc
    assert "SEM-001" in md_doc

    # 3. JSON checks
    parsed = json.loads(json_doc)
    av2 = parsed["audit_summary"]
    assert av2["rule_coverage"]["total_rules"] == 33
    assert av2["criticality_counts"]["P0"] >= 2
    assert av2["criticality_counts"]["P3"] == 10
    assert len(av2["rule_catalog"]) == 33
    assert all("rule_id" in c and "criticality" in c for c in av2["island_clusters"])

    # 4. Node.js syntax check on embedded JS (file-backed to stay under Windows 32 KB argv limit)
    scripts = re.findall(r"<script>([\s\S]*?)</script>", html_doc)
    assert scripts
    js_path = tmp_path / "embedded_report.js"
    js_path.write_text(scripts[-1], encoding="utf-8")
    proc = subprocess.run(
        ["node", "--check", str(js_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert proc.returncode == 0
