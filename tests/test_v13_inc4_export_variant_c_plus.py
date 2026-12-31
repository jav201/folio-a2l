"""Tests for v1.3 Increment 4a: Variant C+ Spatial Atlas + Split Forensic Workbench
in folio-a2l HTML & Markdown exports (offline zero-CDN, XSS-safe, Node.js verified)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

import pytest

from folio_a2l.audit import analyze_a2l
from folio_a2l.export_html import render_html_report
from folio_a2l.export_text import render_markdown_report
from folio_a2l.firmware import FirmwareImage, FirmwareSegment, attach_firmware


def _build_paired_stress_report(tmp_path: Path):
    """Build a paired A2L + S19 report with a proven 2x datatype mismatch, 160 bitfield warnings,
    an unaddressed COMPU_METHOD zero-denom error (Global zone), and an erased 0xFF symbol."""
    blocks = [
        '/begin CHARACTERISTIC P_Map2x "2x map" MAP 0xA03ED80C RL_MAP_HDR_U16 0 CM_ID 0 65535\n'
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 36 0 35\n"
        "    FIX_AXIS_PAR_DIST 0 1 36\n"
        "  /end AXIS_DESCR\n"
        "  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 24 0 23\n"
        "    FIX_AXIS_PAR_DIST 0 1 24\n"
        "  /end AXIS_DESCR\n"
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC P_Peer "Neighbor" VAL_BLK 0xA03EDB74 RL_U16 0 CM_ID 0 65535\n'
        "  MATRIX_DIM 864 1 1\n"
        "/end CHARACTERISTIC\n"
        '/begin CHARACTERISTIC C_Erased "Erased flash" VALUE 0xA0300100 RL_U32 0 CM_ID 0 100\n'
        "/end CHARACTERISTIC"
    ]
    # 10 switch words x 16 writable flags = 160 ADDR_OVERLAP_BITFIELD_RW warnings
    for w in range(10):
        addr = 0xA0310000 + w * 0x10
        blocks.append(
            f'/begin CHARACTERISTIC Sw_{w:02d} "Sw {w}" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 65535 /end CHARACTERISTIC'
        )
        for bit in range(16):
            blocks.append(
                f'/begin CHARACTERISTIC Sw_{w:02d}_B{bit:02d} "B{bit}" VALUE 0x{addr:08X} RL_U16 0 CM_ID 0 1 '
                f"BIT_MASK 0x{1 << bit:04X} /end CHARACTERISTIC"
            )

    a2l_text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT VariantCPlus "Variant C+ Report Test"\n'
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
        "    /end MOD_PAR\n"
        "    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG ROW_DIR DIRECT /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_MAP_HDR_U16\n"
        "      NO_AXIS_PTS_X 1 ULONG\n"
        "      NO_AXIS_PTS_Y 2 ULONG\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin COMPU_METHOD CM_ID "Identity" IDENTICAL "%6.0" "-" /end COMPU_METHOD\n'
        '    /begin COMPU_METHOD CM_ZeroDenom "Broken" RAT_FUNC "%6.2" "Nm"\n'
        "      COEFFS 0 1 0 0 0 0\n"
        "    /end COMPU_METHOD\n"
        + "\n".join(blocks)
        + "\n  /end MODULE\n/end PROJECT\n"
    )
    a2l_path = tmp_path / "variant_c_plus.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    base = analyze_a2l(a2l_path, use_cache=False)

    img = FirmwareImage(
        path=str(tmp_path / "ecu.s19"),
        filename="ecu.s19",
        fmt="srec",
        size_bytes=4096,
        segments=(
            FirmwareSegment(0xA0300100, b"\xFF\xFF\xFF\xFF"),
            FirmwareSegment(
                0xA03ED80C,
                struct.pack("<II", 36, 24) + bytes([0x11] * 864) + bytes([0x22] * 1728),
            ),
        ),
    )
    return attach_firmware(base, img)


def test_html_variant_c_plus_offline_zero_cdn_and_all_7_additions_in_node(tmp_path: Path) -> None:
    """Variant C+ HTML report has zero external URLs, zero inline on*= handlers, valid
    RFC 8259 embedded audit_summary, and all 7 completeness additions verified in Node.js."""
    report = _build_paired_stress_report(tmp_path)
    html = render_html_report(report)

    # 1. Offline & security invariants
    assert "http://" not in html and "https://" not in html
    assert not re.search(r"\bon[a-z]+\s*=", html, re.IGNORECASE)

    # 2. Server-rendered 5-gate strip & verdict badge
    assert 'id="auditVerdict"' in html and ">BLOCK<" in html
    for dom in ("FIRMWARE", "A2L_STRUCTURE", "A2L_OVERLAPS", "CROSS_FORENSICS", "CAL_SANITY"):
        assert f'data-gate="{dom}"' in html

    # 3. Embedded strict RFC 8259 JSON carries audit_summary with live S19 proof
    m_data = re.search(
        r'<script id="reportData" type="application/json">\s*(.*?)\s*</script>',
        html,
        re.DOTALL,
    )
    assert m_data is not None
    payload = json.loads(m_data.group(1))
    assert payload["audit_summary"]["overall_verdict"] == "BLOCK"
    assert payload["audit_summary"]["raw_counts_by_code"]["ADDR_OVERLAP_BITFIELD_RW"] == 160

    # 4. Node.js runtime verification of Variant C+ interactive JS (if node available)
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node binary not available")

    m_js = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert m_js, "Missing inline script block"
    script_src = m_js[-1]

    harness = r"""
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const scriptSrc = fs.readFileSync(process.argv[3], "utf8");

function makeEl(id) {
  const listeners = {};
  const cls = new Set();
  return {
    id,
    innerHTML: "",
    textContent: "",
    value: "",
    dataset: {},
    style: {},
    className: "",
    classList: {
      add: (...a) => a.forEach((c) => cls.add(c)),
      remove: (...a) => a.forEach((c) => cls.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) { if (cls.has(c)) cls.delete(c); else cls.add(c); }
        else if (force) cls.add(c); else cls.delete(c);
      },
      contains: (c) => cls.has(c),
    },
    addEventListener: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); },
    click: () => { (listeners.click || []).forEach((fn) => fn({ currentTarget: this })); },
    querySelectorAll: () => [],
    scrollIntoView: () => {},
    focus: () => {},
  };
}
const els = Object.create(null);
const getById = (id) => (els[id] || (els[id] = makeEl(id)));
const ctx = {
  console,
  setTimeout,
  clearTimeout,
  URL: { createObjectURL: () => "blob:mock", revokeObjectURL: () => {} },
  Blob: class { constructor(parts) { this.parts = parts; } },
  window: { print: () => {} },
  document: {
    documentElement: { getAttribute: () => "dark", setAttribute: () => {} },
    body: { appendChild: () => {} },
    getElementById: getById,
    querySelectorAll: () => [],
    addEventListener: () => {},
    createElement: () => makeEl("dyn"),
  },
};
vm.createContext(ctx);
// Execute the script with REPORT injected and export internals for assertion
const patched = scriptSrc.replace(
  'const REPORT = JSON.parse(document.getElementById("reportData").textContent);',
  'const REPORT = globalThis.__PAYLOAD;'
) + '\nglobalThis.__AV2 = { state, renderAuditV2, buildAuditClustersCsv, av2GetFilteredClusters };\n';
ctx.__PAYLOAD = payload;
vm.runInContext(patched, ctx);

const av2 = ctx.__AV2;
// Select the PROVEN_DATATYPE_1B overlap island explicitly and verify all 3 inspector tabs
const mapCl = av2.av2GetFilteredClusters(payload.audit_summary).find((c) => c.root_cause_tag === "PROVEN_DATATYPE_1B");
if (mapCl) {
  av2.state.av2SelectedId = mapCl.cluster_id;
  av2.renderAuditV2();
}
const out = {
  gatesHtml: getById("auditGatesStrip").innerHTML,
  atlasHtml: getById("auditAtlasBar").innerHTML,
  streamMeta: getById("av2StreamMeta").textContent,
  streamHtml: getById("av2StreamList").innerHTML,
  inspHtml: getById("av2Inspector").innerHTML,
  ledgerHtml: getById("av2LedgerBody").innerHTML,
};

// Verify Inspector Tab 2 (Underlying Findings) and Tab 3 (Symbol & Layout Metadata)
av2.state.av2InspTab = "raw";
av2.renderAuditV2();
out.inspRawHtml = getById("av2Inspector").innerHTML;
av2.state.av2InspTab = "meta";
av2.renderAuditV2();
out.inspMetaHtml = getById("av2Inspector").innerHTML;
av2.state.av2InspTab = "forensics";

// Switch to pattern mode & verify bitfield collapse to 1 bucket with 160 raw rows
av2.state.av2Mode = "pattern";
av2.renderAuditV2();
out.patternStreamHtml = getById("av2StreamList").innerHTML;

// Switch to Global / Unaddressed zone & verify CM_ZeroDenom appears
av2.state.av2Mode = "island";
av2.state.av2Zone = "GLOBAL";
av2.renderAuditV2();
out.globalStreamHtml = getById("av2StreamList").innerHTML;

// Verify CSV export + formula neutralization
const csvText = av2.buildAuditClustersCsv([{
  cluster_id: "C-001", severity: "ERROR", domain: "A2L_OVERLAPS", code: "ADDR_OVERLAP_PARTIAL",
  root_cause_tag: "PROVEN_DATATYPE_1B", raw_finding_count: 1, primary_symbol: "=CMD()",
  record_layout: "RL_MAP_HDR_U16", addr_start: 0xA03ED80C, addr_end: 0xA03EDED4,
  headline: "+EVIL", affected_symbols: ["P_Map2x"], forensics_summary: ["S19 PROVES Cause 1"],
}]);
out.csvText = csvText;

console.log(JSON.stringify(out));
"""
    p_json = tmp_path / "payload.json"
    p_js = tmp_path / "script.js"
    p_harness = tmp_path / "harness.js"
    p_json.write_text(json.dumps(payload), encoding="utf-8")
    p_js.write_text(script_src, encoding="utf-8")
    p_harness.write_text(harness, encoding="utf-8")

    proc = subprocess.run(
        [node_bin, str(p_harness), str(p_json), str(p_js)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    res = json.loads(proc.stdout)

    # Verify all 7 Variant C+ completeness additions rendered live
    assert "A2L_OVERLAPS" in res["gatesHtml"] and "CAL_SANITY" in res["gatesHtml"]
    assert "(Global / Unaddressed)" in res["atlasHtml"] and "FLASH_CAL" in res["atlasHtml"]
    assert res["streamMeta"].startswith("Showing 1..")
    assert "PROVEN_DATATYPE_1B" in res["streamHtml"]
    assert "S19 PROVES Cause 1 (Datatype)" in res["inspHtml"]
    assert "Flash Geometry:" in res["inspHtml"]
    assert "ADDR_OVERLAP_PARTIAL" in res["inspRawHtml"]
    assert "RL_MAP_HDR_U16" in res["inspMetaHtml"] and "NO_AXIS_PTS_X" in res["inspMetaHtml"]
    assert "ADDR_OVERLAP_BITFIELD_RW" in res["ledgerHtml"] and ">160<" in res["ledgerHtml"]
    assert "PATTERN:ADDR_OVERLAP_BITFIELD_RW" in res["patternStreamHtml"]
    assert "CM_ZeroDenom" in res["globalStreamHtml"]
    assert "'=CMD()" in res["csvText"] and "'+EVIL" in res["csvText"]


def test_markdown_report_includes_v2_gates_code_ledger_and_clusters(tmp_path: Path) -> None:
    """Markdown export emits 5-Domain Verification Gates, Untruncated Code Accounting,
    and Actionable Root-Cause Clusters (with live S19 proofs) while preserving v1.2 headers."""
    report = _build_paired_stress_report(tmp_path)
    md = render_markdown_report(report)

    assert "## Integrity Audit Findings" in md
    assert "### Verification Gates (5 Domains)" in md
    assert "Overall Verdict: **BLOCK**" in md
    assert "### Untruncated Code Accounting" in md
    assert "| ADDR_OVERLAP_BITFIELD_RW | 160 |" in md
    assert "### Actionable Root-Cause Clusters" in md
    assert "PROVEN_DATATYPE_1B" in md
    assert "S19 PROVES Cause 1 (Datatype)" in md
