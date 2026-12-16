"""Blind acceptance tests for folio_a2l.export_html (inc-2, Group B).

Covers R-EXP-001, R-EXP-002, R-EXP-003, R-EXP-004, plus atomic file output and
hostile output-path rejection for export_html_report (R-EXP-008, R-EXP-009).
"""

from __future__ import annotations

import copy
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any
import xml.etree.ElementTree as ET

import pytest

import folio_a2l.export_html as export_html_mod
from folio_a2l.export_html import (
    build_memory_svg,
    export_html_report,
    render_html_report,
)
from folio_a2l.model import (
    A2LReport,
    AuditFinding,
    CompuMethodReport,
    HierarchyNode,
    MemorySegmentReport,
    ProtocolReport,
    RecordLayoutReport,
    SymbolReport,
)

EXPECTED_SECTION_IDS: tuple[str, ...] = (
    "sec-overview",
    "sec-memory",
    "sec-symbols",
    "sec-hierarchy",
    "sec-compu",
    "sec-layouts",
    "sec-protocol",
    "sec-audit",
)

REQUIRED_PAYLOAD_COLLECTIONS: frozenset[str] = frozenset(
    {
        "segments",
        "unmapped_ranges",
        "symbols",
        "groups",
        "functions",
        "compu_methods",
        "record_layouts",
        "protocol",
        "findings",
    }
)

_SCRIPT_TAG_RE = re.compile(
    r"<script\b([^>]*)>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
_STYLE_TAG_RE = re.compile(
    r"<style\b[^>]*>.*?</style>",
    re.IGNORECASE | re.DOTALL,
)

# Concise hostile payloads that fit safely under any display max_len clamp
# while exercising script breakout, HTML comments, HTML attrs, quotes, and
# Unicode JS line separators.
HOSTILE_XSS = "<!-- </script><img src=x onerror=alert(1)> \"'<>&"
HOSTILE_TAG = "<xssprobe>HOSTILE</xssprobe>"
HOSTILE_LINE_SEPS = "L1\u2028L2\u2029L3"


# ---------------------------------------------------------------------------
# Deterministic A2LReport fixture builders
# ---------------------------------------------------------------------------


def _make_rich_report() -> A2LReport:
    """Build a complete offline A2LReport with all 8 report domains populated."""
    segments = [
        MemorySegmentReport(
            name="CAL_FLASH",
            usage="DATA",
            kind="FLASH",
            base=0x80040000,
            size=0x10000,
            end=0x8004FFFF,
            offset=0,
            tag_count=12,
            occupied_bytes=1024,
            occupancy_pct=1.56,
            overlap_count=0,
            line_start=10,
            line_end=15,
        ),
        MemorySegmentReport(
            name="RAM_MEAS",
            usage="DATA",
            kind="RAM",
            base=0x70000000,
            size=0x4000,
            end=0x70003FFF,
            offset=0,
            tag_count=5,
            occupied_bytes=256,
            occupancy_pct=1.56,
            overlap_count=0,
            line_start=16,
            line_end=21,
        ),
    ]
    unmapped_ranges = [
        {
            "start": 0x90000000,
            "end": 0x900000FF,
            "count": 3,
            "sample": ["Meas_Unmapped"],
        }
    ]
    symbols = [
        SymbolReport(
            name="Fuel_Map",
            section="CHARACTERISTIC",
            kind="MAP",
            address=0x80040100,
            length=64,
            datatype="UWORD",
            unit="mg/stk",
            lower_limit="0",
            upper_limit="255",
            compu_method="CM_FUEL",
            record_layout="RL_U16_MAP",
            memory_region="FLASH",
            segment_name="CAL_FLASH",
            endian="MSB_LAST",
            access="RW",
            virtual=False,
            symbol_link="g_Fuel_Map",
            display_identifier="FUEL.MAP",
            description="Main fuel injection map",
            axes=("Axis_RPM", "Axis_Load"),
            axis_compu_refs=("CM_RPM", "CM_LOAD"),
            groups=("GRP_FUEL",),
            functions=("FN_INJECTION",),
            overlap_count=0,
            overlap_with=(),
            issue_codes=(),
            line_start=30,
            line_end=45,
            raw_snippet=(
                "/begin CHARACTERISTIC Fuel_Map\n"
                '  "Main fuel injection map"\n'
                "  MAP 0x80040100 RL_U16_MAP 0 CM_FUEL 0 255\n"
                "/end CHARACTERISTIC"
            ),
        ),
        SymbolReport(
            name="Engine_Speed",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            address=0x70000010,
            length=2,
            datatype="UWORD",
            unit="rpm",
            lower_limit="-500",
            upper_limit="8000",
            compu_method="CM_RPM",
            record_layout="",
            memory_region="RAM",
            segment_name="RAM_MEAS",
            endian="MSB_LAST",
            access="RO",
            virtual=False,
            symbol_link="g_EngSpd",
            display_identifier="ENG.SPD",
            description="Crankshaft speed measurement",
            axes=(),
            axis_compu_refs=(),
            groups=("GRP_FUEL",),
            functions=("FN_INJECTION",),
            overlap_count=0,
            overlap_with=(),
            issue_codes=(),
            line_start=48,
            line_end=58,
            raw_snippet="/begin MEASUREMENT Engine_Speed\n/end MEASUREMENT",
        ),
        SymbolReport(
            name="Axis_RPM",
            section="AXIS_PTS",
            kind="AXIS_PTS",
            address=0x80040200,
            length=32,
            datatype="UWORD",
            unit="rpm",
            lower_limit="0",
            upper_limit="7000",
            compu_method="CM_RPM",
            record_layout="RL_U16_MAP",
            memory_region="FLASH",
            segment_name="CAL_FLASH",
            endian="MSB_LAST",
            access="RW",
            virtual=False,
            symbol_link="",
            display_identifier="",
            description="Shared RPM axis breakpoints",
            axes=(),
            axis_compu_refs=(),
            groups=("GRP_FUEL",),
            functions=(),
            overlap_count=0,
            overlap_with=(),
            issue_codes=(),
            line_start=60,
            line_end=72,
            raw_snippet="/begin AXIS_PTS Axis_RPM\n/end AXIS_PTS",
        ),
        SymbolReport(
            name="Meas_Unmapped",
            section="MEASUREMENT",
            kind="MEASUREMENT",
            address=0x90000004,
            length=4,
            datatype="ULONG",
            unit="ms",
            lower_limit="0",
            upper_limit="10000",
            compu_method="NO_COMPU_METHOD",
            record_layout="",
            memory_region="UNMAPPED",
            segment_name="",
            endian="MSB_LAST",
            access="RO",
            virtual=False,
            symbol_link="",
            display_identifier="",
            description="Unmapped timer signal",
            axes=(),
            axis_compu_refs=(),
            groups=(),
            functions=(),
            overlap_count=0,
            overlap_with=(),
            issue_codes=("UNMAPPED_ADDRESS",),
            line_start=74,
            line_end=84,
            raw_snippet="/begin MEASUREMENT Meas_Unmapped\n/end MEASUREMENT",
        ),
    ]
    groups = [
        HierarchyNode(
            kind="GROUP",
            name="GRP_FUEL",
            description="Fuel control calibration group",
            is_root=True,
            children=("GRP_SUB_IDLE",),
            def_chars=("Fuel_Map",),
            ref_chars=("Axis_RPM",),
            in_meas=("Engine_Speed",),
            out_meas=(),
            ref_meas=("Engine_Speed",),
            line_start=100,
            line_end=110,
        )
    ]
    functions = [
        HierarchyNode(
            kind="FUNCTION",
            name="FN_INJECTION",
            description="Injection scheduling function",
            is_root=False,
            children=(),
            def_chars=("Fuel_Map",),
            ref_chars=(),
            in_meas=("Engine_Speed",),
            out_meas=(),
            ref_meas=(),
            line_start=112,
            line_end=120,
        )
    ]
    compu_methods = [
        CompuMethodReport(
            name="CM_FUEL",
            conversion_type="TAB_VERB",
            format_str="%6.2",
            unit="mg/stk",
            formula_summary="VTAB_FUEL",
            tab_ref="VTAB_FUEL",
            tab_entries=("0 -> OFF", "1 -> CRANK", "2 -> RUN"),
            ref_count=1,
            unused=False,
            line_start=122,
            line_end=130,
            raw_snippet="/begin COMPU_METHOD CM_FUEL\n/end COMPU_METHOD",
        ),
        CompuMethodReport(
            name="CM_ORPHAN",
            conversion_type="RAT_FUNC",
            format_str="%4.1",
            unit="rpm",
            formula_summary="0.25*x",
            tab_ref="",
            tab_entries=(),
            ref_count=0,
            unused=True,
            line_start=131,
            line_end=136,
            raw_snippet="/begin COMPU_METHOD CM_ORPHAN\n/end COMPU_METHOD",
        ),
    ]
    record_layouts = [
        RecordLayoutReport(
            name="RL_U16_MAP",
            deposit_summary="FNC_VALUES 1 UWORD ROW_DIR DIRECT",
            byte_order="MSB_LAST",
            fields=("FNC_VALUES 1 UWORD ROW_DIR DIRECT",),
            ref_count=2,
            unused=False,
            line_start=138,
            line_end=144,
            raw_snippet="/begin RECORD_LAYOUT RL_U16_MAP\n/end RECORD_LAYOUT",
        )
    ]
    protocol = ProtocolReport(
        has_a2ml=True,
        if_data_count=2,
        protocol_layer="XCP 1.1",
        xcp_can={"CAN_ID_MASTER": "0x100", "CAN_ID_SLAVE": "0x101"},
        daq_summary="STATIC 4 events",
        events=("10ms", "100ms"),
        typedef_count=1,
        instance_count=1,
        blob_count=0,
        transformer_count=0,
        advanced_items=(
            {
                "kind": "TYPEDEF_STRUCTURE",
                "name": "TD_PID",
                "description": "PID gain structure",
                "line": 150,
            },
        ),
    )
    findings = [
        AuditFinding(
            severity="WARNING",
            code="UNMAPPED_ADDRESS",
            symbol="Meas_Unmapped",
            address=0x90000004,
            line=74,
            message="Address 0x90000004 falls outside all declared MEMORY_SEGMENT ranges.",
        ),
        AuditFinding(
            severity="INFO",
            code="UNUSED_COMPU_METHOD",
            symbol="CM_ORPHAN",
            address=None,
            line=131,
            message="COMPU_METHOD CM_ORPHAN is never referenced.",
        ),
    ]
    return A2LReport(
        filename="ecu_demo.a2l",
        path="/virtual/ecu_demo.a2l",
        size_bytes=4096,
        line_count=180,
        parse_ms=12.5,
        asap2_version="1.71",
        project_name="ECU_POWERTRAIN",
        project_comment="Powertrain Calibration Project",
        header_comment="Main calibration header",
        header_version="2.0",
        project_no="PRJ-42",
        module_name="MAIN_ECU",
        mod_common={"BYTE_ORDER": "MSB_LAST", "ALIGNMENT_BYTE": "1"},
        mod_par={
            "CPU_TYPE": "TC397",
            "ECU": "EMS_GEN4",
            "system_constants": [{"name": "SYS_VER", "value": "42"}],
        },
        section_counts={"CHARACTERISTIC": 1, "MEASUREMENT": 2, "AXIS_PTS": 1},
        kind_counts={"MAP": 1, "MEASUREMENT": 2, "AXIS_PTS": 1},
        region_counts={"CAL_FLASH": 2, "RAM_MEAS": 1, "UNMAPPED": 1},
        segments=segments,
        unmapped_ranges=unmapped_ranges,
        symbols=symbols,
        groups=groups,
        functions=functions,
        compu_methods=compu_methods,
        record_layouts=record_layouts,
        protocol=protocol,
        findings=findings,
    )


def _make_overlap_report() -> A2LReport:
    """Build a report containing an overlapping memory segment."""
    report = _make_rich_report()
    seg0 = report.segments[0]
    report.segments[0] = MemorySegmentReport(
        name=seg0.name,
        usage=seg0.usage,
        kind=seg0.kind,
        base=seg0.base,
        size=seg0.size,
        end=seg0.end,
        offset=seg0.offset,
        tag_count=seg0.tag_count,
        occupied_bytes=seg0.occupied_bytes,
        occupancy_pct=seg0.occupancy_pct,
        overlap_count=4,
        line_start=seg0.line_start,
        line_end=seg0.line_end,
    )
    report.findings.append(
        AuditFinding(
            severity="ERROR",
            code="ADDRESS_OVERLAP",
            symbol="Fuel_Map",
            address=0x80040100,
            line=30,
            message="Fuel_Map overlaps with Axis_RPM inside CAL_FLASH.",
        )
    )
    return report


def _make_many_segments_report(count: int = 35, *, zero_sizes: bool = False) -> A2LReport:
    """Build a stress report with ``count`` memory segments."""
    segments: list[MemorySegmentReport] = []
    base = 0x80000000
    for idx in range(count):
        if zero_sizes:
            size = 0
        else:
            # Mix tiny and huge segments to stress proportional min-width clamping.
            size = (0x10 if idx % 3 == 0 else (0x1000 if idx % 3 == 1 else 0x100000))
        end = base + max(size - 1, 0)
        segments.append(
            MemorySegmentReport(
                name=f"SEG_{idx:02d}",
                usage="DATA",
                kind="FLASH" if idx % 2 == 0 else "RAM",
                base=base,
                size=size,
                end=end,
                offset=0,
                tag_count=idx + 1,
                occupied_bytes=min(size, 64),
                occupancy_pct=0.0 if size == 0 else 5.0,
                overlap_count=0,
                line_start=10 + idx * 5,
                line_end=14 + idx * 5,
            )
        )
        base += max(size, 0x1000)
    return A2LReport(
        filename=f"many_{count}_segments.a2l",
        path=f"/virtual/many_{count}_segments.a2l",
        segments=segments,
        unmapped_ranges=[],
    )


def _make_empty_report() -> A2LReport:
    """Build a minimal report with zero segments and zero unmapped ranges."""
    return A2LReport(
        filename="empty.a2l",
        path="/virtual/empty.a2l",
        segments=[],
        unmapped_ranges=[],
    )


def _make_hostile_xss_report() -> A2LReport:
    """Build a hostile XSS report injecting script breakouts, HTML, and U+2028/U+2029."""
    return A2LReport(
        filename=f"file_{HOSTILE_XSS}.a2l",
        path="/virtual/hostile.a2l",
        size_bytes=512,
        line_count=20,
        parse_ms=1.5,
        asap2_version="1.71",
        project_name=f"PRJ_{HOSTILE_TAG}_{HOSTILE_LINE_SEPS}",
        project_comment=f"CMT_{HOSTILE_XSS}_{HOSTILE_LINE_SEPS}",
        header_comment=f"HDR_{HOSTILE_XSS}",
        header_version="1.0",
        project_no="007",
        module_name=f"MOD_{HOSTILE_XSS}",
        mod_common={"BYTE_ORDER": HOSTILE_XSS},
        mod_par={"ECU": HOSTILE_XSS, "system_constants": []},
        section_counts={"CHARACTERISTIC": 1},
        kind_counts={"VALUE": 1},
        region_counts={"FLASH": 1},
        segments=[
            MemorySegmentReport(
                name=f"SEG_{HOSTILE_XSS}",
                usage="DATA",
                kind="FLASH",
                base=0x80000000,
                size=0x1000,
                end=0x80000FFF,
                offset=0,
                tag_count=1,
                occupied_bytes=4,
                occupancy_pct=0.1,
                overlap_count=0,
                line_start=1,
                line_end=5,
            )
        ],
        unmapped_ranges=[],
        symbols=[
            SymbolReport(
                name=f"SYM_{HOSTILE_XSS}",
                section="CHARACTERISTIC",
                kind="VALUE",
                address=0x80000010,
                length=4,
                datatype="ULONG",
                unit="\"'<>&",
                lower_limit="0",
                upper_limit="100",
                compu_method=f"CM_{HOSTILE_XSS}",
                record_layout="RL_BASE",
                memory_region="FLASH",
                segment_name=f"SEG_{HOSTILE_XSS}",
                endian="MSB_LAST",
                access="RW",
                virtual=False,
                symbol_link="",
                display_identifier="",
                description=f"DESC_{HOSTILE_XSS}_{HOSTILE_LINE_SEPS}",
                axes=(),
                axis_compu_refs=(),
                groups=(f"GRP_{HOSTILE_XSS}",),
                functions=(),
                overlap_count=0,
                overlap_with=(),
                issue_codes=("HOSTILE_CODE",),
                line_start=6,
                line_end=10,
                raw_snippet=(
                    f"/begin CHARACTERISTIC {HOSTILE_XSS}\n"
                    f"  {HOSTILE_LINE_SEPS}\n"
                    "/end CHARACTERISTIC"
                ),
            )
        ],
        groups=[
            HierarchyNode(
                kind="GROUP",
                name=f"GRP_{HOSTILE_XSS}",
                description=f"GDESC_{HOSTILE_XSS}",
                is_root=True,
                children=(),
                def_chars=(f"SYM_{HOSTILE_XSS}",),
                ref_chars=(),
                in_meas=(),
                out_meas=(),
                ref_meas=(),
                line_start=11,
                line_end=14,
            )
        ],
        functions=[],
        compu_methods=[
            CompuMethodReport(
                name=f"CM_{HOSTILE_XSS}",
                conversion_type="TAB_VERB",
                format_str="%4.0",
                unit="\"'<>&",
                formula_summary=HOSTILE_XSS,
                tab_ref="VTAB",
                tab_entries=(f"0 -> {HOSTILE_XSS}", f"1 -> {HOSTILE_LINE_SEPS}"),
                ref_count=1,
                unused=False,
                line_start=15,
                line_end=18,
                raw_snippet=f"/begin COMPU_METHOD {HOSTILE_XSS}\n/end COMPU_METHOD",
            )
        ],
        record_layouts=[],
        protocol=ProtocolReport(
            has_a2ml=False,
            if_data_count=1,
            protocol_layer="XCP",
            xcp_can={"KEY": HOSTILE_XSS},
            daq_summary="",
            events=(HOSTILE_XSS,),
            advanced_items=(
                {
                    "kind": "TYPEDEF",
                    "name": HOSTILE_XSS,
                    "description": HOSTILE_LINE_SEPS,
                    "line": 19,
                },
            ),
        ),
        findings=[
            AuditFinding(
                severity="WARNING",
                code="HOSTILE_CODE",
                symbol=f"SYM_{HOSTILE_XSS}",
                address=0x80000010,
                line=6,
                message=f"AUDIT_{HOSTILE_XSS}_{HOSTILE_LINE_SEPS}",
            )
        ],
    )


# ---------------------------------------------------------------------------
# HTML / Script / Payload inspection helpers (spec-driven, implementation-blind)
# ---------------------------------------------------------------------------


class _HTMLAttrAuditor(HTMLParser):
    """Audit HTML tags, IDs, inputs, anchors, inline event handlers, and URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.element_ids: set[str] = set()
        self.event_handler_attrs: list[tuple[str, str, str | None]] = []
        self.anchor_hrefs: list[str] = []
        self.external_resources: list[tuple[str, str, str]] = []
        self.input_attrs: list[dict[str, str]] = []
        self.script_src_attrs: list[str] = []
        self.link_href_attrs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.tags.append(tag_l)
        attr_map: dict[str, str] = {}
        for name, val in attrs:
            name_l = name.lower()
            val_s = "" if val is None else val
            attr_map[name_l] = val_s
            if name_l == "id" and val_s:
                self.element_ids.add(val_s)
            if name_l.startswith("on"):
                self.event_handler_attrs.append((tag_l, name_l, val))
            if name_l in ("href", "src", "action", "xlink:href"):
                val_stripped = val_s.strip().lower()
                if val_stripped.startswith(("http://", "https://", "//")):
                    self.external_resources.append((tag_l, name_l, val_s))
            if tag_l == "a" and name_l == "href":
                self.anchor_hrefs.append(val_s)
            if tag_l == "script" and name_l == "src":
                self.script_src_attrs.append(val_s)
            if tag_l == "link" and name_l == "href":
                self.link_href_attrs.append(val_s)
        if tag_l == "input":
            self.input_attrs.append(attr_map)


def _audit_html(html: str) -> _HTMLAttrAuditor:
    auditor = _HTMLAttrAuditor()
    auditor.feed(html)
    auditor.close()
    return auditor


def _extract_script_blocks(html: str) -> list[tuple[str, str]]:
    """Return ``(attrs, body)`` for every ``<script>...</script>`` block."""
    return [(m.group(1), m.group(2)) for m in _SCRIPT_TAG_RE.finditer(html)]


def _extract_executable_js(html: str) -> list[str]:
    """Return bodies of non-JSON ``<script>`` blocks."""
    blocks: list[str] = []
    for attrs, body in _extract_script_blocks(html):
        if "application/json" in attrs.lower():
            continue
        if body.strip():
            blocks.append(body)
    return blocks


def _extract_embedded_payload(html: str) -> tuple[str, dict[str, Any]]:
    """Locate and parse the embedded JSON report payload without assuming private IDs.

    Supports both ``<script type="application/json">...</script>`` and inline JS
    assignment (``const DATA = {...};`` or ``JSON.parse("...")``).
    Returns ``(raw_json_slice_in_html, parsed_dict)``.
    """
    blocks = _extract_script_blocks(html)
    assert blocks, "Expected at least one <script> block in rendered HTML"

    # Pattern 1: dedicated <script type="application/json">...</script>
    for attrs, body in blocks:
        if "application/json" in attrs.lower():
            raw = body.strip()
            parsed = json.loads(raw)
            assert isinstance(parsed, dict), "Embedded JSON payload must be a JSON object"
            return raw, parsed

    # Pattern 2: inline JSON object literal assigned in executable JS
    decoder = json.JSONDecoder()
    for _, body in blocks:
        for match in re.finditer(r"=\s*(\{)", body):
            start = match.start(1)
            try:
                obj, end = decoder.raw_decode(body, start)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and {"segments", "symbols", "findings"}.issubset(obj.keys()):
                return body[start:end], obj

        # Pattern 3: JSON.parse("...") string literal
        for match in re.finditer(r'JSON\.parse\(\s*(")', body):
            start = match.start(1)
            try:
                encoded_str, end = decoder.raw_decode(body, start)
            except json.JSONDecodeError:
                continue
            if isinstance(encoded_str, str):
                try:
                    obj = json.loads(encoded_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and {"segments", "symbols", "findings"}.issubset(obj.keys()):
                    return body[start:end], obj

    raise AssertionError("Could not locate embedded JSON report payload in any <script> block")


def _strip_script_and_style(html: str) -> str:
    """Return HTML markup with ``<script>`` and ``<style>`` blocks removed."""
    cleaned = _SCRIPT_TAG_RE.sub("", html)
    cleaned = _STYLE_TAG_RE.sub("", cleaned)
    return cleaned


def _invoke_client_esc_via_node(html: str, samples: list[str], tmp_path: Path) -> list[str]:
    """Run the emitted inline JS's ``esc`` function in Node inside a DOM-stubbed vm."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute client-side esc() check"

    js_blocks = _extract_executable_js(html)
    assert js_blocks, "No executable <script> block found"
    combined_js = "\n;\n".join(js_blocks)

    # Grab raw JSON from <script type="application/json"> if present so DOM lookups succeed.
    json_script_body = "{}"
    for attrs, body in _extract_script_blocks(html):
        if "application/json" in attrs.lower():
            json_script_body = body.strip()
            break

    # Instrument declaration of esc() in memory to export it onto globalThis.__TEST_ESC.
    if re.search(r"\bfunction\s+esc\s*\(", combined_js):
        instrumented = re.sub(
            r"\bfunction\s+esc\s*\(",
            "globalThis.__TEST_ESC = esc; function esc(",
            combined_js,
            count=1,
        )
    elif re.search(r"\b(?:const|let|var)\s+esc\s*=", combined_js):
        instrumented = re.sub(
            r"\b(const|let|var)\s+esc\s*=",
            r"\1 esc = globalThis.__TEST_ESC =",
            combined_js,
            count=1,
        )
    else:
        raise AssertionError("Could not find client-side `esc` function declaration in inline JS")

    runner_js = """
const fs = require("fs");
const vm = require("vm");
const targetCode = fs.readFileSync(process.argv[2], "utf8");
const jsonPayloadText = fs.readFileSync(process.argv[3], "utf8");
const samples = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));

function makeStub(textVal) {
  const fn = function() { return stub; };
  const stub = new Proxy(fn, {
    get(_t, prop) {
      if (prop === Symbol.toPrimitive) return () => textVal;
      if (prop === Symbol.iterator) return function* () {};
      if (prop === "textContent" || prop === "innerText") return textVal;
      if (prop === "innerHTML" || prop === "value") return "";
      if (prop === "length") return 0;
      if (prop === "addEventListener") {
        return (evt, cb) => {
          if (evt === "DOMContentLoaded" && typeof cb === "function") {
            try { cb(); } catch (_) {}
          }
        };
      }
      if (prop === "querySelectorAll" || prop === "getElementsByClassName" || prop === "getElementsByTagName") {
        return () => [];
      }
      if (prop === "getElementById") {
        return () => makeStub(jsonPayloadText);
      }
      if (prop === "querySelector" || prop === "closest" || prop === "createElement") {
        return () => makeStub("");
      }
      if (prop === "getAttribute") return () => "";
      if (prop === "dataset") {
        return new Proxy({}, { get: () => "" });
      }
      if (prop === "className") return "";
      if (prop === "tagName") return "DIV";
      if (prop === "matchMedia") {
        return () => ({ matches: false, addEventListener: () => {} });
      }
      if (prop === "getItem") return () => null;
      if (prop === "setItem" || prop === "removeItem" || prop === "setAttribute" || prop === "removeAttribute" || prop === "focus" || prop === "click" || prop === "print") {
        return () => {};
      }
      return stub;
    },
    set() { return true; },
    apply() { return stub; },
    construct() { return stub; },
  });
  return stub;
}

const docStub = makeStub("");
const sandbox = {
  console,
  Math,
  JSON,
  Number,
  String,
  Boolean,
  Array,
  Object,
  RegExp,
  Map,
  Set,
  Date,
  Error,
  TypeError,
  encodeURIComponent,
  decodeURIComponent,
  setTimeout: () => 0,
  clearTimeout: () => {},
  requestAnimationFrame: () => 0,
  cancelAnimationFrame: () => {},
  addEventListener: () => {},
  removeEventListener: () => {},
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  getComputedStyle: () => ({ getPropertyValue: () => "" }),
  print: () => {},
  scrollTo: () => {},
  innerWidth: 1280,
  innerHeight: 800,
  history: { replaceState: () => {}, pushState: () => {} },
  document: docStub,
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  location: { hash: "", href: "" },
  URL: { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} },
  Blob: function(parts, opts) { this.parts = parts; this.opts = opts; },
  HTMLElement: function() {},
  Element: function() {},
  Node: function() {},
};
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.globalThis = sandbox;

try {
  vm.runInNewContext(targetCode, sandbox, { timeout: 2000 });
} catch (_) {
  // Ignore later DOM runtime errors once esc has been bound.
}

if (typeof sandbox.__TEST_ESC !== "function") {
  process.stderr.write("Client-side esc function was not captured\\n");
  process.exit(2);
}

const out = samples.map((s) => sandbox.__TEST_ESC(s));
process.stdout.write(JSON.stringify(out));
"""
    code_path = tmp_path / "esc_target.js"
    json_path = tmp_path / "esc_payload.json"
    samples_path = tmp_path / "esc_samples.json"
    runner_path = tmp_path / "esc_runner.js"

    code_path.write_text(instrumented, encoding="utf-8")
    json_path.write_text(json_script_body, encoding="utf-8")
    samples_path.write_text(json.dumps(samples), encoding="utf-8")
    runner_path.write_text(runner_js, encoding="utf-8")

    proc = subprocess.run(
        [node_bin, str(runner_path), str(code_path), str(json_path), str(samples_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Node esc() invocation failed:\n{proc.stderr}"
    results = json.loads(proc.stdout)
    assert isinstance(results, list) and len(results) == len(samples)
    return [str(item) for item in results]


def _assert_svg_rects_bounded(root: ET.Element, expected_vb_width: float = 1040.0) -> list[ET.Element]:
    """Assert viewBox width matches ``expected_vb_width`` and every rect is positive & bounded."""
    viewbox = root.attrib.get("viewBox", "")
    parts = viewbox.split()
    assert len(parts) == 4, f"Expected 4-part SVG viewBox, got {viewbox!r}"
    vb_w = float(parts[2])
    assert vb_w == pytest.approx(expected_vb_width)

    rects = list(root.iter("rect"))
    assert rects, "Expected at least one <rect> inside SVG memory map"
    for rect in rects:
        x = float(rect.attrib.get("x", "0"))
        width = float(rect.attrib["width"])
        assert width > 0.0, f"SVG rect has non-positive width: {rect.attrib}"
        assert x >= -1e-6, f"SVG rect has negative x: {rect.attrib}"
        assert x + width <= vb_w + 1e-6, (
            f"SVG rect overflows viewBox width {vb_w}: x={x}, width={width}, attrs={rect.attrib}"
        )
    return rects


# ---------------------------------------------------------------------------
# R-EXP-001: Standalone offline 8-section HTML structure (+ export_html_report)
# ---------------------------------------------------------------------------


def test_html_has_all_eight_sections_toc_and_search() -> None:
    """R-EXP-001: HTML report renders all 8 sections, sticky TOC links, and global search."""
    report = _make_rich_report()
    html = render_html_report(report)
    auditor = _audit_html(html)

    missing_sections = [sec for sec in EXPECTED_SECTION_IDS if sec not in auditor.element_ids]
    assert not missing_sections, f"Missing required HTML section IDs: {missing_sections}"

    # Sticky TOC navigation referencing all 8 sections.
    assert re.search(r"position\s*:\s*sticky", html, re.IGNORECASE), (
        "Expected sticky navigation CSS rule (position: sticky)"
    )
    missing_toc_links = [
        f"#{sec}" for sec in EXPECTED_SECTION_IDS if f"#{sec}" not in auditor.anchor_hrefs
    ]
    assert not missing_toc_links, f"Sticky TOC missing section links: {missing_toc_links}"

    # Global omnibox search input must be present.
    assert auditor.input_attrs, "Expected global search <input> element in HTML report"
    has_search_input = any(
        attrs.get("type", "").lower() in ("search", "text", "")
        and any(
            kw in " ".join(attrs.values()).lower()
            for kw in ("search", "omni", "filter", "global", "/")
        )
        for attrs in auditor.input_attrs
    )
    assert has_search_input, f"No global search <input> found; inputs={auditor.input_attrs}"


def test_html_contains_zero_http_or_https_urls() -> None:
    """R-EXP-001: Standalone offline HTML and inline SVG emit zero http:// or https:// URLs."""
    report = _make_rich_report()
    html = render_html_report(report)
    svg = build_memory_svg(report)
    auditor = _audit_html(html)

    assert "http://" not in html.lower(), "Emitted HTML must not contain any http:// URL"
    assert "https://" not in html.lower(), "Emitted HTML must not contain any https:// URL"
    assert "http://" not in svg.lower(), "Emitted SVG must not contain http:// (e.g. xmlns URL)"
    assert "https://" not in svg.lower(), "Emitted SVG must not contain https://"
    assert auditor.external_resources == [], (
        f"Found external resource references: {auditor.external_resources}"
    )
    assert auditor.script_src_attrs == [], f"Found external <script src>: {auditor.script_src_attrs}"
    assert auditor.link_href_attrs == [], f"Found external <link href>: {auditor.link_href_attrs}"


def test_html_includes_theme_toggle_and_print_css() -> None:
    """R-EXP-001: HTML report includes dark/light data-theme rules and @media print CSS."""
    report = _make_rich_report()
    html = render_html_report(report)
    auditor = _audit_html(html)

    assert "data-theme" in html, "Expected data-theme attribute/selector for dark & light themes"
    assert re.search(r"data-theme\s*=\s*[\"']?light[\"']?", html, re.IGNORECASE) or (
        "light" in html.lower() and "dark" in html.lower()
    ), "Expected both dark and light theme definitions"
    assert re.search(r"@media\s+print\b", html, re.IGNORECASE), (
        "Expected @media print CSS rules in standalone HTML report"
    )
    assert "button" in auditor.tags, "Expected interactive theme/action <button> controls"


def test_html_valid_utf8_framing_and_does_not_mutate_report() -> None:
    """R-EXP-001: Emitted HTML5 document has UTF-8 charset, closing </html>, and leaves report unchanged."""
    report = _make_rich_report()
    before = copy.deepcopy(report.to_dict())

    html = render_html_report(report)

    assert report.to_dict() == before, "render_html_report must not mutate the input A2LReport"
    assert html.lstrip().lower().startswith("<!doctype html>"), "HTML must start with <!DOCTYPE html>"
    assert re.search(r'<meta\b[^>]*charset\s*=\s*["\']?utf-8["\']?', html, re.IGNORECASE), (
        "HTML must declare UTF-8 charset meta tag"
    )
    assert "<head" in html.lower() and "</head>" in html.lower()
    assert "<body" in html.lower() and "</body>" in html.lower()
    assert html.rstrip().lower().endswith("</html>"), "HTML must end with closing </html> tag"
    # Valid UTF-8 round-trip (no lone surrogates).
    assert html.encode("utf-8").decode("utf-8") == html


def test_export_html_report_atomic_write_and_byte_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-EXP-001, R-EXP-008: export_html_report writes atomically, returns exact byte count, and preserves existing file on failure."""
    report = _make_rich_report()
    out_file = tmp_path / "ecu_report.html"

    written_path, byte_count = export_html_report(report, out_file)

    assert written_path == out_file.resolve()
    assert out_file.is_file()
    disk_bytes = out_file.read_bytes()
    assert byte_count == len(disk_bytes)
    assert disk_bytes.decode("utf-8") == render_html_report(report)
    assert [p.name for p in tmp_path.iterdir()] == [out_file.name], (
        "Atomic write must not leave temporary files behind"
    )

    # Atomic overwrite with a different report updates bytes cleanly with zero temp leftovers.
    empty_report = _make_empty_report()
    written_path_2, byte_count_2 = export_html_report(empty_report, out_file)
    updated_bytes = out_file.read_bytes()
    assert written_path_2 == out_file.resolve()
    assert byte_count_2 == len(updated_bytes)
    assert updated_bytes.decode("utf-8") == render_html_report(empty_report)
    assert [p.name for p in tmp_path.iterdir()] == [out_file.name]

    # Failure during os.replace must preserve existing destination bytes and remove temp file.
    def _boom_replace(src: Any, dst: Any) -> None:
        raise OSError("simulated atomic replace failure")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(OSError, match="simulated atomic replace failure"):
        export_html_report(report, out_file)

    assert out_file.read_bytes() == updated_bytes, (
        "Existing HTML report must remain uncorrupted when atomic replace fails"
    )
    assert [p.name for p in tmp_path.iterdir()] == [out_file.name], (
        "Temporary sibling file must be cleaned up after write failure"
    )


def test_export_html_report_rejects_bad_output_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-EXP-001, R-EXP-009: export_html_report rejects bad paths fail-fast without filesystem side effects."""
    report = _make_rich_report()

    # 1. Existing directory
    dir_target = tmp_path / "already_a_dir"
    dir_target.mkdir()
    with pytest.raises(ValueError):
        export_html_report(report, dir_target)
    assert list(dir_target.iterdir()) == []

    # 2. Existing symlink target (must never follow or overwrite target file)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"DO_NOT_OVERWRITE")
    link_target = tmp_path / "report_link.html"
    try:
        os.symlink(victim, link_target)
    except (OSError, NotImplementedError):
        pass
    else:
        with pytest.raises(ValueError):
            export_html_report(report, link_target)
        assert victim.read_bytes() == b"DO_NOT_OVERWRITE"

    # 3. Embedded NUL / control characters, trailing slash, and bytes path
    with pytest.raises(ValueError):
        export_html_report(report, str(tmp_path / "bad\x00.html"))
    with pytest.raises(ValueError):
        export_html_report(report, str(tmp_path / "folder") + "/")
    with pytest.raises(ValueError):
        export_html_report(report, b"bytes_not_allowed.html")

    # 4. Missing parent directory
    missing_parent = tmp_path / "nonexistent_parent"
    with pytest.raises(FileNotFoundError):
        export_html_report(report, missing_parent / "r.html")
    assert not missing_parent.exists()

    # 5. Fail-fast contract: validate_output_path must execute BEFORE rendering HTML.
    def _render_must_not_run(_rep: A2LReport) -> str:
        raise AssertionError("render_html_report must not run before output path validation")

    monkeypatch.setattr(export_html_mod, "render_html_report", _render_must_not_run)
    with pytest.raises(ValueError):
        export_html_report(report, dir_target)


# ---------------------------------------------------------------------------
# R-EXP-002: Inline SVG memory segment map
# ---------------------------------------------------------------------------


def test_svg_renders_segments_unmapped_clip_paths_and_hooks() -> None:
    """R-EXP-002: Inline SVG renders segments + unmapped clusters, per-box clipPaths, data-seg hooks, addresses, and counts."""
    report = _make_rich_report()
    svg = build_memory_svg(report)
    root = ET.fromstring(svg)

    assert root.tag == "svg"
    assert "http://" not in svg.lower() and "https://" not in svg.lower()
    _assert_svg_rects_bounded(root, expected_vb_width=1040.0)

    expected_zone_count = len(report.segments) + len(report.unmapped_ranges)
    clip_ids = {elem.attrib.get("id", "") for elem in root.iter("clipPath")}
    for idx in range(expected_zone_count):
        assert f"seg-clip-{idx}" in clip_ids, f"Missing clipPath id='seg-clip-{idx}'"

    data_segs = {
        elem.attrib["data-seg"]
        for elem in root.iter()
        if "data-seg" in elem.attrib
    }
    for seg in report.segments:
        assert seg.name in data_segs, f"Missing click-to-filter data-seg for segment {seg.name!r}"

    svg_text = " ".join(text for text in root.itertext()).upper()
    for seg in report.segments:
        assert f"{seg.base:08X}" in svg_text, f"Missing base address 0x{seg.base:08X} in SVG labels"
        assert str(seg.tag_count) in svg_text, f"Missing symbol count {seg.tag_count} in SVG labels"
    unmapped = report.unmapped_ranges[0]
    assert f"{unmapped['start']:08X}" in svg_text, "Missing unmapped cluster start address in SVG"
    assert str(unmapped["count"]) in svg_text, "Missing unmapped cluster count in SVG"

    # Full HTML report embeds the SVG memory map with clipPath and data-seg hooks.
    html = render_html_report(report)
    assert "<svg" in html and 'id="seg-clip-0"' in html and "data-seg=" in html


def test_svg_renders_overlap_badge_only_when_overlaps_exist() -> None:
    """R-EXP-002: Inline SVG displays overlap pill badge (▲N) when overlaps exist and omits it otherwise."""
    overlap_report = _make_overlap_report()
    expected_overlap_count = overlap_report.segments[0].overlap_count

    svg_overlap = build_memory_svg(overlap_report)
    root_overlap = ET.fromstring(svg_overlap)
    _assert_svg_rects_bounded(root_overlap, expected_vb_width=1040.0)

    assert "▲" in svg_overlap, "Expected overlap badge symbol ▲ in SVG with overlapping segment"
    assert re.search(rf"▲\s*{expected_overlap_count}\b", svg_overlap), (
        f"Expected overlap pill showing ▲{expected_overlap_count}"
    )

    # Negative control: report with zero overlaps must not render overlap badge pills on any segment box.
    clean_report = _make_rich_report()
    svg_clean = build_memory_svg(clean_report)
    root_clean = ET.fromstring(svg_clean)
    seg_groups = [el for el in root_clean.iter() if el.tag.endswith("g") and el.attrib.get("data-seg") is not None]
    assert seg_groups, "Expected segment groups in clean SVG"
    for g in seg_groups:
        g_text = "".join(g.itertext())
        assert "▲" not in g_text, f"Zero-overlap segment box must not display ▲ badge: {g_text!r}"
    assert re.search(r"▲\s*\d+", svg_clean) is None, "Zero-overlap report must not emit ▲N badge pill"


def test_svg_35_segments_bounded_positive_widths_and_clip_paths() -> None:
    """R-EXP-002: Stress test with 35 segments (varying and zero sizes) keeps every rect positive and <= 1040."""
    for zero_sizes in (False, True):
        report = _make_many_segments_report(35, zero_sizes=zero_sizes)
        svg = build_memory_svg(report)
        root = ET.fromstring(svg)

        rects = _assert_svg_rects_bounded(root, expected_vb_width=1040.0)
        assert len(rects) >= len(report.segments)

        clip_ids = {elem.attrib.get("id", "") for elem in root.iter("clipPath")}
        for idx in range(len(report.segments)):
            assert f"seg-clip-{idx}" in clip_ids, (
                f"Missing clipPath id='seg-clip-{idx}' (zero_sizes={zero_sizes})"
            )


def test_svg_empty_report_returns_clean_notice_without_svg() -> None:
    """R-EXP-002: Empty report with zero segments and zero unmapped ranges returns clean empty-state notice and no <svg."""
    empty_report = _make_empty_report()
    result = build_memory_svg(empty_report)

    assert isinstance(result, str) and result.strip() != ""
    assert "<svg" not in result.lower(), "Empty report must not render an <svg> element"
    assert "<p" in result.lower(), "Empty report should render a clean empty-state paragraph notice"

    # Full HTML render of empty report succeeds cleanly without crashing.
    html = render_html_report(empty_report)
    assert html.rstrip().lower().endswith("</html>")
    assert 'class="mem-svg"' not in html

    # Unmapped-only report (0 segments, 1 unmapped cluster) DOES render valid inline SVG.
    unmapped_only = A2LReport(
        filename="unmapped_only.a2l",
        segments=[],
        unmapped_ranges=[{"start": 0x1000, "end": 0x10FF, "count": 2, "sample": ["U1"]}],
    )
    svg_unmapped = build_memory_svg(unmapped_only)
    root_unmapped = ET.fromstring(svg_unmapped)
    assert root_unmapped.tag == "svg"
    _assert_svg_rects_bounded(root_unmapped, expected_vb_width=1040.0)
    assert any(elem.attrib.get("id") == "seg-clip-0" for elem in root_unmapped.iter("clipPath"))


# ---------------------------------------------------------------------------
# R-EXP-003: HTML markup, embedded JSON, and client-side DOM XSS escaping
# ---------------------------------------------------------------------------


def test_xss_script_close_and_comment_escaped_in_valid_json() -> None:
    """R-EXP-003: Hostile <!-- </script><img onerror=...> payload is Unicode-escaped in valid RFC 8259 embedded JSON."""
    report = _make_hostile_xss_report()
    html = render_html_report(report)

    assert "</script><img" not in html.lower(), "Raw </script><img breakout found in HTML"
    assert "<img src=x onerror" not in html.lower(), "Raw <img onerror XSS tag found in HTML"

    # Script tags must remain balanced (no premature closing from hostile data).
    open_scripts = len(re.findall(r"<script\b", html, re.IGNORECASE))
    close_scripts = len(re.findall(r"</script>", html, re.IGNORECASE))
    assert open_scripts >= 1 and open_scripts == close_scripts

    raw_json, payload = _extract_embedded_payload(html)

    assert "</script" not in raw_json.lower(), "Raw </script inside embedded JSON payload"
    assert "<!--" not in raw_json, "Raw HTML comment opener inside embedded JSON payload"
    assert "<" not in raw_json, "Unescaped '<' inside embedded JSON payload"
    assert ">" not in raw_json, "Unescaped '>' inside embedded JSON payload"
    assert "&" not in raw_json, "Unescaped '&' inside embedded JSON payload"
    assert "\\u003c" in raw_json.lower(), "Expected \\u003c Unicode escape in embedded JSON"
    assert "\\u003e" in raw_json.lower(), "Expected \\u003e Unicode escape in embedded JSON"

    # Parsed JSON round-trips the original hostile strings intact.
    assert payload["symbols"][0]["name"] == report.symbols[0].name
    assert payload["symbols"][0]["description"] == report.symbols[0].description
    assert payload["symbols"][0]["raw_snippet"] == report.symbols[0].raw_snippet
    assert payload["segments"][0]["name"] == report.segments[0].name
    assert payload["findings"][0]["message"] == report.findings[0].message


def test_xss_html_angle_brackets_escaped_in_server_markup() -> None:
    """R-EXP-003: Server-rendered HTML and inline SVG escape angle brackets and quotes from hostile A2L text."""
    report = _make_hostile_xss_report()
    html = render_html_report(report)
    auditor = _audit_html(html)
    markup = _strip_script_and_style(html)

    assert "img" not in auditor.tags, "Hostile <img> tag was parsed as live HTML"
    assert "xssprobe" not in auditor.tags, "Hostile <xssprobe> tag was parsed as live HTML"
    assert "<xssprobe>" not in markup, "Raw <xssprobe> angle brackets leaked into server markup"
    assert "&lt;xssprobe&gt;HOSTILE&lt;/xssprobe&gt;" in markup, (
        "Expected server-rendered project heading to contain HTML-escaped marker"
    )
    assert "&lt;img src=x onerror=alert(1)&gt;" in markup, (
        "Expected server-rendered markup to contain HTML-escaped hostile payload"
    )

    # Inline SVG must also HTML/XML-escape hostile segment names cleanly.
    svg = build_memory_svg(report)
    root = ET.fromstring(svg)
    assert root.tag == "svg"
    assert "<img" not in svg.lower()
    assert "&lt;img" in svg


def test_xss_unicode_line_separators_escaped_in_scripts() -> None:
    """R-EXP-003: Unicode U+2028 and U+2029 line separators are escaped in all <script> blocks and round-trip in JSON."""
    report = _make_hostile_xss_report()
    html = render_html_report(report)

    for attrs, body in _extract_script_blocks(html):
        assert "\u2028" not in body, f"Raw U+2028 leaked inside <script {attrs}>"
        assert "\u2029" not in body, f"Raw U+2029 leaked inside <script {attrs}>"

    raw_json, payload = _extract_embedded_payload(html)
    assert "\\u2028" in raw_json.lower(), "Expected \\u2028 escape sequence in embedded JSON"
    assert "\\u2029" in raw_json.lower(), "Expected \\u2029 escape sequence in embedded JSON"

    assert "\u2028" in payload["symbols"][0]["description"]
    assert "\u2029" in payload["symbols"][0]["description"]
    assert "\u2028" in payload["symbols"][0]["raw_snippet"]
    assert "\u2029" in payload["findings"][0]["message"]


def test_xss_client_esc_escapes_all_five_html_chars(tmp_path: Path) -> None:
    """R-EXP-003: Client-side esc() function escapes all five HTML characters (&, <, >, \", ')."""
    report = _make_rich_report()
    html = render_html_report(report)
    combined_js = "\n".join(_extract_executable_js(html))

    assert re.search(r"\besc\s*\(", combined_js), "Expected client-side esc() calls in inline JS"

    if shutil.which("node") is not None:
        samples = [
            "& < > \" '",
            '<img src=x onerror="alert(\'1\')">',
            "plain_identifier_42",
            "",
        ]
        results = _invoke_client_esc_via_node(html, samples, tmp_path)

        all_five = results[0]
        assert "&amp;" in all_five, f"esc() failed to escape '&': {all_five!r}"
        assert "&lt;" in all_five, f"esc() failed to escape '<': {all_five!r}"
        assert "&gt;" in all_five, f"esc() failed to escape '>': {all_five!r}"
        assert any(tok in all_five for tok in ("&quot;", "&#34;", "&#x22;")), (
            f"esc() failed to escape double quote: {all_five!r}"
        )
        assert any(tok in all_five for tok in ("&#39;", "&#x27;", "&apos;")), (
            f"esc() failed to escape single quote: {all_five!r}"
        )
        assert "<" not in all_five and ">" not in all_five
        assert '"' not in all_five and "'" not in all_five
        bare_amps = re.sub(r"&(?:#x?[0-9a-fA-F]+|[a-zA-Z]+);", "", all_five)
        assert "&" not in bare_amps, f"Unescaped '&' remained in esc() output: {all_five!r}"

        img_escaped = results[1]
        assert "<" not in img_escaped and ">" not in img_escaped
        assert '"' not in img_escaped and "'" not in img_escaped
        assert "&lt;img" in img_escaped

        assert results[2] == samples[2]
        assert results[3] == samples[3]
    else:
        # Static fallback when Node is unavailable on a host without Node.js.
        assert "&amp;" in combined_js and "&lt;" in combined_js and "&gt;" in combined_js
        assert any(tok in combined_js for tok in ("&quot;", "&#34;", "&#x22;"))
        assert any(tok in combined_js for tok in ("&#39;", "&#x27;", "&apos;"))


def test_xss_zero_inline_event_handlers_and_safe_anchors() -> None:
    """R-EXP-003: Rendered HTML and JS templates contain zero inline on*= event handlers and zero A2L-sourced anchor URLs."""
    for report in (_make_rich_report(), _make_hostile_xss_report()):
        html = render_html_report(report)
        auditor = _audit_html(html)

        assert auditor.event_handler_attrs == [], (
            f"Inline event handler attributes are forbidden: {auditor.event_handler_attrs}"
        )
        for href in auditor.anchor_hrefs:
            assert href.startswith("#"), (
                f"Anchor href must be an internal section fragment, got {href!r}"
            )
            assert "javascript:" not in href.lower()
            assert "onerror" not in href.lower()

        raw_json, _ = _extract_embedded_payload(html)
        js_without_payload = "\n".join(_extract_executable_js(html)).replace(raw_json, "")

        inline_handler = re.search(
            r"(?<!\.)\b(?:onclick|onerror|onload|onmouseover|onmouseout|"
            r"onfocus|onblur|onchange|oninput|onsubmit|onkeydown|onkeyup)\s*=",
            js_without_payload,
            re.IGNORECASE,
        )
        assert inline_handler is None, (
            f"Found forbidden inline event handler in JS template: {inline_handler.group(0)!r}"
        )
        assert "addEventListener" in js_without_payload, (
            "Expected addEventListener-based event delegation in inline JS"
        )


# ---------------------------------------------------------------------------
# R-EXP-004: Interactive explorer payload and client-side export completeness
# ---------------------------------------------------------------------------


def test_payload_contains_all_required_report_keys() -> None:
    """R-EXP-004: Embedded JSON payload contains all expected report sections and matches fixture data."""
    report = _make_rich_report()
    html = render_html_report(report)
    _, payload = _extract_embedded_payload(html)

    missing_keys = REQUIRED_PAYLOAD_COLLECTIONS - set(payload.keys())
    assert not missing_keys, f"Embedded HTML payload missing required keys: {sorted(missing_keys)}"

    # Metadata block ("meta" dict or top-level report identity fields).
    if "meta" in payload:
        meta = payload["meta"]
        assert isinstance(meta, dict)
        assert meta.get("filename") == report.filename
        assert meta.get("project_name") == report.project_name
    else:
        assert payload.get("filename") == report.filename
        assert payload.get("project_name") == report.project_name

    assert len(payload["segments"]) == len(report.segments)
    assert [s["name"] for s in payload["segments"]] == [s.name for s in report.segments]

    assert len(payload["unmapped_ranges"]) == len(report.unmapped_ranges)
    assert payload["unmapped_ranges"][0]["start"] == report.unmapped_ranges[0]["start"]
    assert payload["unmapped_ranges"][0]["count"] == report.unmapped_ranges[0]["count"]

    assert len(payload["symbols"]) == len(report.symbols)
    assert [s["name"] for s in payload["symbols"]] == [s.name for s in report.symbols]

    assert len(payload["groups"]) == len(report.groups)
    assert payload["groups"][0]["name"] == report.groups[0].name

    assert len(payload["functions"]) == len(report.functions)
    assert payload["functions"][0]["name"] == report.functions[0].name

    assert len(payload["compu_methods"]) == len(report.compu_methods)
    assert [c["name"] for c in payload["compu_methods"]] == [c.name for c in report.compu_methods]

    assert len(payload["record_layouts"]) == len(report.record_layouts)
    assert payload["record_layouts"][0]["name"] == report.record_layouts[0].name

    proto = payload["protocol"]
    assert isinstance(proto, dict)
    assert proto["protocol_layer"] == report.protocol.protocol_layer
    assert proto["xcp_can"] == report.protocol.xcp_can
    assert len(proto["advanced_items"]) == len(report.protocol.advanced_items)

    assert len(payload["findings"]) == len(report.findings)
    assert [f["code"] for f in payload["findings"]] == [f.code for f in report.findings]
    assert [f["message"] for f in payload["findings"]] == [f.message for f in report.findings]


def test_inline_js_passes_node_syntax_check(tmp_path: Path) -> None:
    """R-EXP-004: Extracted inline JavaScript passes `node --check` on rich, hostile, and empty reports."""
    node_bin = shutil.which("node")
    cases = (
        ("rich", _make_rich_report()),
        ("hostile", _make_hostile_xss_report()),
        ("empty", _make_empty_report()),
    )

    for label, report in cases:
        html = render_html_report(report)
        js_blocks = _extract_executable_js(html)
        assert js_blocks, f"Expected non-empty executable <script> for {label} report"

        for idx, js_body in enumerate(js_blocks):
            if node_bin is not None:
                js_file = tmp_path / f"inline_{label}_{idx}.js"
                js_file.write_text(js_body, encoding="utf-8")
                proc = subprocess.run(
                    [node_bin, "--check", str(js_file)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                assert proc.returncode == 0, (
                    f"node --check failed on {label} script #{idx}:\n{proc.stderr}"
                )
            else:
                # Non-vacuous fallback checks if Node is absent.
                assert "addEventListener" in js_body
                assert js_body.count("{") == js_body.count("}")


def test_payload_preserves_symbol_axes_snippets_and_tab_entries() -> None:
    """R-EXP-004: Embedded payload preserves symbol axes, raw_snippet, and COMPU_METHOD tab_entries."""
    report = _make_rich_report()
    expected_sym = report.symbols[0]
    expected_cm = report.compu_methods[0]

    html = render_html_report(report)
    _, payload = _extract_embedded_payload(html)

    sym_by_name = {item["name"]: item for item in payload["symbols"]}
    fuel_map = sym_by_name[expected_sym.name]
    assert fuel_map["axes"] == list(expected_sym.axes), (
        f"Expected symbol axes {list(expected_sym.axes)}, got {fuel_map.get('axes')!r}"
    )
    assert fuel_map["raw_snippet"] == expected_sym.raw_snippet, (
        "Symbol raw_snippet was dropped or altered in embedded HTML payload"
    )

    cm_by_name = {item["name"]: item for item in payload["compu_methods"]}
    cm_fuel = cm_by_name[expected_cm.name]
    assert cm_fuel["tab_entries"] == list(expected_cm.tab_entries), (
        f"Expected COMPU_METHOD tab_entries {list(expected_cm.tab_entries)}, "
        f"got {cm_fuel.get('tab_entries')!r}"
    )


def test_inline_js_includes_csv_formula_neutralization_and_exports() -> None:
    """R-EXP-004: Inline client-side JS provides CSV/JSON slice export with RFC 4180 CRLF and formula neutralization."""
    report = _make_rich_report()
    html = render_html_report(report)
    raw_json, _ = _extract_embedded_payload(html)
    js_no_payload = "\n".join(_extract_executable_js(html)).replace(raw_json, "")

    # Client-side CSV & JSON slice download support.
    assert "text/csv" in js_no_payload.lower(), "Expected client-side text/csv export in inline JS"
    assert "application/json" in js_no_payload.lower(), (
        "Expected client-side application/json export in inline JS"
    )
    assert "Blob" in js_no_payload and "JSON.stringify" in js_no_payload
    assert "\\r\\n" in js_no_payload, "Expected RFC 4180 CRLF (\\r\\n) CSV line termination in JS"

    # Spreadsheet formula neutralization triggers (=, +, -, @) + single-quote prefix + finite limit check.
    js_lines = js_no_payload.splitlines()
    has_trigger_set = any(
        all(ch in "\n".join(js_lines[i : i + 6]) for ch in ("=", "+", "-", "@"))
        and bool(re.search(r"""(?:['"]@['"]|\[[^\]]*@[^\]]*\]|['"][^'"]*@[=+\-]|['"][=+\-][^'"]*@)""", "\n".join(js_lines[i : i + 6])))
        for i in range(len(js_lines))
    )
    assert has_trigger_set, (
        "Expected client-side CSV formula trigger check covering '=', '+', '-', '@'"
    )
    has_single_quote_prefix = bool(
        re.search(
            r"""(?:"'"\s*\+|'\\''\s*\+|`'\$\{|"'"\.concat|'\\''\.concat|"\\u0027"\s*\+)""",
            js_no_payload,
        )
    )
    assert has_single_quote_prefix, (
        "Expected client-side CSV formula neutralization prepending a single quote (')"
    )
    assert "isFinite" in js_no_payload, (
        "Expected finite numeric limit exemption (Number.isFinite / isFinite) in JS CSV exporter"
    )
