"""Blind specification tests for folio_a2l.export_text (Group A: R-EXP-005..R-EXP-010)."""

from __future__ import annotations

import copy
import csv
from dataclasses import fields
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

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
import folio_a2l.export_text as export_text
from folio_a2l.export_text import (
    CSV_HEADERS,
    FORMULA_TRIGGER_PREFIXES,
    SUPPORTED_EXPORT_FORMATS,
    atomic_write_text,
    export_csv_symbols,
    export_json_report,
    export_markdown_report,
    export_report,
    render_csv_symbols,
    render_json_report,
    render_markdown_report,
    validate_output_path,
)


# ---------------------------------------------------------------------------
# Fixture helpers (constructed strictly from model.py + interfaces.md)
# ---------------------------------------------------------------------------


def _make_symbol(**overrides: Any) -> SymbolReport:
    """Create a valid SymbolReport with explicit defaults."""
    base: dict[str, Any] = {
        "name": "Torque_Map",
        "section": "CHARACTERISTIC",
        "kind": "MAP",
        "address": 0x80001000,
        "length": 64,
        "datatype": "SWORD",
        "unit": "Nm",
        "lower_limit": "-250.0",
        "upper_limit": "500.0",
        "compu_method": "CM_TORQUE_NM",
        "record_layout": "RL_SWORD_STD",
        "memory_region": "FLASH",
        "segment_name": "CAL_FLASH_SEG",
        "endian": "MSB_LAST",
        "access": "READ_WRITE",
        "virtual": False,
        "symbol_link": "g_torque_map",
        "display_identifier": "DISP_TRQ",
        "description": "Primary torque map",
        "axes": ("RPM_Axis", "Load_Axis"),
        "axis_compu_refs": ("CM_RPM",),
        "groups": ("GRP_POWERTRAIN",),
        "functions": ("FN_TORQUE_CTRL",),
        "overlap_count": 0,
        "overlap_with": (),
        "issue_codes": (),
        "line_start": 100,
        "line_end": 115,
        "raw_snippet": "/begin CHARACTERISTIC Torque_Map\n/end CHARACTERISTIC",
    }
    base.update(overrides)
    return SymbolReport(**base)


def _make_rich_report() -> A2LReport:
    """Create a fully populated A2LReport covering all report sections."""
    sym_map = _make_symbol(
        name="Torque_Map",
        section="CHARACTERISTIC",
        kind="MAP",
        address=0x80001000,
        length=64,
        datatype="SWORD",
        unit="Nm",
        lower_limit="-250.0",
        upper_limit="500.0",
        groups=("GRP_POWERTRAIN", "GRP_CALIB"),
        functions=("FN_TORQUE_CTRL",),
        issue_codes=("OVERLAP_MEM",),
    )
    sym_meas = _make_symbol(
        name="Engine_Rpm",
        section="MEASUREMENT",
        kind="MEASUREMENT",
        address=0x70000100,
        length=2,
        datatype="UWORD",
        unit="rpm",
        lower_limit="0",
        upper_limit="8000",
        compu_method="CM_TORQUE_NM",
        record_layout="",
        memory_region="RAM",
        segment_name="RAM_MEAS_SEG",
        description="Measured engine speed °C / Ω",
        axes=(),
        axis_compu_refs=(),
        groups=("GRP_POWERTRAIN",),
        functions=("FN_TORQUE_CTRL", "FN_DIAG"),
        issue_codes=(),
        line_start=120,
        line_end=132,
        raw_snippet="/begin MEASUREMENT Engine_Rpm\n/end MEASUREMENT",
    )
    sym_val = _make_symbol(
        name="Boost_Limit",
        section="CHARACTERISTIC",
        kind="VALUE",
        address=None,
        length=None,
        datatype="FLOAT32_IEEE",
        unit="bar",
        lower_limit="0.0",
        upper_limit="3.5",
        segment_name="",
        memory_region="",
        description="Virtual boost limit",
        virtual=True,
        axes=(),
        axis_compu_refs=(),
        groups=(),
        functions=(),
        issue_codes=(),
        line_start=140,
        line_end=148,
        raw_snippet="/begin CHARACTERISTIC Boost_Limit\n/end CHARACTERISTIC",
    )

    seg_flash = MemorySegmentReport(
        name="CAL_FLASH_SEG",
        usage="DATA",
        kind="FLASH",
        base=0x80000000,
        size=0x10000,
        end=0x80010000,
        offset=0,
        tag_count=2,
        occupied_bytes=64,
        occupancy_pct=0.10,
        overlap_count=1,
        line_start=20,
        line_end=26,
    )
    seg_ram = MemorySegmentReport(
        name="RAM_MEAS_SEG",
        usage="VARIABLES",
        kind="RAM",
        base=0x70000000,
        size=0x4000,
        end=0x70004000,
        offset=None,
        tag_count=1,
        occupied_bytes=2,
        occupancy_pct=0.01,
        overlap_count=0,
        line_start=28,
        line_end=34,
    )

    grp_root = HierarchyNode(
        kind="GROUP",
        name="GRP_POWERTRAIN",
        description="Powertrain root group",
        is_root=True,
        children=("GRP_CALIB",),
        def_chars=("Torque_Map",),
        ref_chars=("Boost_Limit",),
        in_meas=(),
        out_meas=(),
        ref_meas=("Engine_Rpm",),
        line_start=200,
        line_end=212,
    )
    fn_ctrl = HierarchyNode(
        kind="FUNCTION",
        name="FN_TORQUE_CTRL",
        description="Torque controller function",
        is_root=False,
        children=(),
        def_chars=("Torque_Map",),
        ref_chars=(),
        in_meas=("Engine_Rpm",),
        out_meas=(),
        ref_meas=(),
        line_start=220,
        line_end=230,
    )

    cm_used = CompuMethodReport(
        name="CM_TORQUE_NM",
        conversion_type="RAT_FUNC",
        format_str="%6.2",
        unit="Nm",
        formula_summary="0.1 * x",
        tab_ref="",
        tab_entries=(),
        ref_count=2,
        unused=False,
        line_start=50,
        line_end=56,
        raw_snippet="/begin COMPU_METHOD CM_TORQUE_NM\n/end COMPU_METHOD",
    )
    cm_unused = CompuMethodReport(
        name="CM_LEGACY_DEAD",
        conversion_type="TAB_VERB",
        format_str="%3.0",
        unit="-",
        formula_summary="",
        tab_ref="VTAB_MODE",
        tab_entries=("0=OFF", "1=ON"),
        ref_count=0,
        unused=True,
        line_start=60,
        line_end=66,
        raw_snippet="/begin COMPU_METHOD CM_LEGACY_DEAD\n/end COMPU_METHOD",
    )

    rl_used = RecordLayoutReport(
        name="RL_SWORD_STD",
        deposit_summary="FNC_VALUES SWORD",
        byte_order="MSB_LAST",
        fields=("FNC_VALUES",),
        ref_count=2,
        unused=False,
        line_start=70,
        line_end=75,
        raw_snippet="/begin RECORD_LAYOUT RL_SWORD_STD\n/end RECORD_LAYOUT",
    )
    rl_unused = RecordLayoutReport(
        name="RL_LEGACY_DEAD",
        deposit_summary="FNC_VALUES UBYTE",
        byte_order="MSB_LAST",
        fields=("FNC_VALUES",),
        ref_count=0,
        unused=True,
        line_start=77,
        line_end=82,
        raw_snippet="/begin RECORD_LAYOUT RL_LEGACY_DEAD\n/end RECORD_LAYOUT",
    )

    protocol = ProtocolReport(
        has_a2ml=True,
        if_data_count=3,
        protocol_layer="XCP",
        xcp_can={"CAN_ID_MASTER": "0x200", "CAN_ID_SLAVE": "0x201", "BAUDRATE": "500000"},
        daq_summary="2 DAQ lists",
        events=("EVT_10MS", "EVT_100MS"),
        typedef_count=4,
        instance_count=2,
        blob_count=1,
        transformer_count=1,
        advanced_items=(
            {
                "kind": "TYPEDEF_STRUCTURE",
                "name": "TD_ENGINE_STATE",
                "description": "Engine struct",
                "line": 99,
            },
        ),
    )

    finding = AuditFinding(
        severity="ERROR",
        code="OVERLAP_MEM",
        symbol="Torque_Map",
        address=0x80001000,
        line=100,
        message="Memory overlap detected on Torque_Map",
    )

    return A2LReport(
        filename="ecu_demo.a2l",
        path="/workspace/ecu_demo.a2l",
        size_bytes=8192,
        line_count=250,
        parse_ms=12.5,
        asap2_version="1.71",
        project_name="ECU_DEMO_PROJ",
        project_comment="Main calibration project — Señal",
        header_comment="Calibration build",
        header_version="H-42",
        project_no="P-2026-01",
        module_name="ECU_MAIN_MOD",
        mod_common={
            "BYTE_ORDER": "MSB_LAST",
            "DEPOSIT": "ABSOLUTE",
            "ALIGNMENT_LONG": "4",
        },
        mod_par={
            "CPU_TYPE": "TC397_AURIX",
            "ECU": "INV_CTRL_V2",
            "EPK": "EPK_2026_04",
            "system_constants": [],
        },
        section_counts={"CHARACTERISTIC": 2, "MEASUREMENT": 1},
        kind_counts={"MAP": 1, "VALUE": 1, "MEASUREMENT": 1},
        region_counts={"FLASH": 2, "RAM": 1},
        segments=[seg_flash, seg_ram],
        unmapped_ranges=[
            {
                "start": 0x90000000,
                "end": 0x90000020,
                "count": 2,
                "sample": ["UNMAPPED_SYM_X"],
            }
        ],
        symbols=[sym_map, sym_meas, sym_val],
        groups=[grp_root],
        functions=[fn_ctrl],
        compu_methods=[cm_used, cm_unused],
        record_layouts=[rl_used, rl_unused],
        protocol=protocol,
        findings=[finding],
    )


def _split_gfm_row(line: str) -> list[str]:
    """Split a GFM pipe table row on unescaped `|` delimiters per CommonMark/GFM rules."""
    stripped = line.strip()
    assert stripped.startswith("|") and stripped.endswith("|"), f"Not a pipe row: {line!r}"
    # Find indices of every unescaped pipe (preceded by an even number of backslashes).
    pipe_positions: list[int] = []
    for idx, ch in enumerate(stripped):
        if ch == "|":
            bs_count = 0
            j = idx - 1
            while j >= 0 and stripped[j] == "\\":
                bs_count += 1
                j -= 1
            if bs_count % 2 == 0:
                pipe_positions.append(idx)
    assert len(pipe_positions) >= 2 and pipe_positions[0] == 0, f"Malformed pipe row: {line!r}"
    assert pipe_positions[-1] == len(stripped) - 1, (
        f"Trailing pipe was escaped by an unescaped trailing backslash in row: {line!r}"
    )
    return [
        stripped[pipe_positions[i] + 1 : pipe_positions[i + 1]]
        for i in range(len(pipe_positions) - 1)
    ]


_GFM_SEP_RE = re.compile(r"^\|(?:\s*:?-{3,}:?\s*\|)+$")


def _extract_gfm_tables(md: str) -> list[tuple[list[str], list[list[str]]]]:
    """Extract all GFM tables from Markdown text as (header_cells, data_rows)."""
    lines = md.splitlines()
    tables: list[tuple[list[str], list[list[str]]]] = []
    i = 0
    while i + 1 < len(lines):
        cur = lines[i].strip()
        nxt = lines[i + 1].strip()
        if cur.startswith("|") and cur.endswith("|") and _GFM_SEP_RE.match(nxt):
            header = _split_gfm_row(cur)
            sep_cols = _split_gfm_row(nxt)
            assert len(sep_cols) == len(header), (
                f"Separator column count {len(sep_cols)} != header count {len(header)}: {cur!r}"
            )
            data_rows: list[list[str]] = []
            i += 2
            while i < len(lines):
                row_str = lines[i].strip()
                if not (row_str.startswith("|") and row_str.endswith("|")):
                    break
                data_rows.append(_split_gfm_row(row_str))
                i += 1
            tables.append((header, data_rows))
            continue
        i += 1
    return tables


def _parse_csv(csv_text: str) -> list[list[str]]:
    """Parse RFC 4180 CSV text preserving embedded CR/LF inside quoted fields."""
    return list(csv.reader(io.StringIO(csv_text, newline="")))


def _open_fd_targets() -> set[str] | None:
    """Return resolved symlink targets for open fds on Linux, or None if unavailable."""
    proc_fd = Path("/proc/self/fd")
    if not proc_fd.is_dir():
        return None
    targets: set[str] = set()
    for entry in proc_fd.iterdir():
        try:
            targets.add(os.readlink(entry))
        except OSError:
            continue
    return targets


def _patch_os_replace(monkeypatch: pytest.MonkeyPatch, hook: Any) -> None:
    """Patch os.replace cleanly regardless of import binding style."""
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", hook)
    if getattr(export_text, "replace", None) is real_replace:
        monkeypatch.setattr(export_text, "replace", hook)


class _BytesPathLike:
    """os.PathLike returning bytes to verify PathLike[bytes] rejection."""

    def __init__(self, raw: bytes) -> None:
        self._raw = raw

    def __fspath__(self) -> bytes:
        return self._raw


class _StrPathLike:
    """Custom os.PathLike returning str to verify PathLike[str] acceptance."""

    def __init__(self, raw: str) -> None:
        self._raw = raw

    def __fspath__(self) -> str:
        return self._raw


# ---------------------------------------------------------------------------
# R-EXP-005 — Markdown report export
# ---------------------------------------------------------------------------


def test_markdown_all_sections_present() -> None:
    """R-EXP-005 (R-EXP-005/1): Markdown covers all sections, orphan indicators, and findings."""
    report = _make_rich_report()
    md = render_markdown_report(report)

    assert isinstance(md, str) and len(md) > 0
    md.encode("utf-8")

    # Structured Markdown headings across sections
    assert re.search(r"^#\s+", md, re.MULTILINE), "Expected top-level Markdown heading"
    section_headings = re.findall(r"^##+\s+.+$", md, re.MULTILINE)
    assert len(section_headings) >= 6, f"Expected >= 6 section headings, got {section_headings}"

    # 1. ECU identity
    for token in (report.filename, report.project_name, report.module_name, report.asap2_version):
        assert token in md, f"Missing ECU identity token {token!r}"

    # 2. MOD_COMMON / MOD_PAR
    for token in ("MSB_LAST", "TC397_AURIX", "INV_CTRL_V2"):
        assert token in md, f"Missing MOD_COMMON/MOD_PAR token {token!r}"

    # 3. Memory segments & unmapped clusters
    assert "CAL_FLASH_SEG" in md
    assert "RAM_MEAS_SEG" in md
    md_compact_lower = md.lower().replace("_", "")
    assert "80000000" in md_compact_lower, "Missing flash segment base address"
    assert "90000000" in md_compact_lower, "Missing unmapped cluster start address"

    # 4. Symbol kind breakdown
    for kind in report.kind_counts:
        assert kind in md, f"Missing symbol kind {kind!r}"

    # 5. Symbol table
    for token in ("Torque_Map", "Engine_Rpm", "SWORD", "Nm"):
        assert token in md, f"Missing symbol table token {token!r}"
    assert "80001000" in md_compact_lower

    # 6. Group & function hierarchy summary
    assert "GRP_POWERTRAIN" in md
    assert "FN_TORQUE_CTRL" in md

    # 7. COMPU_METHOD & RECORD_LAYOUT with non-vacuous orphan indicators
    for name in ("CM_TORQUE_NM", "CM_LEGACY_DEAD", "RL_SWORD_STD", "RL_LEGACY_DEAD"):
        assert name in md, f"Missing compu/layout entry {name!r}"
    assert re.search(r"\b(orphan|unused)\b", md, re.IGNORECASE), (
        "Markdown report must include orphan/unused indicators"
    )

    for orphan_name in ("CM_LEGACY_DEAD", "RL_LEGACY_DEAD"):
        orphan_lines = [ln for ln in md.splitlines() if orphan_name in ln]
        assert orphan_lines, f"No line found for orphan entry {orphan_name}"
        stripped_lines = [ln.replace(orphan_name, "") for ln in orphan_lines]
        assert any(
            re.search(r"\b(orphan|unused|yes|true)\b", ln, re.IGNORECASE)
            for ln in stripped_lines
        ), f"Orphan entry {orphan_name} lacks orphan/unused indicator: {orphan_lines}"

    for used_name in ("CM_TORQUE_NM", "RL_SWORD_STD"):
        used_lines = [
            ln
            for ln in md.splitlines()
            if used_name in ln and not any(sym.name in ln for sym in report.symbols)
        ]
        assert used_lines
        assert all(
            not re.search(r"\b(orphan|unused)\b", ln.replace(used_name, ""), re.IGNORECASE)
            for ln in used_lines
        ), f"Used entry {used_name} falsely flagged as orphan: {used_lines}"

    # 8. Protocol (XCP/IF_DATA) & ASAP2 1.7 summary
    assert "XCP" in md
    assert "CAN_ID_MASTER" in md or "0x200" in md
    assert re.search(r"1\.7|typedef|instance|blob|transformer", md, re.IGNORECASE)

    # 9. Integrity audit findings section & content (kills omitted-audit mutant)
    assert re.search(r"^#{1,6}\s+.*(audit|finding)", md, re.IGNORECASE | re.MULTILINE), (
        "Missing audit findings section heading"
    )
    assert "OVERLAP_MEM" in md
    assert "ERROR" in md
    assert "Memory overlap detected on Torque_Map" in md


def test_markdown_pipe_and_trailing_backslash_escaped() -> None:
    """R-EXP-005 (R-EXP-005/2, T-106): Pipes and trailing backslashes escaped in Markdown cells."""
    report = _make_rich_report()
    report.symbols = [
        _make_symbol(
            name="Sym_Escape_One",
            unit="u | x\\",
            description="a | b\\",
            compu_method="CM_P|Q\\",
            record_layout="RL_SWORD_STD",
            segment_name="SEG|0\\",
            groups=("G|1\\",),
            functions=("F|1\\",),
        ),
    ]
    report.groups = [
        HierarchyNode(
            kind="GROUP",
            name="GRP_Esc",
            description="grp | d\\",
            is_root=True,
            children=(),
            def_chars=("Sym_Escape_One",),
            ref_chars=(),
            in_meas=(),
            out_meas=(),
            ref_meas=(),
            line_start=10,
            line_end=15,
        )
    ]
    report.findings = [
        AuditFinding(
            severity="WARNING",
            code="WARN_ESC",
            symbol="Sym_Escape_One",
            address=0x80001000,
            line=12,
            message="err | m\\",
        ),
        AuditFinding(
            severity="INFO",
            code="INFO_CTRL",
            symbol="Sym_Escape_One",
            address=0x80001000,
            line=13,
            message="line1\nline2\x1b[31mred\x1b[0m",
        ),
    ]

    md = render_markdown_report(report)

    # T-106: symbol description, unit, and finding message escape pipes & trailing backslashes
    assert r"a \| b\\" in md, "Expected escaped pipe and trailing backslash for T-106 description"
    assert r"u \| x\\" in md, "Expected escaped pipe and trailing backslash in unit cell"
    assert r"err \| m\\" in md, "Expected escaped pipe and trailing backslash in audit message"
    assert "a | b\\" not in md, "Unescaped pipe/backslash leaked from symbol description"
    assert "err | m\\" not in md, "Unescaped pipe/backslash leaked from audit message"

    # ANSI escapes stripped and multiline cell collapsed so table row stays single-line
    assert "\x1b" not in md
    info_lines = [ln for ln in md.splitlines() if "INFO_CTRL" in ln]
    assert len(info_lines) == 1
    assert "line1" in info_lines[0] and "line2" in info_lines[0] and "red" in info_lines[0]

    # Every GFM table row must match its header's exact unescaped column count
    tables = _extract_gfm_tables(md)
    assert len(tables) >= 2, "Expected structured GFM tables in Markdown output"
    for header, rows in tables:
        for row in rows:
            assert len(row) == len(header), (
                f"GFM table column mismatch: expected {len(header)} cols, got {len(row)}: {row!r}"
            )


def test_markdown_empty_report_clean() -> None:
    """R-EXP-005 (R-EXP-005/3): Empty A2LReport renders clean UTF-8 Markdown without crashing."""
    md = render_markdown_report(A2LReport())

    assert isinstance(md, str) and len(md.strip()) > 0
    md.encode("utf-8")
    assert re.search(r"^#\s+", md, re.MULTILINE)
    for header, rows in _extract_gfm_tables(md):
        for row in rows:
            assert len(row) == len(header)


def test_markdown_input_report_not_mutated(tmp_path: Path) -> None:
    """R-EXP-005 (R-EXP-005/4, T-109): Markdown render/export does not mutate input report."""
    report = _make_rich_report()
    before = copy.deepcopy(report)

    md = render_markdown_report(report)
    assert report == before

    out = tmp_path / "r.md"
    written_path, byte_count = export_markdown_report(report, out)

    assert report == before
    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert raw == md.encode("utf-8")
    assert byte_count == len(raw) and byte_count > 0


# ---------------------------------------------------------------------------
# R-EXP-006 — CSV symbol table export with formula neutralization
# ---------------------------------------------------------------------------


def test_csv_exact_16_column_header_and_crlf(tmp_path: Path) -> None:
    """R-EXP-006 (R-EXP-006/1, T-110): Exact 16-column header, RFC 4180 CRLF, and formatting."""
    expected_headers = (
        "name",
        "section",
        "kind",
        "address",
        "length",
        "datatype",
        "segment",
        "memory_region",
        "compu_method",
        "record_layout",
        "unit",
        "lower_limit",
        "upper_limit",
        "groups",
        "functions",
        "issues",
    )
    assert CSV_HEADERS == expected_headers
    assert len(CSV_HEADERS) == 16
    assert FORMULA_TRIGGER_PREFIXES == ("=", "+", "-", "@", "\t", "\r", "\n")

    sym_addressed = _make_symbol(
        name="Addr_Sym",
        address=0x00001A2B,
        length=4,
        groups=("G1", "G2"),
        functions=("F1", "F2"),
        issue_codes=("W1", "W2"),
        lower_limit="0",
        upper_limit="100",
    )
    sym_unaddressed = _make_symbol(
        name="NoAddr_Sym",
        address=None,
        length=None,
        groups=(),
        functions=(),
        issue_codes=(),
        lower_limit="0",
        upper_limit="10",
    )
    report = A2LReport(filename="csv_demo.a2l", symbols=[sym_addressed, sym_unaddressed])
    before = copy.deepcopy(report)

    csv_text = render_csv_symbols(report)
    assert report == before

    # Strict CRLF line endings (zero bare LF or bare CR outside CRLF pairs)
    assert csv_text.endswith("\r\n")
    stripped_crlf = csv_text.replace("\r\n", "")
    assert "\n" not in stripped_crlf and "\r" not in stripped_crlf

    rows = _parse_csv(csv_text)
    assert len(rows) == 3
    assert rows[0] == list(expected_headers)

    row1 = dict(zip(expected_headers, rows[1], strict=True))
    assert row1["name"] == "Addr_Sym"
    assert row1["address"] == "0x00001A2B"
    assert row1["length"] == "4"
    assert row1["groups"] == "G1;G2"
    assert row1["functions"] == "F1;F2"
    assert row1["issues"] == "W1;W2"

    row2 = dict(zip(expected_headers, rows[2], strict=True))
    assert row2["name"] == "NoAddr_Sym"
    assert row2["address"] == ""
    assert row2["length"] == ""
    assert row2["groups"] == ""

    # T-110: export_csv_symbols preserves exact raw CRLF UTF-8 bytes on disk
    out = tmp_path / "r.csv"
    written_path, byte_count = export_csv_symbols(report, out)
    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert raw == csv_text.encode("utf-8")
    assert byte_count == len(raw)
    assert b"\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")


def test_csv_direct_and_leading_space_formula_neutralized() -> None:
    """R-EXP-006 (R-EXP-006/2, T-107): Direct and whitespace-prefixed formula cells neutralized."""
    direct_and_spaced_names = [
        "=SUM(A1:A2)",
        "+1+1",
        "-255",  # negative number in NON-limit column MUST still be neutralized
        "@SUM(1,2)",
        "\tCMD",
        "\rCMD",
        "\nCMD",
        " =CMD",
        "   +2+2",
        "\t -5",
        "  @EXEC",
    ]
    symbols = [
        _make_symbol(name=nm, unit="Nm", lower_limit="0", upper_limit="10")
        for nm in direct_and_spaced_names
    ]
    # Also test neutralization across other columns and semicolon-joined tuple columns
    symbols.append(
        _make_symbol(
            name="Safe_Sym",
            datatype=" =UWORD",
            segment_name="+SEG",
            memory_region="-RAM",
            compu_method="@CM",
            record_layout="\tRL",
            unit="=1+1",
            lower_limit="0",
            upper_limit="10",
            groups=("=GRP1", "GRP2"),
            functions=(" -FN1", "FN2"),
            issue_codes=("@ISS1", "ISS2"),
        )
    )

    csv_text = render_csv_symbols(A2LReport(symbols=symbols))
    rows = _parse_csv(csv_text)
    assert rows[0] == list(CSV_HEADERS)
    assert len(rows) == len(symbols) + 1

    for idx, raw_name in enumerate(direct_and_spaced_names, start=1):
        row = dict(zip(CSV_HEADERS, rows[idx], strict=True))
        assert row["name"] == f"'{raw_name}", f"Expected neutralized name for {raw_name!r}"
        assert row["unit"] == "Nm", "Safe unit cell must not be spuriously prefixed"

    multi = dict(zip(CSV_HEADERS, rows[-1], strict=True))
    assert multi["name"] == "Safe_Sym"
    assert multi["datatype"] == "' =UWORD"
    assert multi["segment"] == "'+SEG"
    assert multi["memory_region"] == "'-RAM"
    assert multi["compu_method"] == "'@CM"
    assert multi["record_layout"] == "'\tRL"
    assert multi["unit"] == "'=1+1"
    assert multi["groups"] == "'=GRP1;GRP2"
    assert multi["functions"] == "' -FN1;FN2"
    assert multi["issues"] == "'@ISS1;ISS2"


def test_csv_finite_signed_numeric_limits_preserved() -> None:
    """R-EXP-006 (R-EXP-006/3, T-107): Finite signed numeric strings preserved in limit columns."""
    valid_limit_pairs = [
        ("-255", "+1.5e-2"),
        ("-0.5", "+100"),
        ("-.5", "+.25"),
        ("-42.", "+42."),
        ("-1e+10", "+1E-10"),
        ("0", "+0.0"),
        ("-0", "123456"),
    ]
    symbols = [
        _make_symbol(name=f"Lim_{i}", lower_limit=lo, upper_limit=hi)
        for i, (lo, hi) in enumerate(valid_limit_pairs)
    ]
    # T-107 exact combined example
    symbols.append(_make_symbol(name=" =CMD", lower_limit="-255", upper_limit="=1+1"))

    rows = _parse_csv(render_csv_symbols(A2LReport(symbols=symbols)))
    assert len(rows) == len(symbols) + 1

    for idx, (lo, hi) in enumerate(valid_limit_pairs, start=1):
        row = dict(zip(CSV_HEADERS, rows[idx], strict=True))
        assert row["lower_limit"] == lo, f"Finite lower_limit {lo!r} must be preserved unchanged"
        assert row["upper_limit"] == hi, f"Finite upper_limit {hi!r} must be preserved unchanged"

    t107 = dict(zip(CSV_HEADERS, rows[-1], strict=True))
    assert t107["name"] == "' =CMD"
    assert t107["lower_limit"] == "-255"
    assert t107["upper_limit"] == "'=1+1"


def test_csv_non_finite_and_formula_limits_neutralized() -> None:
    """R-EXP-006 (R-EXP-006/4, T-107): Non-finite and formula values in limits are neutralized."""
    hostile_limit_pairs = [
        ("-1e309", "+1e309"),  # overflows float to -inf / +inf
        ("=1+1", "-1+1"),
        ("+1+2", "@SUM(A1)"),
        ("-10\n", "+10\r"),  # trailing newline/CR fails fullmatch
        (" -255", "\t-1"),  # leading whitespace fails numeric exemption
        ("-inf", "+inf"),
        ("-NaN", " =2+2"),
    ]
    symbols = [
        _make_symbol(name=f"BadLim_{i}", lower_limit=lo, upper_limit=hi)
        for i, (lo, hi) in enumerate(hostile_limit_pairs)
    ]

    rows = _parse_csv(render_csv_symbols(A2LReport(symbols=symbols)))
    assert len(rows) == len(symbols) + 1

    for idx, (lo, hi) in enumerate(hostile_limit_pairs, start=1):
        row = dict(zip(CSV_HEADERS, rows[idx], strict=True))
        assert row["lower_limit"] == f"'{lo}", f"Expected neutralized lower_limit for {lo!r}"
        assert row["upper_limit"] == f"'{hi}", f"Expected neutralized upper_limit for {hi!r}"


def test_csv_empty_symbols_header_only() -> None:
    """R-EXP-006 (R-EXP-006/5): Empty symbols emits header-only CRLF CSV."""
    csv_text = render_csv_symbols(A2LReport(symbols=[]))

    assert csv_text == ",".join(CSV_HEADERS) + "\r\n"
    rows = _parse_csv(csv_text)
    assert rows == [list(CSV_HEADERS)]


# ---------------------------------------------------------------------------
# R-EXP-007 — Strict JSON report export
# ---------------------------------------------------------------------------


def test_json_valid_roundtrip(tmp_path: Path) -> None:
    """R-EXP-007 (R-EXP-007/1, T-108, T-111): Indented UTF-8 JSON round-trips identically."""
    report = _make_rich_report()
    before = copy.deepcopy(report)

    json_text = render_json_report(report)
    assert report == before

    # Indented UTF-8 ending with newline and preserving non-ASCII characters directly
    assert json_text.endswith("\n")
    assert "\n  \"" in json_text
    assert "Señal" in json_text
    assert "°C" in json_text and "Ω" in json_text

    parsed = json.loads(json_text)
    assert parsed["filename"] == report.filename  # T-108
    assert parsed == report.to_dict()

    # T-111: export_json_report writes exact UTF-8 bytes
    out = tmp_path / "r.json"
    written_path, byte_count = export_json_report(report, out)
    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert raw == json_text.encode("utf-8")
    assert byte_count == len(raw) and byte_count > 0


def test_json_non_finite_coerced_and_strict_rfc8259() -> None:
    """R-EXP-007 (R-EXP-007/2): NaN/Inf coerced to 0.0 and allow_nan=False enforced."""
    report = _make_rich_report()
    report.parse_ms = float("nan")
    report.segments = [
        MemorySegmentReport(
            name="SEG_INF",
            usage="DATA",
            kind="FLASH",
            base=0x80000000,
            size=0x1000,
            end=0x80001000,
            offset=0,
            tag_count=1,
            occupied_bytes=16,
            occupancy_pct=float("inf"),
            overlap_count=0,
            line_start=1,
            line_end=5,
        ),
        MemorySegmentReport(
            name="SEG_NINF",
            usage="DATA",
            kind="FLASH",
            base=0x80010000,
            size=0x1000,
            end=0x80011000,
            offset=0,
            tag_count=1,
            occupied_bytes=16,
            occupancy_pct=float("-inf"),
            overlap_count=0,
            line_start=6,
            line_end=10,
        ),
    ]
    report.mod_par["bad_nan"] = float("nan")
    report.mod_par["bad_inf"] = float("inf")

    json_text = render_json_report(report)

    def _forbid_non_finite(token: str) -> Any:
        raise AssertionError(f"Non-RFC-8259 token emitted in JSON: {token!r}")

    parsed = json.loads(json_text, parse_constant=_forbid_non_finite)
    assert parsed["parse_ms"] == 0.0
    assert parsed["segments"][0]["occupancy_pct"] == 0.0
    assert parsed["segments"][1]["occupancy_pct"] == 0.0
    assert parsed["mod_par"]["bad_nan"] == 0.0
    assert parsed["mod_par"]["bad_inf"] == 0.0

    # Verify allow_nan=False is actively passed to json.dumps
    class _LeakingReport(A2LReport):
        def to_dict(self) -> dict[str, Any]:
            return {"leaked_nan": float("nan")}

    with pytest.raises(ValueError):
        render_json_report(_LeakingReport())


def test_json_all_top_level_keys_present() -> None:
    """R-EXP-007 (R-EXP-007/3): All A2LReport top-level keys including findings are present."""
    report = _make_rich_report()
    parsed = json.loads(render_json_report(report))

    expected_keys = {f.name for f in fields(A2LReport)}
    assert set(parsed.keys()) == expected_keys
    assert "findings" in parsed
    assert len(parsed["findings"]) == len(report.findings)
    assert parsed["findings"][0]["code"] == report.findings[0].code
    assert parsed["findings"][0]["message"] == report.findings[0].message


# ---------------------------------------------------------------------------
# R-EXP-008 — Atomic file write safety
# ---------------------------------------------------------------------------


def test_atomic_write_create_no_temp_leftover(tmp_path: Path) -> None:
    """R-EXP-008 (R-EXP-008/1, T-104): Atomic create leaves zero .tmp files and rejects bad content."""
    target = tmp_path / "hello.txt"
    written_path, byte_count = atomic_write_text(target, "hello\n")

    assert written_path == target.resolve()
    assert byte_count == 6
    assert target.read_bytes() == b"hello\n"
    assert list(tmp_path.iterdir()) == [target]

    # Multi-byte UTF-8 verifies byte count (not character count)
    uni_target = tmp_path / "utf8.txt"
    uni_text = "café Ω\n"
    uni_bytes = uni_text.encode("utf-8")
    assert len(uni_bytes) > len(uni_text)
    uni_path, uni_count = atomic_write_text(uni_target, uni_text)
    assert uni_path == uni_target.resolve()
    assert uni_count == len(uni_bytes)
    assert uni_target.read_bytes() == uni_bytes

    # Invalid content or lone UTF-16 surrogate must fail BEFORE creating any temp file
    clean_dir = tmp_path / "no_side_effects"
    clean_dir.mkdir()
    with pytest.raises((TypeError, ValueError)):
        atomic_write_text(clean_dir / "bad_type.txt", b"not-str")  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        atomic_write_text(clean_dir / "bad_none.txt", None)  # type: ignore[arg-type]
    with pytest.raises(UnicodeEncodeError):
        atomic_write_text(clean_dir / "bad_surrogate.txt", "\ud800")
    assert list(clean_dir.iterdir()) == []


def test_atomic_write_overwrite_existing_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-EXP-008 (R-EXP-008/2): Existing target stays intact until closed sibling .tmp replaces it."""
    target = tmp_path / "report.md"
    old_bytes = b"ORIGINAL_REPORT_BYTES_V1"
    target.write_bytes(old_bytes)

    new_text = "UPDATED_REPORT_Ω_V2\n"
    new_bytes = new_text.encode("utf-8")
    observed: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        src_path = Path(src)
        dst_path = Path(dst)
        observed.append((src_path, dst_path))
        # Sibling .tmp file in exact destination directory
        assert src_path.parent.resolve() == target.parent.resolve()
        assert src_path.name.endswith(".tmp")
        # Existing file MUST NOT have been truncated before os.replace
        assert target.read_bytes() == old_bytes
        # Temp file must already contain the full flushed new bytes
        assert src_path.read_bytes() == new_bytes
        # Handle must already be closed prior to os.replace (Windows WinError 32 safety)
        open_fds = _open_fd_targets()
        if open_fds is not None:
            assert str(src_path.resolve()) not in open_fds, (
                "Temp file handle was still open when os.replace was invoked"
            )
        real_replace(src, dst)

    _patch_os_replace(monkeypatch, _spy_replace)

    written_path, byte_count = atomic_write_text(target, new_text)

    assert len(observed) == 1
    assert written_path == target.resolve()
    assert byte_count == len(new_bytes)
    assert target.read_bytes() == new_bytes
    assert list(tmp_path.iterdir()) == [target]


def test_atomic_write_long_filename_temp_prefix_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-EXP-008 (R-EXP-008/3): 240-char filename uses bounded temp prefix without ENAMETOOLONG."""
    long_name = ("x" * 235) + ".json"
    assert len(long_name) == 240
    target = tmp_path / long_name

    seen_tmp_names: list[str] = []
    real_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        seen_tmp_names.append(Path(src).name)
        real_replace(src, dst)

    _patch_os_replace(monkeypatch, _spy_replace)

    payload = '{"ok": true}\n'
    written_path, byte_count = atomic_write_text(target, payload)

    assert written_path == target.resolve()
    assert byte_count == len(payload.encode("utf-8"))
    assert target.read_text(encoding="utf-8") == payload
    assert len(seen_tmp_names) == 1
    assert len(seen_tmp_names[0]) <= 128, (
        f"Temp filename prefix was not bounded: len={len(seen_tmp_names[0])}"
    )
    assert list(tmp_path.iterdir()) == [target]


def test_atomic_write_failure_preserves_existing_and_cleans_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-EXP-008 (R-EXP-008/4, T-105): Simulated os.replace failure preserves target & deletes temp."""
    target = tmp_path / "existing.json"
    sacred = b'{"sacred": "unchanged"}\n'
    target.write_bytes(sacred)

    captured_tmp: list[Path] = []

    def _failing_replace(src: Any, dst: Any) -> None:
        src_path = Path(src)
        captured_tmp.append(src_path)
        assert src_path.exists()
        assert target.read_bytes() == sacred
        open_fds = _open_fd_targets()
        if open_fds is not None:
            assert str(src_path.resolve()) not in open_fds, (
                "Temp file handle must be closed before os.replace / error unlink"
            )
        raise OSError("simulated replace failure")

    _patch_os_replace(monkeypatch, _failing_replace)

    with pytest.raises(OSError, match="simulated replace failure"):
        atomic_write_text(target, '{"corrupted": true}\n')

    assert len(captured_tmp) == 1
    assert not captured_tmp[0].exists(), "Sibling temp file leaked after replace failure"
    assert target.read_bytes() == sacred, "Existing destination file was modified on failure"
    assert list(tmp_path.iterdir()) == [target]


# ---------------------------------------------------------------------------
# R-EXP-009 — Hostile output path and format rejection
# ---------------------------------------------------------------------------


def test_validate_output_path_rejects_bad_type_and_bytes(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/1): Rejects bytes, PathLike[bytes], non-path objects, empty strings."""
    report = A2LReport(filename="demo.a2l")
    bad_paths: list[object] = [
        b"out.md",
        bytearray(b"out.md"),
        memoryview(b"out.md"),
        _BytesPathLike(b"out.md"),
        None,
        123,
        ["out.md"],
        "",
        "   ",
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError):
            validate_output_path(bad)
        with pytest.raises(ValueError):
            atomic_write_text(bad, "x")
        with pytest.raises(ValueError):
            export_markdown_report(report, bad)

    # Positive controls: str and custom os.PathLike[str] are accepted
    ok_str = str(tmp_path / "ok_str.md")
    ok_pl = _StrPathLike(str(tmp_path / "ok_pathlike.md"))
    assert validate_output_path(ok_str) == (tmp_path / "ok_str.md").resolve()
    assert validate_output_path(ok_pl) == (tmp_path / "ok_pathlike.md").resolve()


def test_validate_output_path_rejects_control_chars(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/2, T-101): Rejects NUL, C0, DEL, and C1 control chars in path."""
    hostile = [
        f"{tmp_path}/bad\x00.html",  # T-101 NUL
        f"{tmp_path}/bad\x07.md",  # C0 BEL
        f"{tmp_path}/bad\n.md",  # C0 LF
        f"{tmp_path}/bad\r.md",  # C0 CR
        f"{tmp_path}/bad\x1f.md",  # C0 US
        f"{tmp_path}/bad\x7f.md",  # DEL
        f"{tmp_path}/bad\x80.md",  # C1 PAD
        f"{tmp_path}/bad\x9b.md",  # C1 CSI
        f"{tmp_path}/bad\x9f.md",  # C1 APC
    ]
    for bad in hostile:
        with pytest.raises(ValueError):
            validate_output_path(bad)

    assert list(tmp_path.iterdir()) == []


def test_validate_output_path_rejects_trailing_sep_and_dot_leaf(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/3, T-101): Rejects trailing / or \\ and tail . or .. segments."""
    hostile = [
        f"{tmp_path}/dir/",  # T-101 trailing slash
        f"{tmp_path}\\dir\\",  # trailing backslash
        f"{tmp_path}/dir\\",  # trailing backslash on POSIX path
        ".",
        "..",
        "/",
        f"{tmp_path}/.",
        f"{tmp_path}/..",
        f"{tmp_path}\\.",
        f"{tmp_path}\\..",
    ]
    for bad in hostile:
        with pytest.raises(ValueError):
            validate_output_path(bad)

    # Positive control: ordinary filenames containing dots are accepted
    ok_dotted = tmp_path / "a..b.md"
    assert validate_output_path(ok_dotted) == ok_dotted.resolve()
    assert list(tmp_path.iterdir()) == []


def test_validate_output_path_rejects_directory_symlink_and_non_regular(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/4, T-102): Rejects existing dir, symlink, dangling symlink, FIFO."""
    report = A2LReport(filename="demo.a2l")

    # Existing directory
    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()
    with pytest.raises(ValueError):
        validate_output_path(existing_dir)
    with pytest.raises(ValueError):
        export_json_report(report, existing_dir)
    assert list(existing_dir.iterdir()) == []

    # Existing symlink pointing to a regular file (must NOT overwrite symlink target!)
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"DO_NOT_OVERWRITE")
    link = tmp_path / "link.md"
    link.symlink_to(secret)
    with pytest.raises(ValueError):
        validate_output_path(link)
    with pytest.raises(ValueError):
        atomic_write_text(link, "overwritten")
    with pytest.raises(ValueError):
        export_markdown_report(report, link)
    assert link.is_symlink()
    assert secret.read_bytes() == b"DO_NOT_OVERWRITE"

    # Dangling symlink (lstat still detects S_ISLNK)
    dangling_target = tmp_path / "never_created.txt"
    dangling_link = tmp_path / "dangling.md"
    dangling_link.symlink_to(dangling_target)
    with pytest.raises(ValueError):
        validate_output_path(dangling_link)
    assert not dangling_target.exists()

    # Non-regular file (FIFO on POSIX)
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.md"
        os.mkfifo(fifo)
        with pytest.raises(ValueError):
            validate_output_path(fifo)

    # Positive control: regular target inside a symlinked parent directory is allowed
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    resolved = validate_output_path(sym_dir / "ok.md")
    assert resolved == real_dir.resolve() / "ok.md"


def test_validate_output_path_rejects_missing_parent_dir(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/5, T-103): Missing parent directory raises FileNotFoundError."""
    report = A2LReport(filename="demo.a2l")
    missing_parent = tmp_path / "no_such_dir"
    missing_target = missing_parent / "report.csv"

    with pytest.raises(FileNotFoundError):
        validate_output_path(missing_target)
    with pytest.raises(FileNotFoundError):
        export_csv_symbols(report, missing_target)

    assert not missing_parent.exists()


def test_validate_output_path_rejects_file_as_parent_dir(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/6): File used as parent directory raises ValueError."""
    report = A2LReport(filename="demo.a2l")
    parent_file = tmp_path / "not_a_dir"
    parent_file.write_text("keep-me", encoding="utf-8")

    with pytest.raises(ValueError):
        validate_output_path(parent_file / "report.json")
    with pytest.raises(ValueError):
        export_json_report(report, parent_file / "report.json")

    assert parent_file.read_text(encoding="utf-8") == "keep-me"


def test_export_report_rejects_non_string_format(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/7, T-113): Non-string fmt raises ValueError with exact format list."""
    report = A2LReport(filename="demo.a2l")
    out = tmp_path / "never.txt"

    for bad_fmt in (None, 123, b"md", ["json"], True):
        with pytest.raises(ValueError) as exc_info:
            export_report(report, bad_fmt, out)
        assert "html, md, csv, json" in str(exc_info.value)

    # Fail-fast order: invalid fmt raises ValueError even when parent dir is missing
    with pytest.raises(ValueError) as exc_info:
        export_report(report, None, tmp_path / "missing_dir" / "out.md")
    assert "html, md, csv, json" in str(exc_info.value)
    assert list(tmp_path.iterdir()) == []


def test_export_report_rejects_unsupported_format_with_exact_message(tmp_path: Path) -> None:
    """R-EXP-009 (R-EXP-009/8, T-113): Unsupported format raises ValueError naming formats."""
    report = A2LReport(filename="demo.a2l")
    out = tmp_path / "never.txt"

    for bad_fmt in ("xml", "pdf", "yaml", "", "   ", "html\x1b[31m"):
        with pytest.raises(ValueError) as exc_info:
            export_report(report, bad_fmt, out)
        msg = str(exc_info.value)
        assert "html, md, csv, json" in msg
        assert "\x1b" not in msg

    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# R-EXP-010 — Unified export dispatcher
# ---------------------------------------------------------------------------


def test_export_report_html_dispatch(tmp_path: Path) -> None:
    """R-EXP-010 (R-EXP-010/1): Dispatches 'html' atomically via acyclic lazy import."""
    assert SUPPORTED_EXPORT_FORMATS == ("html", "md", "csv", "json")

    # Verify acyclic import direction: importing export_text does not eagerly load export_html
    pkg_parent = str(Path(export_text.__file__).resolve().parents[1])
    sub_env = dict(os.environ)
    existing_pp = sub_env.get("PYTHONPATH", "")
    sub_env["PYTHONPATH"] = (
        f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, folio_a2l.export_text; "
                "assert 'folio_a2l.export_html' not in sys.modules, "
                "'export_text must not import export_html at top level'"
            ),
        ],
        capture_output=True,
        text=True,
        env=sub_env,
        check=False,
    )
    assert proc.returncode == 0, f"Acyclic import check failed: {proc.stderr}"

    report = _make_rich_report()
    out = tmp_path / "report.html"
    written_path, byte_count = export_report(report, "html", out)

    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert byte_count == len(raw) and byte_count > 0
    text = raw.decode("utf-8")
    assert "<!doctype html>" in text.lower()
    assert "</html>" in text.lower()
    assert report.filename in text
    assert list(tmp_path.iterdir()) == [out]

    # Fail-fast path validation on html branch
    with pytest.raises(FileNotFoundError):
        export_report(report, "html", tmp_path / "no_dir" / "r.html")


def test_export_report_md_and_markdown_dispatch(tmp_path: Path) -> None:
    """R-EXP-010 (R-EXP-010/2): Dispatches both 'md' and 'markdown' atomically."""
    report = _make_rich_report()
    expected = render_markdown_report(report).encode("utf-8")
    assert len(expected) > 0

    for fmt, fname in (("md", "out_md.md"), ("markdown", "out_markdown.md")):
        out = tmp_path / fname
        written_path, byte_count = export_report(report, fmt, out)
        assert written_path == out.resolve()
        raw = out.read_bytes()
        assert raw == expected
        assert byte_count == len(expected)

    assert sorted(p.name for p in tmp_path.iterdir()) == ["out_markdown.md", "out_md.md"]


def test_export_report_csv_dispatch(tmp_path: Path) -> None:
    """R-EXP-010 (R-EXP-010/3): Dispatches 'csv' atomically with exact CRLF bytes."""
    report = _make_rich_report()
    expected = render_csv_symbols(report).encode("utf-8")
    assert len(expected) > 0

    out = tmp_path / "symbols.csv"
    written_path, byte_count = export_report(report, "csv", out)

    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert raw == expected
    assert byte_count == len(expected)
    assert list(tmp_path.iterdir()) == [out]


def test_export_report_json_dispatch(tmp_path: Path) -> None:
    """R-EXP-010 (R-EXP-010/4): Dispatches 'json' atomically with exact RFC 8259 bytes."""
    report = _make_rich_report()
    expected = render_json_report(report).encode("utf-8")
    assert len(expected) > 0

    out = tmp_path / "report.json"
    written_path, byte_count = export_report(report, "json", out)

    assert written_path == out.resolve()
    raw = out.read_bytes()
    assert raw == expected
    assert byte_count == len(expected)
    assert json.loads(raw.decode("utf-8")) == report.to_dict()
    assert list(tmp_path.iterdir()) == [out]


def test_export_report_case_insensitive_dispatch(tmp_path: Path) -> None:
    """R-EXP-010 (R-EXP-010/5, T-112): Accepts mixed/upper-case and whitespace-padded formats."""
    report = _make_rich_report()
    expected_md = render_markdown_report(report).encode("utf-8")
    expected_csv = render_csv_symbols(report).encode("utf-8")
    expected_json = render_json_report(report).encode("utf-8")

    # T-112: HTML uppercase & whitespace-padded mixed case
    for idx, html_fmt in enumerate(("HTML", "  Html  ")):
        out_html = tmp_path / f"case_{idx}.html"
        p, n = export_report(report, html_fmt, out_html)
        assert p == out_html.resolve()
        raw = out_html.read_bytes()
        assert n == len(raw) and n > 0
        assert "</html>" in raw.decode("utf-8").lower()

    cases = [
        ("MD", "case_md.md", expected_md),
        ("Markdown", "case_markdown.md", expected_md),
        ("  MARKDOWN ", "case_markdown_ws.md", expected_md),
        ("CSV", "case_csv.csv", expected_csv),
        ("JSON", "case_json.json", expected_json),
        (" Json ", "case_json_ws.json", expected_json),
    ]
    for fmt, fname, expected_bytes in cases:
        out = tmp_path / fname
        p, n = export_report(report, fmt, out)
        assert p == out.resolve()
        raw = out.read_bytes()
        assert raw == expected_bytes
        assert n == len(expected_bytes) and n > 0

    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())
