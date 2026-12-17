"""Blind specification and acceptance tests for folio-a2l v1.2 increment 3 (export_cli).

Covers R-VAL-016, R-VAL-017, R-VAL-018, R-CLI-003, R-VAL-019, and R-VAL-020.

NOTE: Symbols introduced in inc-3 (``summarize_audit_metrics``,
``ACTIONABLE_OVERLAP_CODES``, ``ALIAS_OVERLAP_CODES``, ``STRICT_AUDIT_EXIT_CODE``)
are imported inside individual test functions so pytest collects and runs all 39
tests cleanly during RED verification against base commit ``1750606``.
"""

from __future__ import annotations

from collections import Counter
import copy
import csv
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace
from typing import Any
import xml.etree.ElementTree as ET

import pytest

import folio_a2l
from folio_a2l import analyze_a2l
from folio_a2l.cli import (
    MAX_CLI_BYTES,
    build_json_summary,
    format_cli_summary,
    main,
)
from folio_a2l.export_html import (
    build_memory_svg,
    render_html_report,
)
from folio_a2l.export_text import (
    CSV_HEADERS,
    render_csv_symbols,
    render_json_report,
    render_markdown_report,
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

# ---------------------------------------------------------------------------
# Constants pinned by interfaces.md
# ---------------------------------------------------------------------------

EXPECTED_ACTIONABLE_OVERLAP_CODES: frozenset[str] = frozenset(
    {
        "ADDR_OVERLAP_PARTIAL",
        "ADDR_OVERLAP_BITFIELD_RW",
        "ADDR_OVERLAP_CAL_EXACT",
        "ADDR_OVERLAP_PARTIAL_MEAS",
        "ADDR_OVERLAP",
    }
)

EXPECTED_ALIAS_OVERLAP_CODES: frozenset[str] = frozenset(
    {
        "ADDR_OVERLAP_ALIAS",
        "ADDR_BITFIELD_VIEW",
        "ADDR_SUBVIEW",
    }
)

EXPECTED_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "severity_counts",
        "code_counts",
        "finding_count",
        "emitted_overlap_findings",
        "emitted_alias_findings",
        "emitted_parse_errors",
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
        "unmapped_count",
        "orphan_count",
        "has_truncation",
    }
)

EXPECTED_JSON_SUMMARY_22_KEYS: frozenset[str] = frozenset(
    {
        "filename",
        "asap2_version",
        "project_name",
        "module_name",
        "size_bytes",
        "line_count",
        "segment_count",
        "symbol_count",
        "group_count",
        "function_count",
        "compu_method_count",
        "record_layout_count",
        "finding_count",
        "severity_counts",
        "code_counts",
        "kind_counts",
        "has_xcp",
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
    }
)

EXPECTED_META_UNCAPPED_KEYS: frozenset[str] = frozenset(
    {
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
        "has_truncation",
    }
)

FORBIDDEN_UNSAFE_CHARS: tuple[str, ...] = (
    "\x1b",
    "\x07",
    "\x00",
    "\u2028",
    "\u2029",
    "\u202e",
)

HOSTILE_XSS = "<!-- </script><img src=x onerror=alert(1)> \"'<>&"

_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>.*?</style>", re.IGNORECASE | re.DOTALL)
_GFM_SEP_RE = re.compile(r"^\|(?:\s*:?-{3,}:?\s*\|)+$")

# ---------------------------------------------------------------------------
# Realistic ASAP2 A2L fixture generators (exercising real analyze_a2l)
# ---------------------------------------------------------------------------

CLEAN_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT CLEAN_PROJ "Clean calibration project"
  /begin MODULE CLEAN_MOD "Main module"
    /begin MOD_PAR "Params"
      /begin MEMORY_SEGMENT CAL_FLASH "Calibration Flash"
        DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "Measurement RAM"
        VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "Engine speed"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin CHARACTERISTIC Cal_Val "Clean value"
      VALUE 0x80000000 RL_U16 0 CM_RPM 0 100
    /end CHARACTERISTIC
    /begin MEASUREMENT Meas_Spd "Clean measurement"
      UWORD CM_RPM 1 0 0 100
      ECU_ADDRESS 0x20000000
    /end MEASUREMENT
  /end MODULE
/end PROJECT
"""

INFO_ONLY_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT INFO_PROJ "Info-only alias and orphan project"
  /begin MODULE INFO_MOD "Module without memory segments"
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_USED "Used method"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_ORPHAN "Unused method"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_TAB CT_ORPHAN "Unused table"
      TAB_NOINTP 1
      0 10
    /end COMPU_TAB
    /begin CHARACTERISTIC Cal_Mirror "Calibration mirrored by measurement"
      VALUE 0x80000010 RL_U16 0 CM_USED 0 100
    /end CHARACTERISTIC
    /begin MEASUREMENT Meas_Mirror "Read-only mirror of Cal_Mirror"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x80000010
    /end MEASUREMENT
    /begin MEASUREMENT Meas_AliasA "Read-only alias A"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000010
    /end MEASUREMENT
    /begin MEASUREMENT Meas_AliasB "Read-only alias B"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000010
    /end MEASUREMENT
    /begin MEASUREMENT Meas_BitA "Read-only bitfield view A"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000020
      BIT_MASK 0x0003
    /end MEASUREMENT
    /begin MEASUREMENT Meas_BitB "Read-only bitfield view B"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000020
      BIT_MASK 0x0002
    /end MEASUREMENT
    /begin MEASUREMENT Meas_SubP "Struct parent"
      ULONG CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000040
      SYMBOL_LINK "g_struct" 0
    /end MEASUREMENT
    /begin MEASUREMENT Meas_SubC "Struct member subview"
      UWORD CM_USED 1 0 0 100
      ECU_ADDRESS 0x20000040
      SYMBOL_LINK "g_struct.lo" 0
    /end MEASUREMENT
  /end MODULE
/end PROJECT
"""

ALIAS_ONLY_WITH_SEGMENTS_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT ALIAS_SEG_PROJ "Alias-only with segments"
  /begin MODULE ALIAS_SEG_MOD "Module"
    /begin MOD_PAR "Params"
      /begin MEMORY_SEGMENT CAL_FLASH "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "" VARIABLES RAM INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_U "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC Cal_Mir "" VALUE 0x80000010 RL_U16 0 CM_U 0 100 /end CHARACTERISTIC
    /begin MEASUREMENT Meas_Mir "" UWORD CM_U 1 0 0 100 ECU_ADDRESS 0x80000010 /end MEASUREMENT
    /begin MEASUREMENT Meas_BitA "" UWORD CM_U 1 0 0 100 ECU_ADDRESS 0x20000020 BIT_MASK 0x0003 /end MEASUREMENT
    /begin MEASUREMENT Meas_BitB "" UWORD CM_U 1 0 0 100 ECU_ADDRESS 0x20000020 BIT_MASK 0x0002 /end MEASUREMENT
    /begin MEASUREMENT Meas_SubP "" ULONG CM_U 1 0 0 100 ECU_ADDRESS 0x20000040 SYMBOL_LINK "g_s" 0 /end MEASUREMENT
    /begin MEASUREMENT Meas_SubC "" UWORD CM_U 1 0 0 100 ECU_ADDRESS 0x20000040 SYMBOL_LINK "g_s.lo" 0 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""

CLASSIFIED_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT CLASS_PROJ "Classified 4-tier overlap project"
  /begin MODULE CLASS_MOD "Main ECU"
    /begin MOD_PAR "Params"
      /begin MEMORY_SEGMENT CAL_FLASH "Cal Flash"
        DATA FLASH INTERN 0x80000000 0x10000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "Meas RAM"
        VARIABLES RAM INTERN 0x20000000 0x4000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin IF_DATA XCP
      /begin XCP_ON_CAN 0x0100
        CAN_ID_MASTER 0x0100
        CAN_ID_SLAVE 0x0101
        BAUDRATE 500000
      /end XCP_ON_CAN
    /end IF_DATA
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ORPHAN FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "" RAT_FUNC "%6.2" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin COMPU_METHOD CM_ORPHAN "" RAT_FUNC "%6.2" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin COMPU_TAB CT_ORPHAN "" TAB_NOINTP 1 0 10 /end COMPU_TAB
    /begin CHARACTERISTIC Cal_PartA "" VALUE 0x80000100 RL_U32 0 CM_RPM 0 1000 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_PartB "" VALUE 0x80000102 RL_U32 0 CM_RPM 0 1000 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_ExactA "" VALUE 0x80000200 RL_U16 0 CM_RPM 0 1000 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_ExactB "" VALUE 0x80000200 RL_U16 0 CM_RPM 0 1000 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_BfA "" VALUE 0x80000300 RL_U16 0 CM_RPM 0 1000 BIT_MASK 0x0003 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_BfB "" VALUE 0x80000300 RL_U16 0 CM_RPM 0 1000 BIT_MASK 0x0002 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_Clean "" VALUE 0x80000900 RL_U16 0 CM_RPM 0 1000 /end CHARACTERISTIC
    /begin MEASUREMENT Meas_PartA "" ULONG CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000100 /end MEASUREMENT
    /begin MEASUREMENT Meas_PartB "" ULONG CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000102 /end MEASUREMENT
    /begin MEASUREMENT Meas_AliasA "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000200 /end MEASUREMENT
    /begin MEASUREMENT Meas_AliasB "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000200 /end MEASUREMENT
    /begin MEASUREMENT Meas_BfA "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000300 BIT_MASK 0x0003 /end MEASUREMENT
    /begin MEASUREMENT Meas_BfB "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000300 BIT_MASK 0x0002 /end MEASUREMENT
    /begin MEASUREMENT Meas_SubP "" ULONG CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000400 SYMBOL_LINK "g_sub" 0 /end MEASUREMENT
    /begin MEASUREMENT Meas_SubC "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x20000400 SYMBOL_LINK "g_sub.lo" 0 /end MEASUREMENT
    /begin MEASUREMENT Meas_Unmapped "" UWORD CM_RPM 1 0 0 1000 ECU_ADDRESS 0x30000000 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""

WARNING_ONLY_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT WARN_PROJ "Warning-only project"
  /begin MODULE WARN_MOD "Mod"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT CAL_FLASH "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "" RAT_FUNC "%6.2" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC Cal_W1 "" VALUE 0x80000100 RL_U16 0 CM_RPM 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC Cal_W2 "" VALUE 0x80000100 RL_U16 0 CM_RPM 0 100 /end CHARACTERISTIC
    /begin MEASUREMENT Meas_Unm "" UWORD CM_RPM 1 0 0 100 ECU_ADDRESS 0x30000000 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""

ORPHAN_TAB_ONLY_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT TAB_PROJ "Orphan compu tab only"
  /begin MODULE TAB_MOD "Mod"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT CAL_FLASH "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "" RAT_FUNC "%6.2" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin COMPU_TAB CT_DEAD "" TAB_NOINTP 1 0 5 /end COMPU_TAB
    /begin CHARACTERISTIC Cal_Ok "" VALUE 0x80000100 RL_U16 0 CM_RPM 0 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""


def _build_capped_overlap_a2l_text(num_cal: int = 22) -> str:
    """Build an A2L with num_cal writable chars at one address (>200 overlap pairs) plus 1 alias pair."""
    cals = "\n".join(
        f'    /begin CHARACTERISTIC Cal_{i:02d} "" VALUE 0x80000100 RL_U16 0 CM_RPM 0 100 /end CHARACTERISTIC'
        for i in range(num_cal)
    )
    return (
        'ASAP2_VERSION 1 71\n'
        '/begin PROJECT OVL_CAP "Overlap cap"\n'
        '  /begin MODULE OVL_MOD "Mod"\n'
        '    /begin MOD_PAR ""\n'
        '      /begin MEMORY_SEGMENT CAL_FLASH "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT\n'
        '    /end MOD_PAR\n'
        '    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT\n'
        '    /begin COMPU_METHOD CM_RPM "" RAT_FUNC "%6.2" "rpm" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD\n'
        f"{cals}\n"
        '    /begin MEASUREMENT Alias_A "" UWORD CM_RPM 1 0 0 100 ECU_ADDRESS 0x80000200 /end MEASUREMENT\n'
        '    /begin MEASUREMENT Alias_B "" UWORD CM_RPM 1 0 0 100 ECU_ADDRESS 0x80000200 /end MEASUREMENT\n'
        '  /end MODULE\n'
        '/end PROJECT\n'
    )


def _build_capped_parse_error_a2l_text(num_errors: int = 210) -> str:
    """Build an A2L with num_errors (>200) stray /end directives triggering parse-error truncation."""
    bad_lines = "\n".join(f"/end STRAY_{i:03d}" for i in range(num_errors))
    return (
        'ASAP2_VERSION 1 71\n'
        '/begin PROJECT PARSE_CAP "Parse error cap"\n'
        '  /begin MODULE PARSE_MOD "Mod"\n'
        f"{bad_lines}\n"
        '  /end MODULE\n'
        '/end PROJECT\n'
    )


def _build_capped_segment_overlap_a2l_text(num_segs: int = 22) -> str:
    """Build an A2L with num_segs overlapping segments (>200 SEGMENT_OVERLAP findings, 0 symbol overlaps)."""
    segs = "\n".join(
        f'      /begin MEMORY_SEGMENT SEG_{i:02d} "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT'
        for i in range(num_segs)
    )
    return (
        'ASAP2_VERSION 1 71\n'
        '/begin PROJECT SEG_CAP "Segment overlap cap"\n'
        '  /begin MODULE SEG_MOD "Mod"\n'
        '    /begin MOD_PAR ""\n'
        f"{segs}\n"
        '    /end MOD_PAR\n'
        '  /end MODULE\n'
        '/end PROJECT\n'
    )


def _write_and_analyze(tmp_path: Path, name: str, text: str) -> tuple[Path, A2LReport]:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path, analyze_a2l(path)


def _make_symbol(**overrides: Any) -> SymbolReport:
    base: dict[str, Any] = {
        "name": "Sym_Default",
        "section": "CHARACTERISTIC",
        "kind": "VALUE",
        "address": 0x80000100,
        "length": 4,
        "datatype": "ULONG",
        "unit": "rpm",
        "lower_limit": "0",
        "upper_limit": "1000",
        "compu_method": "CM_RPM",
        "record_layout": "RL_U32",
        "memory_region": "FLASH",
        "segment_name": "CAL_FLASH",
        "endian": "MSB_LAST",
        "access": "READ_WRITE",
        "virtual": False,
        "symbol_link": "",
        "display_identifier": "",
        "description": "Default symbol",
        "axes": (),
        "axis_compu_refs": (),
        "groups": (),
        "functions": (),
        "overlap_count": 0,
        "overlap_with": (),
        "issue_codes": (),
        "line_start": 10,
        "line_end": 14,
        "raw_snippet": "/begin CHARACTERISTIC Sym_Default\n/end CHARACTERISTIC",
        "module_name": "MOD_0",
        "address_extension": 0,
        "bit_mask": None,
        "bit_operation": "",
        "address_type": "DIRECT",
        "symbol_link_offset": None,
        "axis_refs": (),
        "overlap_severity": "",
        "size_unknown": False,
        "size_reason": "",
    }
    base.update(overrides)
    return SymbolReport(**base)


def _make_segment(**overrides: Any) -> MemorySegmentReport:
    base: dict[str, Any] = {
        "name": "CAL_FLASH",
        "usage": "DATA",
        "kind": "FLASH",
        "base": 0x80000000,
        "size": 0x10000,
        "end": 0x80010000,
        "offset": None,
        "tag_count": 2,
        "occupied_bytes": 16,
        "occupancy_pct": 0.02,
        "overlap_count": 0,
        "line_start": 5,
        "line_end": 8,
        "module_name": "MOD_0",
        "address_extension": 0,
        "source": "MEMORY_SEGMENT",
    }
    base.update(overrides)
    return MemorySegmentReport(**base)


# ---------------------------------------------------------------------------
# Strict JSON / Markdown / CSV / HTML / Subprocess / Node VM helpers
# ---------------------------------------------------------------------------


def _reject_non_finite_json(token: str) -> Any:
    raise AssertionError(f"Non-RFC-8259 JSON constant encountered: {token!r}")


def _assert_no_unsafe_chars(text: str) -> None:
    for ch in FORBIDDEN_UNSAFE_CHARS:
        assert ch not in text, f"Unsanitized character {ch!r} leaked in: {text!r}"


def _split_gfm_row(line: str) -> list[str]:
    stripped = line.strip()
    assert stripped.startswith("|") and stripped.endswith("|"), f"Not a GFM row: {line!r}"
    pipe_positions: list[int] = []
    for idx, ch in enumerate(stripped):
        if ch == "|":
            bs = 0
            j = idx - 1
            while j >= 0 and stripped[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 0:
                pipe_positions.append(idx)
    assert len(pipe_positions) >= 2 and pipe_positions[0] == 0
    assert pipe_positions[-1] == len(stripped) - 1, f"Escaped trailing pipe: {line!r}"
    return [
        stripped[pipe_positions[i] + 1 : pipe_positions[i + 1]]
        for i in range(len(pipe_positions) - 1)
    ]


def _extract_gfm_tables(md: str) -> list[tuple[list[str], list[list[str]]]]:
    lines = md.splitlines()
    tables: list[tuple[list[str], list[list[str]]]] = []
    i = 0
    while i + 1 < len(lines):
        cur = lines[i].strip()
        nxt = lines[i + 1].strip()
        if cur.startswith("|") and cur.endswith("|") and _GFM_SEP_RE.match(nxt):
            header = _split_gfm_row(cur)
            sep_cols = _split_gfm_row(nxt)
            assert len(sep_cols) == len(header)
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
    return list(csv.reader(io.StringIO(csv_text, newline="")))


def _extract_script_blocks(html: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in _SCRIPT_TAG_RE.finditer(html)]


def _extract_executable_js(html: str) -> list[str]:
    return [
        body
        for attrs, body in _extract_script_blocks(html)
        if "application/json" not in attrs.lower() and body.strip()
    ]


def _strip_script_and_style(html: str) -> str:
    return _STYLE_TAG_RE.sub("", _SCRIPT_TAG_RE.sub("", html))


def _extract_embedded_payload(html: str) -> tuple[str, dict[str, Any]]:
    """Locate and parse the embedded JSON report payload across all 3 embedding patterns."""
    blocks = _extract_script_blocks(html)
    assert blocks, "Expected at least one <script> block in rendered HTML"

    # Pattern 1: dedicated <script type="application/json">...</script>
    for attrs, body in blocks:
        if "application/json" in attrs.lower():
            raw = body.strip()
            parsed = json.loads(raw, parse_constant=_reject_non_finite_json)
            assert isinstance(parsed, dict)
            return raw, parsed

    # Pattern 2 & 3: inline JS object literal (`const DATA = {...};`) or JSON.parse("...")
    decoder = json.JSONDecoder(parse_constant=_reject_non_finite_json)
    for _, body in blocks:
        for match in re.finditer(r"=\s*(\{)", body):
            start = match.start(1)
            try:
                obj, end = decoder.raw_decode(body, start)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and {"segments", "symbols", "findings"}.issubset(obj.keys()):
                return body[start:end], obj

        for match in re.finditer(r'JSON\.parse\(\s*(")', body):
            start = match.start(1)
            try:
                encoded_str, end = decoder.raw_decode(body, start)
            except json.JSONDecodeError:
                continue
            if isinstance(encoded_str, str):
                try:
                    obj = json.loads(encoded_str, parse_constant=_reject_non_finite_json)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and {"segments", "symbols", "findings"}.issubset(obj.keys()):
                    return body[start:end], obj

    raise AssertionError("Could not locate embedded JSON report payload in any <script> block")


class _HTMLDomInventory(HTMLParser):
    """Collect element IDs, attrs, options, links, and inline handlers from rendered HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.elements_by_id: dict[str, dict[str, Any]] = {}
        self.event_handler_attrs: list[tuple[str, str, str | None]] = []
        self.external_resources: list[tuple[str, str, str]] = []
        self._current_select_id: str | None = None
        self._capture_script_id: str | None = None
        self._capture_script_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.tags.append(tag_l)
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}
        for name_l, val_s in attr_map.items():
            if name_l.startswith("on"):
                self.event_handler_attrs.append((tag_l, name_l, val_s))
            if name_l in ("href", "src", "action", "xlink:href"):
                if val_s.strip().lower().startswith(("http://", "https://", "//")):
                    self.external_resources.append((tag_l, name_l, val_s))

        elem_id = attr_map.get("id", "")
        if elem_id:
            self.elements_by_id[elem_id] = {
                "id": elem_id,
                "tag": tag_l.upper(),
                "attrs": attr_map,
                "value": attr_map.get("value", ""),
                "checked": "checked" in attr_map,
                "textContent": "",
            }
        if tag_l == "select" and elem_id:
            self._current_select_id = elem_id
        elif tag_l == "option" and self._current_select_id:
            rec = self.elements_by_id[self._current_select_id]
            if not rec.get("_has_option"):
                rec["value"] = attr_map.get("value", "")
                rec["_has_option"] = True
        if tag_l == "script" and "application/json" in attr_map.get("type", "").lower() and elem_id:
            self._capture_script_id = elem_id
            self._capture_script_buf = []

    def handle_data(self, data: str) -> None:
        if self._capture_script_id is not None:
            self._capture_script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "select":
            self._current_select_id = None
        if tag_l == "script" and self._capture_script_id is not None:
            self.elements_by_id[self._capture_script_id]["textContent"] = "".join(
                self._capture_script_buf
            ).strip()
            self._capture_script_id = None
            self._capture_script_buf = []


def _inventory_html(html: str) -> _HTMLDomInventory:
    inv = _HTMLDomInventory()
    inv.feed(html)
    inv.close()
    return inv


def _run_html_js_in_node(
    html: str,
    probe_js: str,
    tmp_path: Path,
    *,
    export_names: tuple[str, ...] = (
        "esc",
        "fmtHex",
        "fmtCsvHex",
        "issuePillClass",
        "renderSymbols",
        "renderDetailDrawer",
        "renderAudit",
        "getFilteredSymbols",
        "buildCsvSlice",
    ),
) -> dict[str, Any]:
    """Execute emitted inline JS inside Node.js ``vm`` with a stateful DOM mock and run ``probe_js``."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "Node.js (`node`) is required to verify client-side HTML JS"

    inv = _inventory_html(html)
    _, embedded_payload = _extract_embedded_payload(html)
    js_blocks = _extract_executable_js(html)
    assert js_blocks, "Expected executable inline <script> block in HTML report"
    combined_js = "\n;\n".join(js_blocks)

    instrumented = "globalThis.__EXP = globalThis.__EXP || {};\n" + combined_js
    for name in export_names:
        fn_pat = re.compile(rf"\bfunction\s+{re.escape(name)}\s*\(")
        var_pat = re.compile(rf"\b(const|let|var)\s+{re.escape(name)}\s*=")
        if fn_pat.search(instrumented):
            instrumented = fn_pat.sub(
                f"globalThis.__EXP.{name} = {name}; function {name}(",
                instrumented,
                count=1,
            )
        elif var_pat.search(instrumented):
            instrumented = var_pat.sub(
                rf"\1 {name} = globalThis.__EXP.{name} =",
                instrumented,
                count=1,
            )

    runner_js = """\
const fs = require("fs");
const vm = require("vm");

const targetCode = fs.readFileSync(process.argv[2], "utf8");
const domSpec = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const probeCode = fs.readFileSync(process.argv[4], "utf8");
const parsedPayload = JSON.parse(fs.readFileSync(process.argv[5], "utf8"));

const elems = new Map();

function makeClassList(el) {
  const getSet = () => new Set((el.className || "").split(/\\s+/).filter(Boolean));
  const sync = (s) => { el.className = Array.from(s).join(" "); };
  return {
    add(...cls) { const s = getSet(); for (const c of cls) if (c) s.add(c); sync(s); },
    remove(...cls) { const s = getSet(); for (const c of cls) s.delete(c); sync(s); },
    toggle(c, force) {
      const s = getSet();
      const has = s.has(c);
      const want = force === undefined ? !has : Boolean(force);
      if (want) s.add(c); else s.delete(c);
      sync(s);
      return want;
    },
    contains(c) { return getSet().has(c); },
  };
}

function makeElement(id, tag, attrs, initialValue, initialChecked, initialText) {
  const attrStore = Object.assign({}, attrs || {});
  const dataset = {};
  for (const [k, v] of Object.entries(attrStore)) {
    if (k.startsWith("data-")) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      dataset[camel] = v;
    }
  }
  const listeners = {};
  const el = {
    id: id || "",
    tagName: (tag || "DIV").toUpperCase(),
    _innerHTML: "",
    _textContent: initialText || "",
    value: initialValue !== undefined ? initialValue : "",
    checked: Boolean(initialChecked),
    className: attrStore["class"] || "",
    dataset,
    style: {
      setProperty(k, v) { this[k] = v; },
      getPropertyValue(k) { return this[k] || ""; },
    },
    children: [],
    _listeners: listeners,
    get innerHTML() { return this._innerHTML; },
    set innerHTML(v) { this._innerHTML = String(v); },
    get textContent() { return this._textContent; },
    set textContent(v) { this._textContent = String(v); },
    get innerText() { return this._textContent; },
    set innerText(v) { this._textContent = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrStore, k) ? attrStore[k] : null; },
    setAttribute(k, v) {
      attrStore[k] = String(v);
      if (k === "class") this.className = String(v);
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        this.dataset[camel] = String(v);
      }
    },
    removeAttribute(k) { delete attrStore[k]; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrStore, k); },
    addEventListener(evt, cb) {
      if (!listeners[evt]) listeners[evt] = [];
      listeners[evt].push(cb);
    },
    removeEventListener() {},
    dispatchEvent(evt) {
      const type = typeof evt === "string" ? evt : evt.type;
      const list = listeners[type] || [];
      for (const cb of list) cb(typeof evt === "string" ? { type, target: el, currentTarget: el, preventDefault() {}, stopPropagation() {} } : evt);
    },
    querySelector(sel) {
      if (typeof sel === "string" && sel.startsWith("#")) return getById(sel.slice(1));
      return null;
    },
    querySelectorAll() { return []; },
    closest() { return null; },
    appendChild(child) { this.children.push(child); return child; },
    remove() {},
    focus() {},
    click() { this.dispatchEvent("click"); },
    scrollIntoView() {},
  };
  el.classList = makeClassList(el);
  return el;
}

for (const [id, rec] of Object.entries(domSpec)) {
  elems.set(id, makeElement(id, rec.tag, rec.attrs, rec.value, rec.checked, rec.textContent));
}

function getById(id) {
  if (!elems.has(id)) {
    elems.set(id, makeElement(id, "DIV", {}, "", false, ""));
  }
  return elems.get(id);
}

const docListeners = {};
const documentElement = makeElement("", "HTML", {}, "", false, "");
const bodyEl = makeElement("", "BODY", {}, "", false, "");
const documentStub = {
  documentElement,
  body: bodyEl,
  getElementById: getById,
  querySelector(sel) {
    if (typeof sel === "string" && sel.startsWith("#")) return getById(sel.slice(1));
    return null;
  },
  querySelectorAll(sel) {
    if (typeof sel === "string" && sel.startsWith("#")) return [getById(sel.slice(1))];
    return [];
  },
  createElement(tag) { return makeElement("", tag, {}, "", false, ""); },
  addEventListener(evt, cb) {
    if (!docListeners[evt]) docListeners[evt] = [];
    docListeners[evt].push(cb);
  },
  removeEventListener() {},
};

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
  Promise,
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
  document: documentStub,
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  location: { hash: "", href: "" },
  URL: { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} },
  Blob: function(parts, opts) { this.parts = parts; this.opts = opts; },
  IntersectionObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  ResizeObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  HTMLElement: function() {},
  Element: function() {},
  Node: function() {},
  __ELEMS: elems,
  __PAYLOAD: parsedPayload,
};
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.globalThis = sandbox;

let bootError = null;
try {
  vm.runInNewContext(targetCode, sandbox, { timeout: 3000 });
  for (const cb of (docListeners["DOMContentLoaded"] || [])) {
    cb();
  }
} catch (err) {
  bootError = String(err && err.stack ? err.stack : err);
}

sandbox.__BOOT_ERROR = bootError;
const probeResult = vm.runInNewContext(
  "(function(){\\n" + probeCode + "\\n})()",
  sandbox,
  { timeout: 3000 }
);
process.stdout.write(JSON.stringify({ bootError, result: probeResult }));
"""

    code_path = tmp_path / "vm_target.js"
    dom_path = tmp_path / "vm_dom.json"
    probe_path = tmp_path / "vm_probe.js"
    payload_path = tmp_path / "vm_payload.json"
    runner_path = tmp_path / "vm_runner.js"

    code_path.write_text(instrumented, encoding="utf-8")
    dom_path.write_text(json.dumps(inv.elements_by_id), encoding="utf-8")
    probe_path.write_text(probe_js, encoding="utf-8")
    payload_path.write_text(json.dumps(embedded_payload, allow_nan=False), encoding="utf-8")
    runner_path.write_text(runner_js, encoding="utf-8")

    proc = subprocess.run(
        [node_bin, str(runner_path), str(code_path), str(dom_path), str(probe_path), str(payload_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Node VM probe failed (rc={proc.returncode}):\nstdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    )
    parsed = json.loads(proc.stdout)
    return parsed


def _run_isolated_python(script: str, args: list[str] | None = None) -> dict[str, Any]:
    """Run ``script`` in a clean subprocess pointing PYTHONPATH at the active folio_a2l src root."""
    src_root = str(Path(folio_a2l.__file__).resolve().parents[1])
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing}" if existing else src_root
    proc = subprocess.run(
        [sys.executable, "-B", "-c", script, *(args or [])],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Isolated subprocess crashed (rc={proc.returncode}):\n"
        f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    )
    return json.loads(proc.stdout, parse_constant=_reject_non_finite_json)


_CLI_ISOLATION_SCRIPT = """\
import contextlib, io, json, sys

FORBIDDEN = ("textual", "folio", "s19_app")

def _bad_mods():
    return sorted(
        m for m in sys.modules
        if any(m == pkg or m.startswith(pkg + ".") for pkg in FORBIDDEN)
    )

import folio_a2l.cli as cli
after_import = _bad_mods()
out_buf = io.StringIO()
err_buf = io.StringIO()
with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
    rc = cli.main(sys.argv[1:])
after_run = _bad_mods()

print(json.dumps({
    "rc": rc,
    "rc_type": type(rc).__name__,
    "out": out_buf.getvalue(),
    "err": err_buf.getvalue(),
    "after_import": after_import,
    "after_run": after_run,
    "cli_file": cli.__file__,
}, allow_nan=False))
"""


# ===========================================================================
# R-VAL-016: Classified overlap totals and severity styling in offline HTML
# ===========================================================================


def test_r_val_016_1_uncapped_meta_payload_totals(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/1, T-8): _build_payload and render_html_report embed uncapped meta totals and normalized counts."""
    from folio_a2l.export_html import _build_payload

    # 1. Real analyzed capped report (22 chars -> 231 overlap pairs + 1 alias pair)
    _, capped_report = _write_and_analyze(
        tmp_path, "ovl_cap.a2l", _build_capped_overlap_a2l_text(22)
    )
    assert capped_report.total_overlap_pairs == 231
    assert capped_report.total_alias_pairs == 1
    assert capped_report.actionable_overlap_symbols == 22
    assert capped_report.alias_overlap_symbols == 2

    html_capped = render_html_report(capped_report)
    _, payload_capped = _extract_embedded_payload(html_capped)
    meta_capped = payload_capped["meta"]
    assert EXPECTED_META_UNCAPPED_KEYS.issubset(meta_capped.keys()), (
        f"Missing uncapped meta keys: {EXPECTED_META_UNCAPPED_KEYS - set(meta_capped.keys())}"
    )
    assert meta_capped["total_overlap_pairs"] == 231
    assert meta_capped["total_alias_pairs"] == 1
    assert meta_capped["total_parse_errors"] == 0
    assert meta_capped["actionable_overlap_symbols"] == 22
    assert meta_capped["alias_overlap_symbols"] == 2
    assert meta_capped["has_truncation"] is True

    # 2. Direct 3-argument _build_payload call with synthetic capped report (T-8) + non-normalized severities
    syn = A2LReport(
        filename="syn_cap.a2l",
        findings=[
            AuditFinding(" error ", "ADDR_OVERLAP_PARTIAL", "S1", 0x80000100, 10, "partial"),
            AuditFinding(" warning ", "ADDR_OVERLAP_CAL_EXACT", "S2", 0x80000200, 11, "exact"),
            AuditFinding(" info ", "ADDR_OVERLAP_ALIAS", "S3", 0x20000100, 12, "alias"),
            AuditFinding("INFO", "FINDINGS_TRUNCATED", "", None, None, "truncated"),
        ],
        total_overlap_pairs=250,
        total_alias_pairs=12,
        total_parse_errors=205,
        actionable_overlap_symbols=25,
        alias_overlap_symbols=6,
    )
    direct_payload = _build_payload(
        syn,
        Counter({"ERROR": 1, "WARNING": 1, "INFO": 2}),
        Counter({"ADDR_OVERLAP_PARTIAL": 1, "ADDR_OVERLAP_CAL_EXACT": 1, "ADDR_OVERLAP_ALIAS": 1, "FINDINGS_TRUNCATED": 1}),
    )
    assert {
        "meta",
        "segments",
        "unmapped_ranges",
        "symbols",
        "groups",
        "functions",
        "compu_methods",
        "record_layouts",
        "protocol",
        "findings",
    }.issubset(direct_payload.keys())
    direct_meta = direct_payload["meta"]
    assert direct_meta["total_overlap_pairs"] == 250
    assert direct_meta["total_alias_pairs"] == 12
    assert direct_meta["total_parse_errors"] == 205
    assert direct_meta["actionable_overlap_symbols"] == 25
    assert direct_meta["alias_overlap_symbols"] == 6
    assert direct_meta["has_truncation"] is True

    # Normalized severity and code counts via render_html_report
    html_syn = render_html_report(syn)
    _, payload_syn = _extract_embedded_payload(html_syn)
    sev_map = payload_syn["meta"].get("severity_counts") or payload_syn["meta"].get("sev_counts")
    assert isinstance(sev_map, dict)
    assert sev_map.get("ERROR") == 1
    assert sev_map.get("WARNING") == 1
    assert sev_map.get("INFO") == 2
    code_map = payload_syn["meta"].get("code_counts")
    assert isinstance(code_map, dict)
    assert code_map.get("ADDR_OVERLAP_PARTIAL") == 1
    assert code_map.get("ADDR_OVERLAP_ALIAS") == 1

    # 3. Clean report has has_truncation False and all zero uncapped totals
    _, clean_report = _write_and_analyze(tmp_path, "clean.a2l", CLEAN_A2L_TEXT)
    _, payload_clean = _extract_embedded_payload(render_html_report(clean_report))
    assert payload_clean["meta"]["total_overlap_pairs"] == 0
    assert payload_clean["meta"]["total_alias_pairs"] == 0
    assert payload_clean["meta"]["total_parse_errors"] == 0
    assert payload_clean["meta"]["actionable_overlap_symbols"] == 0
    assert payload_clean["meta"]["alias_overlap_symbols"] == 0
    assert payload_clean["meta"]["has_truncation"] is False

    # 4. Hostile bool/negative counts & protocol=None coerced safely without crashing
    hostile = A2LReport(
        filename="hostile_nums.a2l",
        size_bytes=True,  # type: ignore[arg-type]
        line_count=-7,
        kind_counts={"MAP": True, "VALUE": -3},  # type: ignore[dict-item]
        protocol=None,  # type: ignore[arg-type]
        total_overlap_pairs=True,  # type: ignore[arg-type]
        total_alias_pairs=-4,
        total_parse_errors=float("nan"),  # type: ignore[arg-type]
        actionable_overlap_symbols=-2,
        alias_overlap_symbols=True,  # type: ignore[arg-type]
    )
    html_hostile = render_html_report(hostile)
    _, payload_hostile = _extract_embedded_payload(html_hostile)
    for k in (
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
    ):
        assert type(payload_hostile["meta"][k]) is int and payload_hostile["meta"][k] == 0


def test_r_val_016_2_kpi_toc_and_actionable_vs_alias_display(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/2, T-10): Sidebar §8 TOC badge and overview KPI cards distinguish actionable overlaps from aliases."""

    def _audit_toc_badge_classes(markup: str) -> set[str]:
        m = re.search(
            r'<a\b[^>]*href=["\']#sec-audit["\'][^>]*>(.*?)</a>',
            markup,
            re.IGNORECASE | re.DOTALL,
        )
        assert m is not None, "Missing #sec-audit TOC link in HTML"
        span = re.search(r'<span\b[^>]*class=["\']([^"\']*toc-badge[^"\']*)["\']', m.group(1), re.IGNORECASE)
        assert span is not None, f"Missing toc-badge span in #sec-audit TOC link: {m.group(1)!r}"
        return set(span.group(1).split())

    def _extract_kpi_card(markup: str, heading: str) -> str:
        ov_match = re.search(r'id=["\']sec-overview["\'](.*?)</section>', markup, re.IGNORECASE | re.DOTALL)
        scope = ov_match.group(1) if ov_match else markup
        cards = re.findall(
            r'<div\b[^>]*class=["\'][^"\']*kpi-card[^"\']*["\'][^>]*>(?:<div\b[^>]*>.*?</div>){1,4}</div>',
            scope,
            re.IGNORECASE | re.DOTALL,
        )
        for card in cards:
            if heading in card:
                return card
        raise AssertionError(f"Missing KPI card heading {heading!r} in overview section")

    # Case A: Classified report (1 ERROR, 4 WARNING, 6 INFO; 4 actionable pairs, 8 conflict syms, 3 alias pairs, 1 unmapped)
    _, class_rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    html_class = _strip_script_and_style(render_html_report(class_rep))
    toc_a = _audit_toc_badge_classes(html_class)
    assert "toc-badge" in toc_a and "alert" in toc_a, f"Expected alert TOC badge on ERROR report, got {toc_a}"

    ovl_card_a = _extract_kpi_card(html_class, "Address Overlaps")
    assert "var(--alert)" in ovl_card_a, f"Expected --alert color for non-zero overlaps: {ovl_card_a!r}"
    assert f">{class_rep.total_overlap_pairs}<" in ovl_card_a or re.search(
        rf"\b{class_rep.total_overlap_pairs}\b", ovl_card_a
    )
    assert f"{class_rep.actionable_overlap_symbols} conflict sym(s)" in ovl_card_a
    assert f"{class_rep.total_alias_pairs} alias pair(s)" in ovl_card_a

    unm_card_a = _extract_kpi_card(html_class, "Unmapped Addrs")
    assert "var(--warn)" in unm_card_a
    assert "Outside MEMORY_SEGMENT" in unm_card_a

    # Case B: WARNING-only report (0 ERROR, 2 WARNING, 0 INFO) -> toc-badge warn (NOT alert!)
    _, warn_rep = _write_and_analyze(tmp_path, "warn.a2l", WARNING_ONLY_A2L_TEXT)
    html_warn = _strip_script_and_style(render_html_report(warn_rep))
    toc_b = _audit_toc_badge_classes(html_warn)
    assert "toc-badge" in toc_b and "warn" in toc_b and "alert" not in toc_b, (
        f"Expected warn (non-alert) TOC badge on WARNING-only report, got {toc_b}"
    )

    # Case C: INFO-only report with aliases + NO_MEMORY_SEGMENTS (0 ERROR, 0 WARNING, 7 INFO, 0 overlaps, 4 alias pairs)
    _, info_rep = _write_and_analyze(tmp_path, "info.a2l", INFO_ONLY_A2L_TEXT)
    html_info = _strip_script_and_style(render_html_report(info_rep))
    toc_c = _audit_toc_badge_classes(html_info)
    assert "toc-badge" in toc_c and "alert" not in toc_c and "warn" not in toc_c, (
        f"Expected neutral TOC badge on INFO-only report, got {toc_c}"
    )

    ovl_card_c = _extract_kpi_card(html_info, "Address Overlaps")
    assert "var(--ready)" in ovl_card_c and "var(--alert)" not in ovl_card_c, (
        f"Alias-only report must style Address Overlaps card as --ready, not --alert: {ovl_card_c!r}"
    )
    assert "0 conflict sym(s)" in ovl_card_c
    assert f"{info_rep.total_alias_pairs} alias pair(s)" in ovl_card_c

    unm_card_c = _extract_kpi_card(html_info, "Unmapped Addrs")
    assert "var(--ready)" in unm_card_c
    assert "No MEMORY_SEGMENT declared" in unm_card_c

    # Case D: Capped report (231 overlaps > 200 cap) -> KPI card 5 displays uncapped 231, NOT 200
    _, cap_rep = _write_and_analyze(tmp_path, "cap.a2l", _build_capped_overlap_a2l_text(22))
    html_cap = _strip_script_and_style(render_html_report(cap_rep))
    ovl_card_d = _extract_kpi_card(html_cap, "Address Overlaps")
    assert "231" in ovl_card_d, f"Expected uncapped 231 in KPI card 5, got: {ovl_card_d!r}"
    assert "22 conflict sym(s)" in ovl_card_d
    assert "1 alias pair(s)" in ovl_card_d


def test_r_val_016_3_client_js_severity_styling_no_red_alias(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/3, T-10): Node.js vm execution verifies ERROR=p-alert, WARNING=p-warn, INFO alias=p-dim/ALIAS (never red)."""
    _, rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    # Add a synthetic symbol carrying an alias code directly in issue_codes + lowercase-severity findings
    rep.symbols.append(
        _make_symbol(
            name="Sym_LegacyAliasCode",
            address=0x20000500,
            length=2,
            segment_name="MEAS_RAM",
            overlap_count=0,
            overlap_severity="INFO",
            issue_codes=("ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW"),
        )
    )
    rep.findings.append(
        AuditFinding(" error ", "ADDR_OVERLAP", "Sym_LegacyErr", 0x80000500, 99, "Legacy exact code")
    )
    rep.findings.append(
        AuditFinding(" warning ", "ADDR_OVERLAP_CAL_EXACT", "Cal_ExactA", 0x80000200, 40, "Whitespace warning")
    )
    html = render_html_report(rep)

    probe = """
    const exp = globalThis.__EXP || {};
    if (typeof exp.issuePillClass !== "function") {
      return { missing: "issuePillClass", available: Object.keys(exp) };
    }
    const meas = { section: "MEASUREMENT" };
    const charSym = { section: "CHARACTERISTIC" };
    const axisSym = { section: "AXIS_PTS" };

    const pillChecks = {
      partial: exp.issuePillClass("ADDR_OVERLAP_PARTIAL", charSym),
      legacyOvl: exp.issuePillClass("ADDR_OVERLAP", charSym),
      parseErr: exp.issuePillClass("PARSE_ERROR", charSym),
      invalidBitMask: exp.issuePillClass("INVALID_BIT_MASK", charSym),
      missingTab: exp.issuePillClass("MISSING_COMPU_TAB", charSym),
      missingAddrChar: exp.issuePillClass("MISSING_ADDR", charSym),
      missingAddrAxis: exp.issuePillClass("MISSING_ADDR", axisSym),
      missingAddrMeas: exp.issuePillClass("MISSING_ADDR", meas),
      calExact: exp.issuePillClass("ADDR_OVERLAP_CAL_EXACT", charSym),
      bitfieldRw: exp.issuePillClass("ADDR_OVERLAP_BITFIELD_RW", charSym),
      partialMeas: exp.issuePillClass("ADDR_OVERLAP_PARTIAL_MEAS", meas),
      unmapped: exp.issuePillClass("UNMAPPED_ADDR", meas),
      alias: exp.issuePillClass("ADDR_OVERLAP_ALIAS", meas),
      bitfieldView: exp.issuePillClass("ADDR_BITFIELD_VIEW", meas),
      subview: exp.issuePillClass("ADDR_SUBVIEW", meas),
      orphanTab: exp.issuePillClass("ORPHAN_COMPU_TAB", charSym),
      noMemSeg: exp.issuePillClass("NO_MEMORY_SEGMENTS", charSym),
      truncated: exp.issuePillClass("FINDINGS_TRUNCATED", charSym),
    };

    if (typeof exp.renderSymbols === "function") exp.renderSymbols();
    if (typeof exp.renderAudit === "function") exp.renderAudit();

    const htmlById = {};
    for (const [id, el] of globalThis.__ELEMS.entries()) {
      if (el.innerHTML) htmlById[id] = el.innerHTML;
    }
    return { missing: null, pillChecks, htmlById };
    """

    out = _run_html_js_in_node(html, probe, tmp_path)
    assert out["bootError"] is None, f"Client JS threw during boot: {out['bootError']}"
    res = out["result"]
    assert res["missing"] is None, f"Required client JS helper missing: {res}"

    pills = res["pillChecks"]
    # ERROR tier -> p-alert
    for k in ("partial", "legacyOvl", "parseErr", "invalidBitMask", "missingTab", "missingAddrChar", "missingAddrAxis"):
        assert pills[k] == "p-alert", f"Expected p-alert for {k}, got {pills[k]!r}"
    # WARNING tier -> p-warn (NEVER p-alert!)
    for k in ("missingAddrMeas", "calExact", "bitfieldRw", "partialMeas", "unmapped"):
        assert pills[k] == "p-warn", f"Expected p-warn for {k}, got {pills[k]!r}"
    # INFO tier -> p-dim (NEVER p-alert, NEVER p-warn!)
    for k in ("alias", "bitfieldView", "subview", "orphanTab", "noMemSeg", "truncated"):
        assert pills[k] == "p-dim", f"Expected p-dim for {k}, got {pills[k]!r}"

    # Verify actual DOM rows rendered by renderSymbols()
    all_dom_html = "\n".join(res["htmlById"].values())
    sym_table_html = next(
        (v for v in res["htmlById"].values() if "Cal_PartA" in v and "Meas_AliasA" in v),
        "",
    )
    assert sym_table_html, f"renderSymbols() did not populate symbol table DOM: keys={list(res['htmlById'])}"

    # Extract individual <tr> rows for each symbol class
    rows_by_sym: dict[str, str] = {}
    for tr in re.findall(r"<tr\b[^>]*>.*?</tr>", sym_table_html, re.IGNORECASE | re.DOTALL):
        for sym_name in ("Cal_PartA", "Cal_ExactA", "Cal_Clean", "Meas_AliasA", "Sym_LegacyAliasCode"):
            if sym_name in tr:
                rows_by_sym[sym_name] = tr

    assert "Cal_PartA" in rows_by_sym
    assert "p-alert" in rows_by_sym["Cal_PartA"] and "ADDR_OVERLAP_PARTIAL" in rows_by_sym["Cal_PartA"]

    assert "Cal_ExactA" in rows_by_sym
    assert "p-warn" in rows_by_sym["Cal_ExactA"] and "ADDR_OVERLAP_CAL_EXACT" in rows_by_sym["Cal_ExactA"]
    assert "p-alert" not in rows_by_sym["Cal_ExactA"], (
        f"WARNING overlap symbol must not be styled p-alert: {rows_by_sym['Cal_ExactA']!r}"
    )

    assert "Meas_AliasA" in rows_by_sym
    assert re.search(r'<span\b[^>]*class="[^"]*p-dim[^"]*"[^>]*>\s*ALIAS\s*</span>', rows_by_sym["Meas_AliasA"]), (
        f"Alias-only symbol must render p-dim ALIAS pill: {rows_by_sym['Meas_AliasA']!r}"
    )
    assert "p-alert" not in rows_by_sym["Meas_AliasA"], (
        f"Informational alias symbol must NEVER be colored p-alert: {rows_by_sym['Meas_AliasA']!r}"
    )

    assert "Sym_LegacyAliasCode" in rows_by_sym
    assert "p-alert" not in rows_by_sym["Sym_LegacyAliasCode"], (
        f"Alias codes in issue_codes must NEVER be styled p-alert: {rows_by_sym['Sym_LegacyAliasCode']!r}"
    )
    assert "p-dim" in rows_by_sym["Sym_LegacyAliasCode"]

    assert "Cal_Clean" in rows_by_sym
    assert re.search(r'<span\b[^>]*class="[^"]*p-ready[^"]*"[^>]*>\s*OK\s*</span>', rows_by_sym["Cal_Clean"])

    # Verify actual DOM chips & rows rendered by renderAudit()
    audit_dom = next(
        (v for v in res["htmlById"].values() if "ADDR_OVERLAP_PARTIAL" in v and "ADDR_OVERLAP_ALIAS" in v and "<tr" in v),
        all_dom_html,
    )
    for tr in re.findall(r"<tr\b[^>]*>.*?</tr>", audit_dom, re.IGNORECASE | re.DOTALL):
        if "ADDR_OVERLAP_ALIAS" in tr or "ADDR_BITFIELD_VIEW" in tr or "ADDR_SUBVIEW" in tr:
            assert "p-alert" not in tr and "p-warn" not in tr, (
                f"INFO alias audit row must not use alert/warn pill: {tr!r}"
            )
        if "ADDR_OVERLAP_CAL_EXACT" in tr or "ADDR_OVERLAP_BITFIELD_RW" in tr:
            assert "p-warn" in tr and "p-alert" not in tr, (
                f"WARNING overlap audit row must use p-warn, not p-alert: {tr!r}"
            )
        if "ADDR_OVERLAP_PARTIAL" in tr and "ADDR_OVERLAP_PARTIAL_MEAS" not in tr:
            assert "p-alert" in tr

    # Verify audit filter chips: INFO alias chip has neither alert nor warn class, WARNING chip has warn (not alert)
    chip_containers = [
        v for v in res["htmlById"].values()
        if "ADDR_OVERLAP_ALIAS" in v and "ADDR_OVERLAP_CAL_EXACT" in v and "<button" in v
    ]
    assert chip_containers, "Expected audit code filter chip buttons rendered by renderAudit()"
    chips_html = chip_containers[0]
    for btn in re.findall(r"<button\b[^>]*>.*?</button>", chips_html, re.IGNORECASE | re.DOTALL):
        cls_m = re.search(r'class=["\']([^"\']*)["\']', btn)
        cls_set = set(cls_m.group(1).split()) if cls_m else set()
        if "ADDR_OVERLAP_ALIAS" in btn or "ADDR_BITFIELD_VIEW" in btn or "ADDR_SUBVIEW" in btn:
            assert "alert" not in cls_set and "warn" not in cls_set, (
                f"INFO alias chip must be neutral (no alert/warn): {btn!r}"
            )
        elif "ADDR_OVERLAP_CAL_EXACT" in btn:
            assert "warn" in cls_set and "alert" not in cls_set, (
                f"WARNING overlap chip must be warn (not alert): {btn!r}"
            )
        elif "ADDR_OVERLAP_PARTIAL" in btn and "ADDR_OVERLAP_PARTIAL_MEAS" not in btn:
            assert "alert" in cls_set, f"ERROR overlap chip must be alert: {btn!r}"


def test_r_val_016_4_svg_scoped_unmapped_badge_excludes_mapped_and_aliases(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/4, T-9): SVG unmapped ▲ badges scope strictly to matching (module_name, address_extension) unmapped actionable symbols."""
    # Subcase 1 (Graph T-9): M0 mapped overlap at 0x20000000 + M1 alias-only unmapped cluster at 0x20000000
    t9_a2l = """\
ASAP2_VERSION 1 71
/begin PROJECT T9 "MultiMod T-9"
  /begin MODULE M0 "Mod 0"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT SEG_M0 "" DATA FLASH INTERN 0x20000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_1 "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC M0_MapA "" VALUE 0x20000000 RL_U16 0 CM_1 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC M0_MapB "" VALUE 0x20000000 RL_U16 0 CM_1 0 100 /end CHARACTERISTIC
  /end MODULE
  /begin MODULE M1 "Mod 1"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT SEG_M1 "" DATA FLASH INTERN 0x40000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_1 "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin MEASUREMENT M1_AliasA "" UWORD CM_1 1 0 0 100 ECU_ADDRESS 0x20000000 /end MEASUREMENT
    /begin MEASUREMENT M1_AliasB "" UWORD CM_1 1 0 0 100 ECU_ADDRESS 0x20000000 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""
    _, rep_t9 = _write_and_analyze(tmp_path, "t9.a2l", t9_a2l)
    svg_t9 = build_memory_svg(rep_t9)
    ET.fromstring(svg_t9)
    # Only SEG_M0 has an actionable overlap (▲2); M1's alias-only unmapped cluster at 0x20000000 MUST have ZERO ▲ badge!
    badges_t9 = re.findall(r"▲\s*\d+", svg_t9)
    assert badges_t9 == ["▲2"], (
        f"Expected exactly one badge ['▲2'] on SEG_M0 only (zero leak to M1 unmapped cluster), got {badges_t9!r}"
    )

    # Subcase 2: Cross-module unmapped isolation at identical address 0x30000000
    cross_mod_a2l = """\
ASAP2_VERSION 1 71
/begin PROJECT CM "Cross-mod unmapped"
  /begin MODULE M0 "Mod 0"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT SEG_M0 "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_1 "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC M0_UnmA "" VALUE 0x30000000 RL_U16 0 CM_1 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC M0_UnmB "" VALUE 0x30000000 RL_U16 0 CM_1 0 100 /end CHARACTERISTIC
  /end MODULE
  /begin MODULE M1 "Mod 1"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT SEG_M1 "" DATA FLASH INTERN 0x90000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_1 "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin MEASUREMENT M1_UnmClean "" UWORD CM_1 1 0 0 100 ECU_ADDRESS 0x30000000 /end MEASUREMENT
  /end MODULE
/end PROJECT
"""
    _, rep_cm = _write_and_analyze(tmp_path, "cross_mod.a2l", cross_mod_a2l)
    svg_cm = build_memory_svg(rep_cm)
    ET.fromstring(svg_cm)
    # Only M0's unmapped cluster gets ▲2; M1's clean unmapped cluster at 0x30000000 gets ZERO badge!
    badges_cm = re.findall(r"▲\s*\d+", svg_cm)
    assert badges_cm == ["▲2"], (
        f"Cross-module unmapped overlap leaked onto M1 clean cluster: badges={badges_cm!r}"
    )

    # Subcase 3: Cross-extension isolation within same module M0
    rep_ext = A2LReport(
        filename="ext_iso.a2l",
        segments=[],
        unmapped_ranges=[
            {"start": 0x30000000, "end": 0x30000010, "count": 2, "sample": ["E0_A"], "module_name": "M0", "address_extension": 0},
            {"start": 0x30000000, "end": 0x30000010, "count": 1, "sample": ["E1_Clean"], "module_name": "M0", "address_extension": 1},
        ],
        symbols=[
            _make_symbol(name="E0_A", segment_name="(unmapped)", module_name="M0", address_extension=0, address=0x30000000, overlap_count=1, overlap_severity="WARNING"),
            _make_symbol(name="E0_B", segment_name="(unmapped)", module_name="M0", address_extension=0, address=0x30000000, overlap_count=1, overlap_severity="WARNING"),
            _make_symbol(name="E1_Clean", segment_name="(unmapped)", module_name="M0", address_extension=1, address=0x30000000, overlap_count=0, overlap_severity=""),
        ],
    )
    svg_ext = build_memory_svg(rep_ext)
    ET.fromstring(svg_ext)
    assert re.findall(r"▲\s*\d+", svg_ext) == ["▲2"], (
        "address_extension=0 unmapped overlap leaked onto address_extension=1 clean cluster"
    )

    # Subcase 4: Legacy synthetic unmapped dict (no module_name / address_extension) excludes mapped & bool-addr symbols
    rep_legacy = A2LReport(
        filename="legacy_unm.a2l",
        segments=[],
        unmapped_ranges=[{"start": 0x0, "end": 0x100, "count": 3, "sample": ["U1"]}],
        symbols=[
            _make_symbol(name="Mapped_ShouldNotLeak", segment_name="CAL_FLASH", address=0x10, overlap_count=1),
            _make_symbol(name="Bool_ShouldNotLeak", segment_name="", address=True, overlap_count=1),  # type: ignore[arg-type]
            _make_symbol(name="Unm_Real1", segment_name="", address=0x20, overlap_count=1),
            _make_symbol(name="Unm_Real2", segment_name="(unmapped)", address=0x20, overlap_count=1),
        ],
    )
    svg_legacy = build_memory_svg(rep_legacy)
    ET.fromstring(svg_legacy)
    assert re.findall(r"▲\s*\d+", svg_legacy) == ["▲2"], (
        f"Legacy unmapped cluster should count only the 2 real unmapped actionable symbols, got {re.findall(r'▲\\s*\\d+', svg_legacy)!r}"
    )

    # Subcase 5: Hostile bool/NaN numeric fields on segments and unmapped ranges never crash and produce valid bounded SVG
    rep_hostile_svg = A2LReport(
        filename="hostile_svg.a2l",
        segments=[
            _make_segment(
                name="BAD_SEG",
                base=True,  # type: ignore[arg-type]
                size=False,  # type: ignore[arg-type]
                end=float("nan"),  # type: ignore[arg-type]
                tag_count=True,  # type: ignore[arg-type]
                overlap_count=True,  # type: ignore[arg-type]
            )
        ],
        unmapped_ranges=[{"start": True, "end": False, "count": True, "sample": []}],
    )
    svg_hostile = build_memory_svg(rep_hostile_svg)
    root_h = ET.fromstring(svg_hostile)
    assert root_h.tag == "svg"
    assert "http://" not in svg_hostile.lower() and "https://" not in svg_hostile.lower()
    assert re.findall(r"▲\s*\d+", svg_hostile) == [], "Boolean overlap_count=True must not render ▲1 badge"


def test_r_val_016_5_drawer_v12_metadata_escaped_no_bool_hex(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/5): Client fmtHex/fmtCsvHex reject bool/empty and renderDetailDrawer escapes v1.2 metadata."""
    sym_xss = _make_symbol(
        name="Sym_V12_XSS",
        address=0x80001000,
        length=4,
        module_name='<img src=x onerror=alert(1)>MOD_X',
        address_extension=2,
        bit_mask=0x00FF,
        bit_operation='RIGHT_SHIFT <script>alert(1)</script>',
        address_type='DIRECT" onclick="alert(1)',
        overlap_count=1,
        overlap_with=("Peer_One",),
        overlap_severity='WARNING"><svg onload=alert(1)>',
        issue_codes=("ADDR_OVERLAP_CAL_EXACT",),
        size_unknown=True,
        size_reason='unknown layout <svg onload=alert(2)>',
    )
    sym_alias = _make_symbol(
        name="Sym_AliasView",
        address=0x20000100,
        length=2,
        overlap_count=0,
        overlap_with=("Peer_Alias",),
        overlap_severity="INFO",
        issue_codes=(),
    )
    sym_clean = _make_symbol(
        name="Sym_CleanView",
        address=0x20000200,
        length=2,
        overlap_count=0,
        overlap_with=(),
        overlap_severity="",
        issue_codes=(),
    )
    rep = A2LReport(filename="drawer_v12.a2l", symbols=[sym_xss, sym_alias, sym_clean])
    html = render_html_report(rep)

    probe = """
    const exp = globalThis.__EXP || {};
    if (typeof exp.fmtHex !== "function" || typeof exp.renderDetailDrawer !== "function") {
      return { missing: "fmtHex/renderDetailDrawer", available: Object.keys(exp) };
    }
    const hexChecks = {
      trueVal: exp.fmtHex(true),
      falseVal: exp.fmtHex(false),
      emptyStr: exp.fmtHex(""),
      nullVal: exp.fmtHex(null),
      undefVal: exp.fmtHex(undefined),
      nanVal: exp.fmtHex(NaN),
      zeroVal: exp.fmtHex(0),
      addrVal: exp.fmtHex(0x80001000),
    };
    const csvHexChecks = typeof exp.fmtCsvHex === "function" ? {
      trueVal: exp.fmtCsvHex(true),
      falseVal: exp.fmtCsvHex(false),
      emptyStr: exp.fmtCsvHex(""),
      nullVal: exp.fmtCsvHex(null),
      addrVal: exp.fmtCsvHex(0x80001000),
    } : null;

    const data = globalThis.__PAYLOAD;

    function captureDrawer(symObj) {
      // Clear innerHTML on all non-script elements before calling renderDetailDrawer
      const snapshot = new Map();
      for (const [id, el] of globalThis.__ELEMS.entries()) snapshot.set(id, el.innerHTML);
      exp.renderDetailDrawer(symObj);
      const changed = [];
      for (const [id, el] of globalThis.__ELEMS.entries()) {
        if (el.innerHTML !== snapshot.get(id) && el.innerHTML) changed.push(el.innerHTML);
      }
      return changed.join("\\n");
    }

    const xssDrawer = captureDrawer(data.symbols[0]);
    const aliasDrawer = captureDrawer(data.symbols[1]);
    const cleanDrawer = captureDrawer(data.symbols[2]);
    const boolMetaDrawer = captureDrawer(Object.assign({}, data.symbols[2], {
      name: "Sym_BoolMeta",
      address: true,
      bit_mask: true,
      address_extension: true,
    }));
    const strFallbackDrawer = captureDrawer(Object.assign({}, data.symbols[2], {
      name: "Sym_StrFallback",
      bit_mask: "<img src=x onerror=alert(9)>",
      address_extension: "<svg onload=alert(9)>",
    }));

    return {
      missing: null,
      hexChecks,
      csvHexChecks,
      xssDrawer,
      aliasDrawer,
      cleanDrawer,
      boolMetaDrawer,
      strFallbackDrawer,
    };
    """

    out = _run_html_js_in_node(html, probe, tmp_path)
    assert out["bootError"] is None, f"Client JS boot error: {out['bootError']}"
    res = out["result"]
    assert res["missing"] is None, f"Missing JS functions: {res}"

    hx = res["hexChecks"]
    for bad_key in ("trueVal", "falseVal", "emptyStr", "nullVal", "undefVal", "nanVal"):
        assert hx[bad_key] == "—", f"fmtHex({bad_key}) must return '—', got {hx[bad_key]!r}"
    assert hx["zeroVal"].upper() == "0X00000000"
    assert hx["addrVal"].upper() == "0X80001000"

    assert res["csvHexChecks"] is not None, "Expected fmtCsvHex function in inline JS"
    chx = res["csvHexChecks"]
    for bad_key in ("trueVal", "falseVal", "emptyStr", "nullVal"):
        assert chx[bad_key] == "", f"fmtCsvHex({bad_key}) must return '', got {chx[bad_key]!r}"
    assert chx["addrVal"].upper() == "0X80001000"

    xss_html = res["xssDrawer"]
    assert xss_html, "renderDetailDrawer produced empty output"
    assert "<img" not in xss_html.lower(), f"Unescaped <img> in drawer: {xss_html!r}"
    assert "<script" not in xss_html.lower(), f"Unescaped <script> in drawer: {xss_html!r}"
    assert "<svg" not in xss_html.lower(), f"Unescaped <svg> in drawer: {xss_html!r}"
    assert 'onclick="' not in xss_html.lower(), f"Unescaped onclick attr in drawer: {xss_html!r}"
    assert "&lt;img" in xss_html and "&lt;script&gt;" in xss_html and "&lt;svg" in xss_html
    assert "0x00FF" in xss_html, f"Expected rendered BIT_MASK 0x00FF in drawer: {xss_html!r}"
    assert "0x02" in xss_html, f"Expected rendered Ext 0x02 in drawer: {xss_html!r}"
    assert "DIRECT" in xss_html, f"Expected rendered AddrType in drawer: {xss_html!r}"
    assert "unknown layout" in xss_html, f"Expected rendered size_reason in drawer: {xss_html!r}"
    assert "p-warn" in xss_html and "ADDR_OVERLAP_CAL_EXACT" in xss_html
    assert "p-alert" not in xss_html, f"WARNING overlap symbol in drawer must not use p-alert: {xss_html!r}"

    alias_html = res["aliasDrawer"]
    assert re.search(r'<span\b[^>]*class="[^"]*p-dim[^"]*"[^>]*>\s*ALIAS VIEW\s*</span>', alias_html), (
        f"Alias-only symbol drawer must render p-dim ALIAS VIEW pill: {alias_html!r}"
    )
    assert "p-alert" not in alias_html

    clean_html = res["cleanDrawer"]
    assert re.search(r'<span\b[^>]*class="[^"]*p-ready[^"]*"[^>]*>\s*CLEAN\s*</span>', clean_html), (
        f"Clean symbol drawer must render p-ready CLEAN pill: {clean_html!r}"
    )

    bool_html = res["boolMetaDrawer"]
    assert not re.search(r"0x0*1\b", bool_html, re.IGNORECASE), (
        f"Boolean address/bit_mask/address_extension coerced to hex in drawer: {bool_html!r}"
    )
    assert "BIT_MASK:" not in bool_html and "Ext:" not in bool_html, (
        f"Boolean bit_mask/address_extension must be omitted from drawer metadata: {bool_html!r}"
    )

    str_fb_html = res["strFallbackDrawer"]
    assert "<img" not in str_fb_html.lower() and "<svg" not in str_fb_html.lower(), (
        f"String fallback bit_mask/address_extension leaked raw HTML in drawer: {str_fb_html!r}"
    )


def test_r_val_016_6_audit_summary_server_and_empty_state(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/6): #auditSummary is rendered server-side and updated client-side even when findings list is empty."""
    # 1. Capped analyzed report -> server-rendered #auditSummary already populated before JS runs
    _, cap_rep = _write_and_analyze(tmp_path, "cap_sum.a2l", _build_capped_overlap_a2l_text(22))
    html_cap = render_html_report(cap_rep)
    markup_cap = _strip_script_and_style(html_cap)
    m_cap = re.search(
        r'<div\b[^>]*id=["\']auditSummary["\'][^>]*>(.*?)</div>',
        markup_cap,
        re.IGNORECASE | re.DOTALL,
    )
    assert m_cap is not None, "Missing server-rendered <div id='auditSummary'> in §8"
    srv_summary = m_cap.group(1).strip()
    assert srv_summary, "Server-rendered #auditSummary must not be empty"
    assert "231" in srv_summary, f"Server-rendered #auditSummary must cite uncapped 231 overlaps: {srv_summary!r}"
    assert "1" in srv_summary and "alias" in srv_summary.lower()
    assert "truncat" in srv_summary.lower() or "cap" in srv_summary.lower()

    # 2. Empty findings list WITH non-zero uncapped totals -> server-side AND client-side renderAudit() update #auditSummary before early return
    empty_rows_rep = A2LReport(
        filename="empty_rows_nonzero.a2l",
        findings=[],
        total_overlap_pairs=7,
        total_alias_pairs=3,
        total_parse_errors=2,
        actionable_overlap_symbols=5,
        alias_overlap_symbols=4,
    )
    html_empty = render_html_report(empty_rows_rep)
    markup_empty = _strip_script_and_style(html_empty)
    m_empty = re.search(
        r'<div\b[^>]*id=["\']auditSummary["\'][^>]*>(.*?)</div>',
        markup_empty,
        re.IGNORECASE | re.DOTALL,
    )
    assert m_empty is not None
    assert "7" in m_empty.group(1) and "3" in m_empty.group(1) and "2" in m_empty.group(1)

    probe = """
    const exp = globalThis.__EXP || {};
    if (typeof exp.renderAudit !== "function") {
      return { missing: "renderAudit" };
    }
    const el = document.getElementById("auditSummary");
    el.innerHTML = "__STALE_BEFORE_RENDER_AUDIT__";
    el.textContent = "__STALE_BEFORE_RENDER_AUDIT__";
    exp.renderAudit();
    return {
      missing: null,
      innerHTML: el.innerHTML,
      textContent: el.textContent,
    };
    """
    out = _run_html_js_in_node(html_empty, probe, tmp_path)
    assert out["bootError"] is None, f"Client JS boot error: {out['bootError']}"
    res = out["result"]
    assert res["missing"] is None
    updated_inner = res["innerHTML"] != "__STALE_BEFORE_RENDER_AUDIT__"
    updated_text = res["textContent"] != "__STALE_BEFORE_RENDER_AUDIT__"
    assert updated_inner or updated_text, (
        "renderAudit() returned early on empty findings without updating #auditSummary"
    )
    active_updated = res["innerHTML"] if updated_inner else res["textContent"]
    assert "7" in active_updated and "3" in active_updated and "2" in active_updated, (
        f"Client renderAudit() #auditSummary missing uncapped totals 7/3/2: {active_updated!r}"
    )


def test_r_val_016_7_client_csv_and_ovl_filter_safe(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/7): Client getFilteredSymbols() and buildCsvSlice() isolate actionable overlaps/issues and reject bool hex."""
    rep = A2LReport(
        filename="client_csv_filter.a2l",
        symbols=[
            _make_symbol(
                name="Sym_Actionable",
                address=0x80001000,
                length=4,
                overlap_count=1,
                overlap_severity="ERROR",
                issue_codes=("ADDR_OVERLAP_PARTIAL", "ADDR_OVERLAP_ALIAS"),
            ),
            _make_symbol(
                name="Sym_WarnOvl",
                address=0x80002000,
                length=4,
                overlap_count=1,
                overlap_severity="WARNING",
                issue_codes=("ADDR_OVERLAP_CAL_EXACT",),
            ),
            _make_symbol(
                name="Sym_AliasOnly",
                address=0x80003000,
                length=4,
                overlap_count=0,
                overlap_severity="INFO",
                issue_codes=("ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW"),
            ),
            _make_symbol(
                name="=CMD_Formula",
                address=True,  # type: ignore[arg-type]
                length=False,  # type: ignore[arg-type]
                lower_limit="-12.5",
                upper_limit="+100.0",
                overlap_count=0,
                overlap_severity="",
                issue_codes=(),
            ),
            _make_symbol(
                name="Sym_Clean",
                address=0x80004000,
                length=4,
                overlap_count=0,
                overlap_severity="",
                issue_codes=(),
            ),
        ],
    )
    html = render_html_report(rep)

    probe = """
    const exp = globalThis.__EXP || {};
    if (typeof exp.getFilteredSymbols !== "function" || typeof exp.buildCsvSlice !== "function") {
      return { missing: "getFilteredSymbols/buildCsvSlice", available: Object.keys(exp) };
    }
    const ovlEl = globalThis.__ELEMS.get("symOvlChip") || globalThis.__ELEMS.get("symOvlOnly");
    const issEl = globalThis.__ELEMS.get("symIssueChip") || globalThis.__ELEMS.get("symIssuesOnly");
    if (!ovlEl || !issEl) {
      return { missing: "symOvlChip/symIssueChip", ids: Array.from(globalThis.__ELEMS.keys()) };
    }
    function toggle(el, wantOn) {
      if (el.tagName === "INPUT") {
        el.checked = wantOn;
        el.dispatchEvent("change");
      } else {
        el.click();
      }
    }

    const allNames = exp.getFilteredSymbols().map((s) => s.name);

    toggle(ovlEl, true);
    const ovlNames = exp.getFilteredSymbols().map((s) => s.name);
    toggle(ovlEl, false);

    toggle(issEl, true);
    const issNames = exp.getFilteredSymbols().map((s) => s.name);
    toggle(issEl, false);

    const allSyms = exp.getFilteredSymbols();
    const csvText = exp.buildCsvSlice.length > 0 ? exp.buildCsvSlice(allSyms) : exp.buildCsvSlice();

    // Also invoke buildCsvSlice directly with a bool-address JS object to test client-side guard directly
    let directBoolCsv = null;
    if (exp.buildCsvSlice.length > 0) {
      directBoolCsv = exp.buildCsvSlice([
        Object.assign({}, allSyms[0], {
          name: "DirectBool",
          address: true,
          length: false,
          issue_codes: ["ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW", "ADDR_OVERLAP_PARTIAL"],
        }),
      ]);
    }
    return { missing: null, allNames, ovlNames, issNames, csvText, directBoolCsv };
    """

    out = _run_html_js_in_node(html, probe, tmp_path)
    assert out["bootError"] is None, f"Client JS boot error: {out['bootError']}"
    res = out["result"]
    assert res["missing"] is None, f"Missing JS functions/controls: {res}"

    assert len(res["allNames"]) == 5
    assert set(res["ovlNames"]) == {"Sym_Actionable", "Sym_WarnOvl"} and len(res["ovlNames"]) == 2, (
        f"symOvlOnly must return only symbols with overlap_count > 0, got {res['ovlNames']!r}"
    )
    assert set(res["issNames"]) == {"Sym_Actionable", "Sym_WarnOvl"} and len(res["issNames"]) == 2, (
        f"symIssuesOnly must exclude alias-only symbols, got {res['issNames']!r}"
    )

    csv_text = res["csvText"]
    assert csv_text.endswith("\r\n")
    rows = _parse_csv(csv_text)
    assert rows[0] == list(CSV_HEADERS)
    by_name = {dict(zip(CSV_HEADERS, r, strict=True))["name"]: dict(zip(CSV_HEADERS, r, strict=True)) for r in rows[1:]}

    assert by_name["Sym_Actionable"]["issues"] == "ADDR_OVERLAP_PARTIAL", (
        f"Client CSV leaked alias code into issues: {by_name['Sym_Actionable']['issues']!r}"
    )
    assert by_name["Sym_AliasOnly"]["issues"] == "", (
        f"Client CSV must strip all ALIAS_OVERLAP_CODES: {by_name['Sym_AliasOnly']['issues']!r}"
    )
    formula_row = by_name["'=CMD_Formula"]
    assert formula_row["address"] == "", f"Bool address leaked into client CSV: {formula_row['address']!r}"
    assert formula_row["lower_limit"] == "-12.5"
    assert formula_row["upper_limit"] == "+100.0"

    if res["directBoolCsv"] is not None:
        d_rows = _parse_csv(res["directBoolCsv"])
        d_row = dict(zip(CSV_HEADERS, d_rows[1], strict=True))
        assert d_row["address"] == ""
        assert d_row["issues"] == "ADDR_OVERLAP_PARTIAL"


def test_r_val_016_8_xss_and_offline_invariants_preserved(tmp_path: Path) -> None:
    """R-VAL-016 (R-VAL-016/8): Hostile XSS + U+2028/U+2029 report preserves offline zero-URL, escaping, node --check, and read-only invariants."""
    rep = A2LReport(
        filename=f"f_{HOSTILE_XSS}.a2l",
        project_name=f"P_{HOSTILE_XSS}\u2028\u2029",
        module_name=f"M_{HOSTILE_XSS}",
        segments=[_make_segment(name=f"SEG_{HOSTILE_XSS}", overlap_count=1)],
        symbols=[
            _make_symbol(
                name=f"SYM_{HOSTILE_XSS}",
                module_name=f"MOD_{HOSTILE_XSS}",
                bit_operation=f"OP_{HOSTILE_XSS}\u2028",
                address_type=f"AT_{HOSTILE_XSS}",
                overlap_severity=f"ERROR_{HOSTILE_XSS}",
                size_unknown=True,
                size_reason=f"SZ_{HOSTILE_XSS}\u2029",
                overlap_count=1,
                issue_codes=("ADDR_OVERLAP_PARTIAL",),
            )
        ],
        findings=[
            AuditFinding(
                severity="ERROR",
                code=f"CODE_{HOSTILE_XSS}\u2028",
                symbol=f"SYM_{HOSTILE_XSS}",
                address=0x80000100,
                line=10,
                message=f"MSG_{HOSTILE_XSS}\u2028\u2029",
            )
        ],
        protocol=None,  # type: ignore[arg-type]
        total_overlap_pairs=1,
    )
    before = copy.deepcopy(rep)
    html = render_html_report(rep)
    assert rep == before, "render_html_report mutated the input A2LReport"

    inv = _inventory_html(html)
    assert "http://" not in html.lower() and "https://" not in html.lower()
    assert inv.external_resources == []
    assert inv.event_handler_attrs == []
    assert "img" not in inv.tags
    assert "</script><img" not in html.lower()

    open_scripts = len(re.findall(r"<script\b", html, re.IGNORECASE))
    close_scripts = len(re.findall(r"</script>", html, re.IGNORECASE))
    assert open_scripts >= 1 and open_scripts == close_scripts

    for attrs, body in _extract_script_blocks(html):
        assert "\u2028" not in body, f"Raw U+2028 leaked inside <script {attrs}>"
        assert "\u2029" not in body, f"Raw U+2029 leaked inside <script {attrs}>"

    raw_json, _ = _extract_embedded_payload(html)
    assert "<" not in raw_json and ">" not in raw_json and "&" not in raw_json
    assert "\\u003c" in raw_json.lower() and "\\u2028" in raw_json.lower() and "\\u2029" in raw_json.lower()

    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required for JS syntax verification"
    for idx, js_body in enumerate(_extract_executable_js(html)):
        js_file = tmp_path / f"hostile_{idx}.js"
        js_file.write_text(js_body, encoding="utf-8")
        proc = subprocess.run([node_bin, "--check", str(js_file)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"node --check failed:\n{proc.stderr}"


# ===========================================================================
# R-VAL-017: Uncapped audit totals and actionable conflicts in text & JSON
# ===========================================================================


def test_r_val_017_1_markdown_uncapped_totals_and_severity_summary(tmp_path: Path) -> None:
    """R-VAL-017 (R-VAL-017/1, T-3): Markdown emits exact severity Summary, uncapped Totals, ASD-STE100 rows, and clean text."""
    # 1. Real analyzed classified report
    _, rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    md = render_markdown_report(rep)
    sev = Counter(f.severity for f in rep.findings)
    assert (
        f"Summary: {sev['ERROR']} ERROR, {sev['WARNING']} WARNING, {sev['INFO']} INFO" in md
    ), f"Missing exact Markdown Summary line in:\n{md[-1500:]}"
    expected_totals = (
        f"Totals: {rep.total_overlap_pairs} actionable overlap pair(s) "
        f"({rep.actionable_overlap_symbols} symbol(s)) | "
        f"{rep.total_alias_pairs} informational alias pair(s) "
        f"({rep.alias_overlap_symbols} symbol(s)) | "
        f"{rep.total_parse_errors} parse error(s)"
    )
    assert expected_totals in md, f"Missing exact Markdown Totals line:\nexpected: {expected_totals!r}\ngot tail:\n{md[-1500:]}"
    for code in ("ADDR_OVERLAP_PARTIAL", "ADDR_OVERLAP_CAL_EXACT", "ADDR_OVERLAP_ALIAS", "ORPHAN_COMPU_TAB"):
        assert code in md

    # 2. Synthetic T-3 report (2 actionable overlap pairs, 3 alias pairs, 0 parse errors)
    syn = A2LReport(
        filename="t3.a2l",
        findings=[
            AuditFinding("ERROR", "ADDR_OVERLAP_PARTIAL", "A", 0x80000100, 10, "A overlaps B partially."),
            AuditFinding("WARNING", "ADDR_OVERLAP_CAL_EXACT", "C", 0x80000200, 20, "C shares address with D."),
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "M1", 0x20000100, 30, "M1 aliases M2."),
            AuditFinding("INFO", "ADDR_BITFIELD_VIEW", "M3", 0x20000200, 31, "M3 shares bitfield view."),
            AuditFinding("INFO", "ADDR_SUBVIEW", "M5", 0x20000300, 32, "M5 is a subview."),
        ],
        total_overlap_pairs=2,
        total_alias_pairs=3,
        total_parse_errors=0,
        actionable_overlap_symbols=4,
        alias_overlap_symbols=6,
    )
    md_syn = render_markdown_report(syn)
    assert "Summary: 1 ERROR, 1 WARNING, 3 INFO" in md_syn
    assert (
        "Totals: 2 actionable overlap pair(s) (4 symbol(s)) | "
        "3 informational alias pair(s) (6 symbol(s)) | 0 parse error(s)"
    ) in md_syn

    # 3. Clean report fast-path
    _, clean_rep = _write_and_analyze(tmp_path, "clean.a2l", CLEAN_A2L_TEXT)
    md_clean = render_markdown_report(clean_rep)
    assert "No integrity audit findings." in md_clean
    assert "Totals:" not in md_clean


def test_r_val_017_2_markdown_truncation_callout_including_segment_cap(tmp_path: Path) -> None:
    """R-VAL-017 (R-VAL-017/2): Markdown truncation notice accurately covers overlap, parse-error, segment-overlap, and alias caps without 0/0 ratios."""
    # 1. Overlap cap (231 > 200)
    _, ovl_rep = _write_and_analyze(tmp_path, "ovl_cap.a2l", _build_capped_overlap_a2l_text(22))
    md_ovl = render_markdown_report(ovl_rep)
    ovl_banner = md_ovl[md_ovl.rfind("Integrity Audit"):].split("| Severity |")[0]
    assert "231 actionable overlap pair(s) (22 symbol(s))" in ovl_banner
    assert re.search(r"truncat|cap|limit", ovl_banner, re.IGNORECASE), "Missing truncation notice above audit table for capped overlaps"
    assert "0/0" not in ovl_banner

    # 2. Parse-error cap (210 > 200)
    _, parse_rep = _write_and_analyze(tmp_path, "parse_cap.a2l", _build_capped_parse_error_a2l_text(210))
    md_parse = render_markdown_report(parse_rep)
    parse_banner = md_parse[md_parse.rfind("Integrity Audit"):].split("| Severity |")[0]
    assert "210 parse error(s)" in parse_banner
    assert re.search(r"truncat|cap|limit", parse_banner, re.IGNORECASE)
    assert "0/0" not in parse_banner

    # 3. Segment-overlap cap (231 segment overlaps, 0 symbol overlaps, 0 aliases, 0 parse errors)
    _, seg_rep = _write_and_analyze(tmp_path, "seg_cap.a2l", _build_capped_segment_overlap_a2l_text(22))
    assert any(f.code == "FINDINGS_TRUNCATED" for f in seg_rep.findings)
    assert seg_rep.total_overlap_pairs == 0 and seg_rep.total_alias_pairs == 0 and seg_rep.total_parse_errors == 0
    md_seg = render_markdown_report(seg_rep)
    audit_section = md_seg[md_seg.rfind("Integrity Audit"):]
    assert "0/0" not in audit_section, f"Segment-cap truncation emitted misleading 0/0 ratio:\n{audit_section[:600]}"
    assert re.search(r"cap|limit|truncat", audit_section.split("| Severity |")[0], re.IGNORECASE), (
        f"Missing truncation callout above audit table for SEGMENT_OVERLAP cap:\n{audit_section[:600]}"
    )

    # 4. Synthetic alias truncation (total_alias_pairs=250, 0 emitted)
    alias_cap = A2LReport(filename="alias_cap.a2l", total_alias_pairs=250, alias_overlap_symbols=25)
    md_alias_cap = render_markdown_report(alias_cap)
    assert "250 informational alias pair(s) (25 symbol(s))" in md_alias_cap
    assert re.search(r"cap|limit|truncat", md_alias_cap, re.IGNORECASE)
    assert "0/0" not in md_alias_cap


def test_r_val_017_3_markdown_cell_escaping_u2028_and_readonly() -> None:
    """R-VAL-017 (R-VAL-017/3, T-5): Markdown escapes pipes, backslashes, CR/LF, and U+2028/U+2029 without mutating input report."""
    rep = A2LReport(
        filename="esc\u2028test.a2l",
        project_name="PRJ|1\\\u2029",
        module_name="MOD|A\u2028B",
        symbols=[
            _make_symbol(
                name="Sym_Esc",
                unit="u | x\\",
                description="d1\u2028d2\u2029 | end\\",
                segment_name="SEG|0\\",
            )
        ],
        findings=[
            AuditFinding(
                severity="ERROR",
                code="ADDR_OVERLAP_PARTIAL",
                symbol="Sym_Esc",
                address=0x80000100,
                line=15,
                message="line1\u2028line2\u2029\r\npipe | trail\\\x1b[31mRED\x1b[0m\u202e",
            )
        ],
        total_overlap_pairs=1,
        actionable_overlap_symbols=1,
    )
    before = copy.deepcopy(rep)
    md = render_markdown_report(rep)
    assert rep == before, "render_markdown_report mutated the input A2LReport"

    _assert_no_unsafe_chars(md)
    assert r"pipe \| trail\\" in md
    assert r"d1 d2 \| end\\" in md or (r"\| end\\" in md and "d1" in md and "d2" in md)

    # Finding message stays on a single GFM row and every GFM table row has exact header column count
    finding_lines = [ln for ln in md.splitlines() if "ADDR_OVERLAP_PARTIAL" in ln]
    assert len(finding_lines) == 1, f"Finding row split across multiple lines: {finding_lines!r}"
    assert "line1" in finding_lines[0] and "line2" in finding_lines[0] and "RED" in finding_lines[0]

    tables = _extract_gfm_tables(md)
    assert len(tables) >= 2
    for header, rows in tables:
        for row in rows:
            assert len(row) == len(header), f"Broken GFM table column count: {row!r}"


def test_r_val_017_4_markdown_empty_rows_with_nonzero_totals() -> None:
    """R-VAL-017 (R-VAL-017/4, T-4): Empty findings with non-zero uncapped totals emit Summary, Totals, and no-rows notice without an empty table."""
    from folio_a2l.export_text import _append_audit_findings

    rep = A2LReport(
        filename="empty_rows.a2l",
        findings=[],
        total_overlap_pairs=5,
        total_alias_pairs=3,
        total_parse_errors=2,
        actionable_overlap_symbols=4,
        alias_overlap_symbols=2,
    )
    md = render_markdown_report(rep)
    assert "No integrity audit findings." not in md
    assert "Summary: 0 ERROR, 0 WARNING, 0 INFO" in md
    assert (
        "Totals: 5 actionable overlap pair(s) (4 symbol(s)) | "
        "3 informational alias pair(s) (2 symbol(s)) | 2 parse error(s)"
    ) in md
    assert "No individual audit finding rows recorded." in md
    assert "Note: Finding rows were capped at display limits" in md

    # Must NOT emit an empty header-only Audit Findings GFM table
    for header, _rows in _extract_gfm_tables(md):
        norm_hdr = [c.strip().lower() for c in header]
        assert norm_hdr != ["severity", "code", "symbol", "address", "line", "message"], (
            f"Empty audit findings table must not be emitted when findings list is empty: {header!r}"
        )

    # Direct _append_audit_findings test with only alias_pairs non-zero
    lines: list[str] = []
    _append_audit_findings(lines, A2LReport(total_alias_pairs=1, alias_overlap_symbols=2))
    joined = "\n".join(lines)
    assert "No integrity audit findings." not in joined
    assert "1 informational alias pair(s) (2 symbol(s))" in joined
    assert "Note: Finding rows were capped at display limits" in joined
    assert "No individual audit finding rows recorded." in joined
    assert "| Severity |" not in joined


def test_r_val_017_5_csv_exact_16_columns_actionable_only_no_bool_hex(tmp_path: Path) -> None:
    """R-VAL-017 (R-VAL-017/5, T-6): CSV preserves exact 16 columns, filters ALIAS_OVERLAP_CODES, neutralizes formulas, and rejects bool addr/len."""
    # 1. Real analyzed classified report
    _, live_rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    live_csv = render_csv_symbols(live_rep)
    assert live_csv.endswith("\r\n")
    assert "\n" not in live_csv.replace("\r\n", "") and "\r" not in live_csv.replace("\r\n", "")
    live_rows = _parse_csv(live_csv)
    assert live_rows[0] == list(CSV_HEADERS) and len(CSV_HEADERS) == 16
    live_by_name = {dict(zip(CSV_HEADERS, r, strict=True))["name"]: dict(zip(CSV_HEADERS, r, strict=True)) for r in live_rows[1:]}
    assert "ADDR_OVERLAP_PARTIAL" in live_by_name["Cal_PartA"]["issues"]
    assert live_by_name["Meas_AliasA"]["issues"] == ""
    assert live_by_name["Meas_BfA"]["issues"] == ""
    assert live_by_name["Meas_SubP"]["issues"] == ""

    # 2. Synthetic T-6 report with alias codes mixed into issue_codes, bool address/length, formula & signed limits
    syn = A2LReport(
        filename="t6.a2l",
        symbols=[
            _make_symbol(
                name="Sym_Mix",
                address=0x80001000,
                length=4,
                issue_codes=(
                    "ADDR_OVERLAP_ALIAS",
                    "ADDR_BITFIELD_VIEW",
                    "ADDR_SUBVIEW",
                    "ADDR_OVERLAP_PARTIAL",
                    "CUSTOM_WARN",
                ),
            ),
            _make_symbol(
                name="Sym_AliasOnly",
                address=0x80002000,
                length=4,
                issue_codes=("ADDR_OVERLAP_ALIAS", "ADDR_BITFIELD_VIEW", "ADDR_SUBVIEW"),
            ),
            _make_symbol(
                name="Sym_Bool",
                address=True,  # type: ignore[arg-type]
                length=False,  # type: ignore[arg-type]
                issue_codes=("ADDR_OVERLAP_ALIAS", "=FORMULA"),
            ),
            _make_symbol(
                name="=SUM(A1:A2)",
                address=0x80003000,
                length=2,
                lower_limit="-255.5",
                upper_limit="+1.5e2",
                issue_codes=(),
            ),
        ],
    )
    before = copy.deepcopy(syn)
    csv_text = render_csv_symbols(syn)
    assert syn == before
    rows = _parse_csv(csv_text)
    assert rows[0] == list(CSV_HEADERS)
    by_name = {dict(zip(CSV_HEADERS, r, strict=True))["name"]: dict(zip(CSV_HEADERS, r, strict=True)) for r in rows[1:]}

    assert by_name["Sym_Mix"]["issues"] == "ADDR_OVERLAP_PARTIAL;CUSTOM_WARN"
    assert by_name["Sym_AliasOnly"]["issues"] == ""
    assert by_name["Sym_Bool"]["address"] == ""
    assert by_name["Sym_Bool"]["length"] == ""
    assert by_name["Sym_Bool"]["issues"] == "'=FORMULA"
    assert by_name["'=SUM(A1:A2)"]["lower_limit"] == "-255.5"
    assert by_name["'=SUM(A1:A2)"]["upper_limit"] == "+1.5e2"


def test_r_val_017_6_json_uncapped_totals_strict_rfc8259(tmp_path: Path) -> None:
    """R-VAL-017 (R-VAL-017/6, T-7): render_json_report emits strict RFC 8259 JSON with all uncapped totals and extended symbol/segment fields."""
    # 1. Real analyzed report
    _, live_rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    live_json = render_json_report(live_rep)
    assert "NaN" not in live_json and "Infinity" not in live_json
    parsed_live = json.loads(live_json, parse_constant=_reject_non_finite_json)
    assert parsed_live["total_overlap_pairs"] == live_rep.total_overlap_pairs == 4
    assert parsed_live["total_alias_pairs"] == live_rep.total_alias_pairs == 3
    assert parsed_live["total_parse_errors"] == live_rep.total_parse_errors == 0
    assert parsed_live["actionable_overlap_symbols"] == live_rep.actionable_overlap_symbols == 8
    assert parsed_live["alias_overlap_symbols"] == live_rep.alias_overlap_symbols == 6

    sym_by_name = {s["name"]: s for s in parsed_live["symbols"]}
    bf_sym = sym_by_name["Cal_BfA"]
    assert bf_sym["bit_mask"] == 0x0003
    assert bf_sym["overlap_severity"] == "WARNING"
    assert bf_sym["module_name"] == "CLASS_MOD"
    assert "address_extension" in bf_sym and "size_unknown" in bf_sym and "size_reason" in bf_sym
    assert parsed_live["segments"][0]["module_name"] == "CLASS_MOD"
    assert parsed_live["segments"][0]["source"] == "MEMORY_SEGMENT"

    # 2. Synthetic T-7 with NaN/Inf floats and high uncapped totals
    syn = A2LReport(
        filename="t7.a2l",
        parse_ms=float("nan"),
        segments=[_make_segment(occupancy_pct=float("inf"))],
        symbols=[_make_symbol(bit_mask=0xF0, bit_operation="LEFT_SHIFT 2", size_unknown=True, size_reason="custom")],
        total_overlap_pairs=250,
        total_alias_pairs=5,
        total_parse_errors=210,
        actionable_overlap_symbols=30,
        alias_overlap_symbols=4,
    )
    syn_json = render_json_report(syn)
    assert "NaN" not in syn_json and "Infinity" not in syn_json
    parsed_syn = json.loads(syn_json, parse_constant=_reject_non_finite_json)
    assert parsed_syn["parse_ms"] == 0.0
    assert parsed_syn["segments"][0]["occupancy_pct"] == 0.0
    assert parsed_syn["total_overlap_pairs"] == 250
    assert parsed_syn["total_alias_pairs"] == 5
    assert parsed_syn["total_parse_errors"] == 210
    assert parsed_syn["actionable_overlap_symbols"] == 30
    assert parsed_syn["alias_overlap_symbols"] == 4
    assert parsed_syn["symbols"][0]["bit_mask"] == 0xF0
    assert parsed_syn["symbols"][0]["size_unknown"] is True


def test_r_val_017_7_synthetic_legacy_overlap_fallback() -> None:
    """R-VAL-017 (R-VAL-017/7): Synthetic reports with zero uncapped fields fall back to legacy ADDR_OVERLAP and alias findings."""
    legacy_rep = A2LReport(
        filename="legacy.a2l",
        symbols=[
            _make_symbol(name="Leg_A", overlap_count=0, overlap_severity="", issue_codes=("ADDR_OVERLAP",)),
            _make_symbol(name="Leg_B", overlap_count=0, overlap_severity="", issue_codes=("ADDR_OVERLAP",)),
            _make_symbol(name="Al_A", overlap_count=0, overlap_severity="INFO", issue_codes=()),
        ],
        findings=[
            AuditFinding("ERROR", "ADDR_OVERLAP", "Leg_A", 0x80000100, 10, "Legacy overlap 1"),
            AuditFinding("ERROR", "ADDR_OVERLAP", "Leg_B", 0x80000100, 11, "Legacy overlap 2"),
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "Al_A", 0x20000100, 12, "Alias info"),
        ],
        total_overlap_pairs=0,
        total_alias_pairs=0,
        actionable_overlap_symbols=0,
        alias_overlap_symbols=0,
    )
    md = render_markdown_report(legacy_rep)
    assert (
        "Totals: 2 actionable overlap pair(s) (2 symbol(s)) | "
        "1 informational alias pair(s) (1 symbol(s)) | 0 parse error(s)"
    ) in md

    csv_rows = _parse_csv(render_csv_symbols(legacy_rep))
    by_name = {dict(zip(CSV_HEADERS, r, strict=True))["name"]: dict(zip(CSV_HEADERS, r, strict=True)) for r in csv_rows[1:]}
    assert by_name["Leg_A"]["issues"] == "ADDR_OVERLAP"
    assert by_name["Al_A"]["issues"] == ""


# ===========================================================================
# R-VAL-018: Standalone CLI summary parity with classified overlaps & totals
# ===========================================================================


def test_r_val_018_1_cli_summary_actionable_vs_alias_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-018 (R-VAL-018/1, T-11): CLI summary reports actionable overlaps separately from informational aliases."""
    # 1. Classified report (4 actionable overlap pairs, 3 alias pairs, 1 unmapped, 3 orphans)
    class_path, class_rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    summary = format_cli_summary(class_rep)
    lines = summary.splitlines()
    assert len(lines) == 5, f"Expected 5-line CLI summary, got {len(lines)} lines:\n{summary}"
    audit_line = next((ln for ln in lines if ln.startswith("Audit:")), "")
    assert audit_line, f"Missing 'Audit:' line in CLI summary:\n{summary}"
    assert "overlaps: 4" in audit_line, f"Expected 'overlaps: 4' in Audit line: {audit_line!r}"
    assert "aliases: 3" in audit_line, f"Expected 'aliases: 3' in Audit line: {audit_line!r}"
    assert "unmapped: 1" in audit_line, f"Expected 'unmapped: 1' in Audit line: {audit_line!r}"
    assert "orphans: 3" in audit_line, f"Expected 'orphans: 3' in Audit line: {audit_line!r}"
    assert "1E" in audit_line or "1 ERROR" in audit_line
    assert "4W" in audit_line or "4 WARNING" in audit_line
    assert "6I" in audit_line or "6 INFO" in audit_line

    # Verify via main() stdout too
    rc = main([str(class_path)])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert "overlaps: 4" in captured.out and "aliases: 3" in captured.out

    # 2. Alias-only report (0 actionable overlaps, 3 alias pairs) -> MUST show overlaps: 0 and aliases: 3
    _, alias_rep = _write_and_analyze(tmp_path, "alias_only.a2l", ALIAS_ONLY_WITH_SEGMENTS_A2L_TEXT)
    alias_summary = format_cli_summary(alias_rep)
    alias_audit = next((ln for ln in alias_summary.splitlines() if ln.startswith("Audit:")), "")
    assert "overlaps: 0" in alias_audit, f"Alias-only report leaked into overlaps: {alias_audit!r}"
    assert f"aliases: {alias_rep.total_alias_pairs}" in alias_audit


def test_r_val_018_2_cli_summary_uncapped_truncated_totals(tmp_path: Path) -> None:
    """R-VAL-018 (R-VAL-018/2): CLI summary reports exact uncapped totals and truncation indicators across overlap, parse, segment, and alias caps."""
    # 1. Overlap cap (231 > 200)
    _, ovl_rep = _write_and_analyze(tmp_path, "ovl_cap.a2l", _build_capped_overlap_a2l_text(22))
    ovl_audit = next(ln for ln in format_cli_summary(ovl_rep).splitlines() if ln.startswith("Audit:"))
    assert "overlaps: 231" in ovl_audit, f"Expected uncapped overlaps: 231, got {ovl_audit!r}"
    assert "aliases: 1" in ovl_audit
    assert "truncated" in ovl_audit.lower()

    # 2. Parse-error cap (210 > 200)
    _, parse_rep = _write_and_analyze(tmp_path, "parse_cap.a2l", _build_capped_parse_error_a2l_text(210))
    parse_audit = next(ln for ln in format_cli_summary(parse_rep).splitlines() if ln.startswith("Audit:"))
    assert "truncated" in parse_audit.lower()
    assert "parse: 210" in parse_audit, f"Expected 'parse: 210' in truncated Audit line: {parse_audit!r}"

    # 3. Segment-overlap cap
    _, seg_rep = _write_and_analyze(tmp_path, "seg_cap.a2l", _build_capped_segment_overlap_a2l_text(22))
    seg_audit = next(ln for ln in format_cli_summary(seg_rep).splitlines() if ln.startswith("Audit:"))
    assert "truncated" in seg_audit.lower()
    assert "parse:" not in seg_audit.lower()

    # 4. Synthetic alias cap
    alias_cap = A2LReport(filename="alias_cap.a2l", total_alias_pairs=240, alias_overlap_symbols=20)
    alias_audit = next(ln for ln in format_cli_summary(alias_cap).splitlines() if ln.startswith("Audit:"))
    assert "aliases: 240" in alias_audit
    assert "truncated" in alias_audit.lower()


def test_r_val_018_3_cli_summary_orphan_tab_counted(tmp_path: Path) -> None:
    """R-VAL-018 (R-VAL-018/3): CLI summary counts ORPHAN_COMPU_TAB alone and alongside ORPHAN_COMPU and ORPHAN_LAYOUT."""
    _, tab_only = _write_and_analyze(tmp_path, "tab_only.a2l", ORPHAN_TAB_ONLY_A2L_TEXT)
    assert [f.code for f in tab_only.findings] == ["ORPHAN_COMPU_TAB"]
    audit_tab = next(ln for ln in format_cli_summary(tab_only).splitlines() if ln.startswith("Audit:"))
    assert "orphans: 1" in audit_tab, f"ORPHAN_COMPU_TAB not counted in CLI summary: {audit_tab!r}"

    _, combined = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    audit_comb = next(ln for ln in format_cli_summary(combined).splitlines() if ln.startswith("Audit:"))
    assert "orphans: 3" in audit_comb, f"Expected orphans: 3 (compu+layout+tab), got: {audit_comb!r}"


def test_r_val_018_4_cli_summary_legacy_overlap_fallback() -> None:
    """R-VAL-018 (R-VAL-018/4): CLI summary falls back to legacy ADDR_OVERLAP and ADDR_OVERLAP_ALIAS findings when uncapped counters are zero."""
    rep = A2LReport(
        filename="legacy_cli.a2l",
        findings=[
            AuditFinding("ERROR", "ADDR_OVERLAP", "S1", 0x80000100, 10, "legacy 1"),
            AuditFinding("ERROR", "ADDR_OVERLAP", "S2", 0x80000100, 11, "legacy 2"),
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "S3", 0x20000100, 12, "alias 1"),
        ],
        total_overlap_pairs=0,
        total_alias_pairs=0,
    )
    audit_line = next(ln for ln in format_cli_summary(rep).splitlines() if ln.startswith("Audit:"))
    assert "overlaps: 2" in audit_line, f"Legacy ADDR_OVERLAP fallback failed: {audit_line!r}"
    assert "aliases: 1" in audit_line, f"Legacy alias fallback failed: {audit_line!r}"


def test_r_val_018_5_cli_summary_sanitized_u2028_no_textual(tmp_path: Path) -> None:
    """R-VAL-018 (R-VAL-018/5): CLI summary strips ANSI/control/bidi/U+2028/U+2029 and isolated subprocess imports zero textual/folio/s19_app."""
    dirty = A2LReport(
        filename="dirty\x1b[31m\x07\x00\u2028\u2029\u202e.a2l",
        asap2_version="1.71\u2028",
        project_name="PRJ\u2029\x1b[1mX",
        module_name="MOD\u2028\u202eY",
        findings=[
            AuditFinding("ERROR\u2028", "ADDR_OVERLAP_PARTIAL\u2029", "S\u2028", 0x80000100, 5, "m\u2028\u2029"),
        ],
        total_overlap_pairs=1,
    )
    rendered = format_cli_summary(dirty)
    _assert_no_unsafe_chars(rendered)
    assert "\r" not in rendered
    assert len(rendered.splitlines()) == 5

    a2l_path, _ = _write_and_analyze(tmp_path, "iso_cli.a2l", CLASSIFIED_A2L_TEXT)
    sub = _run_isolated_python(_CLI_ISOLATION_SCRIPT, [str(a2l_path)])
    assert sub["rc_type"] == "int" and sub["rc"] == 0
    assert sub["err"] == ""
    _assert_no_unsafe_chars(sub["out"])
    assert "overlaps: 4" in sub["out"] and "aliases: 3" in sub["out"]
    assert sub["after_import"] == [], f"Forbidden imports at cli import: {sub['after_import']}"
    assert sub["after_run"] == [], f"Forbidden imports during cli summary run: {sub['after_run']}"


# ===========================================================================
# R-CLI-003: Standalone CLI strict JSON summary & bounded --max-bytes
# ===========================================================================


def test_r_cli_003_1_json_summary_valid_rfc8259_and_uncapped_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-CLI-003 (R-CLI-003/1): --json-summary emits strict RFC 8259 JSON with all 22 keys, fixed severity keys, and uncapped totals."""
    class_path, expected = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    rc = main([str(class_path), "--json-summary"])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert "NaN" not in captured.out and "Infinity" not in captured.out
    data = json.loads(captured.out, parse_constant=_reject_non_finite_json)
    assert set(data.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS

    assert data["filename"] == expected.filename
    assert data["asap2_version"] == expected.asap2_version
    assert data["project_name"] == expected.project_name
    assert data["module_name"] == expected.module_name
    assert data["size_bytes"] == expected.size_bytes
    assert data["line_count"] == expected.line_count
    assert data["segment_count"] == len(expected.segments)
    assert data["symbol_count"] == len(expected.symbols)
    assert data["finding_count"] == len(expected.findings)
    assert data["severity_counts"] == {"ERROR": 1, "WARNING": 4, "INFO": 6}
    assert data["code_counts"] == dict(sorted(Counter(f.code for f in expected.findings).items()))
    assert data["kind_counts"] == expected.kind_counts
    assert data["has_xcp"] is True
    assert data["total_overlap_pairs"] == 4
    assert data["total_alias_pairs"] == 3
    assert data["total_parse_errors"] == 0
    assert data["actionable_overlap_symbols"] == 8
    assert data["alias_overlap_symbols"] == 6

    # Clean file without XCP
    clean_path, _ = _write_and_analyze(tmp_path, "clean.a2l", CLEAN_A2L_TEXT)
    rc_clean = main([str(clean_path), "--json-summary"])
    cap_clean = capsys.readouterr()
    assert type(rc_clean) is int and rc_clean == 0
    clean_data = json.loads(cap_clean.out, parse_constant=_reject_non_finite_json)
    assert set(clean_data.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS
    assert clean_data["has_xcp"] is False
    assert clean_data["severity_counts"] == {"ERROR": 0, "WARNING": 0, "INFO": 0}
    assert clean_data["total_overlap_pairs"] == 0
    assert clean_data["total_alias_pairs"] == 0
    assert clean_data["total_parse_errors"] == 0
    assert clean_data["actionable_overlap_symbols"] == 0
    assert clean_data["alias_overlap_symbols"] == 0


def test_r_cli_003_2_json_summary_capped_report_exact_totals(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-CLI-003 (R-CLI-003/2, T-12): --json-summary and build_json_summary preserve exact uncapped totals on capped reports."""
    ovl_path, ovl_exp = _write_and_analyze(tmp_path, "ovl_cap.a2l", _build_capped_overlap_a2l_text(22))
    rc = main([str(ovl_path), "--json-summary"])
    cap = capsys.readouterr()
    assert type(rc) is int and rc == 0 and cap.err == ""
    data = json.loads(cap.out, parse_constant=_reject_non_finite_json)
    assert set(data.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS
    assert data["finding_count"] == len(ovl_exp.findings) == 201
    assert data["total_overlap_pairs"] == 231
    assert data["total_alias_pairs"] == 1
    assert data["actionable_overlap_symbols"] == 22
    assert data["alias_overlap_symbols"] == 2

    parse_path, parse_exp = _write_and_analyze(
        tmp_path, "parse_cap.a2l", _build_capped_parse_error_a2l_text(210)
    )
    rc2 = main([str(parse_path), "--json-summary"])
    cap2 = capsys.readouterr()
    assert type(rc2) is int and rc2 == 0 and cap2.err == ""
    data2 = json.loads(cap2.out, parse_constant=_reject_non_finite_json)
    assert data2["finding_count"] == len(parse_exp.findings) == 201
    assert data2["total_parse_errors"] == 210

    # Synthetic T-12
    syn = A2LReport(
        filename="t12.a2l",
        total_overlap_pairs=300,
        total_alias_pairs=4,
        total_parse_errors=250,
        actionable_overlap_symbols=40,
        alias_overlap_symbols=8,
    )
    syn_data = build_json_summary(syn)
    assert set(syn_data.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS
    assert syn_data["total_overlap_pairs"] == 300
    assert syn_data["total_alias_pairs"] == 4
    assert syn_data["total_parse_errors"] == 250
    assert syn_data["actionable_overlap_symbols"] == 40
    assert syn_data["alias_overlap_symbols"] == 8


def test_r_cli_003_3_json_summary_hostile_nonfinite_coerced_nonneg() -> None:
    """R-CLI-003 (R-CLI-003/3): Hostile NaN/Inf, bool/negative totals, malformed collections, and U+2028/U+2029 coerce safely."""
    hostile = A2LReport(
        filename="bad\u2028\u2029\x1b[31m.a2l",
        asap2_version="1.71\u2028",
        project_name="P\u2028Q",
        module_name="M\u2029N",
        size_bytes=True,  # type: ignore[arg-type]
        line_count=-5,
        parse_ms=float("nan"),
        kind_counts={"MAP\u2028X": -4, "VAL\u2029Y": True, "CURVE": 2},  # type: ignore[dict-item]
        segments="not_a_list",  # type: ignore[arg-type]
        symbols=None,  # type: ignore[arg-type]
        protocol=None,  # type: ignore[arg-type]
        findings=[
            None,  # type: ignore[list-item]
            "bad_item",  # type: ignore[list-item]
            AuditFinding(" error\u2028 ", "CODE\u2028\x1b[31m1\u2029", "S", 0, 1, "m\u2028"),
        ],
        total_overlap_pairs=-10,
        total_alias_pairs=True,  # type: ignore[arg-type]
        total_parse_errors=float("inf"),  # type: ignore[arg-type]
        actionable_overlap_symbols=float("nan"),  # type: ignore[arg-type]
        alias_overlap_symbols=-3,
    )
    summary = build_json_summary(hostile)
    assert set(summary.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS

    raw_json = json.dumps(summary, allow_nan=False, ensure_ascii=False)
    _assert_no_unsafe_chars(raw_json)
    assert "\r" not in raw_json and "\n" not in raw_json

    assert summary["finding_count"] == 1
    assert summary["severity_counts"] == {"ERROR": 1, "WARNING": 0, "INFO": 0}
    assert summary["code_counts"] == {"CODE1": 1}
    assert summary["segment_count"] == 0
    assert summary["symbol_count"] == 0
    assert summary["has_xcp"] is False

    for int_key in (
        "size_bytes",
        "line_count",
        "segment_count",
        "symbol_count",
        "group_count",
        "function_count",
        "compu_method_count",
        "record_layout_count",
        "finding_count",
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
    ):
        val = summary[int_key]
        assert type(val) is int and val >= 0, f"Expected non-negative exact int for {int_key}, got {val!r}"

    for k, v in summary["kind_counts"].items():
        _assert_no_unsafe_chars(k)
        assert type(v) is int and v >= 0


def test_r_cli_003_4_max_bytes_enforced_on_oversize(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-CLI-003 (R-CLI-003/4): --max-bytes enforces size limits on oversize files and allows exact size and 1 GiB cap."""
    a2l_path, _ = _write_and_analyze(tmp_path, "sample.a2l", CLEAN_A2L_TEXT)
    size = a2l_path.stat().st_size
    assert size > 16

    for extra in ([], ["--json-summary"]):
        rc_over = main([str(a2l_path), *extra, "--max-bytes", "16"])
        cap_over = capsys.readouterr()
        assert type(rc_over) is int and rc_over == 1
        assert cap_over.out == ""
        assert cap_over.err.strip() and "Traceback" not in cap_over.err
        _assert_no_unsafe_chars(cap_over.err)

    rc_exact = main([str(a2l_path), "--json-summary", "--max-bytes", str(size)])
    cap_exact = capsys.readouterr()
    assert type(rc_exact) is int and rc_exact == 0 and cap_exact.err == ""
    parsed_exact = json.loads(cap_exact.out, parse_constant=_reject_non_finite_json)
    assert set(parsed_exact.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS

    rc_cap = main([str(a2l_path), "--max-bytes", str(MAX_CLI_BYTES)])
    cap_cap = capsys.readouterr()
    assert type(rc_cap) is int and rc_cap == 0 and cap_cap.err == ""


def test_r_cli_003_5_invalid_or_overflow_max_bytes_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-CLI-003 (R-CLI-003/5): Non-positive, non-integer, and overflowing --max-bytes values return exit 2 cleanly."""
    assert MAX_CLI_BYTES == (1 << 30)
    a2l_path, _ = _write_and_analyze(tmp_path, "sample.a2l", CLEAN_A2L_TEXT)

    for bad in ("0", "-5", "abc", str(MAX_CLI_BYTES + 1), "999999999999999999999999999999"):
        rc = main([str(a2l_path), "--max-bytes", bad])
        cap = capsys.readouterr()
        assert type(rc) is int and rc == 2, f"Expected exit 2 for --max-bytes {bad!r}, got {rc!r}"
        assert cap.out == ""
        assert cap.err.strip() and "Traceback" not in cap.err
        _assert_no_unsafe_chars(cap.err)


# ===========================================================================
# R-VAL-019: Optional strict audit exit gating in standalone CLI
# ===========================================================================


def test_r_val_019_1_default_non_strict_exits_0_with_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/1): Without --strict, CLI returns exit 0 on readable A2L files with ERROR and WARNING findings."""
    err_path, exp = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    assert any(f.severity == "ERROR" for f in exp.findings)
    assert any(f.severity == "WARNING" for f in exp.findings)

    # Default summary
    rc1 = main([str(err_path)])
    cap1 = capsys.readouterr()
    assert type(rc1) is int and rc1 == 0 and cap1.err == "" and exp.filename in cap1.out

    # --json-summary
    rc2 = main([str(err_path), "--json-summary"])
    cap2 = capsys.readouterr()
    assert type(rc2) is int and rc2 == 0 and cap2.err == ""
    assert json.loads(cap2.out)["severity_counts"]["ERROR"] >= 1

    # --format json --out
    out_json = tmp_path / "non_strict.json"
    rc3 = main([str(err_path), "--format", "json", "--out", str(out_json)])
    cap3 = capsys.readouterr()
    assert type(rc3) is int and rc3 == 0 and cap3.err == "" and out_json.is_file()


def test_r_val_019_2_strict_clean_and_info_only_exits_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/2, T-14): --strict exits 0 with empty stderr on clean and INFO-only alias/orphan/no-segment A2L files."""
    # 1. Clean (0 findings)
    clean_path, clean_exp = _write_and_analyze(tmp_path, "clean.a2l", CLEAN_A2L_TEXT)
    assert clean_exp.findings == []
    rc_clean = main([str(clean_path), "--strict"])
    cap_clean = capsys.readouterr()
    assert type(rc_clean) is int and rc_clean == 0
    assert cap_clean.err == ""
    assert clean_exp.filename in cap_clean.out

    # 2. INFO-only report (aliases, bitfield views, subviews, orphans, NO_MEMORY_SEGMENTS; 0 ERROR, 0 WARNING)
    info_path, info_exp = _write_and_analyze(tmp_path, "info_only.a2l", INFO_ONLY_A2L_TEXT)
    sevs = Counter(f.severity for f in info_exp.findings)
    assert sevs["ERROR"] == 0 and sevs["WARNING"] == 0 and sevs["INFO"] >= 6

    rc_sum = main([str(info_path), "--strict"])
    cap_sum = capsys.readouterr()
    assert type(rc_sum) is int and rc_sum == 0 and cap_sum.err == "" and info_exp.filename in cap_sum.out

    rc_js = main([str(info_path), "--json-summary", "--strict"])
    cap_js = capsys.readouterr()
    assert type(rc_js) is int and rc_js == 0 and cap_js.err == ""
    parsed = json.loads(cap_js.out, parse_constant=_reject_non_finite_json)
    assert parsed["severity_counts"]["ERROR"] == 0 and parsed["severity_counts"]["WARNING"] == 0
    assert parsed["total_alias_pairs"] == info_exp.total_alias_pairs

    out_md = tmp_path / "info_only.md"
    rc_md = main([str(info_path), "--format", "md", "--out", str(out_md), "--strict"])
    cap_md = capsys.readouterr()
    assert type(rc_md) is int and rc_md == 0 and cap_md.err == "" and out_md.is_file()

    import folio_a2l.cli as cli_mod
    from folio_a2l.cli import STRICT_AUDIT_EXIT_CODE

    assert STRICT_AUDIT_EXIT_CODE == 3
    assert "STRICT_AUDIT_EXIT_CODE" in getattr(cli_mod, "__all__", ())


def test_r_val_019_3_strict_warning_exits_3_after_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/3): --strict on a WARNING-only A2L emits the summary first and exits 3 with exact counts on stderr."""
    warn_path, warn_exp = _write_and_analyze(tmp_path, "warn.a2l", WARNING_ONLY_A2L_TEXT)
    sevs = Counter(f.severity for f in warn_exp.findings)
    assert sevs["ERROR"] == 0 and sevs["WARNING"] == 2

    rc = main([str(warn_path), "--strict"])
    cap = capsys.readouterr()
    assert type(rc) is int and rc == 3
    assert warn_exp.filename in cap.out and "Audit:" in cap.out
    assert cap.err.strip() == "folio-a2l: error: Strict audit failed: 0 ERROR and 2 WARNING finding(s) found."

    from folio_a2l.cli import STRICT_AUDIT_EXIT_CODE

    assert rc == STRICT_AUDIT_EXIT_CODE


def test_r_val_019_4_strict_error_exits_3_after_export_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/4, T-15): --strict with --format writes each export atomically first and then exits 3."""
    err_path, err_exp = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    sevs = Counter(f.severity for f in err_exp.findings)
    expected_diag = (
        f"folio-a2l: error: Strict audit failed: {sevs['ERROR']} ERROR and "
        f"{sevs['WARNING']} WARNING finding(s) found."
    )

    for fmt, ext in (("json", ".json"), ("md", ".md"), ("csv", ".csv"), ("html", ".html")):
        out_dir = tmp_path / f"strict_{fmt}"
        out_dir.mkdir()
        out_file = out_dir / f"report{ext}"
        rc = main([str(err_path), "--format", fmt, "--out", str(out_file), "--strict"])
        cap = capsys.readouterr()

        assert type(rc) is int and rc == 3
        assert out_file.is_file() and out_file.stat().st_size > 0, (
            f"--strict failed to write --format {fmt} export before exiting 3"
        )
        assert list(out_dir.iterdir()) == [out_file], "Temp file leaked during atomic export under --strict"
        assert cap.out.strip(), f"Expected export confirmation on stdout for --format {fmt}"
        assert cap.err.strip() == expected_diag

    from folio_a2l.cli import STRICT_AUDIT_EXIT_CODE

    assert STRICT_AUDIT_EXIT_CODE == 3


def test_r_val_019_5_strict_json_summary_stdout_valid_exit_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/5): --json-summary --strict emits pure RFC 8259 JSON on stdout, diagnostic on stderr, and exits 3."""
    err_path, err_exp = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    sevs = Counter(f.severity for f in err_exp.findings)

    rc = main([str(err_path), "--json-summary", "--strict"])
    cap = capsys.readouterr()

    assert type(rc) is int and rc == 3
    # stdout MUST remain strictly parseable JSON with zero error text mixed in!
    parsed = json.loads(cap.out, parse_constant=_reject_non_finite_json)
    assert set(parsed.keys()) == EXPECTED_JSON_SUMMARY_22_KEYS
    assert parsed["severity_counts"]["ERROR"] == sevs["ERROR"]
    assert parsed["severity_counts"]["WARNING"] == sevs["WARNING"]
    assert cap.err.strip() == (
        f"folio-a2l: error: Strict audit failed: {sevs['ERROR']} ERROR and "
        f"{sevs['WARNING']} WARNING finding(s) found."
    )

    from folio_a2l.cli import STRICT_AUDIT_EXIT_CODE

    assert rc == STRICT_AUDIT_EXIT_CODE


def test_r_val_019_6_strict_stderr_sanitized_exact_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/6, T-13): _build_parser exposes --strict and strict stderr emits one sanitized ASD-STE100 line with exact counts."""
    from folio_a2l.cli import _build_parser

    parser = _build_parser()
    assert parser.parse_args(["sample.a2l", "--strict"]).strict is True
    assert parser.parse_args(["sample.a2l"]).strict is False

    # Error-only (with 0 WARNINGs) on a filename carrying hostile U+2028/bidi chars
    err_only_a2l = """\
ASAP2_VERSION 1 71
/begin PROJECT EONLY "Error only"
  /begin MODULE M "Mod"
    /begin MOD_PAR ""
      /begin MEMORY_SEGMENT CAL_FLASH "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_1 "" RAT_FUNC "%6.2" "u" COEFFS 0 1 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC C1 "" VALUE 0x80000100 RL_U32 0 CM_1 0 100 /end CHARACTERISTIC
    /begin CHARACTERISTIC C2 "" VALUE 0x80000102 RL_U32 0 CM_1 0 100 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    dirty_path, dirty_exp = _write_and_analyze(tmp_path, "hostile\u2028\u202e_err.a2l", err_only_a2l)
    sevs = Counter(f.severity for f in dirty_exp.findings)
    assert sevs["ERROR"] == 1 and sevs["WARNING"] == 0

    rc = main([str(dirty_path), "--strict"])
    cap = capsys.readouterr()
    assert type(rc) is int and rc == 3
    _assert_no_unsafe_chars(cap.out)
    _assert_no_unsafe_chars(cap.err)
    assert "Traceback" not in cap.err
    err_lines = cap.err.strip().splitlines()
    assert len(err_lines) == 1
    assert err_lines[0] == "folio-a2l: error: Strict audit failed: 1 ERROR and 0 WARNING finding(s) found."

    from folio_a2l.cli import STRICT_AUDIT_EXIT_CODE

    assert rc == STRICT_AUDIT_EXIT_CODE


def test_r_val_019_7_strict_plus_tui_conflict_exit_2_no_textual(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R-VAL-019 (R-VAL-019/7, T-16): --strict --tui exits 2 without SystemExit or importing textual/folio/s19_app."""
    clean_path, _ = _write_and_analyze(tmp_path, "clean.a2l", CLEAN_A2L_TEXT)

    # In-process check (no SystemExit raised)
    rc = main([str(clean_path), "--tui", "--strict"])
    cap = capsys.readouterr()
    assert type(rc) is int and rc == 2
    assert cap.out == ""
    assert "--strict" in cap.err and "--tui" in cap.err
    assert "Traceback" not in cap.err
    _assert_no_unsafe_chars(cap.err)

    # Isolated subprocess check (zero textual/folio/s19_app imports)
    sub = _run_isolated_python(_CLI_ISOLATION_SCRIPT, [str(clean_path), "--tui", "--strict"])
    assert sub["rc_type"] == "int" and sub["rc"] == 2
    assert sub["out"] == ""
    assert "--strict" in sub["err"] and "--tui" in sub["err"]
    assert "Traceback" not in sub["err"]
    _assert_no_unsafe_chars(sub["err"])
    assert sub["after_import"] == []
    assert sub["after_run"] == [], f"Forbidden modules imported on --strict --tui: {sub['after_run']}"


# ===========================================================================
# R-VAL-020: Shared classified audit-metric aggregation without circular imports
# ===========================================================================


def test_r_val_020_1_live_analyzed_report_exact_metrics(tmp_path: Path) -> None:
    """R-VAL-020 (R-VAL-020/1): summarize_audit_metrics matches analyzed multi-tier report exactly and never mutates input."""
    import folio_a2l.export_text as et_mod
    from folio_a2l.export_text import (
        ACTIONABLE_OVERLAP_CODES,
        ALIAS_OVERLAP_CODES,
        summarize_audit_metrics,
    )

    # Export and canonical code set contract
    for sym_name in ("ACTIONABLE_OVERLAP_CODES", "ALIAS_OVERLAP_CODES", "summarize_audit_metrics"):
        assert sym_name in getattr(et_mod, "__all__", ()), f"{sym_name} missing from export_text.__all__"
    assert ACTIONABLE_OVERLAP_CODES == EXPECTED_ACTIONABLE_OVERLAP_CODES
    assert ALIAS_OVERLAP_CODES == EXPECTED_ALIAS_OVERLAP_CODES
    assert ACTIONABLE_OVERLAP_CODES.isdisjoint(ALIAS_OVERLAP_CODES)

    _, rep = _write_and_analyze(tmp_path, "classified.a2l", CLASSIFIED_A2L_TEXT)
    before = copy.deepcopy(rep)
    m = summarize_audit_metrics(rep)
    assert rep == before, "summarize_audit_metrics mutated input A2LReport"

    assert set(m.keys()) == EXPECTED_METRIC_KEYS
    assert m["severity_counts"] == {"ERROR": 1, "WARNING": 4, "INFO": 6}
    assert list(m["code_counts"].keys()) == sorted(m["code_counts"].keys())
    assert m["finding_count"] == len(rep.findings) == 11
    assert m["emitted_overlap_findings"] == 4
    assert m["emitted_alias_findings"] == 3
    assert m["emitted_parse_errors"] == 0
    assert m["total_overlap_pairs"] == 4
    assert m["total_alias_pairs"] == 3
    assert m["total_parse_errors"] == 0
    assert m["actionable_overlap_symbols"] == 8
    assert m["alias_overlap_symbols"] == 6
    assert m["unmapped_count"] == 1
    assert m["orphan_count"] == 3
    assert m["has_truncation"] is False


def test_r_val_020_2_synthetic_legacy_overlap_and_issue_code_fallback() -> None:
    """R-VAL-020 (R-VAL-020/2): Synthetic reports fall back to legacy ADDR_OVERLAP, issue_codes, unmapped_ranges, and unused metadata with disjoint symbol counts."""
    from folio_a2l.export_text import summarize_audit_metrics

    rep = A2LReport(
        filename="syn_fallback.a2l",
        findings=[
            AuditFinding("ERROR", "ADDR_OVERLAP", "S_Iss", 0x80000100, 10, "legacy 1"),
            AuditFinding("ERROR", "ADDR_OVERLAP", "S_Sev", 0x80000100, 11, "legacy 2"),
            AuditFinding("ERROR", "PARSE_ERROR", "", None, 12, "parse err"),
            AuditFinding("INFO", "ADDR_OVERLAP_ALIAS", "S_Alias", 0x20000100, 13, "alias"),
        ],
        symbols=[
            _make_symbol(name="S_Iss", overlap_count=0, overlap_severity="", issue_codes=("ADDR_OVERLAP",)),
            _make_symbol(name="S_Sev", overlap_count=0, overlap_severity=" warning ", issue_codes=()),
            _make_symbol(name="S_Cnt", overlap_count=2, overlap_severity="", issue_codes=()),
            # Actionable via overlap_count=1 even though overlap_severity="INFO" -> MUST be disjoint from alias_overlap_symbols!
            _make_symbol(name="S_Disjoint", overlap_count=1, overlap_severity="INFO", issue_codes=()),
            # Pure alias symbol
            _make_symbol(name="S_Alias", overlap_count=0, overlap_severity=" info ", issue_codes=()),
        ],
        unmapped_ranges=[
            {"start": 0x30000000, "end": 0x30000010, "count": 3, "sample": ["U1"]},
            {"start": 0x40000000, "end": 0x40000010, "count": 2, "sample": ["U2"]},
        ],
        compu_methods=[
            CompuMethodReport("CM1", "RAT_FUNC", "%6.2", "u", "", "", (), 0, True, 1, 2, ""),
            CompuMethodReport("CM2", "RAT_FUNC", "%6.2", "u", "", "", (), 2, False, 3, 4, ""),
        ],
        record_layouts=[
            RecordLayoutReport("RL1", "FNC", "MSB_LAST", (), 0, True, 5, 6, ""),
        ],
        total_overlap_pairs=0,
        total_alias_pairs=0,
        total_parse_errors=0,
        actionable_overlap_symbols=0,
        alias_overlap_symbols=0,
    )

    m = summarize_audit_metrics(rep)
    assert m["emitted_overlap_findings"] == 2
    assert m["total_overlap_pairs"] == 2
    assert m["emitted_alias_findings"] == 1
    assert m["total_alias_pairs"] == 1
    assert m["emitted_parse_errors"] == 1
    assert m["total_parse_errors"] == 1
    assert m["actionable_overlap_symbols"] == 4, (
        f"Expected 4 actionable symbols (S_Iss, S_Sev, S_Cnt, S_Disjoint), got {m['actionable_overlap_symbols']}"
    )
    assert m["alias_overlap_symbols"] == 1, (
        f"Expected 1 disjoint alias symbol (S_Alias only), got {m['alias_overlap_symbols']}"
    )
    assert m["unmapped_count"] == 5
    assert m["orphan_count"] == 2
    assert m["has_truncation"] is False


def test_r_val_020_3_alias_only_zero_actionable_conflicts(tmp_path: Path) -> None:
    """R-VAL-020 (R-VAL-020/3): Alias-only report yields zero actionable overlap pairs and symbols while counting aliases accurately."""
    from folio_a2l.export_text import summarize_audit_metrics

    _, rep = _write_and_analyze(tmp_path, "alias_only.a2l", ALIAS_ONLY_WITH_SEGMENTS_A2L_TEXT)
    m = summarize_audit_metrics(rep)
    assert m["severity_counts"]["ERROR"] == 0
    assert m["severity_counts"]["WARNING"] == 0
    assert m["severity_counts"]["INFO"] == 3
    assert m["emitted_overlap_findings"] == 0
    assert m["total_overlap_pairs"] == 0
    assert m["actionable_overlap_symbols"] == 0
    assert m["emitted_alias_findings"] == 3
    assert m["total_alias_pairs"] == 3
    assert m["alias_overlap_symbols"] == 6
    assert m["has_truncation"] is False


def test_r_val_020_4_truncated_report_flag_and_totals(tmp_path: Path) -> None:
    """R-VAL-020 (R-VAL-020/4, T-1): Truncation flag and exact uncapped totals work across overlap, segment, parse, and alias caps."""
    from folio_a2l.export_text import summarize_audit_metrics

    # 1. Synthetic T-1 (200 emitted + FINDINGS_TRUNCATED, 250 overlaps, 12 aliases)
    t1 = A2LReport(
        filename="t1.a2l",
        findings=(
            [AuditFinding("ERROR", "ADDR_OVERLAP_PARTIAL", f"S{i}", 0x80000100, i, "m") for i in range(200)]
            + [AuditFinding("INFO", "FINDINGS_TRUNCATED", "", None, None, "truncated")]
        ),
        total_overlap_pairs=250,
        total_alias_pairs=12,
        actionable_overlap_symbols=25,
        alias_overlap_symbols=6,
    )
    m_t1 = summarize_audit_metrics(t1)
    assert m_t1["emitted_overlap_findings"] == 200
    assert m_t1["total_overlap_pairs"] == 250
    assert m_t1["total_alias_pairs"] == 12
    assert m_t1["has_truncation"] is True

    # 2. Live analyzed overlap cap (231)
    _, ovl_rep = _write_and_analyze(tmp_path, "ovl_cap.a2l", _build_capped_overlap_a2l_text(22))
    m_ovl = summarize_audit_metrics(ovl_rep)
    assert m_ovl["emitted_overlap_findings"] == 200
    assert m_ovl["total_overlap_pairs"] == 231
    assert m_ovl["has_truncation"] is True

    # 3. Live analyzed segment-overlap cap (FINDINGS_TRUNCATED with 0 symbol overlaps/aliases/parse)
    _, seg_rep = _write_and_analyze(tmp_path, "seg_cap.a2l", _build_capped_segment_overlap_a2l_text(22))
    m_seg = summarize_audit_metrics(seg_rep)
    assert m_seg["total_overlap_pairs"] == 0 and m_seg["total_parse_errors"] == 0
    assert m_seg["has_truncation"] is True

    # 4. Synthetic truncation without FINDINGS_TRUNCATED via total > emitted (parse & alias)
    assert summarize_audit_metrics(A2LReport(total_parse_errors=5))["has_truncation"] is True
    assert summarize_audit_metrics(A2LReport(total_alias_pairs=5))["has_truncation"] is True


def test_r_val_020_5_hostile_iterables_nonfindings_bool_negative_safe() -> None:
    """R-VAL-020 (R-VAL-020/5, T-2): summarize_audit_metrics guards None, string/bytes/dict/non-iterable collections, non-findings, and bool/negative counts."""
    from folio_a2l.export_text import summarize_audit_metrics

    with pytest.raises(ValueError, match="must not be None"):
        summarize_audit_metrics(None)  # type: ignore[arg-type]

    # Malformed string/bytes/dict/int collections must not iterate char-by-char or crash
    for bad_coll in ("not-a-list", b"bytes", bytearray(b"ba"), {"k": "v"}, 42, None):
        r = A2LReport(
            findings=bad_coll,  # type: ignore[arg-type]
            symbols=bad_coll,  # type: ignore[arg-type]
            unmapped_ranges=bad_coll,  # type: ignore[arg-type]
            compu_methods=bad_coll,  # type: ignore[arg-type]
            record_layouts=bad_coll,  # type: ignore[arg-type]
        )
        m = summarize_audit_metrics(r)
        assert m["finding_count"] == 0
        assert m["actionable_overlap_symbols"] == 0
        assert m["unmapped_count"] == 0
        assert m["orphan_count"] == 0

    # Mixed valid and non-finding entries + bool/negative/NaN/Inf counts (T-2)
    hostile = A2LReport(
        findings=[
            None,  # type: ignore[list-item]
            123,  # type: ignore[list-item]
            object(),  # type: ignore[list-item]
            AuditFinding("WARNING", "CODE_OK", "S", 0, 1, "m"),
            SimpleNamespace(severity="", code="EMPTY_SEV"),  # type: ignore[list-item]
        ],
        symbols=[
            None,  # type: ignore[list-item]
            SimpleNamespace(overlap_count=True, overlap_severity="", issue_codes="ADDR_OVERLAP"),  # type: ignore[list-item]
        ],
        unmapped_ranges=[None, "bad", {"count": True}, {"count": -5}, {"count": 4}],  # type: ignore[list-item]
        total_overlap_pairs=True,  # type: ignore[arg-type]
        total_alias_pairs=-5,
        total_parse_errors=float("nan"),  # type: ignore[arg-type]
        actionable_overlap_symbols=float("inf"),  # type: ignore[arg-type]
        alias_overlap_symbols="99",  # type: ignore[arg-type]
    )
    m_h = summarize_audit_metrics(hostile)
    assert m_h["finding_count"] == 2
    assert m_h["severity_counts"] == {"ERROR": 0, "WARNING": 1, "INFO": 1}
    assert m_h["code_counts"] == {"CODE_OK": 1, "EMPTY_SEV": 1}
    assert m_h["unmapped_count"] == 4
    for key in (
        "total_overlap_pairs",
        "total_alias_pairs",
        "total_parse_errors",
        "actionable_overlap_symbols",
        "alias_overlap_symbols",
    ):
        assert type(m_h[key]) is int and m_h[key] == 0, f"Expected clamped 0 for {key}, got {m_h[key]!r}"


def test_r_val_020_6_u2028_u2029_stripped_from_keys() -> None:
    """R-VAL-020 (R-VAL-020/6, T-2): Control, bidi, CR/LF, and U+2028/U+2029 characters are stripped from metric keys."""
    from folio_a2l.export_text import summarize_audit_metrics

    rep = A2LReport(
        findings=[
            AuditFinding(" warning\u2028\r\n ", "CODE\u2028X\u2029\x1b[31m\u202e", "S", 0, 1, "m"),
            AuditFinding("CUSTOM\u2028SEV\u2029\x07", "A\r\nB", "S", 0, 2, "m"),
            AuditFinding("  \u2028\u2029  ", "Z\u2028", "S", 0, 3, "m"),
        ]
    )
    m = summarize_audit_metrics(rep)
    assert m["severity_counts"]["WARNING"] == 1
    assert m["severity_counts"]["INFO"] == 1
    assert m["severity_counts"].get("CUSTOMSEV") == 1
    assert list(m["code_counts"].keys()) == ["AB", "CODEX", "Z"]
    for key in (*m["severity_counts"].keys(), *m["code_counts"].keys()):
        _assert_no_unsafe_chars(key)
        assert "\r" not in key and "\n" not in key


def test_r_val_020_7_zero_circular_or_textual_imports() -> None:
    """R-VAL-020 (R-VAL-020/7): Isolated subprocesses prove export_text/export_html never import audit/textual/host and cli never imports textual/host."""
    # Load export_text and export_html inside a stub namespace package so folio_a2l/__init__.py
    # (which re-exports analyze_a2l from .audit) does not pre-populate folio_a2l.audit.
    probe_export_text = """\
import ast, json, os, pathlib, sys, types
pkg_dir = pathlib.Path(os.environ["PYTHONPATH"].split(os.pathsep)[0]) / "folio_a2l"
stub = types.ModuleType("folio_a2l")
stub.__path__ = [str(pkg_dir)]
sys.modules["folio_a2l"] = stub

from folio_a2l.model import A2LReport
import folio_a2l.export_text as et

rep = A2LReport(filename="iso.a2l")
metrics = et.summarize_audit_metrics(rep)
et.render_markdown_report(rep)
et.render_csv_symbols(rep)
et.render_json_report(rep)

FORBIDDEN = ("folio_a2l.audit", "textual", "folio", "s19_app")
bad = sorted(m for m in sys.modules if any(m == f or m.startswith(f + ".") for f in FORBIDDEN))
tree = ast.parse(pathlib.Path(et.__file__).read_text(encoding="utf-8"))
ast_audit = [
    n.module for n in ast.walk(tree)
    if isinstance(n, ast.ImportFrom) and n.module and "audit" in n.module
]
print(json.dumps({"bad": bad, "ast_audit": ast_audit, "has_metrics": isinstance(metrics, dict), "file": et.__file__}))
"""
    res_et = _run_isolated_python(probe_export_text)
    assert res_et["has_metrics"] is True
    assert res_et["bad"] == [], f"Forbidden/circular imports in export_text: {res_et['bad']}"
    assert res_et["ast_audit"] == [], f"Static audit import in export_text: {res_et['ast_audit']}"

    probe_export_html = """\
import ast, json, os, pathlib, sys, types
pkg_dir = pathlib.Path(os.environ["PYTHONPATH"].split(os.pathsep)[0]) / "folio_a2l"
stub = types.ModuleType("folio_a2l")
stub.__path__ = [str(pkg_dir)]
sys.modules["folio_a2l"] = stub

from folio_a2l.model import A2LReport
import folio_a2l.export_html as eh

rep = A2LReport(filename="iso.a2l")
eh.build_memory_svg(rep)
eh.render_html_report(rep)

FORBIDDEN = ("folio_a2l.audit", "textual", "folio", "s19_app")
bad = sorted(m for m in sys.modules if any(m == f or m.startswith(f + ".") for f in FORBIDDEN))
tree = ast.parse(pathlib.Path(eh.__file__).read_text(encoding="utf-8"))
ast_audit = [
    n.module for n in ast.walk(tree)
    if isinstance(n, ast.ImportFrom) and n.module and "audit" in n.module
]
print(json.dumps({"bad": bad, "ast_audit": ast_audit, "file": eh.__file__}))
"""
    res_eh = _run_isolated_python(probe_export_html)
    assert res_eh["bad"] == [], f"Forbidden/circular imports in export_html: {res_eh['bad']}"
    assert res_eh["ast_audit"] == [], f"Static audit import in export_html: {res_eh['ast_audit']}"

    probe_cli = """\
import json, sys
from folio_a2l.model import A2LReport
import folio_a2l.cli as cli

rep = A2LReport(filename="iso.a2l")
cli.format_cli_summary(rep)
cli.build_json_summary(rep)

FORBIDDEN = ("textual", "folio", "s19_app")
bad = sorted(m for m in sys.modules if any(m == f or m.startswith(f + ".") for f in FORBIDDEN))
print(json.dumps({"bad": bad, "file": cli.__file__}))
"""
    res_cli = _run_isolated_python(probe_cli)
    assert res_cli["bad"] == [], f"Forbidden imports in cli: {res_cli['bad']}"


# ===========================================================================
# E5 Remediation Regression Tests (F-8..F-10)
# ===========================================================================


def test_e5_f8_html_audit_filter_nonfinding_and_proto_keys(tmp_path: Path) -> None:
    """E5 F-8: Client renderAudit filters non-finding items, matches sanitized/trimmed codes, and avoids Object.prototype collisions."""
    rep = A2LReport(
        filename="e5_f8.a2l",
        findings=[  # type: ignore[list-item]
            None,
            42,
            "str_finding",
            AuditFinding("ERROR", "  WS_CODE  ", "SymA", 0x80000000, 10, "Trimmed code error."),
            AuditFinding("ERROR", "U2028\u2028CODE", "SymB", 0x80000004, 11, "Line-sep code error."),
            AuditFinding("ERROR", "constructor", "SymC", 0x80000008, 12, "Prototype key error."),
            AuditFinding("WARNING", "toString", "SymD", 0x8000000C, 13, "Prototype warn key."),
        ],
    )
    html = render_html_report(rep)

    probe = """
    const exp = globalThis.__EXP || {};
    const chipsAll = document.getElementById("auditChips").innerHTML;
    const countAll = document.getElementById("auditCount").textContent;
    const bodyAll = document.getElementById("auditBody").innerHTML;
    const trCountAll = (bodyAll.match(/<tr\\b/gi) || []).length;

    exp.state.auditCode = "WS_CODE";
    exp.renderAudit();
    const countWs = document.getElementById("auditCount").textContent;
    const bodyWs = document.getElementById("auditBody").innerHTML;

    exp.state.auditCode = "U2028CODE";
    exp.renderAudit();
    const countU2028 = document.getElementById("auditCount").textContent;

    exp.state.auditCode = "NON_EXISTENT_CODE";
    exp.renderAudit();
    const bodyMissing = document.getElementById("auditBody").innerHTML;

    return { chipsAll, countAll, trCountAll, countWs, bodyWs, countU2028, bodyMissing };
    """
    out = _run_html_js_in_node(
        html,
        probe,
        tmp_path,
        export_names=("renderAudit", "state"),
    )
    assert out["bootError"] is None, f"Client JS boot error: {out['bootError']}"
    res = out["result"]
    assert "ALL (4)" in res["chipsAll"], f"ALL chip must count only 4 valid findings: {res['chipsAll']!r}"
    assert res["countAll"] == "4 finding(s)", f"Expected 4 valid findings, got {res['countAll']!r}"
    assert res["trCountAll"] == 4, f"Expected 4 finding rows (no ghost rows), got {res['trCountAll']}"
    assert res["countWs"] == "1 finding(s)", f"Trimmed WS_CODE filter failed: {res['countWs']!r}"
    assert "Trimmed code error." in res["bodyWs"]
    assert res["countU2028"] == "1 finding(s)", f"U+2028 code filter failed: {res['countU2028']!r}"
    assert re.search(r'<button\b[^>]*class="[^"]*\balert\b[^"]*"[^>]*data-acode="constructor"', res["chipsAll"]), (
        f"Prototype key 'constructor' ERROR chip must carry alert class: {res['chipsAll']!r}"
    )
    assert re.search(r'<button\b[^>]*class="[^"]*\bwarn\b[^"]*"[^>]*data-acode="toString"', res["chipsAll"]), (
        f"Prototype key 'toString' WARNING chip must carry warn class: {res['chipsAll']!r}"
    )
    assert "report is clean" not in res["bodyMissing"].lower(), (
        f"Empty filter on dirty report must not claim report is clean: {res['bodyMissing']!r}"
    )


def test_e5_f9_html_whitespace_hex_bool_segments_and_malformed_collections(tmp_path: Path) -> None:
    """E5 F-9: Reject whitespace/object hex coercion, bool segment counts in renderSegments, and malformed collection boot crashes."""
    rep_bool = A2LReport(
        filename="e5_f9_bool.a2l",
        segments=[
            MemorySegmentReport(
                name="BOOL_SEG",
                usage="DATA",
                kind="FLASH",
                base=True,  # type: ignore[arg-type]
                size=False,  # type: ignore[arg-type]
                end=True,  # type: ignore[arg-type]
                offset=None,
                tag_count=0,
                occupied_bytes=True,  # type: ignore[arg-type]
                occupancy_pct=0.0,
                overlap_count=True,  # type: ignore[arg-type]
                line_start=1,
                line_end=2,
            )
        ],
        unmapped_ranges=[{"start": True, "end": False, "count": True}],
    )
    html_bool = render_html_report(rep_bool)
    probe_bool = """
    const exp = globalThis.__EXP || {};
    return {
      fmtHexSpace: exp.fmtHex("   "),
      fmtHexArr: exp.fmtHex([]),
      fmtCsvHexSpace: exp.fmtCsvHex("   "),
      fmtCsvHexArr: exp.fmtCsvHex([]),
      fmtShortHexSpace: typeof exp.fmtShortHex === "function" ? exp.fmtShortHex("   ", 4) : null,
      fmtShortHexArr: typeof exp.fmtShortHex === "function" ? exp.fmtShortHex([], 4) : null,
      segBody: document.getElementById("segTableBody").innerHTML,
    };
    """
    out_bool = _run_html_js_in_node(
        html_bool,
        probe_bool,
        tmp_path,
        export_names=("fmtHex", "fmtCsvHex", "fmtShortHex", "renderSegments"),
    )
    assert out_bool["bootError"] is None, f"Client JS boot error: {out_bool['bootError']}"
    rb = out_bool["result"]
    assert rb["fmtHexSpace"] == "—" and rb["fmtHexArr"] == "—"
    assert rb["fmtCsvHexSpace"] == "" and rb["fmtCsvHexArr"] == ""
    assert rb["fmtShortHexSpace"] == "" and rb["fmtShortHexArr"] == ""
    assert "▲ true" not in rb["segBody"].lower() and "p-alert" not in rb["segBody"]
    assert "0x00000001" not in rb["segBody"].lower(), f"Bool segment/unmapped coerced to hex: {rb['segBody']!r}"

    # Malformed non-list string collections must not crash HTML render or client init()
    rep_str = A2LReport(
        filename="e5_f9_str.a2l",
        segments="bad_segments",  # type: ignore[arg-type]
        unmapped_ranges="bad_unmapped",  # type: ignore[arg-type]
        symbols="bad_symbols",  # type: ignore[arg-type]
        findings="bad_findings",  # type: ignore[arg-type]
    )
    html_str = render_html_report(rep_str)
    out_str = _run_html_js_in_node(html_str, "return { ok: true };", tmp_path)
    assert out_str["bootError"] is None, f"Malformed collections crashed JS boot: {out_str['bootError']}"


def test_e5_f10_markdown_json_none_hostile_and_generator_findings() -> None:
    """E5 F-10: render_markdown_report/render_json_report reject None with ValueError, survive hostile report fields, and consume generator findings once."""
    with pytest.raises(ValueError, match="A2L report must not be None"):
        render_markdown_report(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="A2L report must not be None"):
        render_json_report(None)  # type: ignore[arg-type]

    hostile = A2LReport(
        filename="e5_f10.a2l",
        size_bytes="bad\n|pipe",  # type: ignore[arg-type]
        line_count=True,  # type: ignore[arg-type]
        mod_common="not_a_dict",  # type: ignore[arg-type]
        mod_par=None,  # type: ignore[arg-type]
        segments="not_a_list",  # type: ignore[arg-type]
        unmapped_ranges=[None, 42],  # type: ignore[list-item]
        symbols="not_a_list",  # type: ignore[arg-type]
        protocol=None,  # type: ignore[arg-type]
    )
    md_hostile = render_markdown_report(hostile)
    assert "# A2L Analysis Report: e5_f10.a2l" in md_hostile
    assert "bad\n|pipe" not in md_hostile

    # Single-pass generator findings must not be exhausted by duplicate summarize_audit_metrics calls
    gen_rep = A2LReport(
        filename="e5_f10_gen.a2l",
        findings=(f for f in [AuditFinding("ERROR", "PARSE_ERROR", "SymGen", 0x1000, 7, "Generator finding message.")]),  # type: ignore[arg-type]
    )
    md_gen = render_markdown_report(gen_rep)
    assert "Generator finding message." in md_gen
    assert "| Audit Findings | 1 |" in md_gen
    assert "Summary: 1 ERROR, 0 WARNING, 0 INFO" in md_gen
