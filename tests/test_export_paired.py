"""Blind acceptance tests for folio-a2l v1.1 inc-4 (group: export-paired).

Covers:
- R-EXP-011 (R-EXP-011/1 .. R-EXP-011/6): Paired firmware summary, duplicate-safe
  decoded symbol values, GFM/U+2028/U+2029 escaping, 19-col formula-neutralized
  CSV, strict RFC 8259 JSON, empty/duck-typed resilience, unpaired backward
  compatibility, atomic export dispatch, and report immutability.
- R-EXP-012 (R-EXP-012/1 .. R-EXP-012/6): Standalone offline HTML Paired Firmware
  Overview banner, normalized strict RFC 8259 embedded payload, Node.js execution
  of Symbol Explorer / Detail Drawer / duplicate index-0 / prototype-safe lookup /
  non-enumerable _origIdx / 19-col buildCsvSlice parity, XSS & allowlist status
  pills & zero-CDN/zero-inline-handler invariants, unpaired compatibility, and
  report immutability.
"""

from __future__ import annotations

import copy
import csv
from dataclasses import replace
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from folio_a2l.audit import analyze_a2l
import folio_a2l.export_text as export_text
from folio_a2l.export_html import render_html_report
from folio_a2l.export_text import (
    CSV_HEADERS,
    CSV_PAIRED_HEADERS,
    export_report,
    render_csv_symbols,
    render_json_report,
    render_markdown_report,
)
from folio_a2l.firmware import (
    FirmwareImage,
    FirmwarePairingSummary,
    SymbolValueReport,
    attach_firmware,
    parse_firmware_file,
)
from folio_a2l.model import A2LReport, SymbolReport

# ---------------------------------------------------------------------------
# Constants & Regexes
# ---------------------------------------------------------------------------

_GFM_SEP_RE = re.compile(r"^\|(?:\s*:?-{3,}:?\s*\|)+$")
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
_IIFE_TAIL_RE = re.compile(
    r"(\}\s*\)\s*\([^)]*\)\s*;?\s*|\}\s*\([^)]*\)\s*\)\s*;?\s*)$"
)
_VOID_HTML_TAGS: frozenset[str] = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)

_SREC_ADDR_LEN: dict[str, int] = {
    "S0": 2,
    "S1": 2,
    "S2": 3,
    "S3": 4,
    "S7": 4,
    "S8": 3,
    "S9": 2,
}


# ---------------------------------------------------------------------------
# Dynamic .a2l / .s19 / .hex fixture builders (checksums computed dynamically)
# ---------------------------------------------------------------------------


def _srec_line(rec_type: str, addr: int, data: bytes = b"") -> str:
    """Build a valid Motorola S-record line with dynamically computed checksum."""
    addr_len = _SREC_ADDR_LEN[rec_type]
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    body = bytes([byte_count & 0xFF]) + addr_bytes + data
    checksum = (~sum(body)) & 0xFF
    return f"{rec_type}{body.hex().upper()}{checksum:02X}"


def _build_s19_text(
    chunks: list[tuple[int, bytes]],
    *,
    header: bytes | None = b"ECU_CAL_REV3",
    start_addr: int | None = None,
) -> str:
    """Build a valid Motorola S-record (.s19) file with dynamically computed checksums."""
    lines: list[str] = []
    if header is not None:
        lines.append(_srec_line("S0", 0x0000, header))
    for addr, data in chunks:
        lines.append(_srec_line("S3", addr, data))
    if start_addr is not None:
        lines.append(_srec_line("S7", start_addr))
    elif chunks:
        lines.append(_srec_line("S7", chunks[0][0]))
    return "\n".join(lines) + "\n"


def _ihex_line(rec_type: int, addr16: int, data: bytes = b"") -> str:
    """Build a valid Intel HEX line with dynamically computed two's-complement checksum."""
    body = bytes([len(data) & 0xFF, (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type & 0xFF]) + data
    checksum = (-sum(body)) & 0xFF
    return f":{body.hex().upper()}{checksum:02X}"


def _build_ihex_text(
    chunks: list[tuple[int, bytes]],
    *,
    start_linear_addr: int | None = None,
) -> str:
    """Build a valid Intel HEX (.hex) file with dynamically computed checksums."""
    lines: list[str] = []
    cur_hi: int | None = None
    for addr, data in chunks:
        hi = (addr >> 16) & 0xFFFF
        if hi != cur_hi:
            lines.append(_ihex_line(0x04, 0x0000, hi.to_bytes(2, "big")))
            cur_hi = hi
        lines.append(_ihex_line(0x00, addr & 0xFFFF, data))
    if start_linear_addr is not None:
        lines.append(_ihex_line(0x05, 0x0000, start_linear_addr.to_bytes(4, "big")))
    lines.append(_ihex_line(0x01, 0x0000))
    return "\n".join(lines) + "\n"


def _build_paired_a2l_text() -> str:
    """Build a compact valid ASAP2 A2L file exercising mapped, duplicate, erased float, missing, and no-addr."""
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT ECU_CAL_PROJ "ECU Calibration Suite"\n'
        '  /begin HEADER "Paired Export Header"\n'
        '    VERSION "1.1"\n'
        '    PROJECT_NO "PRJ-701"\n'
        "  /end HEADER\n"
        '  /begin MODULE ECU_MAIN "Main Powertrain Module"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_BYTE 1\n"
        "      ALIGNMENT_WORD 2\n"
        "      ALIGNMENT_LONG 4\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Parameters"\n'
        '      CPU_TYPE "TC397"\n'
        '      ECU "EMS_GEN4"\n'
        '      /begin MEMORY_SEGMENT FLASH_CAL "Calibration Flash"\n'
        "        DATA FLASH INTERN 0x08001000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_RPM "RPM scaling"\n'
        '      LINEAR "%6.1" "rpm"\n'
        "      COEFFS_LINEAR 0.5 0.0\n"
        "    /end COMPU_METHOD\n"
        '    /begin RECORD_LAYOUT RL_UWORD\n'
        "      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin RECORD_LAYOUT RL_F32\n'
        "      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC ENG_RPM_LIMIT "Engine RPM limit"\n'
        "      VALUE 0x08001000 RL_UWORD 0 CM_RPM 0 8000\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DUP_CAL "Duplicate calibration first"\n'
        "      VALUE 0x08001020 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DUP_CAL "Duplicate calibration second"\n'
        "      VALUE 0x08001024 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CAL_ERASED_F32 "Erased IEEE float"\n'
        "      VALUE 0x08001030 RL_F32 0 NO_COMPU_METHOD -1000 1000\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CAL_MISSING "Unpopulated calibration"\n'
        "      VALUE 0x08001800 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MEAS_NO_ADDR "Virtual measurement without address"\n'
        "      UWORD NO_COMPU_METHOD 0 0 0 65535\n"
        "    /end MEASUREMENT\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def _create_real_paired_reports(tmp_path: Path) -> tuple[A2LReport, A2LReport, A2LReport]:
    """Build real unpaired, S19-paired, and HEX-paired A2LReports inside tmp_path."""
    a2l_path = tmp_path / "ecu_paired.a2l"
    a2l_path.write_text(_build_paired_a2l_text(), encoding="utf-8")
    unpaired = analyze_a2l(a2l_path)

    # Raw payload bytes:
    # - 0x08001000: UWORD LE 2000 (D0 07) * 0.5 -> 1000 rpm
    # - 0x08001020: UWORD LE 100 (64 00) -> 100 (DUP_CAL #0)
    # - 0x08001024: UWORD LE 250 (FA 00) -> 250 (DUP_CAL #1)
    # - 0x08001030: FLOAT32_IEEE 0xFFFFFFFF -> erased_ff=True, raw_value=None
    chunks = [
        (0x08001000, struct.pack("<H", 2000)),
        (0x08001020, struct.pack("<H", 100)),
        (0x08001024, struct.pack("<H", 250)),
        (0x08001030, b"\xFF\xFF\xFF\xFF"),
    ]

    s19_path = tmp_path / "ecu_cal.s19"
    s19_path.write_text(
        _build_s19_text(chunks, header=b"ECU_CAL_REV3", start_addr=0x08001000),
        encoding="utf-8",
    )
    hex_path = tmp_path / "ecu_cal.hex"
    hex_path.write_text(
        _build_ihex_text(chunks, start_linear_addr=0x08001000),
        encoding="utf-8",
    )

    paired_s19 = attach_firmware(unpaired, parse_firmware_file(s19_path))
    paired_hex = attach_firmware(unpaired, parse_firmware_file(hex_path))
    return unpaired, paired_s19, paired_hex


def _make_symbol(name: str, **overrides: Any) -> SymbolReport:
    """Construct a valid SymbolReport for synthetic edge-case fixtures."""
    base: dict[str, Any] = {
        "name": name,
        "section": "CHARACTERISTIC",
        "kind": "VALUE",
        "address": 0x08001000,
        "length": 2,
        "datatype": "UWORD",
        "unit": "",
        "lower_limit": "0",
        "upper_limit": "65535",
        "compu_method": "NO_COMPU_METHOD",
        "record_layout": "RL_UWORD",
        "memory_region": "FLASH",
        "segment_name": "FLASH_CAL",
        "endian": "MSB_LAST",
        "access": "RW",
        "virtual": False,
        "symbol_link": "",
        "display_identifier": "",
        "description": f"Synthetic symbol {name}",
        "axes": (),
        "axis_compu_refs": (),
        "groups": (),
        "functions": (),
        "overlap_count": 0,
        "overlap_with": (),
        "issue_codes": (),
        "line_start": 10,
        "line_end": 14,
        "raw_snippet": f"/begin CHARACTERISTIC {name}\n/end CHARACTERISTIC",
    }
    base.update(overrides)
    return SymbolReport(**base)


def _make_sv(name: str, **overrides: Any) -> SymbolValueReport:
    """Construct a valid SymbolValueReport with explicit defaults."""
    base: dict[str, Any] = {
        "name": name,
        "status": "MAPPED",
        "address": 0x08001000,
        "expected_bytes": 2,
        "present_bytes": 2,
        "erased_ff": False,
        "raw_hex": "D0 07",
        "raw_value": 2000,
        "physical_value": 1000.0,
        "physical_text": "",
        "unit": "rpm",
        "display_value": "1000 rpm",
        "sample_values": (),
    }
    base.update(overrides)
    return SymbolValueReport(**base)


def _make_fw_summary(
    *,
    symbol_values: dict[str, SymbolValueReport],
    duplicate_symbol_values: dict[str, SymbolValueReport] | None = None,
    **overrides: Any,
) -> FirmwarePairingSummary:
    """Construct a FirmwarePairingSummary for targeted edge-case testing."""
    base: dict[str, Any] = {
        "firmware_path": "/virtual/ecu_cal.s19",
        "firmware_filename": "ecu_cal.s19",
        "firmware_format": "srec",
        "size_bytes": 512,
        "total_data_bytes": 64,
        "segment_count": 1,
        "min_address": 0x08001000,
        "max_address": 0x0800103F,
        "start_address": 0x08001000,
        "header": "ECU_HDR_V1",
        "record_count": 6,
        "overlap_count": 0,
        "checksum_errors": 0,
        "warnings": (),
        "mapped_symbols": len(symbol_values),
        "partial_symbols": 0,
        "missing_symbols": 0,
        "no_addr_symbols": 0,
        "erased_ff_symbols": 0,
        "decoded_symbols": len(symbol_values),
        "coverage_pct": 100.0,
        "symbol_values": symbol_values,
        "duplicate_symbol_values": duplicate_symbol_values or {},
    }
    base.update(overrides)
    return FirmwarePairingSummary(**base)


# ---------------------------------------------------------------------------
# Strict parsers & inspection helpers (GFM, CSV, JSON, HTML, Node.js VM)
# ---------------------------------------------------------------------------


def _reject_nonfinite(token: str) -> Any:
    raise AssertionError(f"Non-RFC-8259 JSON token encountered: {token!r}")


def _loads_strict_json(raw: str) -> Any:
    return json.loads(raw, parse_constant=_reject_nonfinite)


def _parse_csv(csv_text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(csv_text, newline="")))


def _split_gfm_row(line: str) -> list[str]:
    """Split a GFM pipe table row on unescaped `|` delimiters per CommonMark/GFM rules."""
    stripped = line.strip()
    assert stripped.startswith("|") and stripped.endswith("|"), f"Not a GFM pipe row: {line!r}"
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


def _extract_gfm_tables_by_heading(md: str) -> dict[str, tuple[list[str], list[list[str]]]]:
    """Extract GFM tables keyed by their nearest preceding `## ...` heading."""
    lines = md.splitlines()
    tables: dict[str, tuple[list[str], list[list[str]]]] = {}
    current_heading = ""
    i = 0
    while i < len(lines):
        cur = lines[i].strip()
        if cur.startswith("## "):
            current_heading = cur
            i += 1
            continue
        if (
            i + 1 < len(lines)
            and cur.startswith("|")
            and cur.endswith("|")
            and _GFM_SEP_RE.match(lines[i + 1].strip())
        ):
            header = _split_gfm_row(cur)
            sep_cols = _split_gfm_row(lines[i + 1].strip())
            assert len(sep_cols) == len(header), (
                f"Separator column count {len(sep_cols)} != header count {len(header)} under {current_heading!r}"
            )
            rows: list[list[str]] = []
            i += 2
            while i < len(lines):
                row_str = lines[i].strip()
                if not (row_str.startswith("|") and row_str.endswith("|")):
                    break
                parsed_row = _split_gfm_row(row_str)
                assert len(parsed_row) == len(header), (
                    f"Broken GFM row under {current_heading!r}: expected {len(header)} cols, "
                    f"got {len(parsed_row)} in {row_str!r}"
                )
                rows.append(parsed_row)
                i += 1
            tables[current_heading] = (header, rows)
            continue
        i += 1
    return tables


def _clean_md_cell(cell: str) -> str:
    """Strip surrounding whitespace, Markdown bold (`**`), and inline code ticks."""
    s = cell.strip()
    if s.startswith("**") and s.endswith("**") and len(s) >= 4:
        s = s[2:-2].strip()
    if s.startswith("`") and s.endswith("`") and len(s) >= 2:
        s = s[1:-1].strip()
    return s


def _extract_script_blocks(html: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in _SCRIPT_TAG_RE.finditer(html)]


def _extract_executable_js(html: str) -> list[str]:
    return [
        body
        for attrs, body in _extract_script_blocks(html)
        if "application/json" not in attrs.lower() and body.strip()
    ]


def _extract_embedded_payload(html: str) -> tuple[str, dict[str, Any]]:
    """Locate and strictly parse the embedded RFC 8259 JSON report payload."""
    blocks = _extract_script_blocks(html)
    assert blocks, "Expected at least one <script> block in rendered HTML"

    for attrs, body in blocks:
        if "application/json" in attrs.lower():
            raw = body.strip()
            parsed = _loads_strict_json(raw)
            assert isinstance(parsed, dict), "Embedded JSON payload must be a JSON object"
            return raw, parsed

    decoder = json.JSONDecoder(parse_constant=_reject_nonfinite)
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
                    obj = _loads_strict_json(encoded_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and {"segments", "symbols", "findings"}.issubset(obj.keys()):
                    return body[start:end], obj

    raise AssertionError("Could not locate embedded JSON report payload in any <script> block")


class _HtmlInspector(HTMLParser):
    """Black-box HTML structural & security inspector for rendered report markup."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.element_ids: set[str] = set()
        self.event_handler_attrs: list[tuple[str, str, str | None]] = []
        self.external_resources: list[tuple[str, str, str]] = []
        self.script_src_attrs: list[str] = []
        self.link_href_attrs: list[str] = []
        self.anchor_hrefs: list[str] = []

        self.json_script_id: str | None = None
        self.json_script_body: str = ""
        self.select_defaults: dict[str, str] = {}
        self.input_defaults: dict[str, str] = {}
        self.symbols_tbody_id: str | None = None
        self.sec_symbols_th_texts: list[str] = []

        self.fw_banner_found: bool = False
        self.fw_banner_inside_overview: bool = False
        self.fw_banner_after_kpi_grid: bool = False
        self.fw_banner_classes: set[str] = set()
        self._fw_banner_chunks: list[str] = []

        self._stack: list[tuple[str, str, set[str]]] = []
        self._seen_kpi_grid_in_overview: bool = False
        self._in_json_script: bool = False
        self._fw_banner_depth: int = 0
        self._in_sec_symbols_th: bool = False
        self._th_buf: list[str] = []
        self._current_select_id: str | None = None
        self._current_select_has_selected: bool = False
        self._in_option: bool = False
        self._option_val_attr: str | None = None
        self._option_selected: bool = False
        self._option_buf: list[str] = []

    @property
    def fw_banner_text(self) -> str:
        return "".join(self._fw_banner_chunks)

    def _in_ancestor_id(self, target_id: str) -> bool:
        return any(el_id == target_id for _, el_id, _ in self._stack)

    def _in_ancestor_tag(self, target_tag: str) -> bool:
        return any(tag == target_tag for tag, _, _ in self._stack)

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

        el_id = attr_map.get("id", "")
        classes = set(attr_map.get("class", "").split())

        if self._in_ancestor_id("sec-overview") and "kpi-grid" in classes:
            self._seen_kpi_grid_in_overview = True

        if el_id == "fwBanner":
            self.fw_banner_found = True
            self.fw_banner_inside_overview = self._in_ancestor_id("sec-overview")
            self.fw_banner_after_kpi_grid = self._seen_kpi_grid_in_overview
            self.fw_banner_classes = set(classes)
            self._fw_banner_depth = 1
        elif self._fw_banner_depth > 0 and tag_l not in _VOID_HTML_TAGS:
            self._fw_banner_depth += 1

        if tag_l == "script" and "application/json" in attr_map.get("type", "").lower():
            self.json_script_id = el_id or None
            self._in_json_script = True

        if tag_l == "select" and el_id:
            self._current_select_id = el_id
            self._current_select_has_selected = False

        if tag_l == "option" and self._current_select_id is not None:
            self._in_option = True
            self._option_val_attr = attr_map["value"] if "value" in attr_map else None
            self._option_selected = any(k.lower() == "selected" for k, _ in attrs)
            self._option_buf = []

        if tag_l == "input" and el_id:
            self.input_defaults[el_id] = attr_map.get("value", "")

        if tag_l == "tbody" and self._in_ancestor_id("sec-symbols") and el_id:
            self.symbols_tbody_id = el_id

        if tag_l == "th" and self._in_ancestor_id("sec-symbols") and self._in_ancestor_tag("thead"):
            self._in_sec_symbols_th = True
            self._th_buf = []

        if tag_l not in _VOID_HTML_TAGS:
            self._stack.append((tag_l, el_id, classes))

    def handle_data(self, data: str) -> None:
        if self._in_json_script:
            self.json_script_body += data
        if self._fw_banner_depth > 0:
            self._fw_banner_chunks.append(data)
        if self._in_sec_symbols_th:
            self._th_buf.append(data)
        if self._in_option:
            self._option_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script" and self._in_json_script:
            self._in_json_script = False
        if tag_l == "th" and self._in_sec_symbols_th:
            self._in_sec_symbols_th = False
            self.sec_symbols_th_texts.append("".join(self._th_buf).strip())
        if tag_l == "option" and self._in_option:
            self._in_option = False
            opt_val = (
                self._option_val_attr
                if self._option_val_attr is not None
                else "".join(self._option_buf).strip()
            )
            assert self._current_select_id is not None
            if self._current_select_id not in self.select_defaults or (
                self._option_selected and not self._current_select_has_selected
            ):
                self.select_defaults[self._current_select_id] = opt_val
            if self._option_selected:
                self._current_select_has_selected = True
        if tag_l == "select" and self._current_select_id is not None:
            self._current_select_id = None
            self._current_select_has_selected = False
        if self._fw_banner_depth > 0 and tag_l not in _VOID_HTML_TAGS:
            self._fw_banner_depth -= 1
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                del self._stack[idx:]
                break


def _inspect_html(html: str) -> _HtmlInspector:
    insp = _HtmlInspector()
    insp.feed(html)
    insp.close()
    return insp


class _FragmentAuditor(HTMLParser):
    """Parse an HTML fragment (e.g. tbody or detail drawer) to audit tags, attrs, rows, and pills."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.event_handler_attrs: list[tuple[str, str, str | None]] = []
        self.all_tag_attrs: list[tuple[str, dict[str, str]]] = []
        self.rows: list[dict[str, Any]] = []
        self._cur_row: dict[str, Any] | None = None
        self._in_td: bool = False
        self._td_text: list[str] = []
        self._td_classes: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.tags.append(tag_l)
        attr_map: dict[str, str] = {}
        for name, val in attrs:
            name_l = name.lower()
            val_s = "" if val is None else val
            attr_map[name_l] = val_s
            if name_l.startswith("on"):
                self.event_handler_attrs.append((tag_l, name_l, val))
        self.all_tag_attrs.append((tag_l, attr_map))

        if tag_l == "tr":
            self._cur_row = {"attrs": attr_map, "tds": [], "td_classes": []}
        elif tag_l == "td" and self._cur_row is not None:
            self._in_td = True
            self._td_text = []
            self._td_classes = []
        elif self._in_td and "class" in attr_map:
            self._td_classes.extend(attr_map["class"].split())

    def handle_data(self, data: str) -> None:
        if self._in_td:
            self._td_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "td" and self._in_td and self._cur_row is not None:
            self._in_td = False
            self._cur_row["tds"].append("".join(self._td_text).strip())
            self._cur_row["td_classes"].append(list(self._td_classes))
        elif tag_l == "tr" and self._cur_row is not None:
            self.rows.append(self._cur_row)
            self._cur_row = None


def _audit_fragment(fragment_html: str) -> _FragmentAuditor:
    auditor = _FragmentAuditor()
    auditor.feed(fragment_html)
    auditor.close()
    return auditor


def _instrument_js_for_hooks(combined_js: str) -> str:
    """Expose closure-scoped client JS bindings onto globalThis.__HOOKS inside the script scope."""
    hook_snippet = (
        "\n;globalThis.__HOOKS = {\n"
        '  get REPORT() { return typeof REPORT !== "undefined" ? REPORT : undefined; },\n'
        '  get state() { return typeof state !== "undefined" ? state : undefined; },\n'
        '  get getFwValue() { return typeof getFwValue === "function" ? getFwValue : undefined; },\n'
        '  get renderSymbols() { return typeof renderSymbols === "function" ? renderSymbols : undefined; },\n'
        '  get renderDetailDrawer() { return typeof renderDetailDrawer === "function" ? renderDetailDrawer : undefined; },\n'
        '  get buildCsvSlice() { return typeof buildCsvSlice === "function" ? buildCsvSlice : undefined; },\n'
        '  get getFilteredSymbols() { return typeof getFilteredSymbols === "function" ? getFilteredSymbols : undefined; },\n'
        '  get jumpToSymbol() { return typeof jumpToSymbol === "function" ? jumpToSymbol : undefined; },\n'
        '  get init() { return typeof init === "function" ? init : undefined; },\n'
        '  get esc() { return typeof esc === "function" ? esc : undefined; },\n'
        '  get FW_STATUS_CLASS() { return typeof FW_STATUS_CLASS !== "undefined" ? FW_STATUS_CLASS : undefined; },\n'
        "};\n"
    )
    trimmed = combined_js.rstrip()
    m = _IIFE_TAIL_RE.search(trimmed)
    if m:
        return trimmed[: m.start(1)] + hook_snippet + trimmed[m.start(1) :]
    return trimmed + hook_snippet


_NODE_DOM_SHIM_RUNNER = r"""
const fs = require("fs");
const vm = require("vm");

const targetCode = fs.readFileSync(process.argv[1], "utf8");
const meta = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const probeCode = fs.readFileSync(process.argv[3], "utf8");

const elementsById = Object.create(null);
const elementsBySelector = Object.create(null);
const domReadyCallbacks = [];

function makeClassList(el) {
  const set = new Set();
  return {
    add(...cls) {
      for (const c of cls) if (c) set.add(String(c));
      el.className = Array.from(set).join(" ");
    },
    remove(...cls) {
      for (const c of cls) set.delete(String(c));
      el.className = Array.from(set).join(" ");
    },
    toggle(c, force) {
      const k = String(c);
      if (force === true) { set.add(k); el.className = Array.from(set).join(" "); return true; }
      if (force === false) { set.delete(k); el.className = Array.from(set).join(" "); return false; }
      if (set.has(k)) { set.delete(k); el.className = Array.from(set).join(" "); return false; }
      set.add(k); el.className = Array.from(set).join(" "); return true;
    },
    contains(c) { return set.has(String(c)); },
    replace(a, b) {
      if (set.has(String(a))) { set.delete(String(a)); set.add(String(b)); }
      el.className = Array.from(set).join(" ");
    },
  };
}

function makeElement(id, tag) {
  const attrs = Object.create(null);
  const dataset = Object.create(null);
  const styleStore = Object.create(null);
  const style = new Proxy(styleStore, {
    get(target, prop) {
      if (prop === "setProperty") return (k, v) => { target[k] = String(v); };
      if (prop === "getPropertyValue") return (k) => target[k] || "";
      if (prop === "removeProperty") return (k) => { delete target[k]; };
      return target[prop] ?? "";
    },
    set(target, prop, val) {
      target[prop] = String(val);
      return true;
    },
  });
  let initVal = "";
  if (id && Object.prototype.hasOwnProperty.call(meta.selectDefaults, id)) {
    initVal = meta.selectDefaults[id];
  } else if (id && Object.prototype.hasOwnProperty.call(meta.inputDefaults, id)) {
    initVal = meta.inputDefaults[id];
  }
  const el = {
    id: id || "",
    tagName: (tag || "DIV").toUpperCase(),
    innerHTML: "",
    textContent: "",
    innerText: "",
    value: initVal,
    checked: false,
    disabled: false,
    hidden: false,
    open: false,
    className: "",
    style,
    dataset,
    attributes: attrs,
    children: [],
    childNodes: [],
    options: [],
    selectedIndex: 0,
    scrollTop: 0,
    scrollHeight: 0,
    offsetWidth: 100,
    offsetHeight: 20,
    parentNode: null,
    parentElement: null,
    setAttribute(k, v) {
      attrs[String(k)] = String(v);
      if (String(k).startsWith("data-")) {
        const camel = String(k).slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        dataset[camel] = String(v);
      }
    },
    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(attrs, String(k)) ? attrs[String(k)] : null;
    },
    removeAttribute(k) { delete attrs[String(k)]; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, String(k)); },
    addEventListener() {},
    removeEventListener() {},
    appendChild(child) { this.children.push(child); this.childNodes.push(child); return child; },
    removeChild(child) { return child; },
    insertBefore(child) { this.children.push(child); return child; },
    replaceChildren(...items) { this.children = items; this.childNodes = items; },
    insertAdjacentHTML(_pos, chunk) { this.innerHTML += String(chunk); },
    cloneNode() { return makeElement(null, this.tagName); },
    querySelector(sel) {
      const s = String(sel);
      if (/^#[A-Za-z0-9_-]+$/.test(s)) return doc.getElementById(s.slice(1));
      const key = `${this.id}::${s}`;
      if (!elementsBySelector[key]) elementsBySelector[key] = makeElement(key, "DIV");
      return elementsBySelector[key];
    },
    querySelectorAll() { return []; },
    closest() { return null; },
    matches() { return false; },
    contains() { return false; },
    focus() {},
    blur() {},
    click() {},
    select() {},
    scrollIntoView() {},
    getBoundingClientRect() { return { top: 0, left: 0, width: 100, height: 20, right: 100, bottom: 20 }; },
  };
  el.classList = makeClassList(el);
  return el;
}

const jsonEl = makeElement(meta.jsonScriptId || "__json_payload__", "SCRIPT");
jsonEl.textContent = meta.jsonScriptBody || "";
if (meta.jsonScriptId) {
  elementsById[meta.jsonScriptId] = jsonEl;
}

const doc = {
  readyState: "complete",
  documentElement: makeElement("__html__", "HTML"),
  body: makeElement("__body__", "BODY"),
  head: makeElement("__head__", "HEAD"),
  getElementById(id) {
    const key = String(id);
    if (!elementsById[key]) elementsById[key] = makeElement(key, "DIV");
    return elementsById[key];
  },
  querySelector(sel) {
    const s = String(sel);
    if (s.includes("application/json")) return jsonEl;
    if (/^#[A-Za-z0-9_-]+$/.test(s)) return this.getElementById(s.slice(1));
    if (meta.symbolsTbodyId && s.includes("sec-symbols") && s.includes("tbody")) {
      return this.getElementById(meta.symbolsTbodyId);
    }
    if (!elementsBySelector[s]) elementsBySelector[s] = makeElement(s, "DIV");
    return elementsBySelector[s];
  },
  querySelectorAll() { return []; },
  getElementsByTagName() { return []; },
  getElementsByClassName() { return []; },
  createElement(tag) { return makeElement(null, tag); },
  createTextNode(txt) { return { nodeType: 3, textContent: String(txt ?? "") }; },
  createDocumentFragment() { return makeElement(null, "#fragment"); },
  addEventListener(evt, cb) {
    if (evt === "DOMContentLoaded" && typeof cb === "function") domReadyCallbacks.push(cb);
  },
  removeEventListener() {},
};

const lsStore = new Map();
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
  RangeError,
  encodeURIComponent,
  decodeURIComponent,
  parseInt,
  parseFloat,
  isNaN,
  isFinite,
  setTimeout: () => 0,
  clearTimeout: () => {},
  requestAnimationFrame: () => 0,
  cancelAnimationFrame: () => {},
  addEventListener: () => {},
  removeEventListener: () => {},
  matchMedia: (q) => ({
    matches: false,
    media: q,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
  }),
  getComputedStyle: () => ({ getPropertyValue: () => "" }),
  print: () => {},
  scrollTo: () => {},
  innerWidth: 1280,
  innerHeight: 800,
  history: { replaceState: () => {}, pushState: () => {} },
  document: doc,
  localStorage: {
    getItem: (k) => (lsStore.has(String(k)) ? lsStore.get(String(k)) : null),
    setItem: (k, v) => { lsStore.set(String(k), String(v)); },
    removeItem: (k) => { lsStore.delete(String(k)); },
    clear: () => { lsStore.clear(); },
  },
  navigator: { clipboard: { writeText: () => Promise.resolve() }, userAgent: "node-test" },
  location: { hash: "", href: "about:blank", pathname: "/", search: "" },
  URL: { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} },
  Blob: function Blob(parts, opts) { this.parts = parts; this.opts = opts; },
  IntersectionObserver: function IntersectionObserver() {
    this.observe = () => {};
    this.disconnect = () => {};
    this.unobserve = () => {};
  },
  ResizeObserver: function ResizeObserver() {
    this.observe = () => {};
    this.disconnect = () => {};
    this.unobserve = () => {};
  },
  MutationObserver: function MutationObserver() {
    this.observe = () => {};
    this.disconnect = () => {};
  },
  HTMLElement: function HTMLElement() {},
  Element: function Element() {},
  Node: function Node() {},
  Event: function Event(t) { this.type = t; },
  CustomEvent: function CustomEvent(t, o) { this.type = t; this.detail = o && o.detail; },
};
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.globalThis = sandbox;

vm.runInNewContext(targetCode, sandbox, { timeout: 5000 });
for (const cb of domReadyCallbacks) {
  cb();
}

if (!sandbox.__HOOKS) {
  throw new Error("Failed to capture __HOOKS from inline report script");
}

function snapshotAllHtml() {
  const out = Object.create(null);
  for (const k of Object.keys(elementsById)) {
    if (elementsById[k].innerHTML) out["id:" + k] = elementsById[k].innerHTML;
  }
  for (const k of Object.keys(elementsBySelector)) {
    if (elementsBySelector[k].innerHTML) out["sel:" + k] = elementsBySelector[k].innerHTML;
  }
  return out;
}

function findSymbolTbodyHtml() {
  if (meta.symbolsTbodyId && elementsById[meta.symbolsTbodyId] && elementsById[meta.symbolsTbodyId].innerHTML) {
    return elementsById[meta.symbolsTbodyId].innerHTML;
  }
  const all = snapshotAllHtml();
  for (const k of Object.keys(all)) {
    if (all[k].includes("data-sym-idx=")) return all[k];
  }
  for (const k of Object.keys(all)) {
    if (all[k].includes("data-sym=") && all[k].includes("<tr")) return all[k];
  }
  return "";
}

function openDrawerFor(idx) {
  const before = snapshotAllHtml();
  const hooks = sandbox.__HOOKS;
  hooks.state.selectedSymIdx = idx;
  if (typeof hooks.renderDetailDrawer !== "function") {
    throw new Error("renderDetailDrawer hook was not found");
  }
  if (hooks.renderDetailDrawer.length === 0) {
    hooks.renderDetailDrawer();
  } else {
    hooks.renderDetailDrawer(hooks.REPORT.symbols[idx]);
  }
  const after = snapshotAllHtml();
  let drawerHtml = "";
  for (const k of Object.keys(after)) {
    if (after[k].includes("Paired Firmware Value")) {
      drawerHtml = after[k];
      break;
    }
  }
  if (!drawerHtml) {
    for (const k of Object.keys(after)) {
      if (after[k] !== before[k] && !after[k].includes("data-sym-idx=")) {
        drawerHtml = after[k];
        break;
      }
    }
  }
  return drawerHtml;
}

sandbox.__TEST_API = {
  hooks: sandbox.__HOOKS,
  snapshotAllHtml,
  findSymbolTbodyHtml,
  openDrawerFor,
};

const result = vm.runInNewContext(
  "(function(__API) {\n" + probeCode + "\n})(globalThis.__TEST_API)",
  sandbox,
  { timeout: 5000 }
);
process.stdout.write(JSON.stringify(result));
"""


def _run_inline_js_in_node(html: str, probe_js: str, tmp_path: Path, *, tag: str = "run") -> Any:
    """Execute the extracted inline <script> from rendered HTML in Node.js with a stateful DOM shim."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute inline report JS"

    insp = _inspect_html(html)
    js_blocks = _extract_executable_js(html)
    assert js_blocks, "Expected at least one executable inline <script> block"
    instrumented = _instrument_js_for_hooks("\n;\n".join(js_blocks))

    code_path = tmp_path / f"{tag}_target.js"
    meta_path = tmp_path / f"{tag}_meta.json"
    probe_path = tmp_path / f"{tag}_probe.js"

    code_path.write_text(instrumented, encoding="utf-8")
    meta_path.write_text(
        json.dumps(
            {
                "jsonScriptId": insp.json_script_id,
                "jsonScriptBody": insp.json_script_body.strip(),
                "selectDefaults": insp.select_defaults,
                "inputDefaults": insp.input_defaults,
                "symbolsTbodyId": insp.symbols_tbody_id,
            }
        ),
        encoding="utf-8",
    )
    probe_path.write_text(probe_js, encoding="utf-8")

    proc = subprocess.run(
        [node_bin, "-e", _NODE_DOM_SHIM_RUNNER, str(code_path), str(meta_path), str(probe_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Node.js inline script execution failed (rc={proc.returncode}):\n"
        f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
    )
    return json.loads(proc.stdout)


# ===========================================================================
# R-EXP-011 — Paired Markdown, CSV, JSON, and atomic export dispatch
# ===========================================================================


def test_r_exp_011_paired_markdown_summary_columns_duplicates_and_escaping(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/1): Paired Markdown summary placement, S19/HEX fields, duplicate rows, and GFM/U+2028 escaping."""
    _, paired_s19, paired_hex = _create_real_paired_reports(tmp_path)
    fw_s19 = paired_s19.firmware
    fw_hex = paired_hex.firmware
    assert fw_s19 is not None and fw_hex is not None

    # --- S19 paired Markdown ---
    md_s19 = render_markdown_report(paired_s19)
    idx_ecu = md_s19.index("## ECU Identity")
    idx_fw = md_s19.index("## Paired Firmware Summary")
    idx_mod = md_s19.index("## MOD_COMMON & MOD_PAR")
    assert idx_ecu < idx_fw < idx_mod, (
        "## Paired Firmware Summary must appear directly after ## ECU Identity and before ## MOD_COMMON & MOD_PAR"
    )

    tables_s19 = _extract_gfm_tables_by_heading(md_s19)
    assert "## Paired Firmware Summary" in tables_s19
    fw_hdr, fw_rows = tables_s19["## Paired Firmware Summary"]
    assert len(fw_hdr) == 2
    fw_props = {_clean_md_cell(r[0]): _clean_md_cell(r[1]) for r in fw_rows}

    assert fw_s19.firmware_filename in fw_props["Firmware File"]
    assert fw_props["Format"] == "S19"
    assert str(fw_s19.segment_count) in fw_props["Segments"]
    assert f"0x{fw_s19.min_address:08X}" in fw_props["Address Range"]
    assert f"0x{fw_s19.max_address:08X}" in fw_props["Address Range"]
    assert f"0x{fw_s19.start_address:08X}" in fw_props["Start Address"]
    assert fw_s19.header in fw_props["S0 Header"]
    assert "%" in fw_props["Symbol Coverage"] and str(fw_s19.mapped_symbols) in fw_props["Symbol Coverage"]
    assert str(fw_s19.erased_ff_symbols) in fw_props["Erased (0xFF)"]
    assert str(fw_s19.decoded_symbols) in fw_props["Decoded Values"]
    assert fw_props["Warnings"] == str(len(fw_s19.warnings))

    # Symbols Table adds trailing FW Status, Value, Raw Hex with duplicate-safe exact values.
    assert "## Symbols Table" in tables_s19
    sym_hdr_raw, sym_rows = tables_s19["## Symbols Table"]
    sym_hdr = [_clean_md_cell(c) for c in sym_hdr_raw]
    assert len(sym_hdr) == 19
    assert sym_hdr[-3:] == ["FW Status", "Value", "Raw Hex"]
    assert len(sym_rows) == len(paired_s19.symbols)

    idx_name = 0
    idx_status, idx_val, idx_hex = len(sym_hdr) - 3, len(sym_hdr) - 2, len(sym_hdr) - 1
    rpm_rows = [r for r in sym_rows if _clean_md_cell(r[idx_name]) == "ENG_RPM_LIMIT"]
    assert len(rpm_rows) == 1
    assert _clean_md_cell(rpm_rows[0][idx_status]) == "MAPPED"
    assert "1000 rpm" in _clean_md_cell(rpm_rows[0][idx_val])
    assert "D0 07" in _clean_md_cell(rpm_rows[0][idx_hex])

    dup_indices = [i for i, s in enumerate(paired_s19.symbols) if s.name == "DUP_CAL"]
    assert len(dup_indices) == 2
    dup_rows = [r for r in sym_rows if _clean_md_cell(r[idx_name]) == "DUP_CAL"]
    assert len(dup_rows) == 2
    sv_dup0 = fw_s19.value_for(dup_indices[0], "DUP_CAL")
    sv_dup1 = fw_s19.value_for(dup_indices[1], "DUP_CAL")
    assert sv_dup0 is not None and sv_dup1 is not None
    assert sv_dup0.display_value != sv_dup1.display_value
    assert sv_dup0.display_value in _clean_md_cell(dup_rows[0][idx_val])
    assert sv_dup0.raw_hex in _clean_md_cell(dup_rows[0][idx_hex])
    assert sv_dup1.display_value in _clean_md_cell(dup_rows[1][idx_val])
    assert sv_dup1.raw_hex in _clean_md_cell(dup_rows[1][idx_hex])
    assert _clean_md_cell(dup_rows[0][idx_val]) != _clean_md_cell(dup_rows[1][idx_val])

    # --- HEX paired Markdown (format == HEX, omits S0 Header when empty, integer warning count) ---
    hex_with_warns = replace(
        paired_hex,
        firmware=replace(fw_hex, warnings=("Overlap at 0x08001000", "Checksum warning")),
    )
    md_hex = render_markdown_report(hex_with_warns)
    tables_hex = _extract_gfm_tables_by_heading(md_hex)
    hex_props = {_clean_md_cell(r[0]): _clean_md_cell(r[1]) for r in tables_hex["## Paired Firmware Summary"][1]}
    assert hex_props["Format"] == "HEX"
    assert "S0 Header" not in hex_props, "S0 Header row should be omitted when firmware header is empty"
    assert hex_props["Warnings"] == "2"

    # --- GFM escaping: pipes `|`, trailing backslashes `\`, ANSI/ctrl, and \u2028/\u2029 ---
    hostile_sv = _make_sv(
        "ENG_RPM_LIMIT",
        status="MAPPED|BAD\\",
        raw_hex="AA|BB\\",
        display_value="100|200\x1b[31mRED\x07\r\nL1\u2028L2\u2029END\\",
    )
    hostile_fw = _make_fw_summary(
        firmware_filename="evil|fw\x1b[31m\u2028\u2029\\.s19",
        firmware_format="weird|fmt\u2028\\",
        header="HDR|PIPE\x07\u2028\u2029\\",
        warnings=("warn 1", "warn 2", "warn 3"),
        symbol_values={"ENG_RPM_LIMIT": hostile_sv},
    )
    rpm_sym = next(s for s in paired_s19.symbols if s.name == "ENG_RPM_LIMIT")
    hostile_report = replace(paired_s19, symbols=[rpm_sym], firmware=hostile_fw)
    md_hostile = render_markdown_report(hostile_report)

    for forbidden in ("\u2028", "\u2029", "\x1b", "\x07"):
        assert forbidden not in md_hostile, f"Forbidden char {forbidden!r} leaked into paired Markdown"

    # Every GFM table must parse cleanly with intact single-line rows and matching column counts.
    hostile_tables = _extract_gfm_tables_by_heading(md_hostile)
    assert "## Paired Firmware Summary" in hostile_tables
    assert "## Symbols Table" in hostile_tables
    assert len(hostile_tables["## Symbols Table"][1]) == 1
    hostile_props = {
        _clean_md_cell(r[0]): _clean_md_cell(r[1])
        for r in hostile_tables["## Paired Firmware Summary"][1]
    }
    assert hostile_props["Warnings"] == "3"
    assert "L1" in hostile_tables["## Symbols Table"][1][0][-2]
    assert "L2" in hostile_tables["## Symbols Table"][1][0][-2]
    assert "END" in hostile_tables["## Symbols Table"][1][0][-2]


def test_r_exp_011_paired_csv_19_cols_duplicates_empty_and_formula_safety(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/2): Paired 19-col CSV, __all__ export, empty symbols header-only, duplicates, and formula neutralization."""
    assert "CSV_HEADERS" in export_text.__all__
    assert "CSV_PAIRED_HEADERS" in export_text.__all__
    assert len(CSV_HEADERS) == 16
    assert len(CSV_PAIRED_HEADERS) == 19
    assert CSV_PAIRED_HEADERS == CSV_HEADERS + ("fw_status", "raw_hex", "physical_value")

    _, paired_s19, _ = _create_real_paired_reports(tmp_path)
    csv_text = render_csv_symbols(paired_s19)

    assert "\r\n" in csv_text
    assert "\n" not in csv_text.replace("\r\n", ""), "Paired CSV must use strict RFC 4180 CRLF line endings"
    rows = _parse_csv(csv_text)
    assert rows[0] == list(CSV_PAIRED_HEADERS)
    assert len(rows) == 1 + len(paired_s19.symbols)

    # Duplicate symbols must carry exact occurrence values (not both occurrence #0).
    dup_indices = [i for i, s in enumerate(paired_s19.symbols) if s.name == "DUP_CAL"]
    assert len(dup_indices) == 2
    dup_rows = [r for r in rows[1:] if r[0] == "DUP_CAL"]
    assert len(dup_rows) == 2
    fw = paired_s19.firmware
    assert fw is not None
    sv0 = fw.value_for(dup_indices[0], "DUP_CAL")
    sv1 = fw.value_for(dup_indices[1], "DUP_CAL")
    assert sv0 is not None and sv1 is not None
    assert dup_rows[0][16:19] == [sv0.status, sv0.raw_hex, sv0.display_value]
    assert dup_rows[1][16:19] == [sv1.status, sv1.raw_hex, sv1.display_value]
    assert dup_rows[0][18] != dup_rows[1][18]

    # Paired report with empty symbols emits header-only 19-column CRLF CSV.
    empty_sym_paired = replace(paired_s19, symbols=[])
    empty_csv = render_csv_symbols(empty_sym_paired)
    assert empty_csv.endswith("\r\n")
    assert "\n" not in empty_csv.replace("\r\n", "")
    assert _parse_csv(empty_csv) == [list(CSV_PAIRED_HEADERS)]

    # Spreadsheet formula neutralization & clean negative numeric preservation.
    formula_cases: list[tuple[str, str, str, str]] = [
        ("SYM_NEG_INT", "MAPPED", "D8", "-40"),
        ("SYM_NEG_FLOAT", "MAPPED", "00 00 48 C1", "-12.5"),
        ("SYM_EQ_HYP", "MAPPED", "3D", '=HYPERLINK("http://evil.invalid","click")'),
        ("SYM_PLUS_CMD", "MAPPED", "2B", "+cmd|' /C calc'!A0"),
        ("SYM_MINUS_CMD", "MAPPED", "2D", "-1+cmd|' /C calc'!A0"),
        ("SYM_NEG_UNIT", "MAPPED", "D8", "-40 °C"),
        ("SYM_AT_SUM", "MAPPED", "40", "@SUM(A1:A2)"),
        ("SYM_SPACE_EQ", "MAPPED", "20", " =1+1"),
        ("SYM_TAB_EQ", "MAPPED", "09", "\t=1+1"),
        ("SYM_PLUS_INF", "MAPPED", "7F 80 00 00", "+Inf"),
        ("SYM_MINUS_INF", "MAPPED", "FF 80 00 00", "-Inf"),
        ("SYM_HOSTILE_STATUS", "=CMD", "=AA BB", "42"),
        ("SYM_NEG_STATUS", "-40", "-AA", "42"),
    ]
    syms = [_make_symbol(name, address=0x08001000 + i * 4) for i, (name, _, _, _) in enumerate(formula_cases)]
    sv_map = {
        name: _make_sv(name, status=st, raw_hex=rh, display_value=dv)
        for name, st, rh, dv in formula_cases
    }
    formula_report = A2LReport(
        filename="formula.a2l",
        symbols=syms,
        firmware=_make_fw_summary(symbol_values=sv_map),
    )
    formula_rows = _parse_csv(render_csv_symbols(formula_report))
    assert formula_rows[0] == list(CSV_PAIRED_HEADERS)
    by_name = {r[0]: r for r in formula_rows[1:]}

    # Clean finite negative numbers preserved verbatim in physical_value.
    assert by_name["SYM_NEG_INT"][18] == "-40"
    assert by_name["SYM_NEG_FLOAT"][18] == "-12.5"

    # Formula triggers in physical_value MUST be neutralized with leading single quote.
    for key in (
        "SYM_EQ_HYP",
        "SYM_PLUS_CMD",
        "SYM_MINUS_CMD",
        "SYM_NEG_UNIT",
        "SYM_AT_SUM",
        "SYM_SPACE_EQ",
        "SYM_TAB_EQ",
        "SYM_PLUS_INF",
        "SYM_MINUS_INF",
    ):
        cell = by_name[key][18]
        assert cell.startswith("'"), f"Expected formula neutralization for {key}: got {cell!r}"

    assert by_name["SYM_NEG_UNIT"][18] == "'-40 °C"
    assert by_name["SYM_MINUS_CMD"][18] == "'-1+cmd|' /C calc'!A0"
    assert by_name["SYM_AT_SUM"][18] == "'@SUM(A1:A2)"

    # Formula triggers in fw_status and raw_hex MUST be neutralized (no numeric exemption on status/raw_hex).
    assert by_name["SYM_HOSTILE_STATUS"][16].startswith("'")
    assert by_name["SYM_HOSTILE_STATUS"][17].startswith("'")
    assert by_name["SYM_NEG_STATUS"][16].startswith("'")
    assert by_name["SYM_NEG_STATUS"][17].startswith("'")


def test_r_exp_011_json_paired_strict_rfc8259_and_unpaired_null(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/3): Paired JSON emits strict RFC 8259 firmware payload; unpaired emits firmware null."""
    unpaired, _, paired_hex = _create_real_paired_reports(tmp_path)

    paired_json_text = render_json_report(paired_hex)
    paired_obj = _loads_strict_json(paired_json_text)
    assert isinstance(paired_obj, dict)
    fw_obj = paired_obj["firmware"]
    assert isinstance(fw_obj, dict)
    assert fw_obj["firmware_format"] == "ihex"
    assert fw_obj["firmware_filename"] == paired_hex.firmware.firmware_filename
    assert isinstance(fw_obj["coverage_pct"], (int, float))
    assert fw_obj["coverage_pct"] == paired_hex.firmware.coverage_pct

    # Symbol values, duplicate symbol values, and erased IEEE float raw_value: null.
    assert "ENG_RPM_LIMIT" in fw_obj["symbol_values"]
    assert fw_obj["symbol_values"]["ENG_RPM_LIMIT"]["display_value"] == "1000 rpm"
    erased_f32 = fw_obj["symbol_values"]["CAL_ERASED_F32"]
    assert erased_f32["erased_ff"] is True
    assert erased_f32["raw_value"] is None
    assert erased_f32["physical_value"] is None
    assert erased_f32["display_value"] == "ERASED (0xFF)"

    dup_indices = [i for i, s in enumerate(paired_hex.symbols) if s.name == "DUP_CAL"]
    assert len(dup_indices) == 2
    second_dup_key = str(dup_indices[1])
    dup_map = fw_obj["duplicate_symbol_values"]
    assert isinstance(dup_map, dict) and second_dup_key in dup_map
    assert dup_map[second_dup_key]["name"] == "DUP_CAL"
    assert dup_map[second_dup_key]["display_value"] != fw_obj["symbol_values"]["DUP_CAL"]["display_value"]

    # Unpaired JSON must emit `"firmware": null` strictly RFC 8259.
    unpaired_obj = _loads_strict_json(render_json_report(unpaired))
    assert "firmware" in unpaired_obj and unpaired_obj["firmware"] is None


def test_r_exp_011_empty_and_duck_typed_malformed_firmware_safe(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/4): Empty firmware image and malformed duck-typed/dict firmware render cleanly in MD and CSV."""
    unpaired, _, _ = _create_real_paired_reports(tmp_path)

    # 1. Real empty FirmwareImage (min_address=None, max_address=None, start_address=None).
    empty_img = FirmwareImage(
        path=str(tmp_path / "empty.s19"),
        filename="empty.s19",
        fmt="srec",
        size_bytes=0,
        segments=(),
        header="",
        start_address=None,
        record_count=0,
        overlap_count=0,
        checksum_errors=0,
        warnings=(),
    )
    empty_fw_report = attach_firmware(unpaired, empty_img)
    assert empty_fw_report.firmware.min_address is None
    assert empty_fw_report.firmware.max_address is None
    assert empty_fw_report.firmware.start_address is None

    md_empty = render_markdown_report(empty_fw_report)
    tables_empty = _extract_gfm_tables_by_heading(md_empty)
    props_empty = {
        _clean_md_cell(r[0]): _clean_md_cell(r[1])
        for r in tables_empty["## Paired Firmware Summary"][1]
    }
    assert props_empty["Address Range"] == "-"
    assert props_empty["Start Address"] == "-"
    assert props_empty["Segments"] == "0"
    assert props_empty["Warnings"] == "0"

    csv_empty_rows = _parse_csv(render_csv_symbols(empty_fw_report))
    assert csv_empty_rows[0] == list(CSV_PAIRED_HEADERS)
    assert len(csv_empty_rows) == 1 + len(empty_fw_report.symbols)

    # 2. Duck-typed SimpleNamespace with malformed fields (NaN, bool/float counts, non-list warnings, bad addresses, whitespace filename).
    duck_ns_fw = SimpleNamespace(
        firmware_filename="   ",
        firmware_format="  weird|fmt\x1b[31m\u2028  ",
        size_bytes=1e20,
        total_data_bytes=-5,
        segment_count=3.9,
        min_address=True,
        max_address="not-an-int",
        start_address="bad",
        header="S0|hdr\\\u2028\u2029",
        overlap_count="bad",
        checksum_errors=False,
        warnings="not-a-list",
        mapped_symbols=True,
        partial_symbols=-1,
        missing_symbols="bad",
        no_addr_symbols=None,
        erased_ff_symbols="bad",
        decoded_symbols=False,
        coverage_pct=float("nan"),
        symbol_values={
            "ENG_RPM_LIMIT": SimpleNamespace(
                name="ENG_RPM_LIMIT",
                status="MAPPED",
                raw_hex="01 02",
                display_value="=BAD\u2028LINE",
            )
        },
        duplicate_symbol_values={},
    )
    duck_ns_report = replace(unpaired, firmware=duck_ns_fw)
    md_ns = render_markdown_report(duck_ns_report)
    assert "\u2028" not in md_ns and "\u2029" not in md_ns and "\x1b" not in md_ns
    tables_ns = _extract_gfm_tables_by_heading(md_ns)
    props_ns = {
        _clean_md_cell(r[0]): _clean_md_cell(r[1])
        for r in tables_ns["## Paired Firmware Summary"][1]
    }
    assert re.search(r"\b(?:nan|inf|infinity)\b", props_ns["Symbol Coverage"], re.IGNORECASE) is None
    assert "%" in props_ns["Symbol Coverage"]
    assert props_ns["Firmware File"] == "-"
    assert props_ns["File Size"] == "0 bytes"
    assert props_ns["Address Range"] == "-"
    assert props_ns["Start Address"] == "-"
    assert props_ns["Segments"] == "0"
    assert props_ns["Warnings"] == "0"

    csv_ns_rows = _parse_csv(render_csv_symbols(duck_ns_report))
    assert csv_ns_rows[0] == list(CSV_PAIRED_HEADERS)
    ns_by_name = {r[0]: r for r in csv_ns_rows[1:]}
    assert ns_by_name["ENG_RPM_LIMIT"][18].startswith("'")

    # 2b. Malformed FirmwarePairingSummary holding a dict inside duplicate_symbol_values must not crash value_for().
    dup_indices_pre = [i for i, s in enumerate(unpaired.symbols) if s.name == "DUP_CAL"]
    assert len(dup_indices_pre) == 2
    bad_dup_fw = _make_fw_summary(
        symbol_values={"DUP_CAL": _make_sv("DUP_CAL", status="MAPPED", raw_hex="11 22", display_value="100")},
        duplicate_symbol_values={
            str(dup_indices_pre[1]): {
                "name": "DUP_CAL",
                "status": "PARTIAL",
                "raw_hex": "33 44",
                "display_value": "250",
            }  # type: ignore[dict-item]
        },
    )
    bad_dup_report = replace(unpaired, firmware=bad_dup_fw)
    md_bad_dup = render_markdown_report(bad_dup_report)
    assert "## Paired Firmware Summary" in md_bad_dup
    csv_bad_dup = _parse_csv(render_csv_symbols(bad_dup_report))
    assert csv_bad_dup[1 + dup_indices_pre[1]][16:19] == ["PARTIAL", "33 44", "250"]

    # 3. Malformed Mapping dict report.firmware with duplicate_symbol_values dict entry.
    dup_indices = [i for i, s in enumerate(unpaired.symbols) if s.name == "DUP_CAL"]
    assert len(dup_indices) == 2
    duck_dict_fw: dict[str, Any] = {
        "firmware_filename": "duck_dict.hex",
        "firmware_format": "ihex",
        "size_bytes": 128,
        "total_data_bytes": 32,
        "segment_count": False,
        "min_address": None,
        "max_address": None,
        "start_address": -1,
        "header": "",
        "overlap_count": 0,
        "checksum_errors": 0,
        "warnings": 123,
        "mapped_symbols": 1,
        "partial_symbols": 0,
        "missing_symbols": 0,
        "no_addr_symbols": 0,
        "erased_ff_symbols": 0,
        "decoded_symbols": 1,
        "coverage_pct": float("inf"),
        "symbol_values": {
            "ENG_RPM_LIMIT": {
                "name": "ENG_RPM_LIMIT",
                "status": "PARTIAL",
                "raw_hex": "AA",
                "display_value": "-1+cmd",
            },
            "DUP_CAL": {
                "name": "DUP_CAL",
                "status": "MAPPED",
                "raw_hex": "11 00",
                "display_value": "17",
            },
        },
        "duplicate_symbol_values": {
            str(dup_indices[1]): {
                "name": "DUP_CAL",
                "status": "MAPPED",
                "raw_hex": "22 00",
                "display_value": "34",
            }
        },
    }
    duck_dict_report = replace(unpaired, firmware=duck_dict_fw)
    md_dict = render_markdown_report(duck_dict_report)
    tables_dict = _extract_gfm_tables_by_heading(md_dict)
    props_dict = {
        _clean_md_cell(r[0]): _clean_md_cell(r[1])
        for r in tables_dict["## Paired Firmware Summary"][1]
    }
    assert re.search(r"\b(?:nan|inf|infinity)\b", props_dict["Symbol Coverage"], re.IGNORECASE) is None
    assert "%" in props_dict["Symbol Coverage"]
    assert props_dict["Format"] == "HEX"
    assert props_dict["Segments"] == "0"
    assert props_dict["Start Address"] == "-"
    assert props_dict["Warnings"] == "0"

    csv_dict_rows = _parse_csv(render_csv_symbols(duck_dict_report))
    assert csv_dict_rows[0] == list(CSV_PAIRED_HEADERS)
    dict_by_name = {r[0]: r for r in csv_dict_rows[1:]}
    assert dict_by_name["ENG_RPM_LIMIT"][18] == "'-1+cmd"
    dup_dict_rows = [r for r in csv_dict_rows[1:] if r[0] == "DUP_CAL"]
    assert [r[18] for r in dup_dict_rows] == ["17", "34"]


def test_r_exp_011_unpaired_unchanged_and_atomic_export_dispatch(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/5): Unpaired MD/CSV omit firmware additions; export_report writes all 5 paired formats atomically."""
    unpaired, paired_s19, _ = _create_real_paired_reports(tmp_path)

    # Unpaired Markdown omits Paired Firmware Summary and keeps exact 16-col Symbols Table.
    md_unpaired = render_markdown_report(unpaired)
    assert "## Paired Firmware Summary" not in md_unpaired
    unpaired_tables = _extract_gfm_tables_by_heading(md_unpaired)
    sym_hdr = [_clean_md_cell(c) for c in unpaired_tables["## Symbols Table"][0]]
    assert len(sym_hdr) == 16
    assert "FW Status" not in sym_hdr and "Raw Hex" not in sym_hdr

    # Unpaired CSV keeps exact 16-col CSV_HEADERS.
    csv_unpaired_rows = _parse_csv(render_csv_symbols(unpaired))
    assert csv_unpaired_rows[0] == list(CSV_HEADERS)
    assert len(csv_unpaired_rows[0]) == 16

    # Atomic export_report dispatch across html, md, markdown, csv, json with zero .tmp leftovers.
    out_dir = tmp_path / "exports"
    out_dir.mkdir()
    dispatch_cases = (
        ("html", "report.html", lambda txt: 'id="fwBanner"' in txt and "1000 rpm" in txt),
        ("md", "report.md", lambda txt: "## Paired Firmware Summary" in txt and "1000 rpm" in txt),
        ("markdown", "report.markdown", lambda txt: "## Paired Firmware Summary" in txt and "1000 rpm" in txt),
        ("csv", "report.csv", lambda txt: _parse_csv(txt)[0] == list(CSV_PAIRED_HEADERS)),
        ("json", "report.json", lambda txt: _loads_strict_json(txt)["firmware"]["firmware_format"] == "srec"),
    )
    expected_names: set[str] = set()
    for fmt, fname, predicate in dispatch_cases:
        out_path = out_dir / fname
        written_path, byte_count = export_report(paired_s19, fmt, out_path)
        expected_names.add(fname)
        assert written_path == out_path.resolve()
        disk_bytes = out_path.read_bytes()
        assert byte_count == len(disk_bytes)
        text = disk_bytes.decode("utf-8")
        assert predicate(text), f"Paired export_report({fmt!r}) missing expected paired content"

    actual_names = {p.name for p in out_dir.iterdir()}
    assert actual_names == expected_names, f"Unexpected leftover files in export dir: {actual_names - expected_names}"
    assert not any(name.endswith(".tmp") for name in actual_names)


def test_r_exp_011_paired_exports_do_not_mutate_input_report(tmp_path: Path) -> None:
    """R-EXP-011 (R-EXP-011/6): Paired MD, CSV, JSON renderers and export_report leave input A2LReport unmutated."""
    _, paired_s19, _ = _create_real_paired_reports(tmp_path)
    before = copy.deepcopy(paired_s19.to_dict())

    _ = render_markdown_report(paired_s19)
    assert paired_s19.to_dict() == before

    _ = render_csv_symbols(paired_s19)
    assert paired_s19.to_dict() == before

    _ = render_json_report(paired_s19)
    assert paired_s19.to_dict() == before

    out_dir = tmp_path / "immut"
    out_dir.mkdir()
    for fmt in ("md", "csv", "json"):
        export_report(paired_s19, fmt, out_dir / f"rep.{fmt}")
        assert paired_s19.to_dict() == before


# ===========================================================================
# R-EXP-012 — Standalone offline HTML paired report & client JS verification
# ===========================================================================


def test_r_exp_012_paired_html_banner_embedded_payload_and_normalization(tmp_path: Path) -> None:
    """R-EXP-012 (R-EXP-012/1): Paired HTML renders #fwBanner in #sec-overview, embeds normalized RFC 8259 firmware, and handles empty/duck-typed firmware."""
    unpaired, paired_s19, paired_hex = _create_real_paired_reports(tmp_path)
    fw_s19 = paired_s19.firmware
    fw_hex = paired_hex.firmware
    assert fw_s19 is not None and fw_hex is not None

    # --- S19 paired HTML ---
    html_s19 = render_html_report(paired_s19)
    insp_s19 = _inspect_html(html_s19)
    assert insp_s19.fw_banner_found, "Expected id='fwBanner' in paired HTML report"
    assert insp_s19.fw_banner_inside_overview, "#fwBanner must be rendered inside #sec-overview"
    assert insp_s19.fw_banner_after_kpi_grid, "#fwBanner must appear after .kpi-grid inside #sec-overview"
    assert "fw-banner" in insp_s19.fw_banner_classes

    banner_text = insp_s19.fw_banner_text
    assert "S19" in banner_text
    assert fw_s19.firmware_filename in banner_text
    assert "%" in banner_text and str(fw_s19.mapped_symbols) in banner_text
    assert str(fw_s19.erased_ff_symbols) in banner_text
    assert str(fw_s19.decoded_symbols) in banner_text
    assert fw_s19.header in banner_text

    # Theme CSS custom properties specifically inside .fw-banner rules and @media print support for .fw-banner.
    css_text = "\n".join(m.group(1) for m in _STYLE_TAG_RE.finditer(html_s19))
    fw_banner_rules = re.findall(r"\.fw-banner[^{]*\{[^}]*\}", css_text, re.DOTALL)
    assert fw_banner_rules, "Expected dedicated .fw-banner CSS rules"
    assert any("var(--" in rule for rule in fw_banner_rules), (
        ".fw-banner CSS rules must use theme var(--...) custom properties"
    )
    for rule in fw_banner_rules:
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", rule), f"Hardcoded hex color in .fw-banner rule: {rule}"
    print_blocks = re.findall(r"@media\s+print\s*\{(.*)\}", css_text, re.IGNORECASE | re.DOTALL)
    assert print_blocks and any(".fw-banner" in blk for blk in print_blocks), (
        "@media print must explicitly style .fw-banner"
    )

    # Server-rendered #sec-symbols <thead> has 9 columns including FW Value.
    assert len(insp_s19.sec_symbols_th_texts) == 9
    assert any("FW" in h and "Value" in h for h in insp_s19.sec_symbols_th_texts)

    # Embedded RFC 8259 payload contains normalized firmware object.
    _, payload_s19 = _extract_embedded_payload(html_s19)
    assert isinstance(payload_s19["firmware"], dict)
    assert payload_s19["firmware"]["firmware_format"] == "srec"
    assert payload_s19["firmware"]["firmware_filename"] == fw_s19.firmware_filename
    assert payload_s19["firmware"]["symbol_values"]["ENG_RPM_LIMIT"]["display_value"] == "1000 rpm"

    # --- HEX paired HTML ---
    html_hex = render_html_report(paired_hex)
    insp_hex = _inspect_html(html_hex)
    assert insp_hex.fw_banner_found and insp_hex.fw_banner_inside_overview
    assert "HEX" in insp_hex.fw_banner_text
    assert fw_hex.firmware_filename in insp_hex.fw_banner_text
    assert "S0 Header" not in insp_hex.fw_banner_text
    _, payload_hex = _extract_embedded_payload(html_hex)
    assert payload_hex["firmware"]["firmware_format"] == "ihex"

    # --- Empty firmware image (None addresses) ---
    empty_img = FirmwareImage(
        path=str(tmp_path / "empty.s19"),
        filename="empty.s19",
        fmt="srec",
        size_bytes=0,
        segments=(),
        header="",
        start_address=None,
        record_count=0,
        overlap_count=0,
        checksum_errors=0,
        warnings=(),
    )
    html_empty = render_html_report(attach_firmware(unpaired, empty_img))
    insp_empty = _inspect_html(html_empty)
    assert insp_empty.fw_banner_found
    assert "—" in insp_empty.fw_banner_text
    assert "None" not in insp_empty.fw_banner_text
    _, payload_empty = _extract_embedded_payload(html_empty)
    assert isinstance(payload_empty["firmware"], dict)
    assert payload_empty["firmware"]["min_address"] is None
    assert payload_empty["firmware"]["max_address"] is None
    assert payload_empty["firmware"]["start_address"] is None

    # --- Duck-typed SimpleNamespace report.firmware (normalized without crashing or server/client desync) ---
    duck_fw = SimpleNamespace(
        firmware_path="/virtual/duck.s19",
        firmware_filename="duck_ns.s19",
        firmware_format="srec",
        size_bytes=True,
        total_data_bytes=-10,
        segment_count=True,
        min_address="bad",
        max_address=True,
        start_address="bad",
        header="DUCK_HDR",
        record_count="bad",
        overlap_count=False,
        checksum_errors="bad",
        warnings="not-a-list",
        mapped_symbols=1,
        partial_symbols=0,
        missing_symbols=0,
        no_addr_symbols=0,
        erased_ff_symbols=0,
        decoded_symbols=1,
        coverage_pct=float("nan"),
        symbol_values={
            "ENG_RPM_LIMIT": SimpleNamespace(
                name="ENG_RPM_LIMIT",
                status="MAPPED",
                address=0x08001000,
                expected_bytes=2,
                present_bytes=2,
                erased_ff=False,
                raw_hex="D0 07",
                raw_value=2000,
                physical_value=1000.0,
                physical_text="",
                unit="rpm",
                display_value="1000 rpm",
                sample_values=("1000 rpm",),
            )
        },
        duplicate_symbol_values={},
    )
    html_duck = render_html_report(replace(unpaired, firmware=duck_fw))
    insp_duck = _inspect_html(html_duck)
    assert insp_duck.fw_banner_found
    assert len(insp_duck.sec_symbols_th_texts) == 9
    _, payload_duck = _extract_embedded_payload(html_duck)
    norm_fw = payload_duck["firmware"]
    assert isinstance(norm_fw, dict), "Duck-typed firmware must normalize into a JSON dict so client never desyncs"
    assert norm_fw["firmware_filename"] == "duck_ns.s19"
    assert norm_fw["coverage_pct"] == 0.0
    assert norm_fw["segment_count"] == 0
    assert norm_fw["warnings"] == []
    assert norm_fw["min_address"] is None
    assert norm_fw["start_address"] is None
    assert norm_fw["symbol_values"]["ENG_RPM_LIMIT"]["display_value"] == "1000 rpm"

    # --- Extreme overflow int coverage_pct, non-str format, and empty/ANSI-only filename with '/' path (F-8, F-10) ---
    extreme_fw = SimpleNamespace(
        firmware_path="/",
        firmware_filename="\x1b[31m   \x1b[0m",
        firmware_format=123,
        coverage_pct=10**400,
        symbol_values={},
        duplicate_symbol_values={},
    )
    html_extreme = render_html_report(replace(unpaired, firmware=extreme_fw))
    insp_extreme = _inspect_html(html_extreme)
    assert insp_extreme.fw_banner_found
    assert "FW" in insp_extreme.fw_banner_text
    assert "123" not in insp_extreme.fw_banner_text
    assert '<strong class="mono">—</strong>' in html_extreme
    _, payload_extreme = _extract_embedded_payload(html_extreme)
    assert payload_extreme["firmware"]["coverage_pct"] == 0.0


def test_r_exp_012_node_symbol_explorer_drawer_duplicates_index0_and_prototype_safe(
    tmp_path: Path,
) -> None:
    """R-EXP-012 (R-EXP-012/2): Node.js execution verifies non-vacuous index-0 selection, duplicate getFwValue, sort tie-break, absent & mapped __proto__ safety, 9-col table, and <=8 sample drawer."""
    # Place DUP_SYM occurrence #0 at a HIGHER address than #1 so under default address sort
    # slice[0]._origIdx === 1 and slice[1]._origIdx === 0 (proving index-0 selection isn't vacuous!).
    syms = [
        _make_symbol("DUP_SYM", address=0x08002000, description="First duplicate occurrence"),
        _make_symbol("DUP_SYM", address=0x08001010, description="Second duplicate occurrence"),
        _make_symbol("constructor", address=0x08001020, description="Prototype collision constructor"),
        _make_symbol("toString", address=0x08001030, description="Prototype collision toString"),
        _make_symbol("__proto__", address=0x08001040, description="Prototype collision __proto__"),
        _make_symbol("ARRAY_SYM", kind="CURVE", address=0x08001050, length=24, description="12-sample array"),
    ]
    sv_dup0 = _make_sv(
        "DUP_SYM",
        address=0x08002000,
        status="MAPPED",
        raw_hex="D0 07",
        display_value="1000 rpm",
    )
    sv_dup1 = _make_sv(
        "DUP_SYM",
        address=0x08001010,
        status="PARTIAL",
        expected_bytes=4,
        present_bytes=2,
        raw_hex="88 13",
        display_value="2500 rpm",
    )
    twelve_samples = tuple(f"SMPL_{i:02d}" for i in range(12))
    sv_array = _make_sv(
        "ARRAY_SYM",
        address=0x08001050,
        expected_bytes=24,
        present_bytes=24,
        raw_hex="01 00 02 00 03 00",
        display_value="[SMPL_00, SMPL_01, ...]",
        sample_values=twelve_samples,
    )
    # Intentionally omit constructor / toString / __proto__ from symbol_values to prove zero prototype leakage.
    fw = _make_fw_summary(
        symbol_values={"DUP_SYM": sv_dup0, "ARRAY_SYM": sv_array},
        duplicate_symbol_values={"1": sv_dup1},
        mapped_symbols=2,
        partial_symbols=1,
        missing_symbols=3,
        decoded_symbols=3,
        coverage_pct=33.33,
    )
    report = A2LReport(filename="proto_dup.a2l", symbols=syms, firmware=fw)
    html = render_html_report(report)

    probe_js = r"""
const hooks = __API.hooks;
const tbodyHtml = __API.findSymbolTbodyHtml();

// 1. Prototype-safe and duplicate-safe getFwValue checks.
const fwDup0 = hooks.getFwValue(0, "DUP_SYM");
const fwDup1 = hooks.getFwValue(1, "DUP_SYM");
const fwConstructor = hooks.getFwValue(2, "constructor");
const fwToString = hooks.getFwValue(3, "toString");
const fwProto = hooks.getFwValue(4, "__proto__");

// 2. Confirm default address sort places _origIdx 1 before _origIdx 0, then trigger REAL tie-break on symSort="name".
const addrSortOrder = hooks.getFilteredSymbols().map((s) => [s.name, s._origIdx]);
hooks.state.symSort = "name";
hooks.state.symAsc = true;
const nameTieBreakOrder = hooks.getFilteredSymbols().map((s) => [s.name, s._origIdx]);
hooks.state.symSort = "address";
hooks.state.symAsc = true;

// 3. Real non-vacuous index-0 selection through renderSymbols() when slice[0]._origIdx === 1!
hooks.state.selectedSymIdx = 0;
hooks.renderSymbols();
const tbodyAfterSelect0 = __API.findSymbolTbodyHtml();
const drawerViaRenderSymbols0 = __API.snapshotAllHtml()["id:symDetailDrawer"] || "";
const selectedAfterRender0 = hooks.state.selectedSymIdx;

// Also test jumpToSymbol("DUP_SYM") selecting the first occurrence in REPORT.symbols (idx 0).
let selectedAfterJump0 = null;
if (typeof hooks.jumpToSymbol === "function") {
  hooks.state.selectedSymIdx = null;
  hooks.jumpToSymbol("DUP_SYM");
  selectedAfterJump0 = hooks.state.selectedSymIdx;
}

// 4. Duplicate occurrence #1 detail drawer via renderSymbols().
hooks.state.selectedSymIdx = 1;
hooks.renderSymbols();
const drawerIdx1 = __API.snapshotAllHtml()["id:symDetailDrawer"] || "";

// 5. Array symbol detail drawer with 12 sample_values (ensure JS caps <= 8 even if 12 present).
hooks.REPORT.firmware.symbol_values["ARRAY_SYM"].sample_values = [
  "SMPL_00","SMPL_01","SMPL_02","SMPL_03","SMPL_04","SMPL_05",
  "SMPL_06","SMPL_07","SMPL_08","SMPL_09","SMPL_10","SMPL_11"
];
const drawerArray = __API.openDrawerFor(5);

return {
  tbodyHtml,
  tbodyAfterSelect0,
  fwDup0,
  fwDup1,
  fwConstructor,
  fwToString,
  fwProto,
  addrSortOrder,
  nameTieBreakOrder,
  selectedAfterRender0,
  selectedAfterJump0,
  drawerIdx0: drawerViaRenderSymbols0,
  drawerIdx1,
  drawerArray,
};
"""
    res = _run_inline_js_in_node(html, probe_js, tmp_path, tag="r_exp_012_2")

    # Duplicate-safe and prototype-safe getFwValue.
    assert res["fwDup0"]["display_value"] == "1000 rpm"
    assert res["fwDup0"]["raw_hex"] == "D0 07"
    assert res["fwDup1"]["display_value"] == "2500 rpm"
    assert res["fwDup1"]["raw_hex"] == "88 13"
    assert res["fwConstructor"] is None, f"Prototype leakage on 'constructor': {res['fwConstructor']!r}"
    assert res["fwToString"] is None, f"Prototype leakage on 'toString': {res['fwToString']!r}"
    assert res["fwProto"] is None, f"Prototype leakage on '__proto__': {res['fwProto']!r}"

    # Verify default address order put _origIdx 1 ahead of _origIdx 0, and name sort tie-breaker gives [0, 1].
    assert [idx for name, idx in res["addrSortOrder"] if name == "DUP_SYM"] == [1, 0]
    assert [idx for name, idx in res["nameTieBreakOrder"] if name == "DUP_SYM"] == [0, 1]

    # Symbol Explorer renders 9 columns + decoded values + data-sym-idx, and selected-row lands on idx 0!
    tbody_aud = _audit_fragment(f"<table><tbody>{res['tbodyAfterSelect0']}</tbody></table>")
    assert len(tbody_aud.rows) == len(syms), f"Expected {len(syms)} table rows, got {len(tbody_aud.rows)}"
    for row in tbody_aud.rows:
        assert len(row["tds"]) == 9, f"Expected 9 <td> columns per paired row, got {len(row['tds'])}: {row}"
        assert "data-sym-idx" in row["attrs"], f"Missing data-sym-idx attribute on row: {row['attrs']}"

    rows_by_idx = {row["attrs"]["data-sym-idx"]: row for row in tbody_aud.rows}
    assert "selected-row" in rows_by_idx["0"]["attrs"].get("class", "").split()
    assert "selected-row" not in rows_by_idx["1"]["attrs"].get("class", "").split()
    assert "1000 rpm" in rows_by_idx["0"]["tds"][8]
    assert "p-ready" in rows_by_idx["0"]["td_classes"][8]
    assert "2500 rpm" in rows_by_idx["1"]["tds"][8]
    assert "p-warn" in rows_by_idx["1"]["td_classes"][8]
    assert "1000 rpm" not in rows_by_idx["1"]["tds"][8]
    for proto_idx in ("2", "3", "4"):
        cell_text = rows_by_idx[proto_idx]["tds"][8]
        assert "function " not in cell_text and "[object Object]" not in cell_text

    # Non-vacuous index-0 selection & Detail Drawer rendering via renderSymbols().
    assert res["selectedAfterRender0"] == 0
    if res["selectedAfterJump0"] is not None:
        assert res["selectedAfterJump0"] == 0

    drawer0 = res["drawerIdx0"]
    assert "Paired Firmware Value" in drawer0
    assert "1000 rpm" in drawer0
    assert "D0 07" in drawer0
    assert "p-ready" in drawer0
    assert "2500 rpm" not in drawer0

    drawer1 = res["drawerIdx1"]
    assert "Paired Firmware Value" in drawer1
    assert "2500 rpm" in drawer1
    assert "88 13" in drawer1
    assert "p-warn" in drawer1
    assert "1000 rpm" not in drawer1

    # Array Detail Drawer caps sample_values at <= 8.
    drawer_arr = res["drawerArray"]
    assert "Paired Firmware Value" in drawer_arr
    for i in range(8):
        assert f"SMPL_{i:02d}" in drawer_arr, f"Missing expected sample SMPL_{i:02d} in Detail Drawer"
    for i in range(8, 12):
        assert f"SMPL_{i:02d}" not in drawer_arr, f"Detail Drawer exceeded <= 8 sample cap: found SMPL_{i:02d}"

    # 6. Present mapped "__proto__" symbol (F-7): must survive JSON.parse as an own property without Annex B prototype hijack.
    proto_sym = _make_symbol("__proto__", address=0x08001000, description="Mapped __proto__ symbol")
    proto_sv = _make_sv("__proto__", address=0x08001000, status="MAPPED", raw_hex="D0 07", display_value="1000 rpm")
    proto_fw = _make_fw_summary(
        symbol_values={"__proto__": proto_sv},
        duplicate_symbol_values={},
        mapped_symbols=1,
        partial_symbols=0,
        missing_symbols=0,
        decoded_symbols=1,
        coverage_pct=100.0,
    )
    proto_report = A2LReport(filename="mapped_proto.a2l", symbols=[proto_sym], firmware=proto_fw)
    html_proto = render_html_report(proto_report)
    proto_probe = r"""
const hooks = __API.hooks;
const map = hooks.REPORT.firmware.symbol_values;
const sv0 = hooks.getFwValue(0, "__proto__");
const hasOwnProto = Object.prototype.hasOwnProperty.call(map, "__proto__");
const protoIsPlainObject = Object.getPrototypeOf(map) === Object.prototype;
const dumped = JSON.stringify(hooks.REPORT, null, 2);
const jsCsv = hooks.buildCsvSlice(hooks.getFilteredSymbols());
hooks.state.selectedSymIdx = 0;
hooks.renderSymbols();
return {
  sv0,
  hasOwnProto,
  protoIsPlainObject,
  dumped,
  jsCsv,
  tbody: __API.findSymbolTbodyHtml(),
  drawer: __API.snapshotAllHtml()["id:symDetailDrawer"] || "",
};
"""
    proto_res = _run_inline_js_in_node(html_proto, proto_probe, tmp_path, tag="r_exp_012_2_mapped_proto")
    assert proto_res["hasOwnProto"] is True, "__proto__ must be an own property of symbol_values (no Annex B hijack)"
    assert proto_res["protoIsPlainObject"] is True, "Object.getPrototypeOf(symbol_values) was hijacked by __proto__"
    assert proto_res["sv0"] is not None and proto_res["sv0"]["display_value"] == "1000 rpm"
    assert "1000 rpm" in proto_res["tbody"] and "1000 rpm" in proto_res["drawer"]
    assert '"__proto__"' in proto_res["dumped"]
    assert _parse_csv(proto_res["jsCsv"]) == _parse_csv(render_csv_symbols(proto_report))


def test_r_exp_012_node_js_syntax_no_origidx_json_leak_and_19col_csv_slice(tmp_path: Path) -> None:
    """R-EXP-012 (R-EXP-012/3): Inline JS passes node --check, Download JSON has zero _origIdx, and buildCsvSlice matches 19-col Python CSV."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required for JS syntax and execution verification"

    syms = [
        _make_symbol("DUP_SYM", address=0x08001000, lower_limit="-40", upper_limit="120"),
        _make_symbol("DUP_SYM", address=0x08001010, lower_limit="-12.5", upper_limit="500"),
        _make_symbol("SYM_EQ", address=0x08001020),
        _make_symbol("SYM_NEG_UNIT", address=0x08001030),
        _make_symbol("SYM_NEG_CMD", address=0x08001040),
        _make_symbol("SYM_NEG_NUM", address=0x08001050),
    ]
    fw = _make_fw_summary(
        symbol_values={
            "DUP_SYM": _make_sv("DUP_SYM", status="MAPPED", raw_hex="D0 07", display_value="1000 rpm"),
            "SYM_EQ": _make_sv("SYM_EQ", status="MAPPED", raw_hex="3D", display_value="=cmd"),
            "SYM_NEG_UNIT": _make_sv("SYM_NEG_UNIT", status="MAPPED", raw_hex="D8", display_value="-40 °C"),
            "SYM_NEG_CMD": _make_sv("SYM_NEG_CMD", status="MAPPED", raw_hex="2D", display_value="-1+cmd"),
            "SYM_NEG_NUM": _make_sv("SYM_NEG_NUM", status="MAPPED", raw_hex="D8", display_value="-40"),
        },
        duplicate_symbol_values={
            "1": _make_sv("DUP_SYM", status="MAPPED", raw_hex="88 13", display_value="2500 rpm"),
        },
    )
    report = A2LReport(filename="csv_parity.a2l", symbols=syms, firmware=fw)
    html = render_html_report(report)

    # 1. Extracted inline <script> passes `node --check` with exit 0.
    js_blocks = _extract_executable_js(html)
    assert js_blocks
    for idx, js_body in enumerate(js_blocks):
        js_file = tmp_path / f"syntax_paired_{idx}.js"
        js_file.write_text(js_body, encoding="utf-8")
        proc = subprocess.run(
            [node_bin, "--check", str(js_file)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed on inline script #{idx}:\n{proc.stderr}"

    # 2. Execute in Node: verify non-enumerable _origIdx never leaks into JSON.stringify(REPORT, null, 2)
    #    AND buildCsvSlice(filtered) matches 19-col CSV_PAIRED_HEADERS and Python formula neutralization.
    probe_js = r"""
const hooks = __API.hooks;
const sym0 = hooks.REPORT.symbols[0];
const desc = Object.getOwnPropertyDescriptor(sym0, "_origIdx");
const dumpedJson = JSON.stringify(hooks.REPORT, null, 2);
const csvFull = hooks.buildCsvSlice(hooks.REPORT.symbols);
// Filter to duplicate occurrence #1 ("2500 rpm") so array index (0) !== r._origIdx (1), then export slice!
hooks.state.symQuery = "2500 rpm";
const filteredDup1 = hooks.getFilteredSymbols();
const csvFilteredDup1 = hooks.buildCsvSlice(filteredDup1);
hooks.state.symQuery = "";
// Also reverse sort direction so every row has arrayIdx !== _origIdx.
hooks.state.symSort = "address";
hooks.state.symAsc = false;
const reversedRows = hooks.getFilteredSymbols();
const csvReversed = hooks.buildCsvSlice(reversedRows);
return {
  origIdx0: sym0._origIdx,
  origIdx1: hooks.REPORT.symbols[1]._origIdx,
  descriptor: desc ? { enumerable: desc.enumerable, writable: desc.writable, configurable: desc.configurable } : null,
  dumpedJson,
  csvOut: csvFull,
  csvFilteredDup1,
  csvReversed,
  filteredOrigIndices: filteredDup1.map((s) => s._origIdx),
};
"""
    res = _run_inline_js_in_node(html, probe_js, tmp_path, tag="r_exp_012_3")

    assert res["origIdx0"] == 0 and res["origIdx1"] == 1
    assert res["descriptor"] is not None
    assert res["descriptor"]["enumerable"] is False, "_origIdx must be non-enumerable"
    assert res["descriptor"]["writable"] is False, "_origIdx must be non-writable"
    assert '"_origIdx"' not in res["dumpedJson"], "Download Full JSON leaked internal _origIdx key"
    parsed_dump = _loads_strict_json(res["dumpedJson"])
    assert all("_origIdx" not in sym for sym in parsed_dump["symbols"])

    js_csv: str = res["csvOut"]
    assert "\r\n" in js_csv
    assert "\n" not in js_csv.replace("\r\n", ""), "JS buildCsvSlice must emit RFC 4180 CRLF"

    js_rows = _parse_csv(js_csv)
    py_rows = _parse_csv(render_csv_symbols(report))
    assert js_rows[0] == list(CSV_PAIRED_HEADERS) == py_rows[0]
    assert len(js_rows) == len(py_rows) == 1 + len(syms)

    for js_row, py_row in zip(js_rows[1:], py_rows[1:]):
        assert js_row[0] == py_row[0]
        assert js_row[16:19] == py_row[16:19], (
            f"JS/Python paired CSV mismatch for {js_row[0]!r}: JS={js_row[16:19]!r} vs PY={py_row[16:19]!r}"
        )

    # Filtered slice containing ONLY duplicate occurrence #1 (_origIdx=1 at slice index 0) must keep 2500 rpm / 88 13!
    assert res["filteredOrigIndices"] == [1]
    filtered_rows = _parse_csv(res["csvFilteredDup1"])
    assert filtered_rows[0] == list(CSV_PAIRED_HEADERS)
    assert len(filtered_rows) == 2
    assert filtered_rows[1][0] == "DUP_SYM"
    assert filtered_rows[1][16:19] == ["MAPPED", "88 13", "2500 rpm"]

    # Reversed slice must match reversed Python rows identically!
    rev_rows = _parse_csv(res["csvReversed"])
    assert rev_rows[0] == list(CSV_PAIRED_HEADERS)
    assert rev_rows[1:] == list(reversed(py_rows[1:]))

    js_by_name = {r[0]: r for r in js_rows[1:]}
    assert js_by_name["SYM_EQ"][18] == "'=cmd"
    assert js_by_name["SYM_NEG_UNIT"][18] == "'-40 °C"
    assert js_by_name["SYM_NEG_CMD"][18] == "'-1+cmd"
    assert js_by_name["SYM_NEG_NUM"][18] == "-40"
    dup_js_rows = [r for r in js_rows[1:] if r[0] == "DUP_SYM"]
    assert [r[18] for r in dup_js_rows] == ["1000 rpm", "2500 rpm"]


def test_r_exp_012_xss_allowlist_pills_zero_cdn_and_zero_inline_handlers(tmp_path: Path) -> None:
    """R-EXP-012 (R-EXP-012/4): Hostile XSS escaping, untrusted status allowlist p-dim, zero template URLs, zero inline on*=."""
    hostile_xss = '<script>alert(1)</script></script><img src=x onerror=1>"\'&\u2028\u2029'
    untrusted_status = '" onclick="alert(1)'
    hostile_sample = '<script>alert(2)</script>"\'&'

    syms = [_make_symbol("SYM_XSS", address=0x08001000)]
    sv_xss = _make_sv(
        "SYM_XSS",
        status=untrusted_status,
        raw_hex='<img src=x onerror=1>"\'',
        display_value=hostile_xss,
        sample_values=(hostile_sample,),
    )
    fw_xss = _make_fw_summary(
        firmware_filename=f"fw_{hostile_xss}.s19",
        header=f"HDR_{hostile_xss}",
        symbol_values={"SYM_XSS": sv_xss},
    )
    hostile_report = A2LReport(filename="xss_paired.a2l", symbols=syms, firmware=fw_xss)
    html_xss = render_html_report(hostile_report)

    # 1. Balanced <script> tags, zero raw breakout or U+2028/U+2029 in scripts, Unicode-escaped JSON.
    assert len(re.findall(r"<script\b", html_xss, re.IGNORECASE)) == len(
        re.findall(r"</script>", html_xss, re.IGNORECASE)
    )
    assert "</script><img" not in html_xss.lower()
    assert "<script>alert(1)</script>" not in html_xss
    for attrs, body in _extract_script_blocks(html_xss):
        assert "\u2028" not in body, f"Raw U+2028 leaked in <script {attrs}>"
        assert "\u2029" not in body, f"Raw U+2029 leaked in <script {attrs}>"

    raw_json, payload = _extract_embedded_payload(html_xss)
    for raw_bad in ("</script", "<!--", "<", ">", "&", "\u2028", "\u2029"):
        assert raw_bad not in raw_json, f"Unescaped {raw_bad!r} leaked in embedded JSON"
    assert "\\u003c" in raw_json.lower() and "\\u003e" in raw_json.lower()
    assert isinstance(payload["firmware"], dict)

    # 2. Server-rendered HTML (#fwBanner & markup) strictly escapes XSS with zero live <img> or on*=.
    insp_xss = _inspect_html(html_xss)
    assert insp_xss.fw_banner_found
    assert "img" not in insp_xss.tags
    assert insp_xss.event_handler_attrs == [], f"Inline event handlers found: {insp_xss.event_handler_attrs}"
    markup_only = _STYLE_TAG_RE.sub("", _SCRIPT_TAG_RE.sub("", html_xss))
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markup_only
    assert "&lt;img src=x onerror=1&gt;" in markup_only

    # 3. Node.js execution verifies Symbol Explorer & Detail Drawer escape XSS and enforce allowlist p-dim pill.
    probe_js = r"""
const tbodyHtml = __API.findSymbolTbodyHtml();
const drawerHtml = __API.openDrawerFor(0);
return { tbodyHtml, drawerHtml };
"""
    res = _run_inline_js_in_node(html_xss, probe_js, tmp_path, tag="r_exp_012_4")

    for label, frag in (("tbody", res["tbodyHtml"]), ("drawer", res["drawerHtml"])):
        assert frag, f"Expected non-empty {label} HTML"
        assert "<script>alert(1)</script>" not in frag
        assert "<img" not in frag.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in frag
        frag_aud = _audit_fragment(f"<table><tbody>{frag}</tbody></table>" if label == "tbody" else frag)
        assert "script" not in frag_aud.tags, f"Live <script> parsed in {label}"
        assert "img" not in frag_aud.tags, f"Live <img> parsed in {label}"
        assert frag_aud.event_handler_attrs == [], (
            f"Untrusted status broke out into inline event handler in {label}: {frag_aud.event_handler_attrs}"
        )
        pill_classes = [
            attr_map.get("class", "")
            for _, attr_map in frag_aud.all_tag_attrs
            if "p-dim" in attr_map.get("class", "").split()
        ]
        assert pill_classes, f"Untrusted status must map to allowlist fallback class 'p-dim' in {label}"
        for cls_str in pill_classes:
            assert "onclick" not in cls_str.lower(), f"Untrusted status leaked into class attr in {label}: {cls_str!r}"

    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in res["drawerHtml"]
    assert "<script>alert(2)</script>" not in res["drawerHtml"]

    # 4. Clean paired report emits zero http:// / https:// URLs and zero inline on*= anywhere in HTML/CSS/JS/SVG.
    _, paired_s19, _ = _create_real_paired_reports(tmp_path)
    clean_html = render_html_report(paired_s19)
    assert "http://" not in clean_html.lower(), "Emitted paired HTML must not contain http://"
    assert "https://" not in clean_html.lower(), "Emitted paired HTML must not contain https://"
    clean_insp = _inspect_html(clean_html)
    assert clean_insp.external_resources == []
    assert clean_insp.script_src_attrs == []
    assert clean_insp.link_href_attrs == []
    assert clean_insp.event_handler_attrs == []

    clean_raw_json, _ = _extract_embedded_payload(clean_html)
    js_template = "\n".join(_extract_executable_js(clean_html)).replace(clean_raw_json, "")
    inline_handler = re.search(
        r"(?<!\.)\b(?:onclick|onerror|onload|onmouseover|onmouseout|"
        r"onfocus|onblur|onchange|oninput|onsubmit|onkeydown|onkeyup)\s*=",
        js_template,
        re.IGNORECASE,
    )
    assert inline_handler is None, f"Forbidden inline event handler in JS template: {inline_handler.group(0)!r}"


def test_r_exp_012_unpaired_html_no_banner_8_cols_null_firmware_and_16col_csv(tmp_path: Path) -> None:
    """R-EXP-012 (R-EXP-012/5): Unpaired HTML omits #fwBanner, keeps 8 symbol columns, embeds firmware null, and 16-col CSV slice."""
    unpaired, _, _ = _create_real_paired_reports(tmp_path)
    html = render_html_report(unpaired)

    assert 'id="fwBanner"' not in html
    insp = _inspect_html(html)
    assert not insp.fw_banner_found
    assert "fwBanner" not in insp.element_ids
    assert len(insp.sec_symbols_th_texts) == 8, (
        f"Expected exact 8 <th> columns in unpaired #sec-symbols, got {insp.sec_symbols_th_texts}"
    )

    _, payload = _extract_embedded_payload(html)
    assert "firmware" in payload and payload["firmware"] is None

    probe_js = r"""
const hooks = __API.hooks;
const tbodyHtml = __API.findSymbolTbodyHtml();
const csvOut = hooks.buildCsvSlice(hooks.REPORT.symbols);
return { tbodyHtml, csvOut };
"""
    res = _run_inline_js_in_node(html, probe_js, tmp_path, tag="r_exp_012_5")

    tbody_aud = _audit_fragment(f"<table><tbody>{res['tbodyHtml']}</tbody></table>")
    assert len(tbody_aud.rows) == len(unpaired.symbols)
    for row in tbody_aud.rows:
        assert len(row["tds"]) == 8, f"Expected exact 8 <td> cells in unpaired row, got {len(row['tds'])}"

    csv_rows = _parse_csv(res["csvOut"])
    assert csv_rows[0] == list(CSV_HEADERS)
    assert len(csv_rows[0]) == 16


def test_r_exp_012_paired_html_does_not_mutate_input_report(tmp_path: Path) -> None:
    """R-EXP-012 (R-EXP-012/6): render_html_report and export_report(..., 'html', ...) leave paired A2LReport unmutated."""
    _, paired_s19, _ = _create_real_paired_reports(tmp_path)
    before = copy.deepcopy(paired_s19.to_dict())

    _ = render_html_report(paired_s19)
    assert paired_s19.to_dict() == before

    out_html = tmp_path / "immut_paired.html"
    export_report(paired_s19, "html", out_html)
    assert paired_s19.to_dict() == before
