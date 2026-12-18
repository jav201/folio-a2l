"""Blind acceptance and unit tests for standalone CLI (folio_a2l.cli)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

import folio_a2l
from folio_a2l import analyze_a2l, resolve_palette
from folio_a2l.cli import (
    BUILTIN_THEMES,
    MAX_CLI_BYTES,
    build_json_summary,
    default_export_path,
    format_cli_summary,
    main,
    theme_palette_for_name,
)
from folio_a2l.model import (
    A2LReport,
    AuditFinding,
    DEFAULT_MAX_A2L_BYTES,
    MemorySegmentReport,
    ProtocolReport,
)

SAMPLE_A2L_TEXT = """\
ASAP2_VERSION 1 71
/begin PROJECT ECU_DEMO "Engine Control Unit Demo"
  /begin HEADER "Calibration Header"
    VERSION "1.0"
    PROJECT_NO P100
  /end HEADER

  /begin MODULE MAIN_ECU "Main Powertrain Module"
    /begin MOD_COMMON "Common Settings"
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON

    /begin MOD_PAR "ECU Parameters"
      SYSTEM_CONSTANT "NUM_CYL" "4"
      /begin MEMORY_SEGMENT
        CAL_FLASH "Calibration Flash"
        DATA FLASH INTERN 0x80000000 0x00010000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
        MEAS_RAM "Measurement RAM"
        VARIABLES RAM INTERN 0x20000000 0x00004000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR

    /begin IF_DATA XCP
      /begin PROTOCOL_LAYER
        0x0100
        2000 2000 2000 2000 2000 2000 2000
        8 8
        BYTE_ORDER_INTEL
      /end PROTOCOL_LAYER
      /begin DAQ
        DYNAMIC 0 4 0 OPTIMISATION_TYPE_DEFAULT ADDRESS_EXTENSION_FREE IDENTIFICATION_FIELD_TYPE_ABSOLUTE GRANULARITY_ODT_ENTRY_SIZE_DAQ_BYTE 0x07 OVERLOAD_INDICATION_EVENT
        /begin EVENT
          "10ms_Task" "10ms" 0x00 DAQ 0xFF 10 6 0
        /end EVENT
      /end DAQ
      /begin XCP_ON_CAN
        0x0100
        CAN_ID_MASTER 0x0100
        CAN_ID_SLAVE 0x0101
        BAUDRATE 500000
      /end XCP_ON_CAN
    /end IF_DATA

    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_UNUSED
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_RPM "Engine speed scaling"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 4 0 0 0 1
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_DEG "Ignition angle"
      RAT_FUNC "%5.1" "deg"
      COEFFS 0 10 0 0 0 1
    /end COMPU_METHOD

    /begin CHARACTERISTIC FuelMap_2D "Main fuel map"
      MAP 0x80000100 RL_U16 0 CM_RPM 0 8000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IgnOverlap_Scalar "Overlapping calibration scalar"
      VALUE 0x80000100 RL_U16 0 CM_DEG -20 60
    /end CHARACTERISTIC

    /begin MEASUREMENT EngineSpeed "Measured engine RPM"
      UWORD CM_RPM 1 0 0 10000
      ECU_ADDRESS 0x20000010
    /end MEASUREMENT

    /begin MEASUREMENT UnmappedSignal "Signal outside segments"
      UWORD CM_RPM 1 0 0 10000
      ECU_ADDRESS 0x30000000
    /end MEASUREMENT

    /begin AXIS_PTS Axis_Rpm "RPM axis breakpoints"
      0x80000200 EngineSpeed RL_U16 0 CM_RPM 16 0 8000
    /end AXIS_PTS

    /begin GROUP GRP_FUEL "Fuel group"
      ROOT
      /begin REF_CHARACTERISTIC
        FuelMap_2D IgnOverlap_Scalar
      /end REF_CHARACTERISTIC
      /begin REF_MEASUREMENT
        EngineSpeed
      /end REF_MEASUREMENT
    /end GROUP

    /begin FUNCTION FN_INJECTION "Injection control"
      /begin DEF_CHARACTERISTIC
        FuelMap_2D
      /end DEF_CHARACTERISTIC
      /begin IN_MEASUREMENT
        EngineSpeed
      /end IN_MEASUREMENT
    /end FUNCTION
  /end MODULE
/end PROJECT
"""

MINIMAL_A2L_TEXT = """\
ASAP2_VERSION 1 60
/begin PROJECT MIN_PROJ "Minimal project"
  /begin MODULE MIN_MOD "Minimal module"
  /end MODULE
/end PROJECT
"""

REQUIRED_JSON_SUMMARY_KEYS: frozenset[str] = frozenset(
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

FORBIDDEN_UNSAFE_CHARS: tuple[str, ...] = (
    "\x1b",
    "\x07",
    "\x00",
    "\u2028",
    "\u2029",
    "\u202e",
)

_SUBPROCESS_PROBE = """\
import contextlib
import io
import json
import sys

FORBIDDEN = ("textual", "folio")

def _find_forbidden():
    return sorted(
        name
        for name in sys.modules
        if any(name == pkg or name.startswith(pkg + ".") for pkg in FORBIDDEN)
    )

import folio_a2l.cli as cli

after_import = _find_forbidden()
out_buf = io.StringIO()
err_buf = io.StringIO()
with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
    rc = cli.main(sys.argv[1:])
after_run = _find_forbidden()

print(
    json.dumps(
        {
            "rc": rc,
            "rc_type": type(rc).__name__,
            "out": out_buf.getvalue(),
            "err": err_buf.getvalue(),
            "after_import": after_import,
            "after_run": after_run,
            "cli_file": cli.__file__,
        },
        allow_nan=False,
    )
)
"""


def _reject_non_finite_json(token: str) -> Any:
    raise AssertionError(f"Non-RFC-8259 JSON constant encountered: {token!r}")


def _assert_no_unsafe_chars(text: str) -> None:
    for ch in FORBIDDEN_UNSAFE_CHARS:
        assert ch not in text, f"Unsanitized character {ch!r} leaked in: {text!r}"


def _assert_byte_count_in_output(size_bytes: int, stdout: str) -> None:
    assert str(size_bytes) in stdout or f"{size_bytes:,}" in stdout, (
        f"Expected written byte count {size_bytes} in confirmation stdout: {stdout!r}"
    )


def _run_cli_subprocess(args: list[str]) -> dict[str, Any]:
    pkg_parent = str(Path(folio_a2l.__file__).resolve().parent.parent)
    env = os.environ.copy()
    existing_py_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{pkg_parent}{os.pathsep}{existing_py_path}" if existing_py_path else pkg_parent
    )
    proc = subprocess.run(
        [sys.executable, "-c", _SUBPROCESS_PROBE, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocess probe crashed (rc={proc.returncode}):\n"
        f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    )
    return json.loads(proc.stdout, parse_constant=_reject_non_finite_json)


@pytest.fixture
def sample_a2l(tmp_path: Path) -> Path:
    path = tmp_path / "ecu_demo.a2l"
    path.write_text(SAMPLE_A2L_TEXT, encoding="utf-8")
    return path


@pytest.fixture
def minimal_a2l(tmp_path: Path) -> Path:
    path = tmp_path / "minimal_clean.a2l"
    path.write_text(MINIMAL_A2L_TEXT, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# R-CLI-001: Standalone CLI default summary and lazy Textual isolation
# ---------------------------------------------------------------------------


def test_cli_default_summary_stdout(
    sample_a2l: Path,
    minimal_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-001 (R-CLI-001/1): format_cli_summary and default main emit computed summary counts."""
    expected = analyze_a2l(sample_a2l)
    minimal_expected = analyze_a2l(minimal_a2l)

    direct_summary = format_cli_summary(expected)
    assert isinstance(direct_summary, str)
    assert len(direct_summary.splitlines()) >= 2
    assert expected.filename in direct_summary
    assert expected.asap2_version in direct_summary
    assert re.search(rf"\b{len(expected.segments)}\b", direct_summary)
    assert re.search(rf"\b{len(expected.symbols)}\b", direct_summary)
    assert re.search(rf"\b{len(expected.findings)}\b", direct_summary)

    rc = main([str(sample_a2l)])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert captured.out.strip()
    assert expected.filename in captured.out
    assert expected.asap2_version in captured.out
    assert re.search(rf"\b{len(expected.segments)}\b", captured.out)
    assert re.search(rf"\b{len(expected.symbols)}\b", captured.out)
    assert re.search(rf"\b{len(expected.findings)}\b", captured.out)
    assert len(captured.out.splitlines()) >= 2

    # Cross-check against a distinct A2L so summary output tracks real analyzed data.
    assert format_cli_summary(minimal_expected) != direct_summary


def test_cli_default_summary_exit_code_zero(
    sample_a2l: Path,
    minimal_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-001 (R-CLI-001/2): main returns exact int 0 with empty stderr on valid A2L files."""
    for a2l_path in (sample_a2l, minimal_a2l):
        expected = analyze_a2l(a2l_path)
        rc = main([str(a2l_path)])
        captured = capsys.readouterr()
        assert type(rc) is int and rc == 0
        assert captured.err == ""
        assert expected.filename in captured.out
        assert expected.asap2_version in captured.out


def test_cli_summary_sanitizes_untrusted_metadata(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-001 (R-CLI-001/3): ANSI, C0 controls, bidi, and U+2028/U+2029 are sanitized in summary output."""
    dirty_report = A2LReport(
        filename="dirty\x1b[31mRED\x1b[0m\x07\u2028\u2029\u202e_ecu.a2l",
        path="/tmp/dirty.a2l",
        size_bytes=512,
        line_count=20,
        parse_ms=1.5,
        asap2_version="1.71\x1b[1m\u2028",
        project_name="PROJ\x1b]0;pwn\x07\u2028_SAFE",
        project_comment="Comment\x1b[31m\u2028\u202e",
        header_comment="Hdr\x1b[32m\x07\u2028\u2029",
        module_name="MOD\x00\u2029\u202e_SAFE",
    )
    rendered = format_cli_summary(dirty_report)
    _assert_no_unsafe_chars(rendered)
    assert "dirty" in rendered
    assert "_ecu.a2l" in rendered
    assert "1.71" in rendered

    dirty_a2l = tmp_path / "dirty\u2028ecu\u202e.a2l"
    dirty_a2l.write_text(
        'ASAP2_VERSION 1 71\n'
        '/begin PROJECT PROJ_META "Proj\x1b[31mRED\x1b[0m\x07\u2028LINE\u202eBIDI"\n'
        '  /begin HEADER "Hdr\x1b]0;pwn\x07\u2028\u2029Safe"\n'
        '    VERSION "1.0\u2028v"\n'
        '  /end HEADER\n'
        '  /begin MODULE MOD_META "Mod\x1b[32mGRN\u2028End"\n'
        '  /end MODULE\n'
        '/end PROJECT\n',
        encoding="utf-8",
    )
    rc = main([str(dirty_a2l)])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 0
    assert captured.err == ""
    _assert_no_unsafe_chars(captured.out)
    assert "dirty" in captured.out
    assert "ecu.a2l" in captured.out
    assert "1.71" in captured.out


def test_cli_summary_subprocess_isolates_textual_and_host(sample_a2l: Path) -> None:
    """R-CLI-001 (R-CLI-001/4): Isolated subprocess summary exits 0 without importing textual or folio."""
    expected = analyze_a2l(sample_a2l)
    result = _run_cli_subprocess([str(sample_a2l)])
    assert result["rc_type"] == "int"
    assert result["rc"] == 0
    assert result["err"] == ""
    assert expected.filename in result["out"]
    assert expected.asap2_version in result["out"]
    assert result["after_import"] == [], (
        f"Forbidden modules loaded at CLI import time: {result['after_import']}"
    )
    assert result["after_run"] == [], (
        f"Forbidden modules loaded during summary run: {result['after_run']}"
    )


# ---------------------------------------------------------------------------
# R-CLI-002: Standalone CLI atomic report export for all four formats
# ---------------------------------------------------------------------------


def test_cli_export_html_explicit_out(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/1): --format html --out writes valid HTML atomically and prints byte count."""
    expected = analyze_a2l(sample_a2l)
    out_dir = tmp_path / "html_out"
    out_dir.mkdir()
    out_path = out_dir / "ecu_report.html"

    rc = main([str(sample_a2l), "--format", "html", "--out", str(out_path)])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert out_path.is_file()
    assert list(out_dir.iterdir()) == [out_path]
    size = out_path.stat().st_size
    assert size > 0
    html_text = out_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert expected.project_name in html_text
    assert expected.symbols[0].name in html_text
    _assert_byte_count_in_output(size, captured.out)
    _assert_no_unsafe_chars(captured.out)


def test_cli_export_md_explicit_out(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/2): --format md --out writes valid Markdown atomically and prints byte count."""
    expected = analyze_a2l(sample_a2l)
    out_dir = tmp_path / "md_out"
    out_dir.mkdir()
    out_path = out_dir / "ecu_report.md"

    rc = main([str(sample_a2l), "--format", "md", "--out", str(out_path)])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert out_path.is_file()
    assert list(out_dir.iterdir()) == [out_path]
    size = out_path.stat().st_size
    assert size > 0
    md_text = out_path.read_text(encoding="utf-8")
    assert "# " in md_text
    assert expected.project_name in md_text
    assert expected.symbols[0].name in md_text
    _assert_byte_count_in_output(size, captured.out)
    _assert_no_unsafe_chars(captured.out)


def test_cli_export_csv_explicit_out(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/3): --format csv --out writes parseable CSV matching symbols and prints byte count."""
    expected = analyze_a2l(sample_a2l)
    out_dir = tmp_path / "csv_out"
    out_dir.mkdir()
    out_path = out_dir / "ecu_symbols.csv"

    rc = main([str(sample_a2l), "--format", "csv", "--out", str(out_path)])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert out_path.is_file()
    assert list(out_dir.iterdir()) == [out_path]
    size = out_path.stat().st_size
    assert size > 0
    rows = list(csv.reader(io.StringIO(out_path.read_text(encoding="utf-8"))))
    assert len(rows) == 1 + len(expected.symbols)
    exported_names = {row[0] for row in rows[1:]}
    assert exported_names == {sym.name for sym in expected.symbols}
    _assert_byte_count_in_output(size, captured.out)
    _assert_no_unsafe_chars(captured.out)


def test_cli_export_json_explicit_out(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/4): --format json --out writes strict JSON matching report and prints byte count."""
    expected = analyze_a2l(sample_a2l)
    out_dir = tmp_path / "json_out"
    out_dir.mkdir()
    out_path = out_dir / "ecu_report.json"

    rc = main([str(sample_a2l), "--format", "json", "--out", str(out_path)])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert out_path.is_file()
    assert list(out_dir.iterdir()) == [out_path]
    size = out_path.stat().st_size
    assert size > 0
    parsed = json.loads(
        out_path.read_text(encoding="utf-8"),
        parse_constant=_reject_non_finite_json,
    )
    assert isinstance(parsed, dict)
    assert parsed["filename"] == expected.filename
    assert parsed["asap2_version"] == expected.asap2_version
    assert len(parsed["segments"]) == len(expected.segments)
    assert len(parsed["symbols"]) == len(expected.symbols)
    assert len(parsed["findings"]) == len(expected.findings)
    _assert_byte_count_in_output(size, captured.out)
    _assert_no_unsafe_chars(captured.out)


def test_cli_default_export_path_derivation_and_bounds(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/5): default_export_path bounds stems, normalizes markdown, rejects bad inputs, and drives default CLI exports."""
    # Exact derivation including T-315 and markdown normalization.
    base = Path("/tmp/ecu.a2l")
    assert default_export_path(base, "html") == Path("/tmp/ecu_report.html")
    assert default_export_path(base, "md") == Path("/tmp/ecu_report.md")
    assert default_export_path(base, "markdown") == Path("/tmp/ecu_report.md")
    assert default_export_path(base, "csv") == Path("/tmp/ecu_symbols.csv")
    assert default_export_path(base, "json") == Path("/tmp/ecu_report.json")

    expected_suffixes = {
        "html": "_report.html",
        "md": "_report.md",
        "csv": "_symbols.csv",
        "json": "_report.json",
    }

    # Long 300-char ASCII stem and multibyte UTF-8 stems capped <= 180 stem bytes (<= 255 filename bytes).
    long_stems = (
        "a" * 300,
        "é" * 120,
        "漢" * 100,
    )
    for stem in long_stems:
        long_input = Path("/tmp") / f"{stem}.a2l"
        for fmt, suffix in expected_suffixes.items():
            derived = default_export_path(long_input, fmt)
            assert derived.parent == Path("/tmp")
            assert derived.name.endswith(suffix)
            stem_part = derived.name[: -len(suffix)]
            stem_bytes = stem_part.encode("utf-8")
            name_bytes = derived.name.encode("utf-8")
            assert 1 <= len(stem_bytes) <= 180
            assert len(name_bytes) <= 255
            assert name_bytes.decode("utf-8") == derived.name

    # Invalid formats raise ValueError.
    for bad_fmt in ("xml", "", "txt", None, 123):
        with pytest.raises(ValueError):
            default_export_path(base, bad_fmt)  # type: ignore[arg-type]

    # Invalid input paths (non-Path, empty, dot, dotdot, control/bidi, trailing separator) raise ValueError.
    bad_paths: tuple[Any, ...] = (
        "/tmp/ecu.a2l",
        "/tmp/ecu/",
        None,
        42,
        Path(""),
        Path("."),
        Path(".."),
        Path("/"),
        Path("/tmp/bad\x00name.a2l"),
        Path("/tmp/bad\x07name.a2l"),
        Path("/tmp/bad\x1b[31mname.a2l"),
        Path("/tmp/bad\u202ename.a2l"),
    )
    for bad_path in bad_paths:
        with pytest.raises(ValueError):
            default_export_path(bad_path, "html")

    # End-to-end CLI default output path derivation without --out for all 4 formats.
    for fmt, suffix in expected_suffixes.items():
        case_dir = tmp_path / f"default_{fmt}"
        case_dir.mkdir()
        a2l_path = case_dir / "ecu_unit.a2l"
        a2l_path.write_text(SAMPLE_A2L_TEXT, encoding="utf-8")

        rc = main([str(a2l_path), "--format", fmt])
        captured = capsys.readouterr()

        expected_out = case_dir / f"{a2l_path.stem}{suffix}"
        assert type(rc) is int and rc == 0
        assert captured.err == ""
        assert expected_out.is_file()
        assert sorted(case_dir.iterdir()) == sorted([a2l_path, expected_out])
        size = expected_out.stat().st_size
        assert size > 0
        _assert_byte_count_in_output(size, captured.out)
        _assert_no_unsafe_chars(captured.out)


def test_cli_out_without_format_returns_exit_2(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-002 (R-CLI-002/6): Supplying --out without --format returns int 2 without raising SystemExit."""
    out_path = tmp_path / "orphan.html"
    rc = main([str(sample_a2l), "--out", str(out_path)])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 2
    assert not out_path.exists()
    assert captured.out == ""
    assert captured.err.strip()
    assert "Traceback" not in captured.err
    _assert_no_unsafe_chars(captured.err)


# ---------------------------------------------------------------------------
# R-CLI-003: Standalone CLI strict JSON summary output and bounded size limit
# ---------------------------------------------------------------------------


def test_cli_json_summary_strict_rfc8259_and_synthetic(
    sample_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-003 (R-CLI-003/1): --json-summary and build_json_summary emit strict RFC 8259 JSON without NaN/Infinity."""
    rc = main([str(sample_a2l), "--json-summary"])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert "NaN" not in captured.out
    assert "Infinity" not in captured.out
    parsed = json.loads(captured.out, parse_constant=_reject_non_finite_json)
    assert isinstance(parsed, dict)
    # Re-serialize strictly to guarantee no non-finite values exist anywhere in payload.
    assert json.dumps(parsed, allow_nan=False)

    # Synthetic report with non-finite floats, empty findings, no XCP, and dirty strings/keys.
    synthetic = A2LReport(
        filename="syn\x1b[31m.a2l",
        path="/tmp/syn.a2l",
        size_bytes=128,
        line_count=12,
        parse_ms=float("nan"),
        asap2_version="1.71\x07",
        project_name="PROJ\u202eX",
        module_name="MOD\x1b]0;t\x07Y",
        kind_counts={"MAP\x1b[31m": 2},
        segments=[
            MemorySegmentReport(
                name="FLASH",
                usage="DATA",
                kind="FLASH",
                base=0x80000000,
                size=0x1000,
                end=0x80001000,
                offset=None,
                tag_count=0,
                occupied_bytes=0,
                occupancy_pct=float("inf"),
                overlap_count=0,
                line_start=1,
                line_end=3,
            )
        ],
        protocol=ProtocolReport(),
        findings=[],
    )
    summary = build_json_summary(synthetic)
    serialized = json.dumps(summary, allow_nan=False)
    raw_unicode_json = json.dumps(summary, allow_nan=False, ensure_ascii=False)
    reparsed = json.loads(serialized, parse_constant=_reject_non_finite_json)
    assert set(reparsed.keys()) == REQUIRED_JSON_SUMMARY_KEYS
    assert reparsed["severity_counts"] == {"ERROR": 0, "WARNING": 0, "INFO": 0}
    assert reparsed["has_xcp"] is False
    assert reparsed["finding_count"] == 0
    assert reparsed["segment_count"] == 1
    assert reparsed["filename"] == "syn.a2l"
    assert reparsed["asap2_version"] == "1.71"
    assert reparsed["project_name"] == "PROJX"
    assert reparsed["module_name"] == "MODY"
    assert "\x1b" not in raw_unicode_json
    assert "\x07" not in raw_unicode_json
    assert "\u202e" not in raw_unicode_json
    assert "MAP" in reparsed["kind_counts"]
    assert all(
        "\x1b" not in key and "\x07" not in key and "\u202e" not in key
        for key in reparsed["kind_counts"]
    )

    # Also verify ERROR findings and dirty finding codes are counted and sanitized.
    err_report = A2LReport(
        filename="err.a2l",
        findings=[
            AuditFinding(
                severity="ERROR",
                code="PARSE\x1b[31m_ERR",
                symbol="SYM_1",
                address=None,
                line=5,
                message="bad\x07token",
            )
        ],
    )
    err_summary = build_json_summary(err_report)
    err_unicode = json.dumps(err_summary, allow_nan=False, ensure_ascii=False)
    assert "\x1b" not in err_unicode
    assert "\x07" not in err_unicode
    assert err_summary["severity_counts"] == {"ERROR": 1, "WARNING": 0, "INFO": 0}
    assert err_summary["finding_count"] == 1
    assert err_summary["code_counts"].get("PARSE_ERR") == 1


def test_cli_json_summary_required_keys_and_counts(
    sample_a2l: Path,
    minimal_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-003 (R-CLI-003/2): --json-summary carries exact 17 keys, fixed severity keys, and counts matching analyze_a2l."""
    expected = analyze_a2l(sample_a2l)
    rc = main([str(sample_a2l), "--json-summary"])
    captured = capsys.readouterr()

    assert type(rc) is int and rc == 0
    assert captured.err == ""
    data = json.loads(captured.out, parse_constant=_reject_non_finite_json)
    assert set(data.keys()) == REQUIRED_JSON_SUMMARY_KEYS

    assert data["filename"] == expected.filename
    assert data["asap2_version"] == expected.asap2_version
    assert data["project_name"] == expected.project_name
    assert data["module_name"] == expected.module_name
    assert data["size_bytes"] == expected.size_bytes
    assert data["line_count"] == expected.line_count
    assert data["segment_count"] == len(expected.segments)
    assert data["symbol_count"] == len(expected.symbols)
    assert data["group_count"] == len(expected.groups)
    assert data["function_count"] == len(expected.functions)
    assert data["compu_method_count"] == len(expected.compu_methods)
    assert data["record_layout_count"] == len(expected.record_layouts)
    assert data["finding_count"] == len(expected.findings)

    assert {"ERROR", "WARNING", "INFO"} <= set(data["severity_counts"].keys())
    expected_sev = Counter(f.severity for f in expected.findings)
    assert data["severity_counts"]["ERROR"] == expected_sev.get("ERROR", 0)
    assert data["severity_counts"]["WARNING"] == expected_sev.get("WARNING", 0)
    assert data["severity_counts"]["INFO"] == expected_sev.get("INFO", 0)

    expected_codes = dict(Counter(f.code for f in expected.findings))
    assert data["code_counts"] == expected_codes
    assert data["kind_counts"] == expected.kind_counts
    assert data["has_xcp"] is True

    # Verify has_xcp is False on an A2L with no XCP / IF_DATA blocks.
    rc_min = main([str(minimal_a2l), "--json-summary"])
    captured_min = capsys.readouterr()
    assert type(rc_min) is int and rc_min == 0
    min_data = json.loads(captured_min.out, parse_constant=_reject_non_finite_json)
    assert min_data["has_xcp"] is False
    assert min_data["severity_counts"] == {"ERROR": 0, "WARNING": 0, "INFO": 0}


def test_cli_max_bytes_enforced_on_oversize(
    sample_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-003 (R-CLI-003/3): --max-bytes enforces size limits during A2L loading."""
    file_size = sample_a2l.stat().st_size
    assert file_size > 16

    rc = main([str(sample_a2l), "--max-bytes", "16"])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 1
    assert captured.out == ""
    assert captured.err.strip()
    assert "Traceback" not in captured.err
    _assert_no_unsafe_chars(captured.err)

    # Exact file size and 1 GiB cap succeed cleanly.
    rc_exact = main([str(sample_a2l), "--max-bytes", str(file_size)])
    captured_exact = capsys.readouterr()
    assert type(rc_exact) is int and rc_exact == 0
    assert captured_exact.err == ""

    rc_cap = main([str(sample_a2l), "--max-bytes", str(MAX_CLI_BYTES)])
    captured_cap = capsys.readouterr()
    assert type(rc_cap) is int and rc_cap == 0
    assert captured_cap.err == ""


def test_cli_invalid_or_overflow_max_bytes_returns_exit_2(
    sample_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-003 (R-CLI-003/4): Non-positive, non-integer, and overflowing --max-bytes values return int 2."""
    assert MAX_CLI_BYTES == (1 << 30)

    bad_values = (
        "0",
        "-5",
        "abc",
        str(MAX_CLI_BYTES + 1),
        "99999999999999999999",
    )
    for bad in bad_values:
        rc = main([str(sample_a2l), "--max-bytes", bad])
        captured = capsys.readouterr()
        assert type(rc) is int and rc == 2, f"Expected exit 2 for --max-bytes {bad!r}, got {rc!r}"
        assert captured.out == ""
        assert captured.err.strip()
        assert "Traceback" not in captured.err
        _assert_no_unsafe_chars(captured.err)


# ---------------------------------------------------------------------------
# R-CLI-004: Standalone CLI error sanitization and optional TUI launch
# ---------------------------------------------------------------------------


def test_cli_missing_and_non_regular_file_exit_1_no_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/1): Missing file and non-regular directory return int 1 with zero traceback."""
    missing = tmp_path / "does_not_exist.a2l"
    rc_missing = main([str(missing)])
    cap_missing = capsys.readouterr()
    assert type(rc_missing) is int and rc_missing == 1
    assert cap_missing.out == ""
    assert cap_missing.err.strip()
    assert "Traceback" not in cap_missing.out
    assert "Traceback" not in cap_missing.err
    _assert_no_unsafe_chars(cap_missing.err)

    rc_dir = main([str(tmp_path)])
    cap_dir = capsys.readouterr()
    assert type(rc_dir) is int and rc_dir == 1
    assert cap_dir.out == ""
    assert cap_dir.err.strip()
    assert "Traceback" not in cap_dir.out
    assert "Traceback" not in cap_dir.err
    _assert_no_unsafe_chars(cap_dir.err)


def test_cli_invalid_out_path_exit_1_no_traceback(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/2): Existing directory or NUL-byte --out path returns int 1 with sanitized stderr."""
    existing_dir = tmp_path / "occupied_dir"
    existing_dir.mkdir()
    rc_dir = main([str(sample_a2l), "--format", "html", "--out", str(existing_dir)])
    cap_dir = capsys.readouterr()
    assert type(rc_dir) is int and rc_dir == 1
    assert cap_dir.err.strip()
    assert "Traceback" not in cap_dir.out
    assert "Traceback" not in cap_dir.err
    _assert_no_unsafe_chars(cap_dir.err)

    nul_out = str(tmp_path / "bad\x00out.json")
    rc_nul = main([str(sample_a2l), "--format", "json", "--out", nul_out])
    cap_nul = capsys.readouterr()
    assert type(rc_nul) is int and rc_nul == 1
    assert cap_nul.err.strip()
    assert "Traceback" not in cap_nul.out
    assert "Traceback" not in cap_nul.err
    _assert_no_unsafe_chars(cap_nul.err)


def test_cli_sanitizes_control_chars_in_stderr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/3): ANSI escapes, BEL, bidi, and U+2028 in bad paths or flags are sanitized in stderr."""
    evil_path = str(tmp_path / "missing\x1b[31mRED\x1b[0m\x07\u202e\u2028.a2l")
    rc_path = main([evil_path])
    cap_path = capsys.readouterr()
    assert type(rc_path) is int and rc_path == 1
    assert cap_path.err.strip()
    assert "Traceback" not in cap_path.err
    _assert_no_unsafe_chars(cap_path.err)

    rc_flag = main(["--bogus\x1b[31mRED\x1b[0m\x07\u202e\u2028"])
    cap_flag = capsys.readouterr()
    assert type(rc_flag) is int and rc_flag == 2
    assert cap_flag.err.strip()
    assert "Traceback" not in cap_flag.err
    _assert_no_unsafe_chars(cap_flag.err)


def test_cli_tui_missing_file_validates_before_importing_textual(
    sample_a2l: Path,
    tmp_path: Path,
) -> None:
    """R-CLI-004 (R-CLI-004/4): --tui validates input path, size, and theme before lazily importing Textual."""
    missing = tmp_path / "absent_tui.a2l"
    res_missing = _run_cli_subprocess([str(missing), "--tui"])
    assert res_missing["rc_type"] == "int"
    assert res_missing["rc"] == 1
    assert res_missing["out"] == ""
    assert res_missing["err"].strip()
    assert "Traceback" not in res_missing["err"]
    _assert_no_unsafe_chars(res_missing["err"])
    assert res_missing["after_import"] == []
    assert res_missing["after_run"] == [], (
        f"Textual/host imported despite missing --tui input: {res_missing['after_run']}"
    )

    res_oversize = _run_cli_subprocess([str(sample_a2l), "--tui", "--max-bytes", "16"])
    assert res_oversize["rc_type"] == "int"
    assert res_oversize["rc"] == 1
    assert "Traceback" not in res_oversize["err"]
    assert res_oversize["after_run"] == []

    res_theme = _run_cli_subprocess([str(sample_a2l), "--tui", "--theme", "bogus"])
    assert res_theme["rc_type"] == "int"
    assert res_theme["rc"] in (1, 2)
    assert "Traceback" not in res_theme["err"]
    assert res_theme["after_run"] == []


def test_cli_tui_delegation_and_theme_palettes(
    sample_a2l: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/5): theme_palette_for_name resolves built-in themes and --tui launches A2LStandaloneApp with Ledger palette."""
    expected_keys = set(resolve_palette(None).keys())
    assert len(expected_keys) == 12
    assert set(BUILTIN_THEMES.keys()) == {"corgi", "darkside", "ledger"}

    # BUILTIN_THEMES and inner theme mappings are read-only proxies.
    with pytest.raises(TypeError):
        BUILTIN_THEMES["injected"] = {}  # type: ignore[index]
    for theme_name, theme_map in BUILTIN_THEMES.items():
        assert set(theme_map.keys()) == expected_keys
        with pytest.raises(TypeError):
            theme_map["ground"] = "#000000"  # type: ignore[index]

    # Case-insensitive lookup and fresh copy guarantee.
    for canonical, variants in (
        ("corgi", ("corgi", "CORGI", "Corgi")),
        ("darkside", ("darkside", "DARKSIDE", "DarkSide")),
        ("ledger", ("ledger", "LEDGER", "Ledger")),
    ):
        base_pal = theme_palette_for_name(canonical)
        assert isinstance(base_pal, dict)
        assert set(base_pal.keys()) == expected_keys
        for variant in variants:
            assert theme_palette_for_name(variant) == base_pal

    ledger_pal = theme_palette_for_name("ledger")
    assert ledger_pal["ground"] == "#EAE2D0"
    ledger_pal["ground"] = "#123456"
    assert theme_palette_for_name("ledger")["ground"] == "#EAE2D0"

    for bad_theme in ("bogus", "", "   ", None, 123, True):
        with pytest.raises(ValueError):
            theme_palette_for_name(bad_theme)  # type: ignore[arg-type]

    # Delegate --tui launch with --theme ledger to A2LStandaloneApp.
    launched: list[dict[str, Any]] = []

    class _DummyStandaloneApp:
        def __init__(
            self,
            path: object,
            pal: Mapping[str, str] | None = None,
            *,
            max_bytes: int = DEFAULT_MAX_A2L_BYTES,
            report: A2LReport | None = None,
        ) -> None:
            self.record: dict[str, Any] = {
                "path": path,
                "pal": dict(pal) if pal is not None else None,
                "max_bytes": max_bytes,
                "report": report,
                "ran": False,
            }
            launched.append(self.record)

        def run(self) -> None:
            self.record["ran"] = True

    monkeypatch.setattr("folio_a2l.screen.A2LStandaloneApp", _DummyStandaloneApp)

    rc = main([str(sample_a2l), "--tui", "--theme", "ledger"])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 0
    assert captured.err == ""
    assert len(launched) == 1
    assert launched[0]["ran"] is True
    assert Path(launched[0]["path"]).resolve() == sample_a2l.resolve()
    assert launched[0]["pal"] == theme_palette_for_name("ledger")
    assert launched[0]["pal"]["ground"] == "#EAE2D0"

    # Default --tui without explicit --theme also delegates cleanly.
    rc_default = main([str(sample_a2l), "--tui"])
    captured_default = capsys.readouterr()
    assert type(rc_default) is int and rc_default == 0
    assert captured_default.err == ""
    assert len(launched) == 2
    assert launched[1]["ran"] is True
    assert launched[1]["pal"] is not None
    assert set(launched[1]["pal"].keys()) == expected_keys


def test_cli_tui_missing_screen_dependency_exit_1(
    sample_a2l: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/6): Missing TUI/Textual dependency during --tui launch returns int 1 with sanitized stderr."""
    monkeypatch.setitem(sys.modules, "folio_a2l.screen", None)
    monkeypatch.delattr(folio_a2l, "screen", raising=False)

    rc = main([str(sample_a2l), "--tui"])
    captured = capsys.readouterr()
    assert type(rc) is int and rc == 1
    assert captured.out == ""
    assert captured.err.strip()
    assert "Traceback" not in captured.err
    _assert_no_unsafe_chars(captured.err)


def test_cli_conflicting_flags_return_exit_2(
    sample_a2l: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/7): Conflicting option combinations return int 2 without raising SystemExit."""
    out_file = tmp_path / "conflict.html"
    conflict_cases = (
        [str(sample_a2l), "--tui", "--format", "html"],
        [str(sample_a2l), "--tui", "--out", str(out_file)],
        [str(sample_a2l), "--tui", "--json-summary"],
        [str(sample_a2l), "--format", "html", "--json-summary"],
    )
    for argv in conflict_cases:
        rc = main(argv)
        captured = capsys.readouterr()
        assert type(rc) is int and rc == 2, f"Expected exit 2 for {argv!r}, got {rc!r}"
        assert captured.out == ""
        assert captured.err.strip()
        assert "Traceback" not in captured.err
        _assert_no_unsafe_chars(captured.err)
        assert not out_file.exists()


def test_cli_invalid_args_and_help_return_int_no_systemexit(
    sample_a2l: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-004 (R-CLI-004/8): Invalid flags return int 2 with sanitized stderr and --help returns int 0."""
    invalid_cases = (
        [str(sample_a2l), "--bogus"],
        [],
        [str(sample_a2l), "--format", "xml"],
    )
    for argv in invalid_cases:
        rc = main(argv)
        captured = capsys.readouterr()
        assert type(rc) is int and rc == 2, f"Expected exit 2 for {argv!r}, got {rc!r}"
        assert captured.out == ""
        assert captured.err.strip()
        assert "Traceback" not in captured.err
        _assert_no_unsafe_chars(captured.err)

    rc_help = main(["--help"])
    captured_help = capsys.readouterr()
    assert type(rc_help) is int and rc_help == 0
    assert captured_help.out.strip()
    assert "Traceback" not in captured_help.err
