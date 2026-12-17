"""Blind specification tests for folio-a2l Group A (parse & input guards).

Covers R-A2L-001, R-A2L-002, R-A2L-004, R-A2L-005, R-A2L-006, R-A2L-007,
R-A2L-008, R-A2L-013, R-A2L-014, R-A2L-015, and R-A2L-016 strictly from
01-requirements.md, interfaces.md, and graph.md.
"""

from __future__ import annotations

import builtins
import io
import json
import math
import os
import stat
from pathlib import Path
from typing import Any

import pytest

BIDI_MARKS = (
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
)


def _line_of(text: str, needle: str) -> int:
    """Return 1-based line number of the first line containing needle."""
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"Marker {needle!r} not found in fixture text")


def _write_a2l(
    tmp_path: Path,
    filename: str,
    content: str,
    *,
    bom: bool = False,
) -> Path:
    """Write an A2L test fixture under tmp_path with explicit UTF-8 encoding."""
    target = tmp_path / filename
    if bom:
        target.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
    else:
        target.write_bytes(content.encode("utf-8"))
    return target


def _wrap_a2l(
    module_body: str,
    *,
    version: str = "1 71",
    project_name: str = "DemoProj",
    project_comment: str = "Demo project",
    header_body: str = "",
    module_name: str = "EngineMod",
    mod_common_body: str = "    BYTE_ORDER MSB_LAST",
    mod_par_body: str = "",
) -> str:
    """Build a canonical ASAP2 file wrapping module_body."""
    parts = [
        f"ASAP2_VERSION {version}",
        f'/begin PROJECT {project_name} "{project_comment}"',
    ]
    if header_body:
        parts.append(header_body)
    parts.append(f'  /begin MODULE {module_name} "Primary module"')
    if mod_common_body:
        parts.append('    /begin MOD_COMMON "Common settings"')
        parts.append(mod_common_body)
        parts.append("    /end MOD_COMMON")
    if mod_par_body:
        parts.append('    /begin MOD_PAR "Module parameters"')
        parts.append(mod_par_body)
        parts.append("    /end MOD_PAR")
    if module_body:
        parts.append(module_body)
    parts.append("  /end MODULE")
    parts.append("/end PROJECT")
    return "\n".join(parts) + "\n"


def _by_name(items: list[Any], name: str) -> Any:
    """Lookup an extracted report object by exact name."""
    for item in items:
        if getattr(item, "name", None) == name:
            return item
    available = [getattr(item, "name", repr(item)) for item in items]
    raise AssertionError(f"Expected item {name!r}, found {available!r}")


def _assert_json_safe_tree(obj: Any) -> None:
    """Recursively assert strict RFC 8259 JSON-compatible Python data."""
    assert not isinstance(obj, (Path, set, frozenset)), f"Disallowed type: {type(obj)}"
    if isinstance(obj, float):
        assert math.isfinite(obj), f"Non-finite float found: {obj!r}"
    elif isinstance(obj, dict):
        for key, value in obj.items():
            assert isinstance(key, str), f"Non-str dict key: {key!r}"
            _assert_json_safe_tree(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_json_safe_tree(item)
    else:
        assert obj is None or isinstance(obj, (bool, int, str)), (
            f"Unsupported JSON leaf type: {type(obj)}"
        )


def _assert_clean_controls(
    text: str,
    *,
    allow_newline: bool = False,
    forbidden_substrings: tuple[str, ...] = (),
) -> None:
    """Assert no C0/C1/DEL/ESC/bidi control characters remain in text."""
    for ch in text:
        code = ord(ch)
        if allow_newline and ch == "\n":
            continue
        assert not (0x00 <= code <= 0x1F), f"C0 char U+{code:04X} remained in {text!r}"
        assert not (0x7F <= code <= 0x9F), f"DEL/C1 char U+{code:04X} remained in {text!r}"
        assert ch not in BIDI_MARKS, f"Bidi char U+{code:04X} remained in {text!r}"
    for bad in forbidden_substrings:
        assert bad not in text, f"Forbidden sequence {bad!r} remained in {text!r}"


# ---------------------------------------------------------------------------
# R-A2L-001: Header and project metadata extraction
# ---------------------------------------------------------------------------


def test_metadata_bom_prefixed_file(tmp_path: Path) -> None:
    """Verify R-A2L-001 BOM-prefixed ASAP2 file strips BOM and extracts metadata."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import build_section_tree, extract_metadata, flatten_sections

    a2l = _wrap_a2l(
        "",
        version="1 71",
        project_name="BomProj",
        project_comment="BOM test project",
        module_name="BomMod",
        mod_common_body="      BYTE_ORDER MSB_LAST",
        mod_par_body='      SYSTEM_CONSTANT "K1" "3.5"',
    )
    path = _write_a2l(tmp_path, "bom.a2l", a2l, bom=True)

    report = analyze_a2l(path)
    assert report.asap2_version == "1.71"
    assert "\ufeff" not in report.asap2_version
    assert report.project_name == "BomProj"
    assert report.project_comment == "BOM test project"
    assert report.module_name == "BomMod"
    assert report.mod_common["BYTE_ORDER"] == "MSB_LAST"
    assert "K1 = 3.5" in report.mod_par["system_constants"]

    # T-13 direct contract check on extract_metadata with BOM-prefixed text
    tree, errors, _ = build_section_tree(a2l)
    assert errors == []
    meta = extract_metadata("\ufeff" + a2l, flatten_sections(tree))
    assert meta["asap2_version"] == "1.71"
    assert meta["mod_common"]["BYTE_ORDER"] == "MSB_LAST"
    assert "K1 = 3.5" in meta["mod_par"]["system_constants"]


def test_metadata_plain_utf8_file(tmp_path: Path) -> None:
    """Verify R-A2L-001 plain UTF-8 ASAP2 file without BOM extracts core metadata."""
    from folio_a2l.audit import analyze_a2l

    a2l = _wrap_a2l(
        "",
        version="1 61",
        project_name="PlainProj",
        project_comment="Plain UTF8 project",
        module_name="PlainMod",
    )
    path = _write_a2l(tmp_path, "plain.a2l", a2l, bom=False)

    report = analyze_a2l(path)
    assert report.asap2_version == "1.61"
    assert report.project_name == "PlainProj"
    assert report.project_comment == "Plain UTF8 project"
    assert report.module_name == "PlainMod"
    assert report.filename == "plain.a2l"
    assert report.size_bytes == len(a2l.encode("utf-8"))
    assert report.line_count == len(a2l.splitlines())


def test_strip_comments_and_escaped_quotes(tmp_path: Path) -> None:
    """Verify R-A2L-001 linear comment stripping preserves escaped quotes and token spacing."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import strip_a2l_comments

    # T-8 exact contract
    sample = 'A/*c*/B "keep \\" /* in */" // tail\nC'
    stripped, errors = strip_a2l_comments(sample)
    assert stripped == 'A B "keep \\" /* in */" \nC'
    assert errors == []

    # Multiline block comment preserves newline count and keeps tokens separated
    multiline_src = "TOK1 /* line1\nline2\nline3 */ TOK4\nTOK5"
    stripped_ml, errors_ml = strip_a2l_comments(multiline_src)
    assert errors_ml == []
    assert stripped_ml.count("\n") == multiline_src.count("\n")
    assert "line1" not in stripped_ml
    assert "line2" not in stripped_ml
    assert "line3" not in stripped_ml
    ml_lines = stripped_ml.splitlines()
    assert ml_lines[0].strip() == "TOK1"
    assert ml_lines[2].strip() == "TOK4"
    assert ml_lines[3].strip() == "TOK5"

    # Linear-time check on large comment/quote payload (no catastrophic backtracking)
    large_src = ('TOKEN/*block*/"quoted \\" /* keep */" // line\n') * 500
    large_stripped, large_errors = strip_a2l_comments(large_src)
    assert large_errors == []
    assert large_stripped.count("\n") == large_src.count("\n")
    assert "/*block*/" not in large_stripped

    # End-to-end comment-in-string preservation in analyze_a2l
    a2l = (
        "ASAP2_VERSION/*sep*/1/*sep*/71 // version comment\n"
        '/begin PROJECT CommentProj "Proj /* kept */ desc"\n'
        '  /begin HEADER "Hdr /* kept */ // kept"\n'
        '    VERSION /* inline */ "V3.1"\n'
        "    PROJECT_NO PRJ_99 // trailing\n"
        "  /end HEADER\n"
        '  /begin MODULE Mod1 "M"\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    path = _write_a2l(tmp_path, "comments.a2l", a2l)
    report = analyze_a2l(path)
    assert report.asap2_version == "1.71"
    assert report.project_name == "CommentProj"
    assert "/* kept */" in report.project_comment
    assert "/* kept */" in report.header_comment
    assert "// kept" in report.header_comment
    assert report.header_version == "V3.1"
    assert report.project_no == "PRJ_99"


def test_metadata_full_header_mod_common_and_mod_par(tmp_path: Path) -> None:
    """Verify R-A2L-001 extracts full HEADER, MOD_COMMON alignments, and MOD_PAR system constants."""
    from folio_a2l.audit import analyze_a2l

    header = (
        '  /begin HEADER "Engine ECU header"\n'
        '    VERSION "V2.4"\n'
        "    PROJECT_NO PRJ_2026\n"
        "  /end HEADER"
    )
    mod_common = "\n".join(
        [
            "      BYTE_ORDER MSB_LAST",
            "      DEPOSIT ABSOLUTE",
            "      ALIGNMENT_BYTE 1",
            "      ALIGNMENT_WORD 2",
            "      ALIGNMENT_LONG 4",
            "      ALIGNMENT_FLOAT32_IEEE 4",
        ]
    )
    mod_par = "\n".join(
        [
            '      VERSION "MP_1.0"',
            '      CUSTOMER "AcmeAuto"',
            '      ECU "TC397"',
            '      CPU_TYPE "TriCore"',
            '      SYSTEM_CONSTANT "K1" "3.5"',
            '      SYSTEM_CONSTANT "CYL_COUNT" "4"',
        ]
    )
    a2l = _wrap_a2l(
        "",
        version="1 71",
        project_name="FullHdrProj",
        project_comment="Full header metadata",
        header_body=header,
        module_name="PowertrainMod",
        mod_common_body=mod_common,
        mod_par_body=mod_par,
    )
    path = _write_a2l(tmp_path, "full_header.a2l", a2l)
    report = analyze_a2l(path)

    assert report.asap2_version == "1.71"
    assert report.project_name == "FullHdrProj"
    assert report.header_comment == "Engine ECU header"
    assert report.header_version == "V2.4"
    assert report.project_no == "PRJ_2026"
    assert report.module_name == "PowertrainMod"

    assert report.mod_common["BYTE_ORDER"] == "MSB_LAST"
    assert report.mod_common["DEPOSIT"] == "ABSOLUTE"
    assert report.mod_common["ALIGNMENT_BYTE"] == "1"
    assert report.mod_common["ALIGNMENT_WORD"] == "2"
    assert report.mod_common["ALIGNMENT_LONG"] == "4"
    assert report.mod_common["ALIGNMENT_FLOAT32_IEEE"] == "4"

    assert report.mod_par["VERSION"] == "MP_1.0"
    assert report.mod_par["CUSTOMER"] == "AcmeAuto"
    assert report.mod_par["ECU"] == "TC397"
    assert report.mod_par["CPU_TYPE"] == "TriCore"
    assert "K1 = 3.5" in report.mod_par["system_constants"]
    assert "CYL_COUNT = 4" in report.mod_par["system_constants"]


def test_report_to_dict_strict_json_roundtrip(tmp_path: Path) -> None:
    """Verify R-A2L-001 A2LReport.to_dict serializes cleanly with strict allow_nan=False."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin MEMORY_SEGMENT CAL_FLASH "Cal flash" DATA FLASH INTERN 0x810000 0x1000 -1 -1 -1 -1 -1
    /end MEMORY_SEGMENT
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_HOSTILE_NAN "Hostile non-finite coeffs"
      LINEAR
      "%6.2"
      "u"
      COEFFS_LINEAR NaN Inf
    /end COMPU_METHOD
    /begin CHARACTERISTIC K_Demo "Demo scalar"
      VALUE
      0x810000
      RL_F32
      0
      CM_HOSTILE_NAN
      0.0
      100.0
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body, project_name="Demo", project_comment="JSON roundtrip")
    path = _write_a2l(tmp_path, "json_roundtrip.a2l", a2l)

    report = analyze_a2l(path)
    payload = report.to_dict()

    # T-7 strict RFC 8259 JSON serialization
    raw_json = json.dumps(payload, allow_nan=False)
    decoded = json.loads(raw_json)
    _assert_json_safe_tree(payload)

    assert decoded["project_name"] == "Demo"
    assert decoded["asap2_version"] == "1.71"
    assert decoded["filename"] == "json_roundtrip.a2l"
    assert isinstance(decoded["parse_ms"], (int, float))
    assert math.isfinite(decoded["parse_ms"])
    assert len(decoded["symbols"]) == len(report.symbols) == 1
    assert len(decoded["segments"]) == len(report.segments) == 1
    assert len(decoded["compu_methods"]) == len(report.compu_methods) == 1


# ---------------------------------------------------------------------------
# R-A2L-002: Section tree parsing and counts
# ---------------------------------------------------------------------------


def test_section_tree_flat_block() -> None:
    """Verify R-A2L-002 flat top-level block preserves exact 1-based lines and counts."""
    from folio_a2l.parser import build_section_tree

    text = (
        "ASAP2_VERSION 1 71\n"
        "\n"
        '/begin HEADER "Flat header"\n'
        '  VERSION "1.0"\n'
        "  PROJECT_NO P1\n"
        "/end HEADER\n"
    )
    tree, errors, counts = build_section_tree(text)

    assert errors == []
    assert len(tree) == 1
    node = tree[0]
    assert node["name"] == "HEADER"
    assert node["line_start"] == _line_of(text, "/begin HEADER")
    assert node["line_end"] == _line_of(text, "/end HEADER")
    assert node["children"] == []
    assert any('VERSION "1.0"' in line for line in node["lines"])
    assert counts == {"HEADER": 1}


def test_section_tree_nested_no_duplication_and_flatten() -> None:
    """Verify R-A2L-002 nested sections preserve lines, avoid body duplication, and flatten pre-order."""
    from folio_a2l.parser import build_section_tree, flatten_sections

    text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT NestedProj "Root"\n'
        "  PROJ_OWN_MARKER\n"
        '  /begin HEADER "Hdr"\n'
        "    HEADER_ONLY_MARKER\n"
        "  /end HEADER\n"
        '  /begin MODULE MainMod "Mod"\n'
        "    MODULE_ONLY_MARKER\n"
        '    /begin MOD_COMMON "Common"\n'
        "      MOD_COMMON_ONLY_MARKER\n"
        "    /end MOD_COMMON\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    tree, errors, counts = build_section_tree(text)

    assert errors == []
    assert len(tree) == 1
    proj = tree[0]
    assert proj["name"] == "PROJECT"
    assert proj["line_start"] == _line_of(text, "/begin PROJECT")
    assert proj["line_end"] == _line_of(text, "/end PROJECT")

    assert [child["name"] for child in proj["children"]] == ["HEADER", "MODULE"]
    hdr, mod = proj["children"]
    assert hdr["line_start"] == _line_of(text, "/begin HEADER")
    assert hdr["line_end"] == _line_of(text, "/end HEADER")
    assert mod["line_start"] == _line_of(text, "/begin MODULE")
    assert mod["line_end"] == _line_of(text, "/end MODULE")

    assert [child["name"] for child in mod["children"]] == ["MOD_COMMON"]
    mc = mod["children"][0]
    assert mc["line_start"] == _line_of(text, "/begin MOD_COMMON")
    assert mc["line_end"] == _line_of(text, "/end MOD_COMMON")

    # Ancestors must NOT duplicate child body lines
    proj_body = "\n".join(proj["lines"])
    hdr_body = "\n".join(hdr["lines"])
    mod_body = "\n".join(mod["lines"])
    mc_body = "\n".join(mc["lines"])

    assert "PROJ_OWN_MARKER" in proj_body
    assert "HEADER_ONLY_MARKER" in hdr_body
    assert "HEADER_ONLY_MARKER" not in proj_body
    assert "MODULE_ONLY_MARKER" in mod_body
    assert "MODULE_ONLY_MARKER" not in proj_body
    assert "MOD_COMMON_ONLY_MARKER" in mc_body
    assert "MOD_COMMON_ONLY_MARKER" not in mod_body
    assert "MOD_COMMON_ONLY_MARKER" not in proj_body

    # T-12 pre-order DFS flatten
    flat = flatten_sections(tree)
    assert [node["name"] for node in flat] == [
        "PROJECT",
        "HEADER",
        "MODULE",
        "MOD_COMMON",
    ]
    assert counts == {"PROJECT": 1, "HEADER": 1, "MODULE": 1, "MOD_COMMON": 1}


def test_section_tree_ignores_quoted_delimiters() -> None:
    """Verify R-A2L-002 ignores /begin and /end delimiters inside double-quoted strings."""
    from folio_a2l.parser import build_section_tree

    # T-10 contract including escaped quote before /end
    text = (
        '/begin PROJECT QuoteProj "Root"\n'
        '  /begin MODULE QuoteMod "see /end MODULE"\n'
        '    ANNOTATION_TEXT "/begin FAKE_CHILD inside quotes"\n'
        '    ANNOTATION_TEXT "escaped \\" /end MODULE still quoted"\n'
        "    REAL_END_ANCHOR\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    tree, errors, counts = build_section_tree(text)

    assert errors == []
    assert len(tree) == 1
    proj = tree[0]
    assert [child["name"] for child in proj["children"]] == ["MODULE"]
    mod = proj["children"][0]
    assert mod["children"] == []
    assert mod["line_start"] == _line_of(text, "/begin MODULE")
    assert mod["line_end"] == _line_of(text, "REAL_END_ANCHOR") + 1
    assert "FAKE_CHILD" not in counts
    assert counts == {"PROJECT": 1, "MODULE": 1}


def test_section_tree_multi_block_counts(tmp_path: Path) -> None:
    """Verify R-A2L-002 tallies frequency counts across repeated section kinds."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import build_section_tree

    body = """
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ID "Id"
      IDENTICAL "%4.0" ""
    /end COMPU_METHOD
    /begin CHARACTERISTIC C_One "c1"
      VALUE 0x810000 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Two "c2"
      VALUE 0x810004 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Three "c3"
      VALUE 0x810008 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin MEASUREMENT M_One "m1"
      UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin MEASUREMENT M_Two "m2"
      UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x16004
    /end MEASUREMENT
    """
    header = '  /begin HEADER "Multi"\n    VERSION "1"\n  /end HEADER'
    a2l = _wrap_a2l(body, header_body=header, mod_common_body="")
    path = _write_a2l(tmp_path, "multi.a2l", a2l)

    _, errors, tree_counts = build_section_tree(a2l)
    assert errors == []
    expected = {
        "PROJECT": 1,
        "HEADER": 1,
        "MODULE": 1,
        "RECORD_LAYOUT": 1,
        "COMPU_METHOD": 1,
        "CHARACTERISTIC": 3,
        "MEASUREMENT": 2,
    }
    assert tree_counts == expected

    report = analyze_a2l(path)
    assert report.section_counts == expected


# ---------------------------------------------------------------------------
# R-A2L-004: Characteristic symbol extraction
# ---------------------------------------------------------------------------


def test_characteristic_value_scalar(tmp_path: Path) -> None:
    """Verify R-A2L-004 VALUE scalar characteristic fields and effective byte order."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES

    body = """
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_GAIN "Torque gain"
      IDENTICAL "%6.2" "Nm"
    /end COMPU_METHOD
    /begin CHARACTERISTIC K_Gain "Scalar gain"
      VALUE
      0x810000
      RL_F32
      0
      CM_GAIN
      0.0
      100.0
      PHYS_UNIT "Nm"
      BYTE_ORDER MSB_FIRST
      READ_ONLY
      DISPLAY_IDENTIFIER "DISP_GAIN"
      SYMBOL_LINK "g_gain" 0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_DefaultEndian "Inherits MOD_COMMON byte order"
      VALUE
      0x810010
      RL_F32
      0
      CM_GAIN
      -10.0
      10.0
      PHYS_UNIT "Nm"
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body, mod_common_body="      BYTE_ORDER MSB_LAST")
    report = analyze_a2l(_write_a2l(tmp_path, "char_value.a2l", a2l))

    k_gain = _by_name(report.symbols, "K_Gain")
    k_def = _by_name(report.symbols, "K_DefaultEndian")

    assert k_gain.section == "CHARACTERISTIC"
    assert k_gain.kind == "VALUE"
    assert k_gain.address == 0x810000
    assert k_gain.length == 4
    assert k_gain.record_layout == "RL_F32"
    assert k_gain.compu_method == "CM_GAIN"
    assert bool(k_gain.datatype.strip())
    assert float(k_gain.lower_limit) == 0.0
    assert float(k_gain.upper_limit) == 100.0
    assert k_gain.unit == "Nm"
    assert k_gain.description == "Scalar gain"
    assert (
        "MSB_FIRST" in k_gain.endian.upper()
        or "BIG" in k_gain.endian.upper()
        or k_gain.endian.upper() == "BE"
    )
    assert (
        "MSB_LAST" in k_def.endian.upper()
        or "LITTLE" in k_def.endian.upper()
        or k_def.endian.upper() == "LE"
    )
    assert k_gain.endian != k_def.endian
    assert "K_Gain" in k_gain.raw_snippet
    assert len(k_gain.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES
    assert len(k_gain.raw_snippet) <= MAX_SNIPPET_CHARS


def test_characteristic_curve_with_axis_descr(tmp_path: Path) -> None:
    """Verify R-A2L-004 CURVE characteristic extracts AXIS_DESCR summary and axis_compu_refs."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS

    # T-16 contract
    axis_pts = 8
    elem_bytes = 2
    body = f"""
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_TORQUE "Torque"
      IDENTICAL "%6.1" "Nm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_RPM "Engine RPM"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin CHARACTERISTIC T_TorqueCurve "Torque curve"
      CURVE
      0x810300
      RL_U16
      0
      CM_TORQUE
      -50.0
      400.0
      PHYS_UNIT "Nm"
      /begin AXIS_DESCR
        STD_AXIS
        N_Engine
        CM_RPM
        {axis_pts}
        0.0
        8000.0
      /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "char_curve.a2l", a2l))

    curve = _by_name(report.symbols, "T_TorqueCurve")
    assert curve.section == "CHARACTERISTIC"
    assert curve.kind == "CURVE"
    assert curve.address == 0x810300
    assert curve.length is not None and curve.length >= axis_pts * elem_bytes
    assert curve.compu_method == "CM_TORQUE"
    assert curve.record_layout == "RL_U16"
    assert len(curve.axes) == 1
    assert bool(curve.axes[0].strip())
    assert any(tok in curve.axes[0] for tok in ("N_Engine", "STD_AXIS", str(axis_pts)))
    assert curve.axis_compu_refs == ("CM_RPM",)
    assert len(curve.raw_snippet) <= MAX_SNIPPET_CHARS


def test_characteristic_map_cuboid_and_hypercube(tmp_path: Path) -> None:
    """Verify R-A2L-004 MAP, CUBOID, and CUBE_4 characteristics extract multi-axis metadata."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_FUEL "Fuel"
      IDENTICAL "%6.2" "mg"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_RPM "RPM"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_LOAD "Load"
      IDENTICAL "%6.1" "%"
    /end COMPU_METHOD
    /begin CHARACTERISTIC M_FuelMap "2D fuel map"
      MAP
      0x810400
      RL_U16
      0
      CM_FUEL
      0.0
      100.0
      PHYS_UNIT "mg"
      /begin AXIS_DESCR
        STD_AXIS N_Engine CM_RPM 4 0.0 8000.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS M_Load CM_LOAD 3 0.0 100.0
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC C_Cuboid3D "3D cuboid"
      CUBOID
      0x810500
      RL_U16
      0
      CM_FUEL
      0.0
      100.0
      /begin AXIS_DESCR
        STD_AXIS Ax1 CM_RPM 2 0.0 100.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS Ax2 CM_LOAD 2 0.0 100.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS Ax3 CM_FUEL 2 0.0 100.0
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC H_Cube4D "4D hypercube"
      CUBE_4
      0x810600
      RL_U16
      0
      CM_FUEL
      0.0
      100.0
      /begin AXIS_DESCR
        STD_AXIS Ax1 CM_RPM 2 0.0 100.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS Ax2 CM_LOAD 2 0.0 100.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS Ax3 CM_FUEL 2 0.0 100.0
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS Ax4 CM_RPM 2 0.0 100.0
      /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "char_map.a2l", a2l))

    fuel_map = _by_name(report.symbols, "M_FuelMap")
    assert fuel_map.kind == "MAP"
    assert fuel_map.address == 0x810400
    assert fuel_map.length is not None and fuel_map.length >= 4 * 3 * 2
    assert len(fuel_map.axes) == 2
    assert fuel_map.axis_compu_refs == ("CM_RPM", "CM_LOAD")

    cuboid = _by_name(report.symbols, "C_Cuboid3D")
    assert cuboid.kind == "CUBOID"
    assert cuboid.address == 0x810500
    assert len(cuboid.axes) == 3
    assert cuboid.length is not None and cuboid.length >= 2 * 2 * 2 * 2

    cube4 = _by_name(report.symbols, "H_Cube4D")
    assert cube4.kind == "CUBE_4"
    assert cube4.address == 0x810600
    assert len(cube4.axes) == 4
    assert cube4.length is not None and cube4.length >= 2 * 2 * 2 * 2 * 2


def test_characteristic_val_blk_array(tmp_path: Path) -> None:
    """Verify R-A2L-004 VAL_BLK array characteristic computes byte length from element count."""
    from folio_a2l.audit import analyze_a2l

    count = 8
    elem_bytes = 2
    body = f"""
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RAW "Raw"
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
    /begin CHARACTERISTIC A_Limits "Array of 8 limits"
      VAL_BLK
      0x810700
      RL_U16
      0
      CM_RAW
      0.0
      1000.0
      NUMBER {count}
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "char_val_blk.a2l", a2l))

    arr = _by_name(report.symbols, "A_Limits")
    assert arr.section == "CHARACTERISTIC"
    assert arr.kind == "VAL_BLK"
    assert arr.address == 0x810700
    assert arr.length == count * elem_bytes
    assert arr.record_layout == "RL_U16"


def test_characteristic_ascii_string(tmp_path: Path) -> None:
    """Verify R-A2L-004 ASCII string characteristic computes byte length from NUMBER."""
    from folio_a2l.audit import analyze_a2l

    num_chars = 16
    body = f"""
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC S_PartNo "Calibration part number"
      ASCII
      0x810800
      RL_U8
      0
      NO_COMPU_METHOD
      0
      255
      NUMBER {num_chars}
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "char_ascii.a2l", a2l))

    s_part = _by_name(report.symbols, "S_PartNo")
    assert s_part.section == "CHARACTERISTIC"
    assert s_part.kind == "ASCII"
    assert s_part.address == 0x810800
    assert s_part.length == num_chars
    assert s_part.record_layout == "RL_U8"


def test_characteristic_snippet_line_and_char_caps(tmp_path: Path) -> None:
    """Verify R-A2L-004 caps raw A2L snippets at 24 lines and 4096 characters."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES

    long_desc = "X" * 5000
    extra_lines = "\n".join(f'          "note line {i:02d}"' for i in range(1, 36))
    body = f"""
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Wide "{long_desc}"
      VALUE
      0x810900
      RL_U8
      0
      NO_COMPU_METHOD
      0
      255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Tall "Tall characteristic block"
      VALUE
      0x810910
      RL_U8
      0
      NO_COMPU_METHOD
      0
      255
      /begin ANNOTATION
        /begin ANNOTATION_TEXT
{extra_lines}
        /end ANNOTATION_TEXT
      /end ANNOTATION
    /end CHARACTERISTIC
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "char_snippet_caps.a2l", a2l))

    k_wide = _by_name(report.symbols, "K_Wide")
    k_tall = _by_name(report.symbols, "K_Tall")

    assert len(k_wide.raw_snippet) > 0
    assert len(k_wide.raw_snippet) <= MAX_SNIPPET_CHARS
    assert len(k_wide.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES

    assert len(k_tall.raw_snippet) > 0
    assert len(k_tall.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES
    assert len(k_tall.raw_snippet) <= MAX_SNIPPET_CHARS


# ---------------------------------------------------------------------------
# R-A2L-005: Measurement and axis-points extraction
# ---------------------------------------------------------------------------


def test_measurement_with_ecu_address(tmp_path: Path) -> None:
    """Verify R-A2L-005 extracts MEASUREMENT address, datatype, byte length, limits, unit, and bounded snippet."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES

    huge_desc = "M" * 5000
    body = f"""
    /begin COMPU_METHOD CM_RPM "Engine RPM"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin MEASUREMENT M_EngineSpeed "Engine speed signal"
      UWORD
      CM_RPM
      1
      0
      0.0
      8000.0
      ECU_ADDRESS 0x16000
      PHYS_UNIT "rpm"
    /end MEASUREMENT
    /begin MEASUREMENT M_HugeSnippet "{huge_desc}"
      ULONG
      CM_RPM
      1
      0
      0.0
      1000.0
      ECU_ADDRESS 0x16010
    /end MEASUREMENT
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "meas_basic.a2l", a2l))

    meas = _by_name(report.symbols, "M_EngineSpeed")
    assert meas.section == "MEASUREMENT"
    assert meas.address == 0x16000
    assert meas.datatype == "UWORD"
    assert meas.length == 2
    assert float(meas.lower_limit) == 0.0
    assert float(meas.upper_limit) == 8000.0
    assert meas.unit == "rpm"
    assert meas.compu_method == "CM_RPM"
    assert meas.description == "Engine speed signal"
    assert len(meas.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES
    assert len(meas.raw_snippet) <= MAX_SNIPPET_CHARS

    huge = _by_name(report.symbols, "M_HugeSnippet")
    assert huge.length == 4
    assert len(huge.raw_snippet) <= MAX_SNIPPET_CHARS


def test_measurement_with_matrix_dim(tmp_path: Path) -> None:
    """Verify R-A2L-005 MEASUREMENT UWORD with MATRIX_DIM 4 2 computes 16-byte length."""
    from folio_a2l.audit import analyze_a2l

    # T-17 contract
    dim_x, dim_y, uword_bytes = 4, 2, 2
    body = f"""
    /begin COMPU_METHOD CM_RAW "Raw"
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
    /begin MEASUREMENT M_MatrixSig "2D sensor matrix"
      UWORD
      CM_RAW
      1
      0
      0.0
      65535.0
      ECU_ADDRESS 0x16020
      MATRIX_DIM {dim_x} {dim_y}
      PHYS_UNIT "cnt"
    /end MEASUREMENT
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "meas_matrix.a2l", a2l))

    meas = _by_name(report.symbols, "M_MatrixSig")
    assert meas.section == "MEASUREMENT"
    assert meas.address == 0x16020
    assert meas.datatype == "UWORD"
    assert meas.length == dim_x * dim_y * uword_bytes


def test_shared_axis_pts_extraction(tmp_path: Path) -> None:
    """Verify R-A2L-005 extracts shared AXIS_PTS with address, length, conversion, limits, and bounded snippet."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES

    max_pts = 16
    elem_bytes = 2
    body = f"""
    /begin RECORD_LAYOUT RL_AXIS_U16
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "Engine RPM"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin AXIS_PTS AX_RpmShared "Shared RPM axis"
      0x810500
      M_EngineSpeed
      RL_AXIS_U16
      0
      CM_RPM
      {max_pts}
      0.0
      8000.0
      PHYS_UNIT "rpm"
    /end AXIS_PTS
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "axis_pts.a2l", a2l))

    axis = _by_name(report.symbols, "AX_RpmShared")
    assert axis.section == "AXIS_PTS"
    assert axis.address == 0x810500
    assert axis.length == max_pts * elem_bytes
    assert axis.record_layout == "RL_AXIS_U16"
    assert axis.compu_method == "CM_RPM"
    assert float(axis.lower_limit) == 0.0
    assert float(axis.upper_limit) == 8000.0
    assert axis.unit == "rpm"
    assert axis.description == "Shared RPM axis"
    assert "AX_RpmShared" in axis.raw_snippet
    assert len(axis.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES
    assert len(axis.raw_snippet) <= MAX_SNIPPET_CHARS


# ---------------------------------------------------------------------------
# R-A2L-006: Group and function hierarchy linking
# ---------------------------------------------------------------------------


def test_hierarchy_root_group_and_reverse_links(tmp_path: Path) -> None:
    """Verify R-A2L-006 root GROUP extracts ROOT flag, member lists, and reverse symbol links."""
    from folio_a2l.audit import analyze_a2l

    # T-18 group contract
    body = """
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Gain "Gain"
      VALUE 0x810000 RL_F32 0 NO_COMPU_METHOD 0.0 10.0
    /end CHARACTERISTIC
    /begin MEASUREMENT M_Speed "Speed"
      UWORD NO_COMPU_METHOD 1 0 0.0 8000.0
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin GROUP G_Root "Root calibration group"
      ROOT
      /begin REF_CHARACTERISTIC
        K_Gain
      /end REF_CHARACTERISTIC
      /begin REF_MEASUREMENT
        M_Speed
      /end REF_MEASUREMENT
    /end GROUP
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "hier_root.a2l", a2l))

    g_root = _by_name(report.groups, "G_Root")
    assert g_root.kind == "GROUP"
    assert g_root.is_root is True
    assert g_root.description == "Root calibration group"
    assert "K_Gain" in g_root.ref_chars
    assert "M_Speed" in g_root.ref_meas

    k_gain = _by_name(report.symbols, "K_Gain")
    m_speed = _by_name(report.symbols, "M_Speed")
    assert "G_Root" in k_gain.groups
    assert "G_Root" in m_speed.groups


def test_hierarchy_nested_subgroup(tmp_path: Path) -> None:
    """Verify R-A2L-006 nested SUB_GROUP links parent to non-root child and attaches child symbols."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Sub "Subgroup param"
      VALUE 0x810004 RL_F32 0 NO_COMPU_METHOD 0.0 10.0
    /end CHARACTERISTIC
    /begin GROUP G_Root "Top group"
      ROOT
      /begin SUB_GROUP
        G_Child
      /end SUB_GROUP
    /end GROUP
    /begin GROUP G_Child "Nested child group"
      /begin REF_CHARACTERISTIC
        K_Sub
      /end REF_CHARACTERISTIC
    /end GROUP
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "hier_sub.a2l", a2l))

    g_root = _by_name(report.groups, "G_Root")
    g_child = _by_name(report.groups, "G_Child")
    assert g_root.is_root is True
    assert g_root.children == ("G_Child",)
    assert g_child.is_root is False
    assert "K_Sub" in g_child.ref_chars

    k_sub = _by_name(report.symbols, "K_Sub")
    assert "G_Child" in k_sub.groups
    assert "G_Root" not in k_sub.groups


def test_hierarchy_function_with_def_in_out_members(tmp_path: Path) -> None:
    """Verify R-A2L-006 FUNCTION links SUB_FUNCTION, DEF/REF chars, IN/OUT meas, and reverse symbol links."""
    from folio_a2l.audit import analyze_a2l

    # T-18 function contract
    body = """
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_Gain "Defined char"
      VALUE 0x810000 RL_F32 0 NO_COMPU_METHOD 0.0 10.0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Ref "Referenced char"
      VALUE 0x810004 RL_F32 0 NO_COMPU_METHOD 0.0 10.0
    /end CHARACTERISTIC
    /begin MEASUREMENT M_In "Input signal"
      UWORD NO_COMPU_METHOD 1 0 0.0 100.0
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin MEASUREMENT M_Out "Output signal"
      UWORD NO_COMPU_METHOD 1 0 0.0 100.0
      ECU_ADDRESS 0x16004
    /end MEASUREMENT
    /begin FUNCTION F_Ctrl "Torque controller"
      /begin SUB_FUNCTION
        F_Sub
      /end SUB_FUNCTION
      /begin DEF_CHARACTERISTIC
        K_Gain
      /end DEF_CHARACTERISTIC
      /begin REF_CHARACTERISTIC
        K_Ref
      /end REF_CHARACTERISTIC
      /begin IN_MEASUREMENT
        M_In
      /end IN_MEASUREMENT
      /begin OUT_MEASUREMENT
        M_Out
      /end OUT_MEASUREMENT
    /end FUNCTION
    /begin FUNCTION F_Sub "Sub controller"
    /end FUNCTION
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "hier_func.a2l", a2l))

    f_ctrl = _by_name(report.functions, "F_Ctrl")
    assert f_ctrl.kind == "FUNCTION"
    assert f_ctrl.description == "Torque controller"
    assert "F_Sub" in f_ctrl.children
    assert "K_Gain" in f_ctrl.def_chars
    assert "K_Ref" in f_ctrl.ref_chars
    assert "M_In" in f_ctrl.in_meas
    assert "M_Out" in f_ctrl.out_meas

    for sym_name in ("K_Gain", "K_Ref", "M_In", "M_Out"):
        sym = _by_name(report.symbols, sym_name)
        assert "F_Ctrl" in sym.functions, f"Missing reverse function link on {sym_name}"


# ---------------------------------------------------------------------------
# R-A2L-007: Conversions and record layouts extraction
# ---------------------------------------------------------------------------


def test_compu_method_identical(tmp_path: Path) -> None:
    """Verify R-A2L-007 extracts IDENTICAL COMPU_METHOD summary and symbol reference count."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin COMPU_METHOD CM_IDENT "Identity"
      IDENTICAL
      "%6.0"
      "cnt"
    /end COMPU_METHOD
    /begin MEASUREMENT M_Cnt "Counter"
      UWORD CM_IDENT 1 0 0 65535
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_ident.a2l", _wrap_a2l(body)))

    cm = _by_name(report.compu_methods, "CM_IDENT")
    assert cm.conversion_type == "IDENTICAL"
    assert cm.format_str == "%6.0"
    assert cm.unit == "cnt"
    assert bool(cm.formula_summary.strip())
    assert cm.ref_count == 1
    assert cm.unused is False


def test_compu_method_linear(tmp_path: Path) -> None:
    """Verify R-A2L-007 extracts LINEAR COMPU_METHOD formula summary and reference count."""
    from folio_a2l.audit import analyze_a2l

    # T-15 linear contract
    body = """
    /begin COMPU_METHOD CM_LIN "Linear scale"
      LINEAR
      "%6.2"
      "degC"
      COEFFS_LINEAR 2.5 -10
    /end COMPU_METHOD
    /begin MEASUREMENT M_T1 "Temp 1"
      SWORD CM_LIN 1 0 -40 150
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    /begin MEASUREMENT M_T2 "Temp 2"
      SWORD CM_LIN 1 0 -40 150
      ECU_ADDRESS 0x16004
    /end MEASUREMENT
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_linear.a2l", _wrap_a2l(body)))

    cm = _by_name(report.compu_methods, "CM_LIN")
    assert cm.conversion_type == "LINEAR"
    assert cm.unit == "degC"
    assert "2.5" in cm.formula_summary
    assert "-10" in cm.formula_summary
    assert "raw" in cm.formula_summary.lower()
    assert cm.ref_count == 2
    assert cm.unused is False


def test_compu_method_rat_func(tmp_path: Path) -> None:
    """Verify R-A2L-007 extracts RAT_FUNC COMPU_METHOD formula summary and reference count."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin COMPU_METHOD CM_RAT "Rational speed"
      RAT_FUNC
      "%6.2"
      "rpm"
      COEFFS 0 4 0 0 0 1
    /end COMPU_METHOD
    /begin MEASUREMENT M_Rpm "Speed"
      UWORD CM_RAT 1 0 0 8000
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_rat.a2l", _wrap_a2l(body)))

    cm = _by_name(report.compu_methods, "CM_RAT")
    assert cm.conversion_type == "RAT_FUNC"
    assert cm.format_str == "%6.2"
    assert cm.unit == "rpm"
    assert bool(cm.formula_summary.strip())
    assert any(tok in cm.formula_summary for tok in ("0.25", "4", "raw", "phys"))
    assert cm.ref_count == 1
    assert cm.unused is False


def test_compu_method_form(tmp_path: Path) -> None:
    """Verify R-A2L-007 extracts FORM COMPU_METHOD FORMULA expression and reference count."""
    from folio_a2l.audit import analyze_a2l

    expr = "X1 * 0.1 + 101.325"
    body = f"""
    /begin COMPU_METHOD CM_FORM "Barometric formula"
      FORM
      "%6.3"
      "kPa"
      /begin FORMULA
        "{expr}"
      /end FORMULA
    /end COMPU_METHOD
    /begin MEASUREMENT M_Press "Pressure"
      UWORD CM_FORM 1 0 0 300
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_form.a2l", _wrap_a2l(body)))

    cm = _by_name(report.compu_methods, "CM_FORM")
    assert cm.conversion_type == "FORM"
    assert cm.unit == "kPa"
    assert expr in cm.formula_summary
    assert cm.ref_count == 1
    assert cm.unused is False


def test_compu_method_tab_verb_with_entries(tmp_path: Path) -> None:
    """Verify R-A2L-007 links TAB_VERB COMPU_METHOD with COMPU_VTAB enum entries."""
    from folio_a2l.audit import analyze_a2l

    # T-15 TAB_VERB contract
    body = """
    /begin COMPU_VTAB VT_MODE "Operating mode"
      TAB_VERB
      3
      0 "OFF"
      1 "IDLE"
      2 "RUN"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_MODE "Mode conversion"
      TAB_VERB
      "%4.0"
      ""
      COMPU_TAB_REF VT_MODE
    /end COMPU_METHOD
    /begin MEASUREMENT M_Mode "Mode state"
      UBYTE CM_MODE 1 0 0 2
      ECU_ADDRESS 0x16000
    /end MEASUREMENT
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_tab_verb.a2l", _wrap_a2l(body)))

    cm = _by_name(report.compu_methods, "CM_MODE")
    assert cm.conversion_type == "TAB_VERB"
    assert cm.tab_ref == "VT_MODE"
    assert len(cm.tab_entries) == 3
    joined = " ".join(cm.tab_entries)
    assert "OFF" in joined
    assert "IDLE" in joined
    assert "RUN" in joined
    assert cm.ref_count == 1
    assert cm.unused is False


def test_compu_method_axis_descr_ref_counted(tmp_path: Path) -> None:
    """Verify R-A2L-007 counts conversion references originating solely from AXIS_DESCR."""
    from folio_a2l.audit import analyze_a2l

    body = """
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_PRIMARY "Curve output"
      IDENTICAL "%6.1" "Nm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_AXIS_ONLY "Axis-only conversion"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_NEVER_USED "Orphan conversion"
      IDENTICAL "%6.0" "u"
    /end COMPU_METHOD
    /begin CHARACTERISTIC T_Curve "Curve referencing axis conversion"
      CURVE
      0x810300
      RL_U16
      0
      CM_PRIMARY
      0.0
      100.0
      /begin AXIS_DESCR
        STD_AXIS
        N_Engine
        CM_AXIS_ONLY
        8
        0.0
        8000.0
      /end AXIS_DESCR
    /end CHARACTERISTIC
    """
    report = analyze_a2l(_write_a2l(tmp_path, "cm_axis_ref.a2l", _wrap_a2l(body)))

    cm_axis = _by_name(report.compu_methods, "CM_AXIS_ONLY")
    cm_orphan = _by_name(report.compu_methods, "CM_NEVER_USED")
    assert cm_axis.ref_count == 1
    assert cm_axis.unused is False
    assert cm_orphan.ref_count == 0
    assert cm_orphan.unused is True


def test_record_layout_with_ref_count(tmp_path: Path) -> None:
    """Verify R-A2L-007 extracts RECORD_LAYOUT deposit summary, fields, snippet, and ref_count."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES

    body = """
    /begin RECORD_LAYOUT RL_MAP_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UNUSED
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC K_One "First"
      VALUE 0x810000 RL_MAP_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    /begin CHARACTERISTIC K_Two "Second"
      VALUE 0x810004 RL_MAP_U16 0 NO_COMPU_METHOD 0 100
    /end CHARACTERISTIC
    """
    report = analyze_a2l(_write_a2l(tmp_path, "rl_refs.a2l", _wrap_a2l(body)))

    rl = _by_name(report.record_layouts, "RL_MAP_U16")
    rl_unused = _by_name(report.record_layouts, "RL_UNUSED")

    assert bool(rl.deposit_summary.strip())
    assert len(rl.fields) >= 2
    assert any("FNC_VALUES" in field for field in rl.fields)
    assert any("AXIS_PTS_X" in field for field in rl.fields)
    assert rl.ref_count == 2
    assert rl.unused is False
    assert "RL_MAP_U16" in rl.raw_snippet
    assert len(rl.raw_snippet.splitlines()) <= MAX_SNIPPET_LINES
    assert len(rl.raw_snippet) <= MAX_SNIPPET_CHARS

    assert rl_unused.ref_count == 0
    assert rl_unused.unused is True


# ---------------------------------------------------------------------------
# R-A2L-008: Protocol and advanced ASAP2 1.7 extraction
# ---------------------------------------------------------------------------


def test_protocol_xcp_can_baudrate_and_layer(tmp_path: Path) -> None:
    """Verify R-A2L-008 extracts XCP_ON_CAN IDs, decimal baudrate, and PROTOCOL_LAYER summary."""
    from folio_a2l.audit import analyze_a2l

    # T-19 XCP_ON_CAN contract
    body = """
    /begin IF_DATA XCP
      /begin PROTOCOL_LAYER
        0x0100
        0x07D0
        0x2710
        0x0000
        0x0000
        0x0000
        0x0000
        0x0000
        0x08
        0x08
        BYTE_ORDER_MSB_LAST
        ADDRESS_GRANULARITY_BYTE
      /end PROTOCOL_LAYER
      /begin XCP_ON_CAN
        0x0100
        CAN_ID_BROADCAST 0x100
        CAN_ID_MASTER 0x554
        CAN_ID_SLAVE 0x555
        BAUDRATE 0x7A120
        SAMPLE_POINT 0x4B
      /end XCP_ON_CAN
    /end IF_DATA
    """
    report = analyze_a2l(_write_a2l(tmp_path, "proto_xcp.a2l", _wrap_a2l(body)))

    proto = report.protocol
    assert proto.if_data_count == 1
    assert proto.xcp_can["BAUDRATE"] == "500,000 bps (0x7A120)"
    assert "554" in proto.xcp_can["CAN_ID_MASTER"].lower()
    assert "555" in proto.xcp_can["CAN_ID_SLAVE"].lower()
    assert "100" in proto.xcp_can["CAN_ID_BROADCAST"].lower()
    assert bool(proto.protocol_layer.strip())


def test_protocol_daq_and_events(tmp_path: Path) -> None:
    """Verify R-A2L-008 extracts DAQ summary and EVENT entries from IF_DATA."""
    from folio_a2l.audit import analyze_a2l

    # T-19 DAQ + 2 EVENTs contract
    body = """
    /begin IF_DATA XCP
      /begin DAQ
        DYNAMIC
        0x00
        0x02
        0x00
        OPTIMISATION_TYPE_DEFAULT
        ADDRESS_EXTENSION_FREE
        IDENTIFICATION_FIELD_TYPE_ABSOLUTE
        GRANULARITY_ODT_ENTRY_SIZE_DAQ_BYTE
        0x07
        NO_OVERLOAD_INDICATION
        /begin EVENT
          "10ms_Task"
          "10ms"
          0x00
          DAQ
          0xFF
          0x0A
          0x06
          0x00
        /end EVENT
        /begin EVENT
          "100ms_Task"
          "100ms"
          0x01
          DAQ
          0xFF
          0x64
          0x06
          0x00
        /end EVENT
      /end DAQ
    /end IF_DATA
    """
    report = analyze_a2l(_write_a2l(tmp_path, "proto_daq.a2l", _wrap_a2l(body)))

    proto = report.protocol
    assert bool(proto.daq_summary.strip())
    assert len(proto.events) == 2
    joined_events = " ".join(proto.events)
    assert "10ms_Task" in joined_events
    assert "100ms_Task" in joined_events


def test_protocol_a2ml_presence_and_if_data_count(tmp_path: Path) -> None:
    """Verify R-A2L-008 detects A2ML presence vs absence and counts IF_DATA blocks."""
    from folio_a2l.audit import analyze_a2l

    body_with = """
    /begin A2ML
      block "IF_DATA" taggedunion if_data {
        "XCP" struct { uint; };
      };
    /end A2ML
    /begin IF_DATA XCP
    /end IF_DATA
    /begin IF_DATA ASAP1B_CCP
    /end IF_DATA
    """
    rep_with = analyze_a2l(_write_a2l(tmp_path, "proto_a2ml_yes.a2l", _wrap_a2l(body_with)))
    assert rep_with.protocol.has_a2ml is True
    assert rep_with.protocol.if_data_count == 2

    rep_without = analyze_a2l(_write_a2l(tmp_path, "proto_a2ml_no.a2l", _wrap_a2l("")))
    assert rep_without.protocol.has_a2ml is False
    assert rep_without.protocol.if_data_count == 0


def test_protocol_asap2_17_advanced_blocks(tmp_path: Path) -> None:
    """Verify R-A2L-008 inventories ASAP2 1.7 typedef, instance, blob, and transformer blocks."""
    from folio_a2l.audit import analyze_a2l

    # T-19 ASAP2 1.7 inventory contract
    body = """
    /begin TYPEDEF_STRUCTURE TD_PidState "PID state struct"
      0x0C
    /end TYPEDEF_STRUCTURE
    /begin TYPEDEF_MEASUREMENT TD_Temp "Temp typedef"
      SWORD
      NO_COMPU_METHOD
      1
      0
      -40.0
      150.0
    /end TYPEDEF_MEASUREMENT
    /begin INSTANCE Inst_Pid1 "Controller PID instance"
      TD_PidState
      0x16100
    /end INSTANCE
    /begin BLOB Blob_CalHash "Calibration integrity hash"
      0x810F00
      32
    /end BLOB
    /begin TRANSFORMER Trans_Decrypt "Calibration transformer"
      "1.0"
      "decrypt32.dll"
      "decrypt64.dll"
      1000
      ON_CHANGE
      NO_INVERSE_TRANSFORMER
    /end TRANSFORMER
    """
    a2l = _wrap_a2l(body)
    report = analyze_a2l(_write_a2l(tmp_path, "proto_17.a2l", a2l))

    proto = report.protocol
    assert proto.typedef_count == 2
    assert proto.instance_count == 1
    assert proto.blob_count == 1
    assert proto.transformer_count == 1
    assert len(proto.advanced_items) == 5

    expected_names = {
        "TD_PidState",
        "TD_Temp",
        "Inst_Pid1",
        "Blob_CalHash",
        "Trans_Decrypt",
    }
    found_names = set()
    for item in proto.advanced_items:
        assert {"kind", "name", "description", "line"} <= set(item.keys())
        assert isinstance(item["line"], int) and item["line"] >= 1
        found_names.add(item["name"])
    assert found_names == expected_names


# ---------------------------------------------------------------------------
# R-A2L-013: Hostile path rejection
# ---------------------------------------------------------------------------


def test_hostile_path_non_path_type_rejected() -> None:
    """Verify R-A2L-013 rejects non-path-like objects with ValueError."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    for bad_input in (None, 123, 3.14, ["sample.a2l"], {"path": "sample.a2l"}):
        with pytest.raises(ValueError):
            validate_input_path(bad_input)
        with pytest.raises(ValueError):
            analyze_a2l(bad_input)  # type: ignore[arg-type]


def test_hostile_path_bytes_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-013 rejects bytes and PathLike[bytes] while accepting PathLike[str]."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    class _BytesPathLike:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __fspath__(self) -> bytes:
            return self._raw

    class _StrPathLike:
        def __init__(self, raw: str) -> None:
            self._raw = raw

        def __fspath__(self) -> str:
            return self._raw

    valid = _write_a2l(tmp_path, "valid.a2l", _wrap_a2l(""))

    # T-4 contract
    for bad in (b"a.a2l", str(valid).encode("utf-8"), _BytesPathLike(b"a.a2l")):
        with pytest.raises(ValueError):
            validate_input_path(bad)
        with pytest.raises(ValueError):
            analyze_a2l(bad)  # type: ignore[arg-type]

    # Positive control: PathLike[str] succeeds
    resolved, size = validate_input_path(_StrPathLike(str(valid)))
    assert resolved == valid.resolve()
    assert size == len(valid.read_bytes())


def test_hostile_path_control_chars_rejected() -> None:
    """Verify R-A2L-013 rejects embedded NUL, DEL, C0, and C1 path chars with sanitized ValueError."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    # T-3 contract plus DEL, C0, C1 controls
    hostile_paths = (
        "bad\x00.a2l",
        "bad\x7f.a2l",
        "bad\x07bell.a2l",
        "bad\x1b[31m.a2l",
        "bad\x9b31m.a2l",
        "bad\nline.a2l",
    )
    for bad_path in hostile_paths:
        with pytest.raises(ValueError) as exc_v:
            validate_input_path(bad_path)
        _assert_clean_controls(str(exc_v.value))

        with pytest.raises(ValueError) as exc_a:
            analyze_a2l(bad_path)
        _assert_clean_controls(str(exc_a.value))


def test_hostile_path_missing_file_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-013 raises FileNotFoundError for missing file paths."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    missing = tmp_path / "does_not_exist.a2l"
    with pytest.raises(FileNotFoundError):
        validate_input_path(missing)
    with pytest.raises(FileNotFoundError):
        analyze_a2l(missing)


def test_hostile_path_directory_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-013 rejects directory paths with ValueError."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    with pytest.raises(ValueError):
        validate_input_path(tmp_path)
    with pytest.raises(ValueError):
        analyze_a2l(tmp_path)


def test_hostile_path_non_regular_file_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R-A2L-013 rejects non-regular files (FIFO / S_IFIFO) without reading contents."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    # Real POSIX FIFO proves the product rejects via S_ISREG without blocking on open()
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "hostile_pipe.a2l"
        os.mkfifo(fifo_path)
        with pytest.raises(ValueError):
            validate_input_path(fifo_path)
        with pytest.raises(ValueError):
            analyze_a2l(fifo_path)

    # Cross-platform S_IFIFO check (also exercises Windows)
    regular = _write_a2l(tmp_path, "pretend_fifo.a2l", _wrap_a2l(""))
    target_resolved = regular.resolve()
    real_stat = os.stat

    def _fake_fifo_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_stat(path, *args, **kwargs)
        try:
            if not isinstance(path, int) and os.path.normcase(os.path.abspath(os.fspath(path))) == os.path.normcase(str(target_resolved)):
                return os.stat_result(
                    (
                        stat.S_IFIFO | 0o644,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        0,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
        except OSError:
            pass
        return st

    monkeypatch.setattr(os, "stat", _fake_fifo_stat)
    with pytest.raises(ValueError):
        validate_input_path(regular)
    with pytest.raises(ValueError):
        analyze_a2l(regular)


# ---------------------------------------------------------------------------
# R-A2L-014: Hostile file size guard
# ---------------------------------------------------------------------------


def test_size_guard_above_cap_stat_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-014 rejects files above cap at stat time with exact limit message."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import DEFAULT_MAX_A2L_BYTES, validate_input_path

    assert DEFAULT_MAX_A2L_BYTES == 67_108_864

    # T-5 contract: 200-byte file with max_bytes=100
    oversize = tmp_path / "oversize.a2l"
    oversize.write_bytes(b"A" * 200)
    limit = 100
    expected_msg = f"A2L file exceeds size limit of {limit} bytes"

    with pytest.raises(ValueError) as exc_v:
        validate_input_path(oversize, max_bytes=limit)
    assert str(exc_v.value) == expected_msg

    with pytest.raises(ValueError) as exc_a:
        analyze_a2l(oversize, max_bytes=limit)
    assert str(exc_a.value) == expected_msg


def test_size_guard_bounded_read_over_cap_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R-A2L-014 rejects files exceeding cap at read time without reading beyond cap + 1."""
    from folio_a2l.audit import analyze_a2l

    limit = 100
    actual_size = 500
    growing = tmp_path / "growing.a2l"
    growing.write_bytes(b"B" * actual_size)
    target_resolved = growing.resolve()

    real_stat = os.stat
    real_io_open = io.open
    bytes_read_total = 0

    def _underreporting_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_stat(path, *args, **kwargs)
        try:
            if not isinstance(path, int) and os.path.normcase(os.path.abspath(os.fspath(path))) == os.path.normcase(str(target_resolved)):
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        50,  # Under-reports size <= limit at stat time
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
        except OSError:
            pass
        return st

    class _CountingBinaryFile:
        def __init__(self, inner: io.BufferedReader) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            nonlocal bytes_read_total
            chunk = self._inner.read(size)
            bytes_read_total += len(chunk)
            return chunk

        def __enter__(self) -> _CountingBinaryFile:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    def _spy_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_io_open(file, mode, *args, **kwargs)
        if isinstance(file, (str, os.PathLike)) and "b" in mode:
            try:
                if Path(file).resolve() == target_resolved:
                    return _CountingBinaryFile(handle)
            except OSError:
                pass
        return handle

    monkeypatch.setattr(os, "stat", _underreporting_stat)
    monkeypatch.setattr(io, "open", _spy_open)
    monkeypatch.setattr(builtins, "open", _spy_open)

    with pytest.raises(ValueError) as exc_info:
        analyze_a2l(growing, max_bytes=limit)
    assert str(exc_info.value) == f"A2L file exceeds size limit of {limit} bytes"
    assert 0 < bytes_read_total <= limit + 1


def test_size_guard_exact_cap_accepted(tmp_path: Path) -> None:
    """Verify R-A2L-014 accepts a valid A2L file whose exact byte length equals max_bytes."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    a2l = _wrap_a2l("", project_name="ExactCap")
    path = _write_a2l(tmp_path, "exact_cap.a2l", a2l)
    exact_size = len(path.read_bytes())

    resolved, size = validate_input_path(path, max_bytes=exact_size)
    assert resolved == path.resolve()
    assert size == exact_size

    report = analyze_a2l(path, max_bytes=exact_size)
    assert report.size_bytes == exact_size
    assert report.project_name == "ExactCap"


def test_size_guard_bool_cap_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-014 rejects boolean max_bytes values with ValueError."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    # 1-byte file so True (== 1) would silently pass st_size <= 1 if bool guard were missing
    path = tmp_path / "bool_cap.a2l"
    path.write_bytes(b" ")

    # T-6 contract
    for bad_cap in (True, False):
        with pytest.raises(ValueError) as exc_v:
            validate_input_path(path, max_bytes=bad_cap)
        assert "exceeds size limit" not in str(exc_v.value)
        with pytest.raises(ValueError) as exc_a:
            analyze_a2l(path, max_bytes=bad_cap)
        assert "exceeds size limit" not in str(exc_a.value)


def test_size_guard_non_positive_cap_rejected(tmp_path: Path) -> None:
    """Verify R-A2L-014 rejects zero, negative, and non-integer max_bytes values."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import validate_input_path

    path = _write_a2l(tmp_path, "bad_cap.a2l", _wrap_a2l(""))

    for bad_cap in (0, -1, -1024, 10.5, "100", None):
        with pytest.raises(ValueError):
            validate_input_path(path, max_bytes=bad_cap)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            analyze_a2l(path, max_bytes=bad_cap)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# R-A2L-015: Hostile nesting depth and malformed syntax handling
# ---------------------------------------------------------------------------


def test_malformed_deep_nesting_35_levels(tmp_path: Path) -> None:
    """Verify R-A2L-015 handles 35 nested levels without RecursionError and reports 1-based line."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_SECTION_DEPTH
    from folio_a2l.parser import build_section_tree

    # T-11 contract: 35 levels (> MAX_SECTION_DEPTH = 32)
    assert MAX_SECTION_DEPTH == 32
    depth = MAX_SECTION_DEPTH + 3
    lines = ["ASAP2_VERSION 1 71"]
    for level in range(1, depth + 1):
        lines.append(f"/begin L{level:02d}")
    for level in range(depth, 0, -1):
        lines.append(f"/end L{level:02d}")
    a2l = "\n".join(lines) + "\n"
    overflow_line = _line_of(a2l, f"/begin L{MAX_SECTION_DEPTH + 1:02d}")

    _, tree_errors, _ = build_section_tree(a2l)
    assert any(line == overflow_line for line, _ in tree_errors)
    assert not any(
        isinstance(line, int) and line < overflow_line for line, _ in tree_errors
    )

    report = analyze_a2l(_write_a2l(tmp_path, "deep_35.a2l", a2l))
    parse_findings = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert len(parse_findings) >= 1
    assert all(f.severity == "ERROR" for f in parse_findings)
    assert any(f.line == overflow_line for f in parse_findings)
    assert not any(
        isinstance(f.line, int) and f.line < overflow_line for f in parse_findings
    )


def test_malformed_unmatched_begin_with_line(tmp_path: Path) -> None:
    """Verify R-A2L-015 emits PARSE_ERROR with exact 1-based line for unmatched /begin."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import build_section_tree

    a2l = (
        "ASAP2_VERSION 1 71\n"
        "\n"
        '/begin PROJECT UnclosedProj "Missing end"\n'
        '  /begin MODULE ClosedMod "Has end"\n'
        "  /end MODULE\n"
    )
    expected_line = _line_of(a2l, "/begin PROJECT UnclosedProj")

    _, tree_errors, _ = build_section_tree(a2l)
    assert any(line == expected_line for line, _ in tree_errors)

    report = analyze_a2l(_write_a2l(tmp_path, "unmatched_begin.a2l", a2l))
    parse_findings = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert len(parse_findings) >= 1
    assert all(f.severity == "ERROR" for f in parse_findings)
    assert any(f.line == expected_line for f in parse_findings)


def test_malformed_stray_end_with_line(tmp_path: Path) -> None:
    """Verify R-A2L-015 emits PARSE_ERROR with exact 1-based line for stray /end marker."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import build_section_tree

    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT CleanProj "Clean"\n'
        '  /begin MODULE CleanMod "Clean"\n'
        "  /end MODULE\n"
        "/end PROJECT\n"
        "/end STRAY_BLK\n"
    )
    expected_line = _line_of(a2l, "/end STRAY_BLK")

    _, tree_errors, _ = build_section_tree(a2l)
    assert any(line == expected_line for line, _ in tree_errors)

    report = analyze_a2l(_write_a2l(tmp_path, "stray_end.a2l", a2l))
    parse_findings = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert len(parse_findings) >= 1
    assert all(f.severity == "ERROR" for f in parse_findings)
    assert any(f.line == expected_line for f in parse_findings)


def test_malformed_unterminated_comment_with_line(tmp_path: Path) -> None:
    """Verify R-A2L-015 emits PARSE_ERROR with exact 1-based line for unterminated block comment."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.parser import strip_a2l_comments

    # T-9 direct contract
    _, direct_errors = strip_a2l_comments("line1\nA /* unclosed")
    assert len(direct_errors) == 1
    assert direct_errors[0][0] == 2
    assert "comment" in direct_errors[0][1].lower()

    # End-to-end analyze_a2l with unterminated comment at computed line
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT UntermProj "Desc"\n'
        '  /begin MODULE UntermMod "Mod"\n'
        "    /* unterminated block comment starts here\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    expected_line = _line_of(a2l, "/* unterminated")

    report = analyze_a2l(_write_a2l(tmp_path, "unterm_comment.a2l", a2l))
    parse_findings = [f for f in report.findings if f.code == "PARSE_ERROR"]
    assert len(parse_findings) >= 1
    assert all(f.severity == "ERROR" for f in parse_findings)
    assert any(f.line == expected_line for f in parse_findings)


def test_malformed_parse_error_cap_200(tmp_path: Path) -> None:
    """Verify R-A2L-015 caps PARSE_ERROR findings at 200 plus a truncation notice on overflow."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import MAX_PARSE_ERRORS
    from folio_a2l.parser import build_section_tree

    assert MAX_PARSE_ERRORS == 200
    stray_count = 250
    a2l = "ASAP2_VERSION 1 71\n" + "".join(
        f"/end STRAY_BLK_{i}\n" for i in range(stray_count)
    )

    _, tree_errors, _ = build_section_tree(a2l)
    assert MAX_PARSE_ERRORS <= len(tree_errors) <= MAX_PARSE_ERRORS + 1

    report = analyze_a2l(_write_a2l(tmp_path, "stray_250.a2l", a2l))
    parse_findings = [f for f in report.findings if f.code == "PARSE_ERROR"]

    assert MAX_PARSE_ERRORS <= len(parse_findings) <= MAX_PARSE_ERRORS + 1
    assert all(f.severity == "ERROR" for f in parse_findings)
    numbered = [f for f in parse_findings if isinstance(f.line, int) and f.line >= 1]
    assert len(numbered) >= MAX_PARSE_ERRORS - 1

    notice_keywords = (
        "truncat",
        "more",
        "omit",
        "suppress",
        "additional",
        "limit",
        "exceed",
        "cap",
    )
    assert any(
        any(kw in f.message.lower() for kw in notice_keywords) for f in parse_findings
    ), "Expected a truncation notice among capped PARSE_ERROR findings"


# ---------------------------------------------------------------------------
# R-A2L-016: Hostile encoding and control-character sanitization
# ---------------------------------------------------------------------------


def test_sanitize_invalid_utf8_bytes(tmp_path: Path) -> None:
    """Verify R-A2L-016 decodes invalid UTF-8 bytes with U+FFFD replacement without crashing."""
    from folio_a2l.audit import analyze_a2l

    raw_bytes = (
        b"ASAP2_VERSION 1 71\n"
        b'/begin PROJECT BadUtf8 "Bad UTF8"\n'
        b'  /begin MODULE M "M"\n'
        b"    /begin RECORD_LAYOUT RL_U8\n"
        b"      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        b"    /end RECORD_LAYOUT\n"
        b'    /begin CHARACTERISTIC K_Utf "Before '
        + b"\xff\xfe\x80"
        + b' After"\n'
        b"      VALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\n"
        b"    /end CHARACTERISTIC\n"
        b"  /end MODULE\n"
        b"/end PROJECT\n"
    )
    path = tmp_path / "invalid_utf8.a2l"
    path.write_bytes(raw_bytes)

    report = analyze_a2l(path)
    sym = _by_name(report.symbols, "K_Utf")
    assert "\ufffd" in sym.description
    assert "Before" in sym.description and "After" in sym.description
    assert "\ufffd" in sym.raw_snippet


def test_sanitize_7bit_csi_and_osc_escapes(tmp_path: Path) -> None:
    """Verify R-A2L-016 strips 7-bit CSI and OSC ANSI escapes from sanitize_text and report fields."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import sanitize_text

    assert (
        sanitize_text("\x1b[31mRED\x1b[0m \x1b]0;EvilTitle\x07OK \x1b]2;OscSt\x1b\\END")
        == "RED OK END"
    )

    body = (
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K_Ansi "Desc \x1b[31mRed\x1b[0m \x1b]0;EvilTitle\x07 End"\n'
        "      VALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        "    /end STRAY_\x1b[31mSEC\n"
    )
    a2l = _wrap_a2l(
        body,
        project_comment="Proj \x1b[32mGreen\x1b[0m \x1b]0;EvilTitle\x07",
    )
    report = analyze_a2l(_write_a2l(tmp_path, "ansi_7bit.a2l", a2l))

    sym = _by_name(report.symbols, "K_Ansi")
    _assert_clean_controls(
        report.project_comment, forbidden_substrings=("[32m", "EvilTitle")
    )
    _assert_clean_controls(
        sym.description, forbidden_substrings=("[31m", "EvilTitle")
    )
    assert "Desc" in sym.description and "Red" in sym.description and "End" in sym.description
    _assert_clean_controls(
        sym.raw_snippet, allow_newline=True, forbidden_substrings=("[31m", "EvilTitle")
    )
    for key in report.section_counts:
        _assert_clean_controls(key, forbidden_substrings=("[31m",))
    for finding in report.findings:
        _assert_clean_controls(finding.message, forbidden_substrings=("[31m", "EvilTitle"))


def test_sanitize_8bit_c1_csi_escapes(tmp_path: Path) -> None:
    """Verify R-A2L-016 strips 8-bit C1 CSI sequences from sanitize_text and extracted fields."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import sanitize_text

    # T-1 combined contract and direct 8-bit C1 CSI
    assert sanitize_text("\x1b[31mECU\u202e\x7f\x9b31m\x1b[0m") == "ECU"
    assert sanitize_text("pre\x9b31;1mMID\x9b0mpost") == "preMIDpost"

    body = (
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K_C1 "Alpha \x9b31mBeta\x9b0m \x85Gamma"\n'
        "      VALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        "    /end STRAY_\x9b31mBLK\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, "ansi_8bit.a2l", _wrap_a2l(body)))

    sym = _by_name(report.symbols, "K_C1")
    _assert_clean_controls(sym.description, forbidden_substrings=("31m",))
    assert "Alpha" in sym.description and "Beta" in sym.description and "Gamma" in sym.description
    _assert_clean_controls(
        sym.raw_snippet, allow_newline=True, forbidden_substrings=("31m",)
    )
    for key in report.section_counts:
        _assert_clean_controls(key, forbidden_substrings=("31m",))
    for finding in report.findings:
        _assert_clean_controls(finding.message, forbidden_substrings=("31m",))


def test_sanitize_del_and_c0_controls(tmp_path: Path) -> None:
    """Verify R-A2L-016 strips DEL (0x7F) and C0 control chars across sanitize_text and report fields."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import sanitize_text

    assert sanitize_text("A\x00B\x07C\x08D\x1fE\x7fF") == "ABCDEF"
    assert sanitize_text("x\ty", multiline=False) == "x y"

    body = (
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K_Ctrl "Bell\x07Back\x08Del\x7fEnd"\n'
        "      VALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        "    /end STRAY_\x7fBLK\n"
    )
    report = analyze_a2l(_write_a2l(tmp_path, "del_c0.a2l", _wrap_a2l(body)))

    sym = _by_name(report.symbols, "K_Ctrl")
    _assert_clean_controls(sym.description)
    assert "Bell" in sym.description and "Del" in sym.description and "End" in sym.description
    _assert_clean_controls(sym.raw_snippet, allow_newline=True)
    for key in report.section_counts:
        _assert_clean_controls(key)
    for finding in report.findings:
        _assert_clean_controls(finding.message)


def test_sanitize_multiline_crlf_and_tab_normalization(tmp_path: Path) -> None:
    """Verify R-A2L-016 normalizes CRLF/CR to LF and expands tabs to spaces safely."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import sanitize_text

    # T-2 exact contract
    assert sanitize_text("a\tb\r\nc", multiline=True) == "a    b\nc"
    assert sanitize_text("x\ry\r\nz", multiline=True) == "x\ny\nz"
    assert len(sanitize_text("abcdefghij", max_len=5)) <= 5

    crlf_a2l = (
        "ASAP2_VERSION 1 71\r\n"
        '/begin PROJECT CrlfProj "Tab\tDesc"\r\n'
        '  /begin MODULE M "M"\r\n'
        "    /begin RECORD_LAYOUT RL_U8\r\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\r\n"
        "    /end RECORD_LAYOUT\r\n"
        '    /begin CHARACTERISTIC K_Crlf "Tabbed\tdesc"\r\n'
        "\tVALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\r\n"
        "    /end CHARACTERISTIC\r\n"
        "  /end MODULE\r\n"
        "/end PROJECT\r\n"
    )
    path = tmp_path / "crlf_tabs.a2l"
    path.write_bytes(crlf_a2l.encode("utf-8"))

    report = analyze_a2l(path)
    sym = _by_name(report.symbols, "K_Crlf")
    assert "\r" not in sym.raw_snippet
    assert "\t" not in sym.raw_snippet
    assert "\n" in sym.raw_snippet
    assert "    VALUE" in sym.raw_snippet
    assert "\t" not in sym.description
    assert "Tabbed desc" in sym.description


def test_sanitize_unicode_bidi_overrides(tmp_path: Path) -> None:
    """Verify R-A2L-016 strips Unicode bidirectional override characters from all extracted fields."""
    from folio_a2l.audit import analyze_a2l
    from folio_a2l.model import sanitize_text

    all_bidi_payload = "SA" + "".join(BIDI_MARKS) + "FE"
    assert sanitize_text(all_bidi_payload) == "SAFE"

    body = (
        "    /begin RECORD_LAYOUT RL_U8\n"
        "      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC K_\u202eBidi "Safe \u202eHidden \u2066Iso\u2069 Text"\n'
        "      VALUE 0x810000 RL_U8 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        "    /end STRAY_\u202eEND\n"
    )
    a2l = _wrap_a2l(body, project_comment="Proj \u202eBidi\u202c")
    report = analyze_a2l(_write_a2l(tmp_path, "bidi.a2l", a2l))

    assert len(report.symbols) == 1
    sym = report.symbols[0]
    assert sym.name.startswith("K_")
    _assert_clean_controls(sym.name)
    _assert_clean_controls(report.project_comment)
    _assert_clean_controls(sym.description)
    assert "Safe" in sym.description and "Hidden" in sym.description and "Text" in sym.description
    _assert_clean_controls(sym.raw_snippet, allow_newline=True)
    for key in report.section_counts:
        _assert_clean_controls(key)
    for finding in report.findings:
        _assert_clean_controls(finding.message)


# ── E5 security & correctness regression tests (F-9..F-14) ────────────────────


def test_e5_f9_hostile_bignum_hex_and_matrix_dim_no_crash_and_strict_json(tmp_path: Path) -> None:
    """Verify R-A2L-001 and R-A2L-015 reject/bound huge hex integers and MATRIX_DIM products without crashing."""
    from folio_a2l.audit import analyze_a2l

    huge_hex = "0x" + ("F" * 4500)
    huge_dims = " ".join(["1000000000"] * 600)
    a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT BigNum ""\n'
        '  /begin MODULE M ""\n'
        '    /begin MOD_PAR ""\n'
        f'      /begin MEMORY_SEGMENT S1 "" DATA FLASH INTERN 0x1000 0x100 {huge_hex} -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin IF_DATA XCP\n'
        f"      /begin XCP_ON_CAN 0x100 BAUDRATE {huge_hex} /end XCP_ON_CAN\n"
        "    /end IF_DATA\n"
        f'    /begin CHARACTERISTIC C_Huge "" VAL_BLK {huge_hex} UBYTE 0 NO_COMPU_METHOD 0 255\n'
        f"      NUMBER {huge_hex}\n"
        f"      MATRIX_DIM {huge_dims}\n"
        "    /end CHARACTERISTIC\n"
        f'    /begin MEASUREMENT M_Huge "" UBYTE NO_COMPU_METHOD 0 0 0 255\n'
        f"      ECU_ADDRESS {huge_hex}\n"
        f"      MATRIX_DIM {huge_dims}\n"
        "    /end MEASUREMENT\n"
        f'    /begin AXIS_PTS AX_Huge "" 0x1000 NO_INPUT_QUANTITY RL_X 0 NO_COMPU_METHOD {huge_hex} 0 100\n'
        "    /end AXIS_PTS\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    p = _write_a2l(tmp_path, "bignum.a2l", a2l)
    report = analyze_a2l(p)
    dumped = json.dumps(report.to_dict(), allow_nan=False)
    assert '"BigNum"' in dumped
    assert len(report.symbols) == 3


def test_e5_f10_skipped_stack_linear_time_under_deep_mismatched_ends() -> None:
    """Verify R-A2L-015 handles thousands of mismatched /end markers past max depth in linear time."""
    import time
    from folio_a2l.parser import build_section_tree

    n = 4000
    lines = [f"/begin L{i}" for i in range(40)] + [f"/begin X{i}" for i in range(n)] + ["/end NOPE"] * n
    src = "\n".join(lines)
    t0 = time.perf_counter()
    _roots, errs, _counts = build_section_tree(src)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.15, f"Quadratic regression in skipped_stack: {elapsed:.3f}s"
    assert len(errs) == 201


def test_e5_f11_bare_cr_line_endings_and_embedded_cr_keep_exact_snippets(tmp_path: Path) -> None:
    """Verify R-A2L-016 and R-A2L-004 normalize bare CR consistently so snippets and line numbers align."""
    from folio_a2l.audit import analyze_a2l

    # Pure CR-only file
    cr_body = (
        "ASAP2_VERSION 1 71\r"
        '/begin PROJECT CRProj ""\r'
        '  /begin MODULE M ""\r'
        "    // comment line\r"
        '    /begin CHARACTERISTIC K_CR "CR scalar"\r'
        "      VALUE 0x1000 UBYTE 0 NO_COMPU_METHOD 0 255\r"
        "    /end CHARACTERISTIC\r"
        "  /end MODULE\r"
        "/end PROJECT\r"
    )
    p1 = tmp_path / "cr_only.a2l"
    p1.write_bytes(cr_body.encode("utf-8"))
    r1 = analyze_a2l(p1)
    assert r1.line_count == 9
    assert len(r1.symbols) == 1
    assert "/begin CHARACTERISTIC K_CR" in r1.symbols[0].raw_snippet

    # Embedded bare CR inside normal LF file
    emb_body = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT EmbCR ""\n'
        '  /begin MODULE M ""\n'
        '    /begin CHARACTERISTIC K_First "a\rb"\n'
        "      VALUE 0x1000 UBYTE 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC K_Second "second"\n'
        "      VALUE 0x1010 UBYTE 0 NO_COMPU_METHOD 0 255\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    p2 = tmp_path / "emb_cr.a2l"
    p2.write_bytes(emb_body.encode("utf-8"))
    r2 = analyze_a2l(p2)
    sym2 = {s.name: s for s in r2.symbols}["K_Second"]
    assert "/begin CHARACTERISTIC K_Second" in sym2.raw_snippet
    assert "/end MODULE" not in sym2.raw_snippet


def test_e5_f13_axis_descr_zero_points_preserves_later_std_axis_alignment(tmp_path: Path) -> None:
    """Verify R-A2L-004 and R-VAL-009: 0-point FIX_AXIS flags unknown size while positive FIX_AXIS keeps Y STD_AXIS aligned."""
    from folio_a2l.audit import analyze_a2l

    a2l_zero = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT AxAlign ""\n'
        '  /begin MODULE M ""\n'
        "    /begin RECORD_LAYOUT RL_MAP\n"
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT\n"
        "      NO_AXIS_PTS_Y 2 UBYTE\n"
        "      AXIS_PTS_Y 3 UWORD INDEX_INCR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC M_Zero ""\n'
        "      MAP 0x1000 RL_MAP 0 NO_COMPU_METHOD 0 100\n"
        "      /begin AXIS_DESCR FIX_AXIS X_In NO_COMPU_METHOD 0 0 10 /end AXIS_DESCR\n"
        "      /begin AXIS_DESCR STD_AXIS Y_In NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC M_Valid ""\n'
        "      MAP 0x1100 RL_MAP 0 NO_COMPU_METHOD 0 100\n"
        "      /begin AXIS_DESCR FIX_AXIS X_In NO_COMPU_METHOD 1 0 10 /end AXIS_DESCR\n"
        "      /begin AXIS_DESCR STD_AXIS Y_In NO_COMPU_METHOD 4 0 100 /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    r = analyze_a2l(_write_a2l(tmp_path, "ax_align.a2l", a2l_zero))
    by_name = {s.name: s for s in r.symbols}
    assert by_name["M_Zero"].length is None
    # 1*4 UWORD FNC values (8 B) + 1 UBYTE NO_AXIS_PTS_Y (1 B) + 4 UWORD AXIS_PTS_Y (8 B) = 17 B
    assert by_name["M_Valid"].length == 17
