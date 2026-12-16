"""Blind acceptance tests for folio-a2l inc-3 plugin contract and Dossier preview.

Covers R-PLG-001, R-PLG-002, R-PLG-003, R-PLG-007, and R-PLG-008 strictly from
01-requirements.md, interfaces.md, graph.md, and model.py.
"""

from __future__ import annotations

import builtins
import io
import os
from pathlib import Path
import re
import subprocess
import sys
from types import MappingProxyType, ModuleType
from typing import Any

import pytest
from rich.cells import cell_len
from rich.console import Console
from rich.text import Text

import folio_a2l
from folio_a2l import (
    A2LFolioPlugin,
    A2LReport,
    PLUGIN_API_VERSION,
    PLUGIN_EXTENSIONS,
    PLUGIN_ID,
    PLUGIN_LABEL,
    analyze_a2l,
    create_plugin,
    export_report,
)
from folio_a2l.dossier import (
    MAX_DOSSIER_LINES,
    MIN_DOSSIER_WIDTH,
    SUPPORTED_A2L_EXTENSIONS,
    coerce_supported_a2l_path,
    is_supported_a2l_path,
    render_dossier_for_path,
)

_BasePath = type(Path())

_MAX_RENDER_WIDTH = 512
_MAX_SEGMENTS_PER_LINE = 256
_CTRL_NON_NEWLINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_BRAILLE_DENSITY_GLYPHS = ("⣿", "⣷", "⣶", "⣤", "⣀", "⡇")

_LEDGER_PALETTE = MappingProxyType(
    {
        "ground": "#FAF7F2",
        "panel": "#F0EAE0",
        "elevated": "#E5DDD0",
        "ink": "#1C1917",
        "dim": "#6B6560",
        "accent": "#C2410C",
        "source": "#0369A1",
        "ready": "#15803D",
        "warn": "#B45309",
        "alert": "#DC2626",
        "track": "#D6CEC2",
        "selected": "#EDE3D4",
    }
)

_CORGI_SENTINEL_HEXES = ("#ff8a3d", "#f2f2f2", "#a0a0a0")

_SAMPLE_A2L = """\
ASAP2_VERSION 1 71
/begin PROJECT DEMO_ECU "Engine Control Calibration"
  /begin HEADER "Demo Calibration Header"
    VERSION "V1.0"
    PROJECT_NO P2026
  /end HEADER
  /begin MODULE MAIN_ECU "Primary ECU Module"
    /begin MOD_COMMON "Common Defaults"
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin MOD_PAR "ECU Parameters"
      /begin MEMORY_SEGMENT CAL_FLASH "Calibration Flash"
        DATA FLASH INTERN 0x80000000 0x00000100 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MEAS_RAM "Measurement RAM"
        VARIABLES RAM INTERN 0x20000000 0x00004000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
    /end MOD_PAR

    /begin COMPU_METHOD CM_RPM "Engine speed" RAT_FUNC "%6.1" "rpm"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_PCT "Percent" RAT_FUNC "%5.1" "%"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_DEG "Ignition angle" RAT_FUNC "%5.1" "deg"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_KPA "Boost pressure" RAT_FUNC "%6.1" "kPa"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_MS "Injection time" RAT_FUNC "%6.2" "ms"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD

    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ULONG
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CURVE_U16
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_MAP_U16
      NO_AXIS_PTS_X 1 UWORD
      NO_AXIS_PTS_Y 2 UWORD
      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT
      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT
      FNC_VALUES 5 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_AXIS_U16
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_SWORD
      FNC_VALUES 1 SWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin AXIS_PTS AX_RPM_BP "RPM Breakpoints"
      0x80000010 N_Eng RL_AXIS_U16 0 CM_RPM 16 0 8000
    /end AXIS_PTS
    /begin AXIS_PTS AX_LOAD_BP "Load Breakpoints"
      0x80000030 Load_Pct RL_AXIS_U16 0 CM_PCT 8 0 100
    /end AXIS_PTS
    /begin AXIS_PTS AX_TEMP_BP "Temp Breakpoints"
      0x80000040 Cool_Temp RL_AXIS_U16 0 CM_DEG 8 -40 140
    /end AXIS_PTS

    /begin CHARACTERISTIC Fuel_Curve "Fuel injection curve"
      CURVE 0x80000050 RL_CURVE_U16 0 CM_MS 0 50
      /begin AXIS_DESCR STD_AXIS N_Eng CM_RPM 8 0 8000
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Boost_Curve "Boost pressure curve"
      CURVE 0x80000050 RL_CURVE_U16 0 CM_KPA 0 250
      /begin AXIS_DESCR STD_AXIS N_Eng CM_RPM 8 0 8000
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Ign_Map "Ignition timing map"
      MAP 0x80000080 RL_MAP_U16 0 CM_DEG -20 60
      /begin AXIS_DESCR STD_AXIS N_Eng CM_RPM 8 0 8000
      /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS Load_Pct CM_PCT 8 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Torque_Map "Torque limit map"
      MAP 0x800000B0 RL_MAP_U16 0 CM_PCT 0 100
      /begin AXIS_DESCR STD_AXIS N_Eng CM_RPM 4 0 8000
      /end AXIS_DESCR
      /begin AXIS_DESCR STD_AXIS Load_Pct CM_PCT 4 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Idle_Target "Idle speed target"
      VALUE 0x800000E0 RL_UWORD 0 CM_RPM 500 1500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Rev_Limit "Rev limiter threshold"
      VALUE 0x800000E4 RL_UWORD 0 CM_RPM 4000 7500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Orphan_Cal "Unmapped calibration"
      VALUE 0x90001000 RL_UWORD 0 CM_PCT 0 100
    /end CHARACTERISTIC

    /begin MEASUREMENT N_Eng "Engine speed"
      UWORD CM_RPM 1 0 0 8000
      ECU_ADDRESS 0x20000100
    /end MEASUREMENT
    /begin MEASUREMENT Load_Pct "Engine load"
      UWORD CM_PCT 1 0 0 100
      ECU_ADDRESS 0x20000104
    /end MEASUREMENT
    /begin MEASUREMENT Cool_Temp "Coolant temperature"
      SWORD CM_DEG 1 0 -40 140
      ECU_ADDRESS 0x20000108
    /end MEASUREMENT
    /begin MEASUREMENT Rail_Press "Fuel rail pressure"
      ULONG CM_KPA 1 0 0 200000
      ECU_ADDRESS 0x2000010C
    /end MEASUREMENT
  /end MODULE
/end PROJECT
"""


class _ForgedClassPath:
    """Non-Path object forging isinstance(obj, Path) via a __class__ property."""

    @property
    def __class__(self) -> type[Path]:  # type: ignore[override]
        return Path

    def __fspath__(self) -> str:
        return "forged.a2l"

    @property
    def suffix(self) -> str:
        return ".a2l"


class _StatefulPath(_BasePath):
    """Path subclass whose __fspath__ counts calls and flips value on 2nd call."""

    def __new__(cls, first: str, second: str = "/etc/passwd") -> _StatefulPath:
        return super().__new__(cls, first)

    def __init__(self, first: str, second: str = "/etc/passwd") -> None:
        try:
            super().__init__(first)
        except TypeError:
            pass
        self._first = first
        self._second = second
        self.fspath_calls = 0

    def __fspath__(self) -> str:
        self.fspath_calls += 1
        return self._first if self.fspath_calls == 1 else self._second


class _CustomFspathPath(_BasePath):
    """Path subclass returning an arbitrary raw object from __fspath__."""

    def __new__(cls, raw_value: object) -> _CustomFspathPath:
        return super().__new__(cls, "placeholder.a2l")

    def __init__(self, raw_value: object) -> None:
        try:
            super().__init__("placeholder.a2l")
        except TypeError:
            pass
        self._raw_value = raw_value

    def __fspath__(self) -> Any:
        return self._raw_value


class _RaisingFspathPath(_BasePath):
    """Path subclass whose __fspath__ raises an exception."""

    def __new__(cls) -> _RaisingFspathPath:
        return super().__new__(cls, "broken.a2l")

    def __init__(self) -> None:
        try:
            super().__init__("broken.a2l")
        except TypeError:
            pass

    def __fspath__(self) -> str:
        raise RuntimeError("hostile fspath failure")


class _HostileStr(str):
    """Subclass of str used to verify exact built-in str enforcement."""


def _pkg_src_root() -> str:
    """Return the parent directory of the imported folio_a2l package."""
    assert folio_a2l.__file__ is not None
    return str(Path(folio_a2l.__file__).resolve().parents[1])


def _write_sample_a2l(tmp_path: Path, name: str = "ecu_cal.a2l") -> Path:
    path = tmp_path / name
    path.write_text(_SAMPLE_A2L, encoding="utf-8")
    return path


def _write_dense_a2l(tmp_path: Path, name: str = "dense_ecu.a2l") -> Path:
    seg_blocks = []
    for i in range(30):
        base = 0x80000000 + i * 0x1000
        seg_blocks.append(
            f'      /begin MEMORY_SEGMENT SEG_{i:02d} "Segment {i}"\n'
            f"        DATA FLASH INTERN 0x{base:08X} 0x00000800 -1 -1 -1 -1 -1\n"
            "      /end MEMORY_SEGMENT"
        )
    char_blocks = []
    for i in range(15):
        kind = "CURVE" if i % 2 == 0 else "MAP"
        rl = "RL_CURVE_U16" if kind == "CURVE" else "RL_MAP_U16"
        # Deliberately overlap pairs 0/1 and 2/3, plus put 14 unmapped.
        if i in (0, 1):
            addr = 0x80000010
        elif i in (2, 3):
            addr = 0x80001010
        elif i == 14:
            addr = 0x91000000
        else:
            addr = 0x80000000 + i * 0x1000 + 0x20
        axes = "      /begin AXIS_DESCR STD_AXIS N_Eng CM_RPM 8 0 8000\n      /end AXIS_DESCR"
        if kind == "MAP":
            axes += "\n      /begin AXIS_DESCR STD_AXIS Load_Pct CM_PCT 8 0 100\n      /end AXIS_DESCR"
        char_blocks.append(
            f'    /begin CHARACTERISTIC Dense_{kind}_{i:02d} "Dense {kind} {i}"\n'
            f"      {kind} 0x{addr:08X} {rl} 0 CM_PCT 0 100\n"
            f"{axes}\n"
            "    /end CHARACTERISTIC"
        )
    meas_blocks = []
    for i in range(10):
        addr = 0x20000000 + i * 4
        meas_blocks.append(
            f'    /begin MEASUREMENT Meas_{i:02d} "Measurement {i}"\n'
            "      UWORD CM_PCT 1 0 0 100\n"
            f"      ECU_ADDRESS 0x{addr:08X}\n"
            "    /end MEASUREMENT"
        )
    text = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT DENSE_ECU "Dense ECU Calibration"\n'
        '  /begin MODULE DENSE_MOD "Dense Module"\n'
        '    /begin MOD_PAR "Dense Params"\n'
        '      /begin MEMORY_SEGMENT RAM_MAIN "Main RAM"\n'
        "        VARIABLES RAM INTERN 0x20000000 0x00004000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        + "\n".join(seg_blocks)
        + "\n    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_RPM "RPM" RAT_FUNC "%6.1" "rpm"\n'
        "      COEFFS 0 1 0 0 0 1\n"
        "    /end COMPU_METHOD\n"
        '    /begin COMPU_METHOD CM_PCT "Pct" RAT_FUNC "%5.1" "%"\n'
        "      COEFFS 0 1 0 0 0 1\n"
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_CURVE_U16\n"
        "      NO_AXIS_PTS_X 1 UWORD\n"
        "      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        "    /begin RECORD_LAYOUT RL_MAP_U16\n"
        "      NO_AXIS_PTS_X 1 UWORD\n"
        "      NO_AXIS_PTS_Y 2 UWORD\n"
        "      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT\n"
        "      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT\n"
        "      FNC_VALUES 5 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        + "\n".join(char_blocks)
        + "\n"
        + "\n".join(meas_blocks)
        + "\n  /end MODULE\n/end PROJECT\n"
    )
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _assert_bounded_dossier_text(out: Text | None, max_width: int) -> list[str]:
    """Assert universal Rich Text framing, line cap, cell width, and segment cap."""
    assert isinstance(out, Text), f"Expected rich.text.Text, got {type(out)!r}"
    assert out.no_wrap is True
    assert out.overflow == "crop"
    assert "\u2028" not in out.plain
    assert "\u2029" not in out.plain

    lines = out.plain.splitlines()
    assert 1 <= len(lines) <= MAX_DOSSIER_LINES, (
        f"Expected 1..{MAX_DOSSIER_LINES} lines, got {len(lines)}"
    )
    for idx, line in enumerate(lines):
        width = cell_len(line)
        assert width <= max_width, (
            f"Line {idx} exceeds width {max_width} ({width} cells): {line!r}"
        )

    console = Console(width=max_width)
    rendered_lines = console.render_lines(out, console.options, pad=False)
    assert len(rendered_lines) <= MAX_DOSSIER_LINES
    for idx, seg_line in enumerate(rendered_lines):
        assert len(seg_line) <= _MAX_SEGMENTS_PER_LINE, (
            f"Rendered line {idx} has {len(seg_line)} segments (> {_MAX_SEGMENTS_PER_LINE})"
        )
        rendered_w = sum(cell_len(seg.text) for seg in seg_line)
        assert rendered_w <= max_width, (
            f"Rendered line {idx} has {rendered_w} cells (> {max_width})"
        )
    return lines


def _collect_style_strings(out: Text) -> list[str]:
    styles: list[str] = []
    if out.style:
        styles.append(str(out.style))
    for sp in out.spans:
        if sp.style:
            styles.append(str(sp.style))
    return styles


def _assert_telemetry_metric(plain: str, label_pattern: str, expected_count: int) -> None:
    """Assert a telemetry metric label and its computed count appear together."""
    lines = plain.splitlines()
    label_re = re.compile(label_pattern, re.IGNORECASE)
    inline_re = re.compile(
        rf"(?:(?:{label_pattern})[^A-Za-z0-9\n]{{0,24}}\b{expected_count}\b"
        rf"|\b{expected_count}\b[^A-Za-z0-9\n]{{0,24}}(?:{label_pattern}))",
        re.IGNORECASE,
    )
    count_re = re.compile(rf"\b{expected_count}\b")
    for idx, line in enumerate(lines):
        if inline_re.search(line):
            return
        if label_re.search(line) and idx + 1 < len(lines) and count_re.search(lines[idx + 1]):
            return
    raise AssertionError(
        f"Expected telemetry metric matching {label_pattern!r} with count "
        f"{expected_count} in dossier output:\n{plain}"
    )


# ---------------------------------------------------------------------------
# R-PLG-001: Duck-typed plugin metadata and factory contract
# ---------------------------------------------------------------------------


def test_plugin_factory_metadata() -> None:
    """Verify R-PLG-001 (R-PLG-001/1): factory returns v1 plugin metadata and fresh instances."""
    assert PLUGIN_API_VERSION == 1
    assert type(PLUGIN_API_VERSION) is int
    assert PLUGIN_ID == "a2l"
    assert PLUGIN_LABEL == "A2L Analyzer"
    assert PLUGIN_EXTENSIONS == (".a2l",)
    assert SUPPORTED_A2L_EXTENSIONS == (".a2l",)

    plugin_a = create_plugin()
    plugin_b = create_plugin()
    assert isinstance(plugin_a, A2LFolioPlugin)
    assert plugin_a is not plugin_b
    assert plugin_a.api_version == 1
    assert type(plugin_a.api_version) is int
    assert plugin_a.id == "a2l"
    assert plugin_a.label == "A2L Analyzer"
    assert isinstance(plugin_a.extensions, tuple)
    assert plugin_a.extensions == (".a2l",)


def test_plugin_hook_callables_and_reexports() -> None:
    """Verify R-PLG-001 (R-PLG-001/2): plugin exposes required callables and core re-exports."""
    plugin = create_plugin()
    assert callable(plugin.matches)
    assert callable(plugin.render_dossier)
    assert callable(plugin.open_screen)
    assert A2LReport is not None
    assert callable(analyze_a2l)
    assert callable(export_report)


def test_plugin_import_and_match_no_textual_subprocess() -> None:
    """Verify R-PLG-001 (R-PLG-001/3): importing folio_a2l and matching never imports textual."""
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import folio_a2l\n"
        "plugin = folio_a2l.create_plugin()\n"
        'assert plugin.matches(Path("x.a2l")) is True\n'
        'bad = [m for m in sys.modules if m == "textual" or m.startswith("textual.")]\n'
        'assert not bad, f"Unexpected textual imports: {bad}"\n'
        "print(Path(folio_a2l.__file__).resolve())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, _pkg_src_root()],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    assert folio_a2l.__file__ is not None
    assert proc.stdout.strip() == str(Path(folio_a2l.__file__).resolve())


def test_plugin_import_and_match_no_host_subprocess() -> None:
    """Verify R-PLG-001 (R-PLG-001/4): importing folio_a2l never imports folio or s19_app."""
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import folio_a2l\n"
        "import folio_a2l.dossier\n"
        "plugin = folio_a2l.create_plugin()\n"
        'assert plugin.matches(Path("x.a2l")) is True\n'
        'bad = [m for m in sys.modules if m in ("folio", "s19_app") '
        'or m.startswith(("folio.", "s19_app."))]\n'
        'assert not bad, f"Unexpected host imports: {bad}"\n'
        "print(Path(folio_a2l.__file__).resolve())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, _pkg_src_root()],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    assert folio_a2l.__file__ is not None
    assert proc.stdout.strip() == str(Path(folio_a2l.__file__).resolve())


# ---------------------------------------------------------------------------
# R-PLG-002: Pure lexical A2L path matching and single-fetch coercion
# ---------------------------------------------------------------------------


def test_path_match_lowercase_a2l() -> None:
    """Verify R-PLG-002 (R-PLG-002/1): lowercase .a2l paths match strictly and coerce."""
    plugin = create_plugin()
    for candidate in (Path("ecu.a2l"), Path("nested/sub/cal.a2l")):
        assert is_supported_a2l_path(candidate) is True
        assert plugin.matches(candidate) is True
        coerced = coerce_supported_a2l_path(candidate)
        assert type(coerced) is _BasePath
        assert coerced == candidate


def test_path_match_case_insensitive_a2l() -> None:
    """Verify R-PLG-002 (R-PLG-002/2): uppercase .A2L and mixed .A2l paths match."""
    plugin = create_plugin()
    for candidate in (Path("ECU.A2L"), Path("Sub/Cal.A2l")):
        assert is_supported_a2l_path(candidate) is True
        assert plugin.matches(candidate) is True
        coerced = coerce_supported_a2l_path(candidate)
        assert type(coerced) is _BasePath
        assert coerced == candidate


def test_path_rejects_non_a2l_and_non_path_inputs() -> None:
    """Verify R-PLG-002 (R-PLG-002/3): non-.a2l, dotfile, str, bytes, None, raising rejected."""
    plugin = create_plugin()
    rejected: list[Any] = [
        Path("fw.s19"),
        Path("notes.txt"),
        Path(".a2l"),
        Path("ecu.a2l.bak"),
        "ecu.a2l",
        b"ecu.a2l",
        None,
        42,
        _CustomFspathPath(""),
        _CustomFspathPath(b"ecu.a2l"),
        _RaisingFspathPath(),
    ]
    for bad in rejected:
        assert is_supported_a2l_path(bad) is False, f"Should reject {bad!r}"
        assert coerce_supported_a2l_path(bad) is None, f"Should return None for {bad!r}"
        assert plugin.matches(bad) is False, f"Plugin should reject {bad!r}"


def test_path_rejects_forged_class_property() -> None:
    """Verify R-PLG-002 (R-PLG-002/4): forged @property __class__ returning Path is rejected."""
    forged = _ForgedClassPath()
    # Prove the attack vector defeats naive isinstance(..., Path).
    assert isinstance(forged, Path)
    assert is_supported_a2l_path(forged) is False
    assert coerce_supported_a2l_path(forged) is None
    assert create_plugin().matches(forged) is False  # type: ignore[arg-type]


def test_path_stateful_fspath_fetched_at_most_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R-PLG-002 (R-PLG-002/5): stateful __fspath__ is fetched at most once."""
    p_coerce = _StatefulPath("a.a2l", "/etc/passwd")
    canon = coerce_supported_a2l_path(p_coerce)
    assert p_coerce.fspath_calls == 1
    assert type(canon) is _BasePath
    assert canon == Path("a.a2l")

    p_match = _StatefulPath("a.a2l", "/etc/passwd")
    assert is_supported_a2l_path(p_match) is True
    assert p_match.fspath_calls == 1

    p_miss = _StatefulPath("fw.s19", "a.a2l")
    assert coerce_supported_a2l_path(p_miss) is None
    assert p_miss.fspath_calls == 1

    sample_path = _write_sample_a2l(tmp_path, "flip.a2l")
    p_dossier = _StatefulPath(str(sample_path), "/etc/passwd")
    dossier = render_dossier_for_path(p_dossier, 48, {})
    assert p_dossier.fspath_calls == 1
    assert isinstance(dossier, Text)
    assert "flip.a2l" in dossier.plain

    plugin = create_plugin()
    monkeypatch.setitem(sys.modules, "folio_a2l.screen", None)
    p_screen_absent = _StatefulPath(str(sample_path), "/etc/passwd")
    assert plugin.open_screen(p_screen_absent, {}) is None
    assert p_screen_absent.fspath_calls == 1

    captured: list[Any] = []
    fake_screen_mod = ModuleType("folio_a2l.screen")

    class _SpyScreen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            path_arg = kwargs["path"] if "path" in kwargs else args[0]
            captured.append(path_arg)

    fake_screen_mod.A2LInspectorScreen = _SpyScreen  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "folio_a2l.screen", fake_screen_mod)
    p_screen_present = _StatefulPath(str(sample_path), "/etc/passwd")
    screen = plugin.open_screen(p_screen_present, {})
    assert isinstance(screen, _SpyScreen)
    assert p_screen_present.fspath_calls == 1
    assert len(captured) == 1
    assert type(captured[0]) is _BasePath
    assert captured[0] == sample_path


def test_path_rejects_control_bidi_trailing_sep_and_str_subclass() -> None:
    """Verify R-PLG-002 (R-PLG-002/6): controls, bidi, line-seps, trailing sep, str subclass rejected."""
    hostile_raws: list[Any] = [
        "bad\x00.a2l",
        "bad\n.a2l",
        "bad\r.a2l",
        "bad\t.a2l",
        "bad\x1b[31m.a2l",
        "bad\x7f.a2l",
        "bad\x85.a2l",
        "bad\x9b.a2l",
        "bad\u061c.a2l",
        "bad\u200e.a2l",
        "bad\u200f.a2l",
        "bad\u2028.a2l",
        "bad\u2029.a2l",
        "bad\u202a.a2l",
        "bad\u202e.a2l",
        "bad\u2066.a2l",
        "bad\u2069.a2l",
        "dir.a2l/",
        "dir.a2l\\",
        _HostileStr("ecu.a2l"),
    ]
    plugin = create_plugin()
    for raw in hostile_raws:
        candidate = _CustomFspathPath(raw)
        assert is_supported_a2l_path(candidate) is False, f"Must reject {raw!r}"
        assert coerce_supported_a2l_path(candidate) is None, f"Must reject {raw!r}"
        assert plugin.matches(candidate) is False, f"Plugin must reject {raw!r}"

    # F-9: Exercise real stdlib Path objects with trailing separators / dot segments (T-212).
    stdlib_trailing: list[Path] = [
        Path("dir.a2l/"),
        Path("dir.a2l//"),
        Path("dir.a2l/."),
        Path("dir.a2l", "."),
        Path("dir.a2l/.."),
        Path("sub/dir.a2l/"),
    ]
    for std_bad in stdlib_trailing:
        assert is_supported_a2l_path(std_bad) is False, f"Must reject stdlib {std_bad!r}"
        assert coerce_supported_a2l_path(std_bad) is None, f"Must reject stdlib {std_bad!r}"
        assert plugin.matches(std_bad) is False, f"Plugin must reject stdlib {std_bad!r}"


def test_path_matching_performs_zero_filesystem_io(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R-PLG-002 (R-PLG-002/7): lexical matching and coercion do zero filesystem I/O."""

    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Filesystem I/O is forbidden during lexical path matching")

    monkeypatch.setattr(os, "stat", _forbid)
    monkeypatch.setattr(os, "lstat", _forbid)
    monkeypatch.setattr(Path, "exists", _forbid)
    monkeypatch.setattr(Path, "stat", _forbid)
    monkeypatch.setattr(Path, "lstat", _forbid)
    monkeypatch.setattr(Path, "resolve", _forbid)

    plugin = create_plugin()
    assert is_supported_a2l_path(Path("nonexistent_dir/ecu.a2l")) is True
    assert coerce_supported_a2l_path(Path("nonexistent_dir/ECU.A2L")) == Path(
        "nonexistent_dir/ECU.A2L"
    )
    assert is_supported_a2l_path(Path("nonexistent_dir/fw.s19")) is False
    assert plugin.matches(Path("nonexistent_dir/cal.A2l")) is True


# ---------------------------------------------------------------------------
# R-PLG-003: Lazy screen launch gating
# ---------------------------------------------------------------------------


def test_open_screen_unsupported_returns_none_no_textual() -> None:
    """Verify R-PLG-003 (R-PLG-003/1): unsupported path returns None without importing textual."""
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import folio_a2l\n"
        "plugin = folio_a2l.create_plugin()\n"
        'res = plugin.open_screen(Path("fw.s19"), {})\n'
        'assert res is None, f"Expected None, got {res!r}"\n'
        'bad = [m for m in sys.modules if m == "textual" or m.startswith("textual.")]\n'
        'assert not bad, f"Unexpected textual imports: {bad}"\n'
        "print(Path(folio_a2l.__file__).resolve())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, _pkg_src_root()],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    assert folio_a2l.__file__ is not None
    assert proc.stdout.strip() == str(Path(folio_a2l.__file__).resolve())


def test_open_screen_malformed_paths_return_none() -> None:
    """Verify R-PLG-003 (R-PLG-003/2): malformed paths return None from open_screen."""
    plugin = create_plugin()
    malformed: list[Any] = [
        _ForgedClassPath(),
        _CustomFspathPath("bad\x00.a2l"),
        _CustomFspathPath("bad\n.a2l"),
        _CustomFspathPath("bad\u202e.a2l"),
        _CustomFspathPath("dir.a2l/"),
        "ecu.a2l",
        None,
    ]
    for bad in malformed:
        assert plugin.open_screen(bad, {}) is None, f"Expected None for {bad!r}"


def test_open_screen_absent_screen_module_returns_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R-PLG-003 (R-PLG-003/3): absent folio_a2l.screen returns None; transitive missing dep propagates."""
    monkeypatch.setitem(sys.modules, "folio_a2l.screen", None)
    plugin = create_plugin()
    assert plugin.open_screen(Path("ecu.a2l"), {}) is None

    # F-7: If folio_a2l.screen exists but raises a transitive ModuleNotFoundError
    # (e.g. missing textual), open_screen must propagate it rather than swallowing it.
    class _BrokenScreenLoader:
        def create_module(self, spec: Any) -> None:
            return None

        def exec_module(self, module: Any) -> None:
            raise ModuleNotFoundError("No module named 'textual'", name="textual")

    class _BrokenScreenFinder:
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
            if fullname == "folio_a2l.screen":
                import importlib.machinery

                return importlib.machinery.ModuleSpec(fullname, _BrokenScreenLoader())
            return None

    monkeypatch.delitem(sys.modules, "folio_a2l.screen", raising=False)
    monkeypatch.setattr(sys, "meta_path", [_BrokenScreenFinder(), *sys.meta_path])
    with pytest.raises(ModuleNotFoundError, match="textual"):
        plugin.open_screen(Path("ecu.a2l"), {})


def test_open_screen_never_mutates_host_palette(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R-PLG-003 (R-PLG-003/4): read-only and mutable host palettes are never mutated."""
    plugin = create_plugin()
    ro_pal = MappingProxyType({"accent": "#4D9FFF"})
    mutable_pal = {"accent": "#4D9FFF"}
    snapshot = dict(mutable_pal)

    assert plugin.open_screen(Path("fw.s19"), ro_pal) is None
    assert plugin.open_screen(Path("fw.s19"), mutable_pal) is None
    assert mutable_pal == snapshot

    monkeypatch.setitem(sys.modules, "folio_a2l.screen", None)
    assert plugin.open_screen(Path("ecu.a2l"), ro_pal) is None
    assert plugin.open_screen(Path("ecu.a2l"), mutable_pal) is None
    assert mutable_pal == snapshot

    # Even if a downstream screen mutates the palette it receives, caller's palette stays safe.
    fake_screen_mod = ModuleType("folio_a2l.screen")

    class _MutatingScreen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pal_arg = kwargs["pal"] if "pal" in kwargs else args[1]
            assert pal_arg is not mutable_pal
            assert isinstance(pal_arg, dict)
            pal_arg["accent"] = "#000000"

    fake_screen_mod.A2LInspectorScreen = _MutatingScreen  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "folio_a2l.screen", fake_screen_mod)

    assert isinstance(plugin.open_screen(Path("ecu.a2l"), ro_pal), _MutatingScreen)
    assert isinstance(plugin.open_screen(Path("ecu.a2l"), mutable_pal), _MutatingScreen)
    assert mutable_pal == snapshot


# ---------------------------------------------------------------------------
# R-PLG-007: Compact Option-B Dossier preview rendering
# ---------------------------------------------------------------------------


def test_dossier_header_telemetry_and_host_palette(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/1): header, computed telemetry counts, and Ledger palette."""
    sample_path = _write_sample_a2l(tmp_path, "ecu_cal.a2l")
    report = analyze_a2l(sample_path)

    n_char = sum(1 for s in report.symbols if s.section == "CHARACTERISTIC")
    n_meas = sum(1 for s in report.symbols if s.section == "MEASUREMENT")
    n_axis = sum(1 for s in report.symbols if s.section == "AXIS_PTS")
    n_cm = len(report.compu_methods)
    n_rl = len(report.record_layouts)

    # Anti-vacuous fixture sanity check: all five counts parsed cleanly and distinct.
    assert (n_char, n_meas, n_axis, n_cm, n_rl) == (7, 4, 3, 5, 6)
    assert len(report.segments) == 2
    assert len(report.unmapped_ranges) >= 1
    assert any(s.overlap_count > 0 for s in report.symbols)

    mutable_ledger = dict(_LEDGER_PALETTE)
    out = render_dossier_for_path(sample_path, 48, _LEDGER_PALETTE)
    lines = _assert_bounded_dossier_text(out, 48)
    assert out is not None

    plugin_out = create_plugin().render_dossier(sample_path, 48, mutable_ledger)
    assert mutable_ledger == dict(_LEDGER_PALETTE)
    _assert_bounded_dossier_text(plugin_out, 48)
    assert plugin_out is not None
    # Strip wall-clock parse_ms so two consecutive renders of the same file compare deterministically.
    norm = lambda s: re.sub(r"\b\d+(?:\.\d+)?ms\b", "<MS>", s)
    assert norm(plugin_out.plain) == norm(out.plain)

    header_block = "\n".join(lines[:3])
    assert "A2L" in header_block
    assert "ecu_cal.a2l" in header_block

    _assert_telemetry_metric(out.plain, r"\bCHAR\w*", n_char)
    _assert_telemetry_metric(out.plain, r"\bMEAS\w*", n_meas)
    _assert_telemetry_metric(out.plain, r"\bAXIS\w*", n_axis)
    if re.search(rf"\bCM/RL\s+{n_cm}/{n_rl}\b", out.plain) is None:
        _assert_telemetry_metric(out.plain, r"\b(?:CM|COMPU)\w*", n_cm)
        _assert_telemetry_metric(out.plain, r"\b(?:RL|LAYOUT)\w*", n_rl)

    style_strings = _collect_style_strings(out)
    assert style_strings, "Expected styled Rich spans in Dossier output"
    combined_styles = " ".join(style_strings).lower()
    assert not re.search(r"\b(?:white|black)\b", combined_styles), (
        f"Hardcoded white/black color found in styles: {style_strings!r}"
    )
    ledger_hits = {
        hex_val.lower()
        for hex_val in _LEDGER_PALETTE.values()
        if hex_val.lower() in combined_styles
    }
    assert len(ledger_hits) >= 2, (
        f"Expected custom Ledger palette hex colors in spans, found {ledger_hits!r}"
    )
    for corgi_hex in _CORGI_SENTINEL_HEXES:
        assert corgi_hex not in combined_styles, (
            f"Default Corgi color {corgi_hex} leaked when full Ledger palette was supplied"
        )


def test_dossier_includes_braille_spatial_atlas(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/2): Braille Spatial Memory Atlas density glyphs are rendered."""
    sample_path = _write_sample_a2l(tmp_path, "atlas_ecu.a2l")
    out = render_dossier_for_path(sample_path, 48, _LEDGER_PALETTE)
    lines = _assert_bounded_dossier_text(out, 48)
    assert out is not None

    braille_lines = [
        line for line in lines if any(ch in line for ch in _BRAILLE_DENSITY_GLYPHS)
    ]
    assert braille_lines, (
        f"Expected Braille Spatial Memory Atlas density glyphs in dossier:\n{out.plain}"
    )


def test_dossier_includes_top_curves_maps_and_chips(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/3): top curves/maps names and action chips appear."""
    sample_path = _write_sample_a2l(tmp_path, "curves_ecu.a2l")
    report = analyze_a2l(sample_path)
    expected_curves_maps = [
        s.name for s in report.symbols if s.kind in ("CURVE", "MAP")
    ]
    assert len(expected_curves_maps) == 4

    out = render_dossier_for_path(sample_path, 56, {})
    _assert_bounded_dossier_text(out, 56)
    assert out is not None

    for sym_name in expected_curves_maps:
        assert sym_name in out.plain, (
            f"Expected curve/map {sym_name!r} in dossier:\n{out.plain}"
        )

    assert "I Inspect A2L" in out.plain
    assert "E Export HTML/MD" in out.plain


def test_dossier_narrow_widths_stack_chips_bounded(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/4): narrow widths 20 and 28 stack chips with zero overflow."""
    sample_path = _write_sample_a2l(tmp_path, "narrow_ecu.a2l")

    for req_width, expected_cap in ((20, 20), (28, 28), (5, MIN_DOSSIER_WIDTH)):
        out = render_dossier_for_path(sample_path, req_width, _LEDGER_PALETTE)
        lines = _assert_bounded_dossier_text(out, expected_cap)
        assert out is not None

        inspect_lines = [idx for idx, line in enumerate(lines) if "I Inspect A2L" in line]
        export_lines = [idx for idx, line in enumerate(lines) if "E Export HTML/MD" in line]
        assert inspect_lines, f"Missing 'I Inspect A2L' at width={req_width}:\n{out.plain}"
        assert export_lines, f"Missing 'E Export HTML/MD' at width={req_width}:\n{out.plain}"
        assert set(inspect_lines).isdisjoint(export_lines), (
            f"Action chips must stack onto separate lines at width={req_width}:\n{out.plain}"
        )


def test_dossier_wide_and_dense_enforces_line_and_segment_caps(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/5): wide 56 and dense A2L enforce <=36 lines and <=256 segs."""
    dense_path = _write_dense_a2l(tmp_path)
    report = analyze_a2l(dense_path)
    assert len(report.segments) >= 30
    assert sum(1 for s in report.symbols if s.kind in ("CURVE", "MAP")) >= 15

    out_56 = render_dossier_for_path(dense_path, 56, {})
    _assert_bounded_dossier_text(out_56, 56)

    out_plugin = create_plugin().render_dossier(dense_path, 56, {})
    _assert_bounded_dossier_text(out_plugin, 56)

    # Oversized width clamps to MAX_RENDER_WIDTH (512).
    out_huge = render_dossier_for_path(dense_path, 1000, {})
    _assert_bounded_dossier_text(out_huge, _MAX_RENDER_WIDTH)

    # Bool or non-int width falls back safely to 48 cells.
    for bad_width in (True, "wide", None):
        out_fallback = render_dossier_for_path(dense_path, bad_width, {})  # type: ignore[arg-type]
        _assert_bounded_dossier_text(out_fallback, 48)


def test_dossier_strips_u2028_u2029_and_disables_markup(tmp_path: Path) -> None:
    """Verify R-PLG-007 (R-PLG-007/6): \\u2028/\\u2029 stripped from rendered fields and Rich markup rendered literally."""
    payload_a2l = (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT "PRJ\u2028SPLIT\u2029X" "Proj\u2028Split\u2029[bold red]PWN[/]"\n'
        '  /begin HEADER "Hdr\u2028[bold red]PWN[/]" VERSION "V1\u2028[bold red]PWN[/]\u2029"\n'
        "  /end HEADER\n"
        '  /begin MODULE MOD_SAFE "Mod\u2028[bold red]PWN[/]\u2029"\n'
        '    /begin MOD_PAR "Params"\n'
        '      /begin MEMORY_SEGMENT "SEG\u2028MAIN" "Seg\u2028[bold red]PWN[/]\u2029"\n'
        "        DATA FLASH INTERN 0x80000000 0x00000100 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_PCT "Pct" RAT_FUNC "%5.1" "%"\n'
        "      COEFFS 0 1 0 0 0 1\n"
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_CURVE_U16\n"
        "      NO_AXIS_PTS_X 1 UWORD\n"
        "      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT\n"
        "      FNC_VALUES 3 UWORD ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC "CRV\u2028SPLIT\u2029MAP" "Curve\u2028[bold red]PWN[/]\u2029"\n'
        "      CURVE 0x80000010 RL_CURVE_U16 0 CM_PCT 0 100\n"
        "      /begin AXIS_DESCR STD_AXIS N_Eng CM_PCT 8 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CRV_[red]PWN "Bracketed\u2028[bold red]PWN[/]\u2029"\n'
        "      CURVE 0x80000040 RL_CURVE_U16 0 CM_PCT 0 100\n"
        "      /begin AXIS_DESCR STD_AXIS N_Eng CM_PCT 8 0 100\n"
        "      /end AXIS_DESCR\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT N_Eng "Speed\u2028[bold red]PWN[/]\u2029"\n'
        "      UWORD CM_PCT 1 0 0 100\n"
        "      ECU_ADDRESS 0x80000080\n"
        "    /end MEASUREMENT\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )
    hostile_path = tmp_path / "ecu_[bold red]PWN[red]X.a2l"
    hostile_path.write_text(payload_a2l, encoding="utf-8")
    report = analyze_a2l(hostile_path)

    # Anti-vacuous precondition (F-8): confirm \u2028/\u2029 actually entered rendered report fields!
    assert "\u2028" in report.project_name and "\u2029" in report.project_name
    assert any("\u2028" in seg.name for seg in report.segments)
    assert any("\u2028" in sym.name and "\u2029" in sym.name for sym in report.symbols)

    # Use all-hex Ledger palette so any named "red" style could only come from markup parsing.
    out = render_dossier_for_path(hostile_path, 80, _LEDGER_PALETTE)
    _assert_bounded_dossier_text(out, 80)
    assert out is not None

    assert "\u2028" not in out.plain
    assert "\u2029" not in out.plain
    assert "PRJSPLITX" in out.plain or "PRJ" in out.plain
    assert "CRVSPLITMAP" in out.plain or "CRV" in out.plain
    assert "[bold red]PWN[red]" in out.plain, (
        f"Expected literal markup brackets in filename, got:\n{out.plain}"
    )
    if any(s.name == "CRV_[red]PWN" for s in report.symbols):
        assert "CRV_[red]PWN" in out.plain, (
            f"Expected literal markup brackets in curve name, got:\n{out.plain}"
        )
    for style_str in _collect_style_strings(out):
        assert not re.search(r"\bred\b", style_str, re.IGNORECASE), (
            f"Untrusted Rich markup injected style {style_str!r}"
        )


# ---------------------------------------------------------------------------
# R-PLG-008: Fault-isolated Dossier error and unsupported-path handling
# ---------------------------------------------------------------------------


def test_dossier_unsupported_or_invalid_path_returns_none() -> None:
    """Verify R-PLG-008 (R-PLG-008/1): unsupported or invalid paths return None."""
    plugin = create_plugin()
    rejected: list[Any] = [
        Path("fw.bin"),
        Path("notes.txt"),
        _ForgedClassPath(),
        _CustomFspathPath("bad\x1b[31m\u2028.a2l"),
        _CustomFspathPath("dir.a2l/"),
        None,
    ]
    for bad in rejected:
        assert render_dossier_for_path(bad, 48, {}) is None
        assert plugin.render_dossier(bad, 48, {}) is None


def test_dossier_missing_a2l_returns_bounded_notice(tmp_path: Path) -> None:
    """Verify R-PLG-008 (R-PLG-008/2): missing .a2l file returns bounded Text notice."""
    missing = tmp_path / "does_not_exist.a2l"
    plugin = create_plugin()

    for width in (48, 20):
        out = render_dossier_for_path(missing, width, _LEDGER_PALETTE)
        _assert_bounded_dossier_text(out, width)
        assert out is not None
        assert out.plain.strip()

        plugin_out = plugin.render_dossier(missing, width, _LEDGER_PALETTE)
        _assert_bounded_dossier_text(plugin_out, width)
        assert plugin_out is not None
        assert plugin_out.plain == out.plain


def test_dossier_oversize_a2l_returns_bounded_notice(tmp_path: Path) -> None:
    """Verify R-PLG-008 (R-PLG-008/3): oversize .a2l returns bounded notice without raising."""
    sample_path = _write_sample_a2l(tmp_path, "oversize.a2l")
    assert sample_path.stat().st_size > 16

    for width in (48, 20):
        out = render_dossier_for_path(sample_path, width, _LEDGER_PALETTE, max_bytes=16)
        _assert_bounded_dossier_text(out, width)
        assert out is not None
        assert out.plain.strip()
        # File body must not have been parsed when exceeding max_bytes.
        assert "Fuel_Curve" not in out.plain


def test_dossier_error_notice_sanitizes_controls_u2028_and_markup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R-PLG-008 (R-PLG-008/4): error notices sanitize controls, \\u2028/\\u2029, and markup."""
    # Case A: Missing file whose filename contains Rich markup tokens.
    missing_markup = tmp_path / "missing_[bold red]PWN[red].a2l"
    out_missing = render_dossier_for_path(missing_markup, 80, _LEDGER_PALETTE)
    _assert_bounded_dossier_text(out_missing, 80)
    assert out_missing is not None
    assert _CTRL_NON_NEWLINE_RE.search(out_missing.plain) is None
    assert "\x1b" not in out_missing.plain
    assert "\u2028" not in out_missing.plain
    assert "\u2029" not in out_missing.plain
    for style_str in _collect_style_strings(out_missing):
        assert not re.search(r"\bred\b", style_str, re.IGNORECASE), (
            f"Untrusted Rich markup parsed in missing-file notice: {style_str!r}"
        )
    if "PWN" in out_missing.plain:
        assert "[" in out_missing.plain

    # Case B: Unreadable existing .a2l whose OS error carries ANSI, C0, \u2028/\u2029, and markup.
    unreadable = _write_sample_a2l(tmp_path, "unreadable_[red]x.a2l")
    hostile_exc_msg = "denied\x1b[31m\x07\r\n\u2028LINE2\u2029[bold red]PWN[/]"
    real_builtins_open = builtins.open
    real_io_open = io.open
    real_path_open = Path.open

    def _matches_target(target: object) -> bool:
        try:
            return Path(os.fspath(target)).name == unreadable.name  # type: ignore[arg-type]
        except Exception:
            return False

    def _fail_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if _matches_target(file):
            raise PermissionError(hostile_exc_msg)
        return real_builtins_open(file, *args, **kwargs)

    def _fail_io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if _matches_target(file):
            raise PermissionError(hostile_exc_msg)
        return real_io_open(file, *args, **kwargs)

    def _fail_path_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if _matches_target(self):
            raise PermissionError(hostile_exc_msg)
        return real_path_open(self, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _fail_open)
    monkeypatch.setattr(io, "open", _fail_io_open)
    monkeypatch.setattr(Path, "open", _fail_path_open)

    out_unreadable = render_dossier_for_path(unreadable, 48, _LEDGER_PALETTE)
    _assert_bounded_dossier_text(out_unreadable, 48)
    assert out_unreadable is not None
    assert out_unreadable.plain.strip()
    assert "Fuel_Curve" not in out_unreadable.plain
    assert _CTRL_NON_NEWLINE_RE.search(out_unreadable.plain) is None
    assert "\x1b" not in out_unreadable.plain
    assert "\u2028" not in out_unreadable.plain
    assert "\u2029" not in out_unreadable.plain
    for style_str in _collect_style_strings(out_unreadable):
        assert not re.search(r"\bred\b", style_str, re.IGNORECASE), (
            f"Untrusted Rich markup parsed in unreadable-file notice: {style_str!r}"
        )
    if "PWN" in out_unreadable.plain:
        assert "[" in out_unreadable.plain

    # Case C: Path.stat raises OSError carrying \u2028/\u2029 and markup (propagated as ValueError).
    stat_fail_path = tmp_path / "stat_fail_[red]y.a2l"
    real_path_stat = Path.stat

    def _fail_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == stat_fail_path.name:
            raise OSError(13, "stat\u2028LINE\u2029[bold red]PWN[/]")
        return real_path_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _fail_stat)
    out_stat_fail = render_dossier_for_path(stat_fail_path, 48, _LEDGER_PALETTE)
    _assert_bounded_dossier_text(out_stat_fail, 48)
    assert out_stat_fail is not None
    assert out_stat_fail.plain.strip()
    assert _CTRL_NON_NEWLINE_RE.search(out_stat_fail.plain) is None
    assert "\x1b" not in out_stat_fail.plain
    assert "\u2028" not in out_stat_fail.plain
    assert "\u2029" not in out_stat_fail.plain
    for style_str in _collect_style_strings(out_stat_fail):
        assert not re.search(r"\bred\b", style_str, re.IGNORECASE), (
            f"Untrusted Rich markup parsed in stat-error notice: {style_str!r}"
        )
    if "PWN" in out_stat_fail.plain:
        assert "[" in out_stat_fail.plain


def test_e5_f10_combining_chars_linear_time(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R-PLG-008 (E5 F-10): heavy combining-char error notice renders in O(L) linear time."""
    import time

    target = _write_sample_a2l(tmp_path, "heavy_err.a2l")
    heavy_msg = "A" + ("\u0301" * 15_000) + ("B" * 100)

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise ValueError(heavy_msg)

    monkeypatch.setattr("folio_a2l.dossier.analyze_a2l", _boom)
    t0 = time.perf_counter()
    out = render_dossier_for_path(target, 48, _LEDGER_PALETTE)
    elapsed = time.perf_counter() - t0
    _assert_bounded_dossier_text(out, 48)
    assert out is not None
    assert elapsed < 0.5, f"Expected linear O(L) rendering (<0.5s), took {elapsed:.2f}s"
