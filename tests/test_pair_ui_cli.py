"""Blind verification suite for folio-a2l v1.1 inc-3 (group: pair-ui-cli).

Covers:
- R-UI-011 (R-UI-011/1 .. R-UI-011/7): Sibling firmware auto-discovery and slide-down Pair Bar.
- R-UI-012 (R-UI-012/1 .. R-UI-012/5): Live paired firmware metrics & decoded values across KPI,
  Parameter Card, Cross-Refs, duplicate-symbol identity resolution, and 3 host themes.
- R-CLI-006 (R-CLI-006/1 .. R-CLI-006/6): Standalone CLI --pair across summary, --json-summary,
  --format exports, --tui pre-validation & forwarding, error handling, and headless zero-textual.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from typing import Any

import pytest
from rich.cells import cell_len
from rich.console import Group
from rich.text import Text

import folio_a2l
from folio_a2l.audit import analyze_a2l
from folio_a2l.firmware import (
    FirmwarePairingSummary,
    SymbolValueReport,
    attach_firmware,
    parse_firmware_file,
)
from folio_a2l.model import A2LReport
from folio_a2l.render import DEFAULT_PALETTE, format_bytes

# ---------------------------------------------------------------------------
# Constants & hygiene invariants
# ---------------------------------------------------------------------------

WIDE_GLYPH_CULPRITS: tuple[str, ...] = ("☑", "✖", "✔", "⚠", "⏸")
FORBIDDEN_LINE_CHARS: tuple[str, ...] = ("\x1b", "\r", "\n", "\u2028", "\u2029")

EXPECTED_V10_JSON_KEYS: frozenset[str] = frozenset(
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

EXPECTED_FW_JSON_KEYS: frozenset[str] = frozenset(
    {
        "filename",
        "format",
        "size_bytes",
        "total_data_bytes",
        "segment_count",
        "mapped_symbols",
        "partial_symbols",
        "missing_symbols",
        "no_addr_symbols",
        "erased_ff_symbols",
        "decoded_symbols",
        "coverage_pct",
        "overlap_count",
        "checksum_errors",
        "warning_count",
    }
)


# ---------------------------------------------------------------------------
# Dynamic fixture builders (zero external or sibling repo references)
# ---------------------------------------------------------------------------


def build_s19(chunks: list[tuple[int, bytes]], *, header: bytes = b"ECU_FW") -> str:
    """Build a valid Motorola S-record (.s19) image with computed checksums."""

    def _srec(rtype: str, addr_len: int, addr: int, data: bytes) -> str:
        addr_bytes = addr.to_bytes(addr_len, "big")
        count = len(addr_bytes) + len(data) + 1
        body = bytes([count]) + addr_bytes + data
        cksum = (~sum(body)) & 0xFF
        return f"S{rtype}" + (body + bytes([cksum])).hex().upper()

    lines = [_srec("0", 2, 0, header)]
    for addr, data in chunks:
        lines.append(_srec("3", 4, addr, data))
    start_addr = chunks[0][0] if chunks else 0
    lines.append(_srec("7", 4, start_addr, b""))
    return "\n".join(lines) + "\n"


def build_ihex(chunks: list[tuple[int, bytes]]) -> str:
    """Build a valid Intel HEX (.hex) image with computed checksums."""

    def _rec(addr16: int, rtype: int, data: bytes) -> str:
        body = bytes([len(data), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rtype]) + data
        cksum = (-sum(body)) & 0xFF
        return ":" + (body + bytes([cksum])).hex().upper()

    lines: list[str] = []
    cur_hi: int | None = None
    for addr, data in chunks:
        hi = (addr >> 16) & 0xFFFF
        if hi != cur_hi:
            lines.append(_rec(0, 4, hi.to_bytes(2, "big")))
            cur_hi = hi
        lines.append(_rec(addr & 0xFFFF, 0, data))
    lines.append(":00000001FF")
    return "\n".join(lines) + "\n"


def build_sample_a2l_text() -> str:
    """Build a compact valid ASAP2 A2L file with mapped, erased, missing, no-addr, and duplicate symbols."""
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT ECU_PROJ "Test ECU Project"\n'
        '  /begin MODULE ECU_MOD "Test Module"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Parameters"\n'
        '      /begin MEMORY_SEGMENT FLASH_CAL "Calibration Flash"\n'
        "        DATA FLASH INTERN 0x08001000 0x1000 -1 -1 -1 -1 -1\n"
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        '    /begin COMPU_METHOD CM_RPM "RPM scaling"\n'
        '      LINEAR "%6.1" "rpm"\n'
        "      COEFFS_LINEAR 0.5 0.0\n"
        "    /end COMPU_METHOD\n"
        "    /begin RECORD_LAYOUT RL_UWORD\n"
        "      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin CHARACTERISTIC ENG_RPM_LIMIT "Engine RPM limit"\n'
        "      VALUE 0x08001000 RL_UWORD 0 CM_RPM 0 8000\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CAL_ERASED "Erased flash word"\n'
        "      VALUE 0x08001010 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC CAL_MISSING "Missing from dump"\n'
        "      VALUE 0x08009000 RL_UWORD 0 NO_COMPU_METHOD 0 65535\n"
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT MEAS_NO_ADDR "Virtual measurement without addr"\n'
        "      UWORD NO_COMPU_METHOD 0 0 0 65535\n"
        "    /end MEASUREMENT\n"
        '    /begin CHARACTERISTIC DUP_CAL "Duplicate first"\n'
        "      VALUE 0x08001020 RL_UWORD 0 CM_RPM 0 8000\n"
        "    /end CHARACTERISTIC\n"
        '    /begin CHARACTERISTIC DUP_CAL "Duplicate second"\n'
        "      VALUE 0x08001022 RL_UWORD 0 CM_RPM 0 8000\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def default_fw_chunks(*, rpm_raw: int = 2000) -> list[tuple[int, bytes]]:
    """Return firmware memory chunks matching build_sample_a2l_text().

    - 0x08001000: ENG_RPM_LIMIT -> rpm_raw * 0.5 rpm (default 2000 -> 1000 rpm, raw D0 07)
    - 0x08001010: CAL_ERASED    -> 0xFFFF ([ERASED 0xFF])
    - 0x08001020: DUP_CAL #1    -> 400 * 0.5 = 200 rpm
    - 0x08001022: DUP_CAL #2    -> 1400 * 0.5 = 700 rpm
    """
    return [
        (0x08001000, rpm_raw.to_bytes(2, "little")),
        (0x08001010, b"\xFF\xFF"),
        (0x08001020, (400).to_bytes(2, "little") + (1400).to_bytes(2, "little")),
    ]


def write_ecu_fixture_set(
    folder: Path,
    *,
    stem: str = "ecu",
    write_s19: bool = True,
    write_hex: bool = True,
    s19_rpm_raw: int = 2000,
    hex_rpm_raw: int = 2000,
) -> tuple[Path, Path | None, Path | None]:
    """Create dynamic .a2l, .s19, and .hex fixtures inside folder."""
    a2l_path = folder / f"{stem}.a2l"
    a2l_path.write_text(build_sample_a2l_text(), encoding="utf-8")

    s19_path: Path | None = None
    if write_s19:
        s19_path = folder / f"{stem}.s19"
        s19_path.write_text(build_s19(default_fw_chunks(rpm_raw=s19_rpm_raw)), encoding="utf-8")

    hex_path: Path | None = None
    if write_hex:
        hex_path = folder / f"{stem}.hex"
        hex_path.write_text(build_ihex(default_fw_chunks(rpm_raw=hex_rpm_raw)), encoding="utf-8")

    return a2l_path, s19_path, hex_path


# ---------------------------------------------------------------------------
# Render, style, JSON, and Pilot helpers
# ---------------------------------------------------------------------------


def _strict_json_loads(raw: str) -> Any:
    """Parse strict RFC 8259 JSON, rejecting NaN/Infinity constants."""

    def _reject(token: str) -> Any:
        raise ValueError(f"Non-RFC-8259 JSON constant: {token!r}")

    return json.loads(raw, parse_constant=_reject)


def _iter_rich_texts(obj: Any) -> Iterable[Text]:
    """Yield every Rich Text instance inside a Text, Group, list, or tuple."""
    if isinstance(obj, Text):
        yield obj
    elif isinstance(obj, Group):
        for child in obj.renderables:
            yield from _iter_rich_texts(child)
    elif isinstance(obj, (list, tuple)):
        for child in obj:
            yield from _iter_rich_texts(child)


def _assert_render_hygiene(
    renderable: Any,
    *,
    max_width: int | None = None,
    require_no_wrap: bool = True,
) -> None:
    """Assert width clamping, single-line hygiene, no white/black, and no wide-glyph culprits."""
    for txt in _iter_rich_texts(renderable):
        plain = txt.plain
        for ch in FORBIDDEN_LINE_CHARS:
            assert ch not in plain, f"Forbidden char {ch!r} in rendered line {plain!r}"
        for glyph in WIDE_GLYPH_CULPRITS:
            assert glyph not in plain, f"Wide-glyph culprit {glyph!r} in rendered line {plain!r}"
        if require_no_wrap:
            assert txt.no_wrap is True, f"Expected no_wrap=True on {plain!r}"
            assert txt.overflow == "crop", f"Expected overflow='crop' on {plain!r}"
        if max_width is not None:
            assert cell_len(plain) <= max_width, (
                f"Line cell_len {cell_len(plain)} > {max_width}: {plain!r}"
            )
        styles: list[str] = []
        if txt.style:
            styles.append(str(txt.style))
        for span in txt.spans:
            if span.style:
                styles.append(str(span.style))
        for st in styles:
            tokens = set(re.findall(r"[a-z_]+", st.lower()))
            assert "white" not in tokens, f"Hardcoded 'white' in style {st!r}"
            assert "black" not in tokens, f"Hardcoded 'black' in style {st!r}"


def _widget_lines(widget: Any) -> list[str]:
    """Extract rendered plain text lines from a Textual Static widget."""
    content = getattr(widget, "content", None)
    if isinstance(content, Group):
        out: list[str] = []
        for item in content.renderables:
            if isinstance(item, Text):
                out.extend(item.plain.split("\n"))
            else:
                out.extend(str(item).split("\n"))
        return out
    if isinstance(content, Text):
        return content.plain.split("\n")
    if isinstance(content, str):
        return content.split("\n")
    return str(content).split("\n")


def _widget_text(widget: Any) -> str:
    """Return full joined plain text from a Textual Static widget."""
    return "\n".join(_widget_lines(widget))


def _token_col(line_plain: str, token: str, *, from_right: bool = False) -> int:
    """Compute a click column strictly inside token using cell_len dynamically."""
    idx = line_plain.rfind(token) if from_right else line_plain.find(token)
    assert idx >= 0, f"Token {token!r} not found in {line_plain!r}"
    return cell_len(line_plain[:idx]) + 2


def _make_host_app(make_screen: Callable[[], Any], *, with_subscreen: bool = False) -> Any:
    """Build a minimal Textual host App that pushes A2LInspectorScreen as a ModalScreen."""
    from textual.app import App, ComposeResult
    from textual.screen import Screen
    from textual.widgets import Static

    class _HostSubScreen(Screen[None]):
        def compose(self) -> ComposeResult:
            yield Static("HOST_SUBSCREEN_MARKER", id="host-sub-marker")

    class _HostApp(App[None]):
        def __init__(self) -> None:
            super().__init__()
            self.dismiss_results: list[object] = []
            self.inspector: Any = None
            self.subscreen: Any = None

        def compose(self) -> ComposeResult:
            yield Static("HOST_ROOT", id="host-root")

        def on_mount(self) -> None:
            if with_subscreen:
                self.subscreen = _HostSubScreen()
                self.push_screen(self.subscreen)
            self.inspector = make_screen()
            self.push_screen(self.inspector, callback=self.dismiss_results.append)

    return _HostApp()


async def _open_symbols_and_focus_center(pilot: Any, screen: Any) -> None:
    """Navigate a mounted A2LInspectorScreen to the symbols section with #a2l-center focused."""
    from textual.widgets import Static

    await pilot.press("2")
    await pilot.pause()
    center = screen.query_one("#a2l-center", Static)
    if "ENG_RPM_LIMIT" not in _widget_text(center):
        for _ in range(12):
            await pilot.press("j")
            await pilot.pause()
            if "ENG_RPM_LIMIT" in _widget_text(center):
                break
    assert "ENG_RPM_LIMIT" in _widget_text(center)
    if screen.focused is None or screen.focused.id != "a2l-center":
        await pilot.press("tab")
        await pilot.pause()
    assert screen.focused is not None and screen.focused.id == "a2l-center"


def _subprocess_env_for_current_package() -> dict[str, str]:
    """Ensure isolated subprocesses import the exact same folio_a2l source tree as pytest."""
    pkg_parent = str(Path(folio_a2l.__file__).resolve().parent.parent)
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing}" if existing else pkg_parent
    return env


def _run_isolated_python(code: str, *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Execute a short snippet in a fresh isolated Python interpreter."""
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_subprocess_env_for_current_package(),
        cwd=str(cwd) if cwd is not None else None,
        timeout=30,
        check=False,
    )


# ===========================================================================
# R-UI-011: Sibling firmware auto-discovery & non-blocking slide-down Pair Bar
# ===========================================================================


def test_r_ui_011_discover_sibling_firmware_priority_symlink_and_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-UI-011/1: discover_sibling_firmware ranking, validation, symlink safety, and 512-entry cap."""
    from folio_a2l.widgets import MAX_SIBLING_SCAN_ENTRIES, discover_sibling_firmware

    assert MAX_SIBLING_SCAN_ENTRIES == 512

    # 1. Matching stem beats other stem even when other stem has higher-priority extension (T-601)
    d_stem = tmp_path / "stem_priority"
    d_stem.mkdir()
    a2l_stem = d_stem / "ecu.a2l"
    a2l_stem.write_text(build_sample_a2l_text(), encoding="utf-8")
    (d_stem / "other.s19").write_text(build_s19(default_fw_chunks()), encoding="utf-8")
    ecu_hex = d_stem / "ecu.hex"
    ecu_hex.write_text(build_ihex(default_fw_chunks()), encoding="utf-8")
    assert discover_sibling_firmware(a2l_stem) == ecu_hex
    assert discover_sibling_firmware(str(a2l_stem)) == ecu_hex

    # 2. Extension priority order on matching stem: .s19 < .hex < .srec < .s28 < .s37 < .mot < .ihex
    d_ext = tmp_path / "ext_priority"
    d_ext.mkdir()
    a2l_ext = d_ext / "ecu.a2l"
    a2l_ext.write_text(build_sample_a2l_text(), encoding="utf-8")
    ext_order = (".s19", ".hex", ".srec", ".s28", ".s37", ".mot", ".ihex")
    created_ext: dict[str, Path] = {}
    for ext in ext_order:
        p = d_ext / f"ecu{ext}"
        p.write_text("dummy", encoding="utf-8")
        created_ext[ext] = p
    for ext in ext_order:
        assert discover_sibling_firmware(a2l_ext) == created_ext[ext]
        created_ext[ext].unlink()
    assert discover_sibling_firmware(a2l_ext) is None

    # 3. Case-insensitive matching on stem & extension (.S19 / .HEX)
    d_case = tmp_path / "case_insensitive"
    d_case.mkdir()
    a2l_case = d_case / "ecu.a2l"
    a2l_case.write_text(build_sample_a2l_text(), encoding="utf-8")
    upper_hex = d_case / "ECU.HEX"
    upper_hex.write_text(build_ihex(default_fw_chunks()), encoding="utf-8")
    assert discover_sibling_firmware(a2l_case) == upper_hex
    upper_s19 = d_case / "ECU.S19"
    upper_s19.write_text(build_s19(default_fw_chunks()), encoding="utf-8")
    assert discover_sibling_firmware(a2l_case) == upper_s19

    # 4. Non-matching stems rank by extension priority then name_lower
    d_other = tmp_path / "other_stems"
    d_other.mkdir()
    a2l_other = d_other / "ecu.a2l"
    a2l_other.write_text(build_sample_a2l_text(), encoding="utf-8")
    alpha_hex = d_other / "alpha.hex"
    beta_s19 = d_other / "beta.s19"
    alpha_hex.write_text("h", encoding="utf-8")
    beta_s19.write_text("s", encoding="utf-8")
    assert discover_sibling_firmware(a2l_other) == beta_s19
    beta_s19.unlink()
    gamma_hex = d_other / "gamma.hex"
    gamma_hex.write_text("h", encoding="utf-8")
    assert discover_sibling_firmware(a2l_other) == alpha_hex

    # 5. Rejects invalid, missing, non-regular, empty, bytes, PathLike[bytes], control-char inputs
    class _BytesPathLike:
        def __fspath__(self) -> bytes:
            return os.fsencode(str(a2l_stem))

    missing_in_populated_dir = d_stem / "missing_file.a2l"
    for bad_input in (
        None,
        123,
        True,
        "",
        "   ",
        b"ecu.a2l",
        _BytesPathLike(),
        d_stem,  # directory, non-regular
        missing_in_populated_dir,
        f"{a2l_stem}\x00",
        f"{a2l_stem}\n",
        f"{a2l_stem}\x1b[31m",
        f"{a2l_stem}\u2028",
        f"{a2l_stem}\u2029",
    ):
        assert discover_sibling_firmware(bad_input) is None, f"Expected None for {bad_input!r}"

    # 6. Skips directories, symlinks (follow_symlinks=False), dangling symlinks, and symlink loops
    d_sym = tmp_path / "symlinks"
    d_sym.mkdir()
    a2l_sym = d_sym / "ecu.a2l"
    a2l_sym.write_text(build_sample_a2l_text(), encoding="utf-8")
    outside_s19 = tmp_path / "outside_real.s19"
    outside_s19.write_text(build_s19(default_fw_chunks()), encoding="utf-8")
    (d_sym / "dir_fake.s19").mkdir()
    os.symlink(outside_s19, d_sym / "ecu.s19")
    os.symlink(tmp_path / "no_target_here.hex", d_sym / "ecu.hex")
    os.symlink(d_sym / "loop_b.s19", d_sym / "loop_a.s19")
    os.symlink(d_sym / "loop_a.s19", d_sym / "loop_b.s19")
    assert discover_sibling_firmware(a2l_sym) is None

    # Control-character sibling name skipped if filesystem allows creating it
    try:
        ctrl_fw = d_sym / "ecu\x1b.s19"
        ctrl_fw.write_text("ctrl", encoding="utf-8")
    except OSError:
        ctrl_fw = None
    assert discover_sibling_firmware(a2l_sym) is None

    # A real regular sibling file IS discovered even alongside symlinks
    real_fallback = d_sym / "zzz_real.ihex"
    real_fallback.write_text(build_ihex(default_fw_chunks()), encoding="utf-8")
    assert discover_sibling_firmware(a2l_sym) == real_fallback

    # 7. Caps directory scan strictly at MAX_SIBLING_SCAN_ENTRIES (512) and closes scandir
    d_cap = tmp_path / "cap_512"
    d_cap.mkdir()
    a2l_cap = d_cap / "ecu.a2l"
    a2l_cap.write_text(build_sample_a2l_text(), encoding="utf-8")
    for idx in range(MAX_SIBLING_SCAN_ENTRIES + 40):
        (d_cap / f"pad_{idx:04d}.txt").write_text("", encoding="utf-8")
    late_s19 = d_cap / "ecu.s19"
    late_s19.write_text(build_s19(default_fw_chunks()), encoding="utf-8")

    real_scandir = os.scandir
    scan_state = {"yielded": 0, "exited": False}

    class _OrderedCountingScandir:
        """Yield 512+ non-firmware DirEntry objects BEFORE ecu.s19 to test cap deterministically."""

        def __init__(self, target: Any) -> None:
            self._inner = real_scandir(target)
            entries = list(self._inner)
            non_fw = [e for e in entries if e.name != "ecu.s19"]
            fw_entries = [e for e in entries if e.name == "ecu.s19"]
            self._ordered = non_fw + fw_entries
            self._idx = 0

        def __enter__(self) -> _OrderedCountingScandir:
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            scan_state["exited"] = True
            self._inner.close()

        def __iter__(self) -> _OrderedCountingScandir:
            return self

        def __next__(self) -> os.DirEntry[str]:
            if self._idx >= len(self._ordered):
                raise StopIteration
            entry = self._ordered[self._idx]
            self._idx += 1
            scan_state["yielded"] += 1
            return entry

    monkeypatch.setattr(os, "scandir", lambda p: _OrderedCountingScandir(p))
    result_cap = discover_sibling_firmware(a2l_cap)
    assert result_cap is None, "Scan past MAX_SIBLING_SCAN_ENTRIES must not discover late ecu.s19"
    assert scan_state["exited"] is True, "os.scandir context manager must be closed"
    assert scan_state["yielded"] <= MAX_SIBLING_SCAN_ENTRIES + 1


def test_r_ui_011_toggle_pair_bar_and_header_click_spoof_safe(tmp_path: Path) -> None:
    """R-UI-011/2: b/B toggle, modal header width tiers, spoof-safe header_hit_action, live click."""
    from textual.widgets import Static

    from folio_a2l.screen import A2LInspectorScreen
    from folio_a2l.widgets import header_hit_action, render_modal_header

    # 1. Pure render_modal_header width tiers (>=64, 54..63, <54) and styling states (T-602)
    for w in (64, 90, 120):
        hdr_idle = render_modal_header(None, "ecu.a2l", w, None, pair_open=False, paired=False)
        hdr_open = render_modal_header(None, "ecu.a2l", w, None, pair_open=True, paired=False)
        hdr_paired = render_modal_header(None, "ecu.a2l", w, None, pair_open=False, paired=True)
        for hdr in (hdr_idle, hdr_open, hdr_paired):
            _assert_render_hygiene(hdr, max_width=w)
            assert hdr.plain.rstrip(" ").endswith(" [B Pair] [E Export] [Esc Close]")
        assert hdr_open.spans != hdr_idle.spans
        assert hdr_paired.spans != hdr_idle.spans

    for w in (54, 58, 63):
        hdr_mid = render_modal_header(None, "ecu.a2l", w, None)
        _assert_render_hygiene(hdr_mid, max_width=w)
        assert hdr_mid.plain.rstrip(" ").endswith(" [E Export] [Esc Close]")
        assert "[B Pair]" not in hdr_mid.plain

    for w in (30, 48, 53):
        hdr_narrow = render_modal_header(None, "ecu.a2l", w, None)
        _assert_render_hygiene(hdr_narrow, max_width=w)
        assert "[B Pair]" not in hdr_narrow.plain
        assert "[E Export]" not in hdr_narrow.plain
        assert "[Esc Close]" not in hdr_narrow.plain

    # 2. header_hit_action resolves pair/export/close and rejects spoofed filename (T-603)
    hdr90 = render_modal_header(None, "ecu.a2l", 90, None).plain
    assert header_hit_action(hdr90, _token_col(hdr90, "[B Pair]", from_right=True)) == "pair"
    assert header_hit_action(hdr90, _token_col(hdr90, "[E Export]", from_right=True)) == "export"
    assert header_hit_action(hdr90, _token_col(hdr90, "[Esc Close]", from_right=True)) == "close"

    spoof_name = "evil [B Pair] [E Export] [Esc Close].a2l"
    hdr_spoof_wide = render_modal_header(None, spoof_name, 120, None).plain
    spoof_checked = 0
    for tok in ("[B Pair]", "[E Export]", "[Esc Close]"):
        first_idx = hdr_spoof_wide.find(tok)
        last_idx = hdr_spoof_wide.rfind(tok)
        if first_idx != -1 and first_idx < last_idx:
            spoof_checked += 1
            spoof_col = cell_len(hdr_spoof_wide[:first_idx]) + 2
            assert header_hit_action(hdr_spoof_wide, spoof_col) is None
    assert spoof_checked >= 2, f"Spoofed tokens unexpectedly absent at w=120: {hdr_spoof_wide!r}"
    assert (
        header_hit_action(hdr_spoof_wide, _token_col(hdr_spoof_wide, "[B Pair]", from_right=True))
        == "pair"
    )

    hdr_spoof_58 = render_modal_header(None, spoof_name, 58, None).plain
    assert "[B Pair]" in hdr_spoof_58, f"Expected spoofed [B Pair] visible in filename at w=58: {hdr_spoof_58!r}"
    bp_col = cell_len(hdr_spoof_58[: hdr_spoof_58.find("[B Pair]")]) + 2
    assert header_hit_action(hdr_spoof_58, bp_col) is None
    assert (
        header_hit_action(hdr_spoof_58, _token_col(hdr_spoof_58, "[E Export]", from_right=True))
        == "export"
    )
    assert (
        header_hit_action(hdr_spoof_58, _token_col(hdr_spoof_58, "[Esc Close]", from_right=True))
        == "close"
    )

    hdr_spoof_48 = render_modal_header(None, spoof_name, 48, None).plain
    for col in range(cell_len(hdr_spoof_48)):
        assert header_hit_action(hdr_spoof_48, col) is None

    for bad_col in (-1, True, False, "5", None, cell_len(hdr90), cell_len(hdr90) + 5):
        assert header_hit_action(hdr90, bad_col) is None  # type: ignore[arg-type]
    assert header_hit_action(None, 5) is None  # type: ignore[arg-type]

    # 3. Live Pilot: lowercase b, uppercase B, and primary click on header [B Pair]
    a2l_path, _, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)

    async def _run() -> None:
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            pair_bar = screen.query_one("#a2l-pair-bar")
            header = screen.query_one("#a2l-header", Static)

            assert pair_bar.display is False

            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is True

            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is False

            await pilot.press("B")
            await pilot.pause()
            assert pair_bar.display is True

            await pilot.press("B")
            await pilot.pause()
            assert pair_bar.display is False

            line0 = _widget_lines(header)[0]
            pair_col = _token_col(line0, "[B Pair]", from_right=True)

            # Non-primary clicks ignored on header [B Pair]
            await pilot.click(header, offset=(pair_col, 0), button=3)
            await pilot.pause()
            assert pair_bar.display is False
            await pilot.click(header, offset=(pair_col, 0), button=2)
            await pilot.pause()
            assert pair_bar.display is False

            # Primary click toggles open and closed
            await pilot.click(header, offset=(pair_col, 0), button=1)
            await pilot.pause()
            assert pair_bar.display is True

            line0_open = _widget_lines(header)[0]
            pair_col_open = _token_col(line0_open, "[B Pair]", from_right=True)
            await pilot.click(header, offset=(pair_col_open, 0), button=1)
            await pilot.pause()
            assert pair_bar.display is False

    asyncio.run(_run())


def test_r_ui_011_mutual_exclusion_focus_safety_and_escape_priority(tmp_path: Path) -> None:
    """R-UI-011/3: Mutual exclusion with Export Bar (no stranded hidden focus), Escape order, search focus."""
    from textual.widgets import Input, Static

    from folio_a2l.screen import A2LInspectorScreen

    a2l_path, _, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)

    async def _run() -> None:
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            pair_bar = screen.query_one("#a2l-pair-bar")
            export_bar = screen.query_one("#a2l-export-bar")
            search_bar = screen.query_one("#a2l-search-bar")
            pair_inp = screen.query_one("#a2l-pair-path", Input)
            export_inp = screen.query_one("#a2l-export-path", Input)
            header = screen.query_one("#a2l-header", Static)

            # Case A: Open Pair Bar while #a2l-export-path holds focus -> no stranded hidden focus
            await pilot.press("e")
            await pilot.pause()
            assert export_bar.display is True
            assert pair_bar.display is False

            await pilot.press("p")
            await pilot.pause()
            assert screen.focused is export_inp

            # Typing 'b' inside #a2l-export-path edits text and does NOT toggle Pair Bar
            before_exp = export_inp.value
            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is False
            assert export_inp.value != before_exp

            # Click header [B Pair] while #a2l-export-path has focus
            hdr_line = _widget_lines(header)[0]
            await pilot.click(
                header,
                offset=(_token_col(hdr_line, "[B Pair]", from_right=True), 0),
                button=1,
            )
            await pilot.pause()
            assert pair_bar.display is True
            assert export_bar.display is False
            assert export_inp.can_focus is False
            assert screen.focused is not export_inp
            assert screen.focused is not None and screen.focused.id in ("a2l-tree", "a2l-center")

            # Case B: Open Export Bar while #a2l-pair-path holds focus -> no stranded hidden focus
            await pilot.press("p")
            await pilot.pause()
            assert screen.focused is pair_inp

            # Typing shortcut keys inside #a2l-pair-path must not trigger actions or dismiss
            before_pair = pair_inp.value
            await pilot.press("e", "a", "u", "b", "q")
            await pilot.pause()
            assert host.screen is screen
            assert pair_bar.display is True
            assert export_bar.display is False
            assert pair_inp.value != before_pair

            # Click header [E Export] while #a2l-pair-path holds focus
            hdr_line = _widget_lines(header)[0]
            await pilot.click(
                header,
                offset=(_token_col(hdr_line, "[E Export]", from_right=True), 0),
                button=1,
            )
            await pilot.pause()
            assert export_bar.display is True
            assert pair_bar.display is False
            assert pair_inp.can_focus is False
            assert screen.focused is not pair_inp
            assert screen.focused is not None and screen.focused.id in ("a2l-tree", "a2l-center")

            # Case C: Keyboard mutual exclusion when nav pane focused
            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is True and export_bar.display is False
            await pilot.press("e")
            await pilot.pause()
            assert export_bar.display is True and pair_bar.display is False
            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is True and export_bar.display is False

            # Case D: Escape priority: search -> pair -> export -> dismiss
            await pilot.press("/")
            await pilot.pause()
            assert search_bar.display is True
            assert pair_bar.display is True

            await pilot.press("escape")
            await pilot.pause()
            assert search_bar.display is False
            assert pair_bar.display is True
            assert host.screen is screen

            await pilot.press("escape")
            await pilot.pause()
            assert pair_bar.display is False
            assert host.screen is screen

            await pilot.press("e")
            await pilot.pause()
            assert export_bar.display is True
            await pilot.press("escape")
            await pilot.pause()
            assert export_bar.display is False
            assert host.screen is screen

            await pilot.press("escape")
            await pilot.pause()
            assert host.screen is not screen
            assert host.dismiss_results == [False]

        # Case E: Closing Pair Bar does NOT steal focus from #a2l-search-input
        host2 = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host2.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen2 = host2.inspector
            pair_bar2 = screen2.query_one("#a2l-pair-bar")
            pair_chrome2 = screen2.query_one("#a2l-pair-chrome", Static)
            search_inp2 = screen2.query_one("#a2l-search-input", Input)

            await pilot.press("b")
            await pilot.pause()
            assert pair_bar2.display is True

            await pilot.press("/")
            await pilot.pause()
            assert screen2.focused is search_inp2

            chrome_line0 = _widget_lines(pair_chrome2)[0]
            await pilot.click(
                pair_chrome2,
                offset=(_token_col(chrome_line0, "[Esc] Close"), 0),
                button=1,
            )
            await pilot.pause()
            assert pair_bar2.display is False
            assert screen2.focused is search_inp2

    asyncio.run(_run())


def test_r_ui_011_autosuggest_apply_s19_hex_keys_enter_mouse_and_export(tmp_path: Path) -> None:
    """R-UI-011/4: Auto-suggest, pair .s19/.hex via a/A/Enter/mouse during focus, dismiss False, paired export."""
    from textual.widgets import Input, Static

    from folio_a2l.screen import A2LInspectorScreen

    a2l_path, s19_path, _ = write_ecu_fixture_set(
        tmp_path,
        stem="ecu",
        write_s19=True,
        write_hex=False,
        s19_rpm_raw=2000,  # 1000 rpm
    )
    assert s19_path is not None
    alt_hex = tmp_path / "alt_calib.hex"
    alt_hex.write_text(build_ihex(default_fw_chunks(rpm_raw=3000)), encoding="utf-8")  # 1500 rpm

    expected_s19_rep = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(s19_path))
    expected_hex_rep = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(alt_hex))
    expected_s19_rpm = expected_s19_rep.firmware.value_for(0, "ENG_RPM_LIMIT").display_value
    expected_hex_rpm = expected_hex_rep.firmware.value_for(0, "ENG_RPM_LIMIT").display_value
    assert expected_s19_rpm != expected_hex_rpm

    async def _run() -> None:
        # Run 1: Pair .s19 & .hex via keyboard, Enter, and primary mouse clicks during focus -> dismiss False
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            await _open_symbols_and_focus_center(pilot, screen)

            pair_bar = screen.query_one("#a2l-pair-bar")
            pair_chrome = screen.query_one("#a2l-pair-chrome", Static)
            pair_inp = screen.query_one("#a2l-pair-path", Input)
            center = screen.query_one("#a2l-center", Static)
            kpi = screen.query_one("#a2l-kpi", Static)

            # Open Pair Bar -> auto-suggests sibling ecu.s19
            await pilot.press("b")
            await pilot.pause()
            assert pair_bar.display is True
            assert Path(pair_inp.value).resolve() == s19_path.resolve()

            # Pair via lowercase 'a'
            await pilot.press("a")
            await pilot.pause()
            assert screen._report.firmware is not None
            assert screen._report.firmware.firmware_format == "srec"
            assert "OK" in _widget_text(pair_chrome)
            assert "S19" in _widget_text(kpi)
            assert expected_s19_rpm in _widget_text(center)

            # Unpair via uppercase 'U', then re-pair via uppercase 'A'
            await pilot.press("U")
            await pilot.pause()
            assert screen._report.firmware is None
            await pilot.press("A")
            await pilot.pause()
            assert screen._report.firmware is not None
            assert screen._report.firmware.firmware_format == "srec"

            # Click [P] Path pill to focus #a2l-pair-path, enter alt_hex, press Enter to pair .hex
            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[P] Path"), 0), button=1)
            await pilot.pause()
            assert screen.focused is pair_inp

            pair_inp.value = str(alt_hex)
            await pilot.press("enter")
            await pilot.pause()
            assert screen._report.firmware is not None
            assert screen._report.firmware.firmware_format == "ihex"
            assert "HEX" in _widget_text(kpi)
            assert expected_hex_rpm in _widget_text(center)

            # Primary clicks on [U] Unpair, [A] Apply, [Esc] Close EVEN WHILE #a2l-pair-path holds focus
            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[P] Path"), 0), button=1)
            await pilot.pause()
            assert screen.focused is pair_inp

            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[U] Unpair"), 0), button=1)
            await pilot.pause()
            assert screen._report.firmware is None

            # Re-focus #a2l-pair-path and click [A] Apply while focused
            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[P] Path"), 0), button=1)
            await pilot.pause()
            assert screen.focused is pair_inp

            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[A] Apply"), 0), button=1)
            await pilot.pause()
            assert screen._report.firmware is not None
            assert screen._report.firmware.firmware_format == "ihex"
            assert expected_hex_rpm in _widget_text(center)

            # Focus #a2l-pair-path and click [Esc] Close pill
            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[P] Path"), 0), button=1)
            await pilot.pause()
            assert screen.focused is pair_inp

            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[Esc] Close"), 0), button=1)
            await pilot.pause()
            assert pair_bar.display is False
            assert screen.focused is not pair_inp

            # Dismiss with no export performed -> MUST return False
            await pilot.press("escape")
            await pilot.pause()
            assert host.dismiss_results == [False]

        # Run 2: Pair then export JSON (e -> x -> w) -> JSON contains attached "firmware" & dismiss True
        host2 = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host2.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen2 = host2.inspector
            await pilot.press("b")
            await pilot.pause()
            await pilot.press("a")
            await pilot.pause()
            assert screen2._report.firmware is not None

            await pilot.press("e")
            await pilot.pause()
            await pilot.press("x")
            await pilot.pause()
            export_inp2 = screen2.query_one("#a2l-export-path", Input)
            out_json = tmp_path / "paired_tui_export.json"
            export_inp2.value = str(out_json)
            await pilot.press("w")
            await pilot.pause()

            assert out_json.is_file()
            exported = _strict_json_loads(out_json.read_text(encoding="utf-8"))
            assert isinstance(exported.get("firmware"), dict)
            assert exported["firmware"]["firmware_format"] == "srec"
            assert (
                exported["firmware"]["symbol_values"]["ENG_RPM_LIMIT"]["display_value"]
                == expected_s19_rpm
            )

            await pilot.press("escape")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert host2.dismiss_results == [True]

    asyncio.run(_run())


def test_r_ui_011_unpair_and_preloaded_report_preserve_selection_and_immutability(
    tmp_path: Path,
) -> None:
    """R-UI-011/5: Unpair preserves tree/symbol selection; preloaded paired report unpairs without mutating caller."""
    from textual.widgets import Input, Static

    from folio_a2l.screen import A2LInspectorScreen

    a2l_path, s19_path, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)
    assert s19_path is not None

    base_report = analyze_a2l(a2l_path)
    preloaded_report = attach_firmware(base_report, parse_firmware_file(s19_path))
    orig_fw = preloaded_report.firmware
    assert orig_fw is not None
    expected_erased_disp = orig_fw.value_for(1, "CAL_ERASED").display_value

    async def _run() -> None:
        # Part A: Pair and unpair preserving symbol selection on CAL_ERASED
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            await _open_symbols_and_focus_center(pilot, screen)

            # Move cursor to index 1 (CAL_ERASED)
            await pilot.press("j")
            await pilot.pause()
            center = screen.query_one("#a2l-center", Static)
            kpi = screen.query_one("#a2l-kpi", Static)
            pair_chrome = screen.query_one("#a2l-pair-chrome", Static)
            assert "CAL_ERASED" in _widget_text(center)

            # Pair via b -> a
            await pilot.press("b")
            await pilot.pause()
            await pilot.press("a")
            await pilot.pause()
            assert screen._report.firmware is not None
            assert "CAL_ERASED" in _widget_text(center)
            assert expected_erased_disp in _widget_text(center)
            assert "S19" in _widget_text(kpi)

            # Unpair via lowercase 'u' -> selection preserved & firmware removed
            await pilot.press("u")
            await pilot.pause()
            assert screen._report.firmware is None
            assert "CAL_ERASED" in _widget_text(center)
            assert "S19" not in _widget_text(kpi)

            # Re-pair and unpair via [U] Unpair click -> selection still preserved
            await pilot.press("a")
            await pilot.pause()
            assert screen._report.firmware is not None
            line0 = _widget_lines(pair_chrome)[0]
            await pilot.click(pair_chrome, offset=(_token_col(line0, "[U] Unpair"), 0), button=1)
            await pilot.pause()
            assert screen._report.firmware is None
            assert "CAL_ERASED" in _widget_text(center)
            assert "S19" not in _widget_text(kpi)

        # Part B: Preloaded paired report unpairs cleanly without mutating caller's report (F-3)
        host_pre = _make_host_app(lambda: A2LInspectorScreen(a2l_path, report=preloaded_report))
        async with host_pre.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen_pre = host_pre.inspector
            kpi_pre = screen_pre.query_one("#a2l-kpi", Static)
            pair_inp_pre = screen_pre.query_one("#a2l-pair-path", Input)

            assert screen_pre._report.firmware is not None
            assert "S19" in _widget_text(kpi_pre)

            await pilot.press("b")
            await pilot.pause()
            assert pair_inp_pre.value != ""
            assert Path(pair_inp_pre.value).name == s19_path.name

            await pilot.press("u")
            await pilot.pause()
            assert screen_pre._report.firmware is None
            assert "S19" not in _widget_text(kpi_pre)
            assert preloaded_report.firmware is orig_fw, (
                "Unpairing a preloaded report must NEVER mutate caller's A2LReport.firmware"
            )

            # Re-pairing from prefilled path succeeds cleanly
            await pilot.press("a")
            await pilot.pause()
            assert screen_pre._report.firmware is not None
            assert "S19" in _widget_text(kpi_pre)

    asyncio.run(_run())


def test_r_ui_011_invalid_firmware_unloaded_a2l_mount_err_and_rapid_dismiss(
    tmp_path: Path,
) -> None:
    """R-UI-011/6: Invalid/corrupt firmware ERR, explicit bad firmware_path on mount, unloaded A2L, double-dismiss."""
    from textual.widgets import Input, Static

    from folio_a2l.screen import A2LInspectorScreen, A2LStandaloneApp

    a2l_path, s19_path, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)
    assert s19_path is not None

    corrupt_hex = tmp_path / "corrupt.hex"
    corrupt_hex.write_text(":020000001234FF\n:00000001FF\n", encoding="utf-8")

    async def _run() -> None:
        # Part A: Invalid, missing (with ANSI/U+2028), corrupt, and directory paths in Pair Bar
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            pair_inp = screen.query_one("#a2l-pair-path", Input)
            pair_chrome = screen.query_one("#a2l-pair-chrome", Static)

            await pilot.press("b")
            await pilot.pause()

            for bad_target in (
                f"{tmp_path}/bad\x1b[31m\u2028missing\u2029.hex",
                str(corrupt_hex),
                str(tmp_path),
            ):
                pair_inp.value = bad_target
                await pilot.press("a")
                await pilot.pause()
                assert screen._report.firmware is None
                chrome_text = _widget_text(pair_chrome)
                assert "ERR" in chrome_text
                for bad_ch in ("\x1b", "\r", "\u2028", "\u2029"):
                    assert bad_ch not in chrome_text

        # Part B1: Explicit bad firmware_path on A2LInspectorScreen opens Pair Bar with ERR, keeps tree focus
        missing_fw = tmp_path / "explicit_missing.hex"
        host_bad = _make_host_app(lambda: A2LInspectorScreen(a2l_path, firmware_path=missing_fw))
        async with host_bad.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen_bad = host_bad.inspector
            pair_bar_bad = screen_bad.query_one("#a2l-pair-bar")
            pair_chrome_bad = screen_bad.query_one("#a2l-pair-chrome", Static)

            assert pair_bar_bad.display is True
            assert screen_bad._report.firmware is None
            assert "ERR" in _widget_text(pair_chrome_bad)
            assert screen_bad.focused is not None and screen_bad.focused.id == "a2l-tree"

        # Part B2: Explicit bad firmware_path on A2LStandaloneApp opens Pair Bar with ERR, keeps tree focus
        standalone_bad = A2LStandaloneApp(a2l_path, firmware_path=corrupt_hex)
        async with standalone_bad.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            await pilot.pause()
            scr = standalone_bad.screen
            assert isinstance(scr, A2LInspectorScreen)
            assert scr.query_one("#a2l-pair-bar").display is True
            assert scr._report.firmware is None
            assert "ERR" in _widget_text(scr.query_one("#a2l-pair-chrome", Static))
            assert scr.focused is not None and scr.focused.id == "a2l-tree"

        # Part C: Unloaded/failed A2L report shows sanitized ERR on apply and clean no-op on unpair
        missing_a2l = tmp_path / "does_not_exist.a2l"
        host_unloaded = _make_host_app(
            lambda: A2LInspectorScreen(missing_a2l, firmware_path=s19_path)
        )
        async with host_unloaded.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen_u = host_unloaded.inspector
            assert screen_u._report is None

            await pilot.press("b")
            await pilot.pause()
            pair_inp_u = screen_u.query_one("#a2l-pair-path", Input)
            pair_chrome_u = screen_u.query_one("#a2l-pair-chrome", Static)
            pair_inp_u.value = str(s19_path)
            await pilot.press("a")
            await pilot.pause()
            chrome_u_text = _widget_text(pair_chrome_u)
            assert "ERR" in chrome_u_text
            for bad_ch in ("\x1b", "\r", "\u2028", "\u2029"):
                assert bad_ch not in chrome_u_text

            # Unpair on unloaded report is a clean no-op
            await pilot.press("u")
            await pilot.pause()
            assert screen_u._report is None

        # Part D: Rapid double-dismiss while #a2l-pair-path is focused never crashes or pops host subscreen
        host_sub = _make_host_app(lambda: A2LInspectorScreen(a2l_path), with_subscreen=True)
        async with host_sub.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen_d = host_sub.inspector
            pair_inp_d = screen_d.query_one("#a2l-pair-path", Input)
            header_d = screen_d.query_one("#a2l-header", Static)

            await pilot.press("b")
            await pilot.pause()
            await pilot.press("p")
            await pilot.pause()
            assert screen_d.focused is pair_inp_d

            # Rapid synchronous double-dismiss via product's _safe_dismiss (if exposed) or header click
            safe_dismiss = getattr(screen_d, "_safe_dismiss", None)
            if callable(safe_dismiss):
                safe_dismiss()
                safe_dismiss()
            else:
                close_col = _token_col(_widget_lines(header_d)[0], "[Esc Close]", from_right=True)
                await pilot.click(header_d, offset=(close_col, 0), button=1)
                if host_sub.screen is screen_d:
                    await pilot.click(header_d, offset=(close_col, 0), button=1)
            await pilot.pause()

            assert host_sub.screen is host_sub.subscreen, (
                "Rapid double-dismiss must not pop underlying host subscreen"
            )
            assert host_sub.dismiss_results == [False]

    asyncio.run(_run())


def test_r_ui_011_primary_clicks_hit_bounds_status_priority_and_sanitization(
    tmp_path: Path,
) -> None:
    """R-UI-011/7: Primary-only clicks, pair_bar_hit_action bounds, status priority, EDIT PATH, sanitization."""
    from textual.widgets import Input, Static

    from folio_a2l.screen import A2LInspectorScreen
    from folio_a2l.widgets import pair_bar_hit_action, render_pair_bar

    a2l_path, s19_path, hex_path = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=True)
    assert s19_path is not None and hex_path is not None
    paired_rep = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(hex_path))
    fw = paired_rep.firmware
    assert fw is not None

    # 1. pair_bar_hit_action disjoint pills and invalid/OOB coordinate rejection (T-605)
    idle_lines = render_pair_bar(str(hex_path), fw, "", "idle", 100, None)
    assert len(idle_lines) == 2
    _assert_render_hygiene(idle_lines, max_width=100)
    line0 = idle_lines[0].plain

    expected_pills = (
        ("[A] Apply", ("apply", "")),
        ("[P] Path", ("path", "")),
        ("[U] Unpair", ("unpair", "")),
        ("[Esc] Close", ("close", "")),
    )
    pill_spans: list[tuple[int, int]] = []
    for tok, expected_action in expected_pills:
        idx = line0.index(tok)
        start_c = cell_len(line0[:idx])
        end_c = start_c + cell_len(tok)
        assert pair_bar_hit_action(line0, start_c) == expected_action
        assert pair_bar_hit_action(line0, start_c + 2) == expected_action
        assert pair_bar_hit_action(line0, end_c - 1) == expected_action
        # Verify disjointness of +-1 padded hit ranges
        pill_spans.append((max(0, start_c - 1), min(cell_len(line0), end_c + 1)))
    for (_, prev_end), (next_start, _) in zip(pill_spans, pill_spans[1:]):
        assert prev_end <= next_start, f"Pair Bar pill click zones overlap: {pill_spans}"

    for bad_col in (-1, True, False, "2", None, cell_len(line0), cell_len(line0) + 10):
        assert pair_bar_hit_action(line0, bad_col) is None  # type: ignore[arg-type]
    assert pair_bar_hit_action(None, 0) is None  # type: ignore[arg-type]
    assert pair_bar_hit_action(123, 0) is None  # type: ignore[arg-type]

    # 2. render_pair_bar prioritizes OK/ERR status ahead of >90-char path at w=90 (T-604)
    long_path = "C:\\very_long_directory\\" + ("x" * 95) + "\\ecu_build.hex"
    ok_msg = "Paired HEX (4/5 mapped) -> ecu.hex"
    ok_lines = render_pair_bar(long_path, fw, ok_msg, "ok", 90, None)
    assert len(ok_lines) == 2
    _assert_render_hygiene(ok_lines, max_width=90)
    assert "OK" in ok_lines[1].plain
    assert ok_msg in ok_lines[1].plain

    err_msg = "Checksum mismatch on record 4"
    err_lines = render_pair_bar(long_path, None, err_msg, "error", 90, None)
    assert len(err_lines) == 2
    _assert_render_hygiene(err_lines, max_width=90)
    assert "ERR" in err_lines[1].plain
    assert err_msg in err_lines[1].plain

    # 3. EDIT PATH cue toggles with path_editing
    edit_lines = render_pair_bar(str(hex_path), None, "", "idle", 100, None, path_editing=True)
    no_edit_lines = render_pair_bar(str(hex_path), None, "", "idle", 100, None, path_editing=False)
    assert "EDIT PATH" in edit_lines[1].plain
    assert "EDIT PATH" not in no_edit_lines[1].plain

    # 4. Untrusted strings/markup & untrusted firmware_format sanitized safely
    hostile_fw = SimpleNamespace(
        firmware_format="\x1b[31m[bold]EVIL_FMT\r\n",
        firmware_filename="\x1b[32m[red]evil\u2028.hex",
        mapped_symbols=2,
        partial_symbols=0,
        missing_symbols=1,
        coverage_pct=66.7,
    )
    hostile_lines = render_pair_bar(
        "\x1b[31m[bold red]bad\r\n\u2028\u2029.hex",
        hostile_fw,
        "\x1b]0;pwn\x07[underline]fail\r\n\u2029",
        "error",
        100,
        None,
    )
    _assert_render_hygiene(hostile_lines, max_width=100)
    assert "EVIL_FMT" not in hostile_lines[0].plain
    assert "FW" in hostile_lines[0].plain
    assert "pwn" not in hostile_lines[1].plain
    assert "[underline]fail" in hostile_lines[1].plain
    for sp in hostile_lines[1].spans:
        assert "underline" not in str(sp.style).lower()

    # 5. Bounded widths across extreme and standard sizes
    for w in (20, 40, 60, 80, 90, 120, 200):
        lines_w = render_pair_bar(str(hex_path), fw, "", "idle", w, DEFAULT_PALETTE)
        assert len(lines_w) == 2
        _assert_render_hygiene(lines_w, max_width=w)
    for invalid_w, expected_cap in ((-5, 20), (9999, 512), (True, 80)):
        lines_inv = render_pair_bar(str(hex_path), fw, "", "idle", invalid_w, DEFAULT_PALETTE)
        assert len(lines_inv) == 2
        _assert_render_hygiene(lines_inv, max_width=expected_cap)

    # 6. Live Pilot: primary-button-only mouse clicks & live EDIT PATH focus/blur cue
    async def _run() -> None:
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path))
        async with host.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            screen = host.inspector
            pair_chrome = screen.query_one("#a2l-pair-chrome", Static)
            pair_inp = screen.query_one("#a2l-pair-path", Input)

            await pilot.press("b")
            await pilot.pause()
            assert "EDIT PATH" not in _widget_text(pair_chrome)

            # Focus/blur on #a2l-pair-path shows and clears EDIT PATH
            await pilot.press("p")
            await pilot.pause()
            assert screen.focused is pair_inp
            assert "EDIT PATH" in _widget_text(pair_chrome)

            await pilot.press("tab")
            await pilot.pause()
            assert screen.focused is not pair_inp
            assert "EDIT PATH" not in _widget_text(pair_chrome)

            # Right (button=3) and middle (button=2) clicks on [A] Apply are ignored
            line0_live = _widget_lines(pair_chrome)[0]
            apply_col = _token_col(line0_live, "[A] Apply")
            await pilot.click(pair_chrome, offset=(apply_col, 0), button=3)
            await pilot.pause()
            assert screen._report.firmware is None

            await pilot.click(pair_chrome, offset=(apply_col, 0), button=2)
            await pilot.pause()
            assert screen._report.firmware is None

            # Primary click (button=1) applies firmware
            await pilot.click(pair_chrome, offset=(apply_col, 0), button=1)
            await pilot.pause()
            assert screen._report.firmware is not None

            # Right/middle clicks on [U] Unpair are ignored; primary click unpairs
            line0_live = _widget_lines(pair_chrome)[0]
            unpair_col = _token_col(line0_live, "[U] Unpair")
            await pilot.click(pair_chrome, offset=(unpair_col, 0), button=3)
            await pilot.pause()
            assert screen._report.firmware is not None
            await pilot.click(pair_chrome, offset=(unpair_col, 0), button=2)
            await pilot.pause()
            assert screen._report.firmware is not None

            await pilot.click(pair_chrome, offset=(unpair_col, 0), button=1)
            await pilot.pause()
            assert screen._report.firmware is None

    asyncio.run(_run())


# ===========================================================================
# R-UI-012: Live paired coverage & decoded values in KPI, Param Card, Cross-Refs
# ===========================================================================


def test_r_ui_012_kpi_strip_shows_paired_format_and_coverage_at_80_and_120(
    tmp_path: Path,
) -> None:
    """R-UI-012/1: build_kpi_strip shows S19/HEX + coverage after orphans at w=80 and w=120; unpaired unchanged."""
    from folio_a2l.widgets import build_kpi_strip

    a2l_path, s19_path, hex_path = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=True)
    assert s19_path is not None and hex_path is not None

    unpaired = analyze_a2l(a2l_path)
    paired_s19 = attach_firmware(unpaired, parse_firmware_file(s19_path))
    paired_hex = attach_firmware(unpaired, parse_firmware_file(hex_path))

    for w in (80, 120):
        rows_unp = build_kpi_strip(unpaired, w, DEFAULT_PALETTE)
        assert len(rows_unp) == 2
        _assert_render_hygiene(rows_unp, max_width=w)
        assert "S19" not in rows_unp[1].plain
        assert "HEX" not in rows_unp[1].plain

        for rep, expected_fmt in ((paired_s19, "S19"), (paired_hex, "HEX")):
            fw = rep.firmware
            assert fw is not None
            addr_total = fw.mapped_symbols + fw.partial_symbols + fw.missing_symbols
            rows = build_kpi_strip(rep, w, DEFAULT_PALETTE)
            assert len(rows) == 2
            _assert_render_hygiene(rows, max_width=w)
            row2 = rows[1].plain
            assert "orphans" in row2
            assert expected_fmt in row2, f"Expected {expected_fmt} visible on KPI Row 2 at w={w}: {row2!r}"
            assert row2.index(expected_fmt) > row2.index("orphans")
            assert f"{fw.mapped_symbols}/{addr_total}" in row2
            cov_int = int(round(fw.coverage_pct))
            assert re.search(rf"{cov_int}(?:\.0)?%", row2), f"Coverage missing in KPI Row 2: {row2!r}"

    # Verify coverage color tiers: >=80% ready, >0% warn, 0% alert
    fw_base = paired_s19.firmware
    assert fw_base is not None
    for cov_val, mapped_n, missing_n, expected_token in (
        (80.0, 4, 1, "ready"),
        (40.0, 2, 3, "warn"),
        (0.0, 0, 5, "alert"),
    ):
        tier_fw = replace(
            fw_base,
            mapped_symbols=mapped_n,
            partial_symbols=0,
            missing_symbols=missing_n,
            coverage_pct=cov_val,
        )
        tier_rep = replace(paired_s19, firmware=tier_fw)
        tier_row2 = build_kpi_strip(tier_rep, 120, DEFAULT_PALETTE)[1]
        expected_color = DEFAULT_PALETTE[expected_token].lower()
        s19_pos = tier_row2.plain.index("S19")
        matching_styles = [
            str(sp.style).lower()
            for sp in tier_row2.spans
            if sp.start <= s19_pos < sp.end
        ]
        assert any(expected_color in st for st in matching_styles), (
            f"Expected {expected_token} ({expected_color}) on S19 KPI badge for cov={cov_val}, "
            f"got spans {matching_styles!r}"
        )


def test_r_ui_012_param_card_renders_capped_value_status_and_raw_hex(tmp_path: Path) -> None:
    """R-UI-012/2: render_param_card shows Value/FW/Raw, caps 140-char display_value, omits empty Raw on MISSING/NO_ADDR."""
    from folio_a2l.widgets import render_param_card

    a2l_path, s19_path, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)
    assert s19_path is not None

    unpaired = analyze_a2l(a2l_path)
    paired = attach_firmware(unpaired, parse_firmware_file(s19_path))
    fw = paired.firmware
    assert fw is not None

    sym_rpm = paired.symbols[0]
    sv_rpm = fw.value_for(0, sym_rpm.name)
    assert sv_rpm is not None

    # 1. Mapped scalar (T-607)
    card_rpm = render_param_card(sym_rpm, 100, DEFAULT_PALETTE, sym_value=sv_rpm)
    _assert_render_hygiene(card_rpm, max_width=100)
    plains_rpm = [ln.plain for ln in card_rpm]
    val_rows = [i for i, ln in enumerate(plains_rpm) if "Value:" in ln]
    assert len(val_rows) >= 1 and val_rows[0] <= 3
    val_line = plains_rpm[val_rows[0]]
    assert sv_rpm.display_value in val_line
    assert "FW:" in val_line and "MAPPED" in val_line
    assert f"{sv_rpm.present_bytes}/{sv_rpm.expected_bytes}B" in val_line
    assert "Raw:" in val_line and sv_rpm.raw_hex in val_line

    # 2. Long 140-char array display_value at w=100 keeps FW: and Raw: visible!
    long_display = "[" + ", ".join(f"{i}.25" for i in range(40)) + "]"
    assert len(long_display) > 140
    sv_long = replace(sv_rpm, display_value=long_display)
    card_long = render_param_card(sym_rpm, 100, DEFAULT_PALETTE, sym_value=sv_long)
    _assert_render_hygiene(card_long, max_width=100)
    val_line_long = next(ln.plain for ln in card_long if "Value:" in ln.plain)
    assert "FW:" in val_line_long and "MAPPED" in val_line_long
    assert "Raw:" in val_line_long

    # 3. MISSING and NO_ADDR show em-dash "—" and omit empty Raw:
    for idx, expected_status in ((2, "MISSING"), (3, "NO_ADDR")):
        sym = paired.symbols[idx]
        sv = fw.value_for(idx, sym.name)
        assert sv is not None and sv.status == expected_status
        card = render_param_card(sym, 100, DEFAULT_PALETTE, sym_value=sv)
        _assert_render_hygiene(card, max_width=100)
        v_line = next(ln.plain for ln in card if "Value:" in ln.plain)
        assert "—" in v_line
        assert expected_status in v_line
        assert "Raw:" not in v_line

    # 4. Unpaired output unchanged (sym_value=None)
    card_unp_default = render_param_card(sym_rpm, 100, DEFAULT_PALETTE)
    card_unp_none = render_param_card(sym_rpm, 100, DEFAULT_PALETTE, sym_value=None)
    assert [ln.plain for ln in card_unp_default] == [ln.plain for ln in card_unp_none]
    joined_unp = "\n".join(ln.plain for ln in card_unp_default)
    assert "Value:" not in joined_unp
    assert "FW:" not in joined_unp


def test_r_ui_012_crossrefs_renders_firmware_value_above_crowded_sections(tmp_path: Path) -> None:
    """R-UI-012/3: render_right_crossrefs places FIRMWARE VALUE directly below header surviving crowding (<=48 lines)."""
    from folio_a2l.widgets import render_right_crossrefs

    a2l_path, s19_path, _ = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=False)
    assert s19_path is not None

    unpaired = analyze_a2l(a2l_path)
    paired = attach_firmware(unpaired, parse_firmware_file(s19_path))
    fw = paired.firmware
    assert fw is not None

    # Build a crowded symbol with many groups, functions, and overlaps so bottom sections would overflow 48 lines
    crowded_sym = replace(
        paired.symbols[0],
        groups=tuple(f"GRP_{i:02d}" for i in range(10)),
        functions=tuple(f"FN_{i:02d}" for i in range(10)),
        overlap_count=10,
        overlap_with=tuple(f"PEER_{i:02d}" for i in range(10)),
        issue_codes=("OVERLAP", "OUT_OF_SEGMENT", "MISSING_COMPU"),
    )
    crowded_report = replace(paired, symbols=[crowded_sym, *paired.symbols[1:]])
    sv0 = fw.value_for(0, crowded_sym.name)
    assert sv0 is not None

    # 1. Paired crowded Cross-Refs at width 34 (T-609)
    lines = render_right_crossrefs(crowded_report, crowded_sym, 34, DEFAULT_PALETTE, active_sym_index=0)
    assert len(lines) <= 48
    _assert_render_hygiene(lines, max_width=34)
    plains = [ln.plain for ln in lines]
    joined = "\n".join(plains)

    fw_heading_idx = next((i for i, ln in enumerate(plains) if "FIRMWARE VALUE" in ln), -1)
    assert fw_heading_idx >= 0, f"FIRMWARE VALUE missing from crowded Cross-Refs:\n{joined}"
    assert fw_heading_idx <= 4, f"FIRMWARE VALUE must appear right below active symbol header (got line {fw_heading_idx})"
    assert sv0.display_value in joined
    assert "MAPPED" in joined
    assert sv0.raw_hex in joined

    found_lower = 0
    for lower_heading in ("COMPU_METHOD", "RECORD_LAYOUT", "MEMORY_SEGMENT", "GROUPS", "FUNCTIONS", "OVERLAP"):
        lower_idx = next((i for i, ln in enumerate(plains) if lower_heading in ln), None)
        if lower_idx is not None:
            found_lower += 1
            assert fw_heading_idx < lower_idx
    assert found_lower >= 1, f"Expected standard Cross-Refs sections below FIRMWARE VALUE:\n{joined}"

    # 2. Unpaired Cross-Refs unchanged and contains zero "S19" / "FIRMWARE VALUE"
    unp_lines = render_right_crossrefs(unpaired, unpaired.symbols[0], 34, DEFAULT_PALETTE)
    assert len(unp_lines) <= 48
    _assert_render_hygiene(unp_lines, max_width=34)
    unp_joined = "\n".join(ln.plain for ln in unp_lines)
    assert "FIRMWARE VALUE" not in unp_joined
    assert "S19" not in unp_joined


def test_r_ui_012_duplicate_symbol_identity_resolves_exact_occurrence(tmp_path: Path) -> None:
    """R-UI-012/4: Duplicate symbols (including field-identical frozen dataclasses + live Pilot) resolve exact occurrence."""
    from textual.widgets import Static

    from folio_a2l.screen import A2LInspectorScreen
    from folio_a2l.widgets import render_center_view, render_right_crossrefs

    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None

    real_paired = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(hex_path))
    assert real_paired.firmware is not None

    # Part A: Two FIELD-IDENTICAL SymbolReport instances (sym_a == sym_b, sym_a is not sym_b) (F-7, T-608)
    template_sym = real_paired.symbols[0]
    sym_a = replace(template_sym, name="DUP_IDENT")
    sym_b = replace(template_sym, name="DUP_IDENT")
    assert sym_a == sym_b
    assert sym_a is not sym_b

    sv_first = SymbolValueReport(
        name="DUP_IDENT",
        status="MAPPED",
        address=sym_a.address,
        expected_bytes=2,
        present_bytes=2,
        erased_ff=False,
        raw_hex="DE 00",
        raw_value=222,
        physical_value=111.0,
        physical_text="111",
        unit="rpm",
        display_value="111 rpm",
    )
    sv_second = SymbolValueReport(
        name="DUP_IDENT",
        status="MAPPED",
        address=sym_b.address,
        expected_bytes=2,
        present_bytes=2,
        erased_ff=False,
        raw_hex="CE 07",
        raw_value=1998,
        physical_value=999.0,
        physical_text="999",
        unit="rpm",
        display_value="999 rpm",
    )
    synth_fw = FirmwarePairingSummary(
        firmware_path=str(hex_path),
        firmware_filename=hex_path.name,
        firmware_format="ihex",
        size_bytes=128,
        total_data_bytes=4,
        segment_count=1,
        min_address=0x08001000,
        max_address=0x08001004,
        start_address=None,
        header="",
        record_count=2,
        overlap_count=0,
        checksum_errors=0,
        warnings=(),
        mapped_symbols=2,
        partial_symbols=0,
        missing_symbols=0,
        no_addr_symbols=0,
        erased_ff_symbols=0,
        decoded_symbols=2,
        coverage_pct=100.0,
        symbol_values={"DUP_IDENT": sv_first},
        duplicate_symbol_values={"0": sv_first, "1": sv_second},
    )
    dup_report = replace(real_paired, symbols=[sym_a, sym_b], firmware=synth_fw)

    # 1. Explicit active_sym_index=1 in render_center_view (normal match)
    lines_c1, _ = render_center_view(
        dup_report,
        "symbols",
        100,
        32,
        DEFAULT_PALETTE,
        active_sym=sym_b,
        active_sym_index=1,
    )
    val_c1 = next(ln.plain for ln in lines_c1 if "Value:" in ln.plain)
    assert "999 rpm" in val_c1 and "111 rpm" not in val_c1

    # 2. Identity scan without active_sym_index (sym_b is symbols[1] even though sym_a == sym_b!)
    lines_c2, _ = render_center_view(
        dup_report,
        "symbols",
        100,
        32,
        DEFAULT_PALETTE,
        active_sym=sym_b,
    )
    val_c2 = next(ln.plain for ln in lines_c2 if "Value:" in ln.plain)
    assert "999 rpm" in val_c2 and "111 rpm" not in val_c2

    # 3. Empty-match fallback call site inside _render_symbols_view (F-7)
    lines_empty, _ = render_center_view(
        dup_report,
        "symbols",
        100,
        32,
        DEFAULT_PALETTE,
        search_query="NO_SUCH_SYMBOL_MATCH_XYZ",
        active_sym=sym_b,
        active_sym_index=1,
    )
    val_empty = next(ln.plain for ln in lines_empty if "Value:" in ln.plain)
    assert "999 rpm" in val_empty and "111 rpm" not in val_empty

    # 4. render_right_crossrefs with explicit index and with identity scan
    xr_explicit = "\n".join(
        ln.plain
        for ln in render_right_crossrefs(
            dup_report, sym_b, 40, DEFAULT_PALETTE, active_sym_index=1
        )
    )
    assert "999 rpm" in xr_explicit and "111 rpm" not in xr_explicit

    xr_ident = "\n".join(
        ln.plain for ln in render_right_crossrefs(dup_report, sym_b, 40, DEFAULT_PALETTE)
    )
    assert "999 rpm" in xr_ident and "111 rpm" not in xr_ident

    # Part B: Live Pilot duplicate symbol navigation on real A2L + HEX (DUP_CAL #1=200 rpm, #2=700 rpm)
    dup1_disp = real_paired.firmware.value_for(4, "DUP_CAL").display_value
    dup2_disp = real_paired.firmware.value_for(5, "DUP_CAL").display_value
    assert dup1_disp != dup2_disp

    async def _run() -> None:
        host = _make_host_app(lambda: A2LInspectorScreen(a2l_path, firmware_path=hex_path))
        async with host.run_test(size=(140, 36)) as pilot:
            await pilot.pause()
            screen = host.inspector
            await _open_symbols_and_focus_center(pilot, screen)

            center = screen.query_one("#a2l-center", Static)
            right = screen.query_one("#a2l-right", Static)

            # Step from symbol 0 -> 4 (DUP_CAL #1)
            for _ in range(4):
                await pilot.press("j")
                await pilot.pause()
            center_txt_1 = _widget_text(center)
            right_txt_1 = _widget_text(right)
            assert "DUP_CAL" in center_txt_1
            assert dup1_disp in center_txt_1 and dup2_disp not in center_txt_1
            assert dup1_disp in right_txt_1 and dup2_disp not in right_txt_1

            # Step to symbol 5 (DUP_CAL #2) -> exact occurrence #2 value rendered!
            await pilot.press("j")
            await pilot.pause()
            center_txt_2 = _widget_text(center)
            right_txt_2 = _widget_text(right)
            assert "DUP_CAL" in center_txt_2
            assert dup2_disp in center_txt_2 and dup1_disp not in center_txt_2
            assert dup2_disp in right_txt_2 and dup1_disp not in right_txt_2

    asyncio.run(_run())


def test_r_ui_012_unpaired_unchanged_and_paired_three_themes_bounded(tmp_path: Path) -> None:
    """R-UI-012/5: Unpaired rendering unchanged; footer bounded; live paired screen across corgi/darkside/ledger."""
    from textual.widgets import Static

    from folio_a2l.cli import theme_palette_for_name
    from folio_a2l.screen import A2LInspectorScreen
    from folio_a2l.widgets import (
        build_kpi_strip,
        render_center_view,
        render_param_card,
        render_right_crossrefs,
        render_status_footer,
    )

    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None
    unpaired = analyze_a2l(a2l_path)

    # 1. Unpaired rendering across pure views contains zero firmware artifacts
    kpi_unp = "\n".join(ln.plain for ln in build_kpi_strip(unpaired, 120, DEFAULT_PALETTE))
    card_unp = "\n".join(
        ln.plain for ln in render_param_card(unpaired.symbols[0], 100, DEFAULT_PALETTE)
    )
    center_lines_unp, _ = render_center_view(unpaired, "symbols", 100, 30, DEFAULT_PALETTE)
    center_unp = "\n".join(ln.plain for ln in center_lines_unp)
    xr_unp = "\n".join(
        ln.plain for ln in render_right_crossrefs(unpaired, unpaired.symbols[0], 36, DEFAULT_PALETTE)
    )
    for blob in (kpi_unp, card_unp, center_unp, xr_unp):
        assert "FIRMWARE VALUE" not in blob
        assert "FW:" not in blob
        assert "S19" not in blob

    # 2. render_status_footer with PAIR / S19 / HEX / [b] Pair & sanitized clipped paired_label (T-610)
    f_open = render_status_footer(
        "symbols", "center", "ALL", "", False, 140, DEFAULT_PALETTE, pair_open=True, paired_label="HEX"
    )
    _assert_render_hygiene(f_open, max_width=140)
    assert "PAIR" in f_open.plain
    assert "[b] Pair" in f_open.plain

    f_paired = render_status_footer(
        "symbols", "center", "ALL", "", False, 140, DEFAULT_PALETTE, pair_open=False, paired_label="S19"
    )
    _assert_render_hygiene(f_paired, max_width=140)
    assert "S19" in f_paired.plain
    assert "[b] Pair" in f_paired.plain

    f_hostile = render_status_footer(
        "symbols",
        "center",
        "ALL",
        "",
        False,
        120,
        DEFAULT_PALETTE,
        pair_open=False,
        paired_label="\x1b[31mVERYLONGFORMATLABEL\r\n\u2028",
    )
    _assert_render_hygiene(f_hostile, max_width=120)
    assert "VERYLONGFORMATLABEL" not in f_hostile.plain

    # 3. Live paired screen across all 3 built-in palettes: corgi, darkside, ledger
    async def _run_theme(theme_name: str) -> None:
        host_pal = dict(theme_palette_for_name(theme_name))
        snapshot_pal = dict(host_pal)
        host = _make_host_app(
            lambda: A2LInspectorScreen(a2l_path, pal=host_pal, firmware_path=hex_path)
        )
        async with host.run_test(size=(140, 36)) as pilot:
            await pilot.pause()
            screen = host.inspector
            await _open_symbols_and_focus_center(pilot, screen)

            # Open Pair Bar so every paired surface is live simultaneously
            await pilot.press("b")
            await pilot.pause()

            assert host_pal == snapshot_pal, f"Screen mutated host palette for theme {theme_name!r}"

            for wid in (
                "#a2l-header",
                "#a2l-kpi",
                "#a2l-pair-chrome",
                "#a2l-tree",
                "#a2l-center",
                "#a2l-right",
                "#a2l-footer",
            ):
                w = screen.query_one(wid, Static)
                content = w.content
                if isinstance(content, Text):
                    for line_obj in content.split("\n"):
                        _assert_render_hygiene(line_obj, max_width=140, require_no_wrap=False)
                else:
                    _assert_render_hygiene(content, max_width=140, require_no_wrap=False)

            assert "HEX" in _widget_text(screen.query_one("#a2l-kpi", Static))
            assert "FIRMWARE VALUE" in _widget_text(screen.query_one("#a2l-right", Static))
            footer_open_txt = _widget_text(screen.query_one("#a2l-footer", Static))
            assert "PAIR" in footer_open_txt
            assert cell_len(footer_open_txt.splitlines()[0]) <= 140

            # Close Pair Bar -> footer shows HEX badge and [b] Pair hint
            await pilot.press("b")
            await pilot.pause()
            footer_closed_txt = _widget_text(screen.query_one("#a2l-footer", Static))
            assert "HEX" in footer_closed_txt
            assert "[b] Pair" in footer_closed_txt
            assert cell_len(footer_closed_txt.splitlines()[0]) <= 140

    async def _run_all() -> None:
        for theme_name in ("corgi", "darkside", "ledger"):
            await _run_theme(theme_name)

    asyncio.run(_run_all())


# ===========================================================================
# R-CLI-006: Standalone CLI --pair across summary, JSON summary, export, TUI
# ===========================================================================


def test_r_cli_006_summary_shows_firmware_line_and_unpaired_unchanged(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-006/1: main([a2l, --pair, s19/hex]) prints Firmware: line with FMT, size, ratio, cov%, erased; unpaired none."""
    from folio_a2l.cli import format_cli_summary, main

    a2l_path, s19_path, hex_path = write_ecu_fixture_set(tmp_path, write_s19=True, write_hex=True)
    assert s19_path is not None and hex_path is not None

    base_rep = analyze_a2l(a2l_path)

    # 1. Unpaired summary has zero Firmware: line (T-613)
    assert "Firmware:" not in format_cli_summary(base_rep)
    rc_unp = main([str(a2l_path)])
    cap_unp = capsys.readouterr()
    assert rc_unp == 0
    assert cap_unp.err == ""
    assert "Firmware:" not in cap_unp.out

    # 2. Paired S19 and HEX summaries include Firmware: line with exact computed metrics
    for fw_path, expected_fmt in ((s19_path, "S19"), (hex_path, "HEX")):
        paired_rep = attach_firmware(base_rep, parse_firmware_file(fw_path))
        fw = paired_rep.firmware
        assert fw is not None
        addr_total = fw.mapped_symbols + fw.partial_symbols + fw.missing_symbols

        rc = main([str(a2l_path), "--pair", str(fw_path)])
        cap = capsys.readouterr()
        assert rc == 0
        assert cap.err == ""
        fw_lines = [ln for ln in cap.out.splitlines() if ln.startswith("Firmware:")]
        assert len(fw_lines) == 1, f"Expected single Firmware: line in:\n{cap.out}"
        fw_line = fw_lines[0]
        assert fw_path.name in fw_line
        assert expected_fmt in fw_line
        assert (
            format_bytes(fw.total_data_bytes) in fw_line
            or re.search(rf"\b{fw.total_data_bytes}\s*B\b", fw_line) is not None
        )
        assert f"{fw.mapped_symbols}/{addr_total}" in fw_line
        assert f"{fw.coverage_pct:.1f}%" in fw_line
        assert f"{fw.erased_ff_symbols} erased" in fw_line


def test_r_cli_006_json_summary_pinned_15_keys_and_unpaired_17_keys(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-006/2: --json-summary emits exact 15 pinned firmware keys when paired and exact 17 v1.0 keys unpaired."""
    from folio_a2l.cli import build_json_summary, main

    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None

    # 1. Unpaired --json-summary retains exact 17 v1.0 keys and NO "firmware" key (T-614)
    rc_unp = main([str(a2l_path), "--json-summary"])
    cap_unp = capsys.readouterr()
    assert rc_unp == 0
    assert cap_unp.err == ""
    data_unp = _strict_json_loads(cap_unp.out)
    assert set(data_unp.keys()) == EXPECTED_V10_JSON_KEYS
    assert "firmware" not in data_unp

    # 2. Paired --json-summary adds pinned 15-key "firmware" object matching computed values
    expected_paired = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(hex_path))
    fw = expected_paired.firmware
    assert fw is not None

    rc_pair = main([str(a2l_path), "--pair", str(hex_path), "--json-summary"])
    cap_pair = capsys.readouterr()
    assert rc_pair == 0
    assert cap_pair.err == ""
    data_pair = _strict_json_loads(cap_pair.out)
    assert set(data_pair.keys()) == EXPECTED_V10_JSON_KEYS | {"firmware"}
    fw_obj = data_pair["firmware"]
    assert isinstance(fw_obj, dict)
    assert set(fw_obj.keys()) == EXPECTED_FW_JSON_KEYS

    assert fw_obj["filename"] == fw.firmware_filename
    assert fw_obj["format"] == fw.firmware_format
    assert fw_obj["size_bytes"] == fw.size_bytes
    assert fw_obj["total_data_bytes"] == fw.total_data_bytes
    assert fw_obj["segment_count"] == fw.segment_count
    assert fw_obj["mapped_symbols"] == fw.mapped_symbols
    assert fw_obj["partial_symbols"] == fw.partial_symbols
    assert fw_obj["missing_symbols"] == fw.missing_symbols
    assert fw_obj["no_addr_symbols"] == fw.no_addr_symbols
    assert fw_obj["erased_ff_symbols"] == fw.erased_ff_symbols
    assert fw_obj["decoded_symbols"] == fw.decoded_symbols
    assert fw_obj["coverage_pct"] == fw.coverage_pct
    assert fw_obj["overlap_count"] == fw.overlap_count
    assert fw_obj["checksum_errors"] == fw.checksum_errors
    assert fw_obj["warning_count"] == len(fw.warnings)

    # 3. Direct build_json_summary sanitizes non-finite coverage_pct, negative counts, and ANSI/ctrl filename
    hostile_fw = replace(
        fw,
        firmware_filename="\x1b[31mbad\r\n\u2028.hex",
        coverage_pct=float("nan"),
        mapped_symbols=-3,
    )
    sanitized_summary = build_json_summary(replace(expected_paired, firmware=hostile_fw))
    encoded = json.dumps(sanitized_summary, allow_nan=False)
    reloaded = _strict_json_loads(encoded)
    assert reloaded["firmware"]["mapped_symbols"] >= 0
    assert 0.0 <= reloaded["firmware"]["coverage_pct"] <= 100.0
    for ch in FORBIDDEN_LINE_CHARS:
        assert ch not in reloaded["firmware"]["filename"]


def test_r_cli_006_format_exports_attach_firmware(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-006/3: --pair with --format json writes decoded firmware values; html/md/csv succeed exit 0."""
    from folio_a2l.cli import main

    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None

    expected_rep = attach_firmware(analyze_a2l(a2l_path), parse_firmware_file(hex_path))
    expected_fw = expected_rep.firmware
    assert expected_fw is not None
    expected_rpm = expected_fw.value_for(0, "ENG_RPM_LIMIT").display_value

    out_json = tmp_path / "cli_paired.json"
    rc_json = main(
        [str(a2l_path), "--pair", str(hex_path), "--format", "json", "--out", str(out_json)]
    )
    cap_json = capsys.readouterr()
    assert rc_json == 0
    assert cap_json.err == ""
    assert out_json.is_file()

    payload = _strict_json_loads(out_json.read_text(encoding="utf-8"))
    assert isinstance(payload.get("firmware"), dict)
    assert payload["firmware"]["firmware_format"] == "ihex"
    assert payload["firmware"]["mapped_symbols"] == expected_fw.mapped_symbols
    assert payload["firmware"]["symbol_values"]["ENG_RPM_LIMIT"]["display_value"] == expected_rpm

    for fmt, ext in (("html", "html"), ("md", "md"), ("csv", "csv")):
        out_file = tmp_path / f"cli_paired.{ext}"
        rc = main(
            [str(a2l_path), "--pair", str(hex_path), "--format", fmt, "--out", str(out_file)]
        )
        cap = capsys.readouterr()
        assert rc == 0, f"--format {fmt} failed: {cap.err}"
        assert out_file.is_file()
        assert len(out_file.read_text(encoding="utf-8")) > 0


def test_r_cli_006_tui_validates_before_textual_and_forwards_firmware(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-CLI-006/4: --tui --pair validates before importing textual, forwards firmware_path only when paired, mounts live."""
    from textual.widgets import Static

    import folio_a2l.cli as cli_mod
    import folio_a2l.screen as screen_mod

    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None
    missing_fw = tmp_path / "missing_before_tui.hex"
    corrupt_fw = tmp_path / "corrupt_before_tui.hex"
    corrupt_fw.write_text(":020000001234FF\n:00000001FF\n", encoding="utf-8")

    # 1. Subprocess: --tui --pair with missing & corrupt firmware returns 1 with ZERO textual imported (T-615)
    for bad_fw in (missing_fw, corrupt_fw):
        snippet = (
            "import sys\n"
            "from folio_a2l.cli import main\n"
            f"rc = main([{str(a2l_path)!r}, '--tui', '--pair', {str(bad_fw)!r}])\n"
            "assert rc == 1, f'expected rc=1, got {rc}'\n"
            "bad_mods = [m for m in sys.modules if m == 'textual' or m.startswith('textual.') or m == 'folio_a2l.screen']\n"
            "assert not bad_mods, f'textual/screen imported prematurely: {bad_mods}'\n"
        )
        proc = _run_isolated_python(snippet)
        assert proc.returncode == 0, f"Subprocess failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
        assert proc.stderr.strip() != ""
        assert "Traceback" not in proc.stderr

    # 2. Monkeypatched A2LStandaloneApp verifies firmware_path is omitted unpaired (v1.0 compat F-1) & forwarded paired
    unpaired_calls: list[dict[str, Any]] = []

    class _DummyV10App:
        """Strict v1.0 signature (NO firmware_path parameter!) to verify F-1."""

        def __init__(
            self,
            path: object,
            pal: Any = None,
            *,
            max_bytes: int = 67_108_864,
            report: A2LReport | None = None,
        ) -> None:
            unpaired_calls.append({"path": path, "pal": pal, "max_bytes": max_bytes, "report": report})

        def run(self) -> None:
            unpaired_calls[-1]["ran"] = True

    monkeypatch.setattr(screen_mod, "A2LStandaloneApp", _DummyV10App)
    assert cli_mod.main([str(a2l_path), "--tui"]) == 0
    assert len(unpaired_calls) == 1 and unpaired_calls[0].get("ran") is True

    paired_calls: list[dict[str, Any]] = []

    class _DummyPairedApp:
        def __init__(self, path: object, pal: Any = None, **kwargs: Any) -> None:
            paired_calls.append({"path": path, "pal": pal, "kwargs": kwargs})

        def run(self) -> None:
            paired_calls[-1]["ran"] = True

    monkeypatch.setattr(screen_mod, "A2LStandaloneApp", _DummyPairedApp)
    assert cli_mod.main([str(a2l_path), "--tui", "--pair", str(hex_path)]) == 0
    assert len(paired_calls) == 1 and paired_calls[0].get("ran") is True
    assert "firmware_path" in paired_calls[0]["kwargs"]
    assert Path(paired_calls[0]["kwargs"]["firmware_path"]).resolve() == hex_path.resolve()

    # 3. Live A2LStandaloneApp(a2l, firmware_path=hex) mounts with paired firmware (T-612)
    monkeypatch.undo()
    real_app = screen_mod.A2LStandaloneApp(a2l_path, firmware_path=hex_path)

    async def _run_live() -> None:
        async with real_app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            await pilot.pause()
            scr = real_app.screen
            assert isinstance(scr, screen_mod.A2LInspectorScreen)
            assert scr._report is not None and scr._report.firmware is not None
            assert scr._report.firmware.firmware_format == "ihex"
            assert "HEX" in _widget_text(scr.query_one("#a2l-kpi", Static))

    asyncio.run(_run_live())


def test_r_cli_006_invalid_pair_exits_1_sanitized_stderr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-CLI-006/5: Missing, oversize (--max-bytes), directory, or bad-checksum --pair exits 1 with sanitized stderr."""
    from folio_a2l.cli import main

    a2l_path, _, _ = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=False)
    a2l_size = a2l_path.stat().st_size

    # Oversize firmware: larger than a2l_path so --max-bytes lets A2L pass and catches firmware
    big_chunks = [(0x08001000 + i * 16, bytes([i & 0xFF] * 16)) for i in range(120)]
    big_s19 = tmp_path / "oversize.s19"
    big_s19.write_text(build_s19(big_chunks), encoding="utf-8")
    assert big_s19.stat().st_size > a2l_size + 512
    tight_max_bytes = a2l_size + 256

    bad_s19 = tmp_path / "bad_cksum.s19"
    bad_s19.write_text("S30708001000AABB00\nS70508001000DE\n", encoding="utf-8")

    bad_hex = tmp_path / "bad_cksum.hex"
    bad_hex.write_text(":02000000123400\n:00000001FF\n", encoding="utf-8")

    missing_hostile = f"{tmp_path}/no\x1b[31m\u2028such\u2029.hex"

    cases = (
        [str(a2l_path), "--pair", missing_hostile],
        [str(a2l_path), "--pair", str(big_s19), "--max-bytes", str(tight_max_bytes)],
        [str(a2l_path), "--pair", str(tmp_path)],
        [str(a2l_path), "--pair", str(bad_s19)],
        [str(a2l_path), "--pair", str(bad_hex)],
    )
    for argv in cases:
        rc = main(argv)
        cap = capsys.readouterr()
        assert rc == 1, f"Expected exit 1 for {argv!r}, got {rc} (stdout={cap.out!r}, stderr={cap.err!r})"
        assert cap.out == ""
        err_stripped = cap.err.strip()
        assert err_stripped != ""
        assert len(err_stripped.splitlines()) == 1, f"Stderr must be single-line: {cap.err!r}"
        assert "Traceback" not in cap.err
        for ch in ("\x1b", "\r", "\u2028", "\u2029"):
            assert ch not in err_stripped, f"Unsanitized char {ch!r} in stderr {cap.err!r}"
        assert not re.search(r"[\x00-\x1f\x7f-\x9f]", err_stripped), (
            f"Control char leaked in stderr {cap.err!r}"
        )


def test_r_cli_006_headless_pair_imports_zero_textual_folio_s19app(tmp_path: Path) -> None:
    """R-CLI-006/6: Headless CLI --pair (summary, --json-summary, --format json) imports zero textual/folio/s19_app."""
    a2l_path, _, hex_path = write_ecu_fixture_set(tmp_path, write_s19=False, write_hex=True)
    assert hex_path is not None
    out_json = tmp_path / "headless_out.json"

    headless_invocations = (
        [str(a2l_path), "--pair", str(hex_path)],
        [str(a2l_path), "--pair", str(hex_path), "--json-summary"],
        [str(a2l_path), "--pair", str(hex_path), "--format", "json", "--out", str(out_json)],
    )
    for argv in headless_invocations:
        snippet = (
            "import sys\n"
            "from folio_a2l.cli import main\n"
            f"rc = main({argv!r})\n"
            "assert rc == 0, f'expected rc=0, got {rc}'\n"
            "forbidden = [\n"
            "    m for m in sys.modules\n"
            "    if m in ('textual', 'folio', 's19_app', 'folio_a2l.screen')\n"
            "    or m.startswith(('textual.', 'folio.', 's19_app.'))\n"
            "]\n"
            "assert not forbidden, f'Forbidden modules imported in headless mode: {forbidden}'\n"
        )
        proc = _run_isolated_python(snippet)
        assert proc.returncode == 0, (
            f"Headless isolation failed for {argv!r}:\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    assert out_json.is_file()

    # Also verify importing folio_a2l.widgets directly brings in zero textual/folio/s19_app
    widgets_snippet = (
        "import sys\n"
        "import folio_a2l.widgets\n"
        "forbidden = [\n"
        "    m for m in sys.modules\n"
        "    if m in ('textual', 'folio', 's19_app', 'folio_a2l.screen')\n"
        "    or m.startswith(('textual.', 'folio.', 's19_app.'))\n"
        "]\n"
        "assert not forbidden, f'Forbidden modules imported by widgets: {forbidden}'\n"
    )
    proc_w = _run_isolated_python(widgets_snippet)
    assert proc_w.returncode == 0, (
        f"Widgets import isolation failed:\nstdout={proc_w.stdout}\nstderr={proc_w.stderr}"
    )
