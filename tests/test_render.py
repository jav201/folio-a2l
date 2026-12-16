"""Blind specification tests for folio_a2l.render (Group A: render)."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import math
import re
from types import MappingProxyType
from typing import Any

import pytest
from rich.cells import cell_len
from rich.color import Color
from rich.console import Console
from rich.text import Text

from folio_a2l.model import A2LReport, MemorySegmentReport, SymbolReport
from folio_a2l.render import (
    DEFAULT_PALETTE,
    clip_text,
    format_addr,
    format_bytes,
    kind_color,
    panel_rule,
    render_braille_atlas,
    render_braille_bar,
    resolve_palette,
)

EXPECTED_DEFAULT_PALETTE: dict[str, str] = {
    "ground": "#0D0D0D",
    "panel": "#1A1A1A",
    "elevated": "#242424",
    "ink": "#F2F2F2",
    "dim": "#A0A0A0",
    "accent": "#FF8A3D",
    "source": "#5CB8E4",
    "ready": "#7BC96F",
    "warn": "#FFB000",
    "alert": "#FF5C5C",
    "track": "#3A3A3A",
    "selected": "#2D2118",
}

DARKSIDE_PALETTE: dict[str, str] = {
    "ground": "#080A0F",
    "panel": "#111622",
    "elevated": "#1B2336",
    "ink": "#E6EEF8",
    "dim": "#7F8EA3",
    "accent": "#4D9FFF",
    "source": "cyan",
    "ready": "#3DDC97",
    "warn": "gold1",
    "alert": "#FF4D6D",
    "track": "#28334A",
    "selected": "#1D2D44",
}

LEDGER_LIGHT_PALETTE: dict[str, str] = {
    "ground": "#F7F5F0",
    "panel": "#EFECE4",
    "elevated": "#E5E0D5",
    "ink": "#181818",
    "dim": "#5E5A52",
    "accent": "#B84A14",
    "source": "#1B6CA8",
    "ready": "#2B7A4B",
    "warn": "#9C6500",
    "alert": "#B42318",
    "track": "#CFC8BA",
    "selected": "#DED6C5",
}


class _HostileStr(str):
    """Subclass of str that must be rejected by strict `type(raw) is str` checks."""


class _HostileMapping(Mapping[str, str]):
    """Custom Mapping that forbids iteration and raises on selected keys."""

    def __init__(self, values: dict[str, Any], failing_keys: set[str]) -> None:
        self._values = values
        self._failing_keys = failing_keys
        self.iter_called = False
        self.items_called = False

    def __getitem__(self, key: str) -> Any:
        if key in self._failing_keys:
            raise RuntimeError(f"boom on {key}")
        return self._values[key]

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._failing_keys:
            raise RuntimeError(f"boom in get({key})")
        return self._values.get(key, default)

    def __iter__(self) -> Iterator[str]:
        self.iter_called = True
        raise AssertionError("resolve_palette must never iterate caller mapping")

    def items(self) -> Any:
        self.items_called = True
        raise AssertionError("resolve_palette must never call .items() on caller mapping")

    def __len__(self) -> int:
        return 10_000_000


def _make_segment(
    name: str,
    base: int,
    size: int = 0x1000,
    *,
    occupancy_pct: float = 50.0,
    overlap_count: int = 0,
    tag_count: int = 4,
    usage: str = "DATA",
    kind: str = "FLASH",
) -> MemorySegmentReport:
    occupied = int(size * max(0.0, min(100.0, occupancy_pct)) / 100.0)
    return MemorySegmentReport(
        name=name,
        usage=usage,
        kind=kind,
        base=base,
        size=size,
        end=base + size,
        offset=None,
        tag_count=tag_count,
        occupied_bytes=occupied,
        occupancy_pct=occupancy_pct,
        overlap_count=overlap_count,
        line_start=1,
        line_end=10,
    )


def _make_symbol(
    name: str,
    *,
    address: int | None,
    overlap_count: int = 0,
    kind: str = "VALUE",
    section: str = "CHARACTERISTIC",
    segment_name: str = "",
) -> SymbolReport:
    return SymbolReport(
        name=name,
        section=section,
        kind=kind,
        address=address,
        length=4,
        datatype="UWORD",
        unit="",
        lower_limit="0",
        upper_limit="100",
        compu_method="NO_COMPU_METHOD",
        record_layout="RL_UWORD",
        memory_region="",
        segment_name=segment_name,
        endian="MSB_LAST",
        access="RW",
        virtual=False,
        symbol_link="",
        display_identifier="",
        description="",
        axes=(),
        axis_compu_refs=(),
        groups=(),
        functions=(),
        overlap_count=overlap_count,
        overlap_with=(),
        issue_codes=(),
        line_start=1,
        line_end=5,
        raw_snippet="",
    )


def _render_single_line(renderable: Text, width: int) -> list[Any]:
    """Render a Text renderable via Rich Console and verify zero wrap and valid styles."""
    console = Console(width=max(1, width), color_system="truecolor", force_terminal=True)
    rendered = console.render_lines(renderable, pad=False)
    assert len(rendered) == 1, f"expected single line at width={width}, got {len(rendered)}"
    return rendered[0]


def _divider_columns(line: Text) -> list[int]:
    """Compute exact terminal cell offsets of vertical zone dividers (`│`)."""
    plain = line.plain
    return [cell_len(plain[:idx]) for idx, ch in enumerate(plain) if ch == "│"]


# ---------------------------------------------------------------------------
# R-PLG-004: Read-only host palette resolution and safe color validation
# ---------------------------------------------------------------------------


def test_resolve_palette_full_host_honored_and_unmutated() -> None:
    """R-PLG-004: Full custom host palette is honored verbatim without mutating caller dict."""
    caller = dict(DARKSIDE_PALETTE)
    snapshot = dict(caller)

    resolved = resolve_palette(caller)

    assert isinstance(resolved, dict)
    assert resolved == DARKSIDE_PALETTE
    assert caller == snapshot
    for token in resolved.values():
        Color.parse(token)

    # Mutating the returned dict must not mutate the caller dict or DEFAULT_PALETTE.
    resolved["accent"] = "#000000"
    assert caller == snapshot
    assert DEFAULT_PALETTE["accent"] == EXPECTED_DEFAULT_PALETTE["accent"]


def test_resolve_palette_partial_and_empty_defaults_filled() -> None:
    """R-PLG-004: Partial or empty palette fills missing keys from defaults and drops unknown keys."""
    empty_resolved = resolve_palette({})
    assert empty_resolved == EXPECTED_DEFAULT_PALETTE
    assert empty_resolved is not DEFAULT_PALETTE

    partial_input = {
        "accent": "#4D9FFF",
        "source": "bright_cyan",
        "unknown_extra": "#123456",
        "bg": "#000000",
    }
    snapshot = dict(partial_input)
    resolved = resolve_palette(partial_input)

    assert set(resolved.keys()) == set(EXPECTED_DEFAULT_PALETTE.keys())
    assert "unknown_extra" not in resolved
    assert "bg" not in resolved
    assert resolved["accent"] == "#4D9FFF"
    assert resolved["source"] == "bright_cyan"
    for key, default_val in EXPECTED_DEFAULT_PALETTE.items():
        if key not in {"accent", "source"}:
            assert resolved[key] == default_val
    assert partial_input == snapshot


def test_resolve_palette_rejects_short_hex_newlines_and_invalid_names() -> None:
    """R-PLG-004: Rejects 3-digit/8-digit hex, trailing newlines, non-ASCII, and invalid color names."""
    hostile = MappingProxyType(
        {
            "accent": "#4D9FFF",
            "warn": "#F80",  # T-201: 3-digit hex rejected
            "alert": "#FF0000\n",  # T-201: trailing newline rejected
            "ground": "#11223344",  # 8-digit hex rejected
            "panel": "#1234",  # 4-digit hex rejected
            "elevated": "red\n",  # named color with trailing newline rejected
            "ink": "not_a_real_color",  # unknown Rich color rejected
            "dim": "café",  # non-ASCII rejected
            "source": " #5CB8E4",  # leading whitespace rejected
            "ready": "#GGGGGG",  # non-hex digits rejected
            "track": "a" * 25,  # exceeds 24-char bound
            "selected": "r",  # single-char name rejected by {1,23}
        }
    )

    resolved = resolve_palette(hostile)

    assert resolved["accent"] == "#4D9FFF"
    for key, default_val in EXPECTED_DEFAULT_PALETTE.items():
        if key != "accent":
            assert resolved[key] == default_val, f"{key} should fall back to default"
    for token in resolved.values():
        Color.parse(token)


def test_resolve_palette_rejects_style_injection_and_str_subclass() -> None:
    """R-PLG-004: Rejects Rich style modifiers, links, markup, and str subclasses."""
    hostile = {
        "accent": "bold red",
        "warn": "#FF0000 on #000000",
        "alert": "link https://example.com",
        "source": "italic #5CB8E4",
        "ready": "[green]",
        "ink": "rgb(255,0,0)",
        "dim": "color(196)",
        "track": _HostileStr("#112233"),
        "panel": b"#112233",  # type: ignore[dict-item]
        "ground": 0x0D0D0D,  # type: ignore[dict-item]
    }
    snapshot = dict(hostile)

    resolved = resolve_palette(hostile)

    assert resolved == EXPECTED_DEFAULT_PALETTE
    assert hostile == snapshot
    for token in resolved.values():
        Color.parse(token)


def test_resolve_palette_non_mapping_and_hostile_mapping_safe() -> None:
    """R-PLG-004: Handles non-mapping inputs and hostile Mapping with raising .get()/.items()."""
    for bad_input in (None, 123, ["#112233"], "#112233", object(), True):
        assert resolve_palette(bad_input) == EXPECTED_DEFAULT_PALETTE  # type: ignore[arg-type]

    hostile_map = _HostileMapping(
        values={"accent": "#4D9FFF", "source": "cyan", "extra": "#FFFFFF"},
        failing_keys={"warn", "alert", "ink"},
    )
    resolved = resolve_palette(hostile_map)

    assert hostile_map.iter_called is False
    assert hostile_map.items_called is False
    assert resolved["accent"] == "#4D9FFF"
    assert resolved["source"] == "cyan"
    assert resolved["warn"] == EXPECTED_DEFAULT_PALETTE["warn"]
    assert resolved["alert"] == EXPECTED_DEFAULT_PALETTE["alert"]
    assert resolved["ink"] == EXPECTED_DEFAULT_PALETTE["ink"]
    assert set(resolved.keys()) == set(EXPECTED_DEFAULT_PALETTE.keys())


def test_resolve_palette_read_only_mapping_proxy_safe() -> None:
    """R-PLG-004: Accepts read-only MappingProxyType host palettes and keeps DEFAULT_PALETTE immutable."""
    assert isinstance(DEFAULT_PALETTE, MappingProxyType)
    assert dict(DEFAULT_PALETTE) == EXPECTED_DEFAULT_PALETTE
    with pytest.raises(TypeError):
        DEFAULT_PALETTE["accent"] = "#000000"  # type: ignore[index]

    proxy = MappingProxyType(dict(LEDGER_LIGHT_PALETTE))
    resolved = resolve_palette(proxy)
    assert resolved == LEDGER_LIGHT_PALETTE

    # Exact T-201 scenario on MappingProxyType.
    t201 = resolve_palette(
        MappingProxyType({"accent": "#4D9FFF", "warn": "#F80", "alert": "#FF0000\n"})
    )
    assert t201["accent"] == "#4D9FFF"
    assert t201["warn"] == EXPECTED_DEFAULT_PALETTE["warn"]
    assert t201["alert"] == EXPECTED_DEFAULT_PALETTE["alert"]


def test_kind_color_uses_resolved_palette_without_hardcoded_bw() -> None:
    """R-PLG-004: kind_color maps symbol kinds via resolved palette and never hardcodes white/black."""
    # T-204 default palette checks
    assert kind_color("CURVE", DEFAULT_PALETTE) == EXPECTED_DEFAULT_PALETTE["accent"]
    assert kind_color("MEASUREMENT", DEFAULT_PALETTE) == EXPECTED_DEFAULT_PALETTE["source"]

    ledger_proxy = MappingProxyType(dict(LEDGER_LIGHT_PALETTE))
    for accent_kind in ("CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5"):
        assert kind_color(accent_kind, ledger_proxy) == LEDGER_LIGHT_PALETTE["accent"]
    assert kind_color("MEASUREMENT", ledger_proxy) == LEDGER_LIGHT_PALETTE["source"]
    assert kind_color("AXIS_PTS", ledger_proxy) == LEDGER_LIGHT_PALETTE["warn"]
    assert kind_color("ASCII", ledger_proxy) == LEDGER_LIGHT_PALETTE["ready"]

    # Unknown/fallback kinds must resolve to pal["ink"], never hardcoded "white"/"black".
    for fallback_kind in ("VALUE", "VAL_BLK", "UNKNOWN_KIND", "", None, 42):
        color = kind_color(fallback_kind, ledger_proxy)
        assert color == LEDGER_LIGHT_PALETTE["ink"]
        assert color.lower() not in {"white", "black"}

    # Fallback on None or hostile palette entry.
    assert kind_color("CURVE", None) == EXPECTED_DEFAULT_PALETTE["accent"]
    assert kind_color("CURVE", {"accent": "bold red"}) == EXPECTED_DEFAULT_PALETTE["accent"]


# ---------------------------------------------------------------------------
# R-PLG-005: Braille dot-matrix bar rendering (and clip_text)
# ---------------------------------------------------------------------------


def test_braille_bar_zero_fill() -> None:
    """R-PLG-005: Zero fill renders exact-width track-only Braille bar with crop/no-wrap."""
    width = 12
    bar = render_braille_bar(0, 100, width, "#FF8A3D", "#3A3A3A")

    assert isinstance(bar, Text)
    assert bar.no_wrap is True
    assert bar.overflow == "crop"
    assert cell_len(bar.plain) == width
    assert bar.plain == "⣀" * width
    assert "⣿" not in bar.plain
    assert "⡇" not in bar.plain
    _render_single_line(bar, width)


def test_braille_bar_half_fill_exact_width_and_subcolumns() -> None:
    """R-PLG-005: Half fill at even and odd widths produces exact-width Braille glyphs and colors."""
    # T-207: even width 10 -> 50% of 20 subcolumns = 10 subcolumns = 5 full + 5 track.
    bar_even = render_braille_bar(50, 100, 10, "#4D9FFF", "#222222")
    assert isinstance(bar_even, Text)
    assert bar_even.no_wrap is True
    assert bar_even.overflow == "crop"
    assert cell_len(bar_even.plain) == 10
    assert "⣿" in bar_even.plain
    assert "⣀" in bar_even.plain
    assert bar_even.plain == ("⣿" * 5) + ("⣀" * 5)

    # Verify painted colors actually match requested filled_color and track_color.
    segments = _render_single_line(bar_even, 10)
    filled_triplets = {
        seg.style.color.get_truecolor()
        for seg in segments
        if "⣿" in seg.text and seg.style and seg.style.color
    }
    track_triplets = {
        seg.style.color.get_truecolor()
        for seg in segments
        if "⣀" in seg.text and seg.style and seg.style.color
    }
    assert Color.parse("#4D9FFF").get_truecolor() in filled_triplets
    assert Color.parse("#222222").get_truecolor() in track_triplets

    # Odd width 5 at exact 50% -> 5 subcolumns = 2 full + 1 half ("⡇") + 2 track.
    bar_odd = render_braille_bar(50, 100, 5, "#4D9FFF", "#222222")
    assert cell_len(bar_odd.plain) == 5
    assert bar_odd.plain == "⣿" * 2 + "⡇" + "⣀" * 2
    _render_single_line(bar_odd, 5)


def test_braille_bar_full_fill() -> None:
    """R-PLG-005: Full fill renders exact-width solid Braille bar."""
    width = 14
    bar = render_braille_bar(100, 100, width, "#7BC96F", "#3A3A3A")

    assert isinstance(bar, Text)
    assert bar.no_wrap is True
    assert bar.overflow == "crop"
    assert cell_len(bar.plain) == width
    assert bar.plain == "⣿" * width
    assert "⣀" not in bar.plain
    _render_single_line(bar, width)


def test_braille_bar_overflow_negative_and_width_clamping() -> None:
    """R-PLG-005: Clamps overflowing/negative ratios and clamps width strictly within 1..512."""
    over = render_braille_bar(250, 100, 10, "#FF8A3D", "#3A3A3A")
    assert cell_len(over.plain) == 10
    assert over.plain == "⣿" * 10

    neg = render_braille_bar(-10, 100, 10, "#FF8A3D", "#3A3A3A")
    assert cell_len(neg.plain) == 10
    assert neg.plain == "⣀" * 10

    # Width clamping: <= 0, bool, non-int -> 1; > 512 -> 512.
    for low_or_bad_w in (0, -5, True, False, None, "10", 4.5):
        clamped_low = render_braille_bar(50, 100, low_or_bad_w, "#FF8A3D", "#3A3A3A")  # type: ignore[arg-type]
        assert clamped_low.no_wrap is True
        assert clamped_low.overflow == "crop"
        assert cell_len(clamped_low.plain) == 1
        assert set(clamped_low.plain) <= {"⣿", "⡇", "⣀"}

    clamped_high = render_braille_bar(50, 100, 999, "#FF8A3D", "#3A3A3A")
    assert clamped_high.no_wrap is True
    assert clamped_high.overflow == "crop"
    assert cell_len(clamped_high.plain) == 512
    assert "⣿" in clamped_high.plain and "⣀" in clamped_high.plain


def test_braille_bar_non_finite_and_non_positive_max_safe() -> None:
    """R-PLG-005: Non-finite values, non-numeric inputs, and maximum <= 0 render safe exact-width bar."""
    width = 8
    track_cases: list[tuple[Any, Any]] = [
        (math.nan, 100),
        (math.nan, 0),
        (-math.inf, 100),
        (50, 0),
        (50, -10),
        (50, math.nan),
        (50, math.inf),
        (math.inf, 0),
        ("not-a-num", 100),
        (None, 100),
        (50, None),
    ]
    for val, maximum in track_cases:
        bar = render_braille_bar(val, maximum, width, "#FF8A3D", "#3A3A3A")
        assert isinstance(bar, Text)
        assert bar.no_wrap is True
        assert bar.overflow == "crop"
        assert cell_len(bar.plain) == width
        assert bar.plain == "⣀" * width
        _render_single_line(bar, width)

    pos_inf = render_braille_bar(math.inf, 100, width, "#FF8A3D", "#3A3A3A")
    assert pos_inf.no_wrap is True
    assert pos_inf.overflow == "crop"
    assert cell_len(pos_inf.plain) == width
    assert pos_inf.plain in {"⣀" * width, "⣿" * width}
    _render_single_line(pos_inf, width)


def test_braille_bar_hostile_colors_sanitized_and_renderable() -> None:
    """R-PLG-005: Hostile color tokens are sanitized to safe defaults and render cleanly in Console."""
    # T-208 plus additional style-injection payloads.
    hostile_pairs: list[tuple[Any, Any]] = [
        ("bold red", "#F80"),
        ("#FF0000\n", "red\n"),
        ("#112233 on #000000", "link https://example.com"),
        (_HostileStr("#112233"), _HostileStr("#445566")),
        (None, 123),
    ]
    for bad_fill, bad_track in hostile_pairs:
        bar = render_braille_bar(50, 100, 8, bad_fill, bad_track)
        assert isinstance(bar, Text)
        assert bar.no_wrap is True
        assert bar.overflow == "crop"
        assert cell_len(bar.plain) == 8

        segments = _render_single_line(bar, 8)
        for seg in segments:
            if seg.style is not None:
                assert not seg.style.bold
                assert not seg.style.link
        filled_triplets = {
            seg.style.color.get_truecolor()
            for seg in segments
            if "⣿" in seg.text and seg.style and seg.style.color
        }
        track_triplets = {
            seg.style.color.get_truecolor()
            for seg in segments
            if "⣀" in seg.text and seg.style and seg.style.color
        }
        assert Color.parse(EXPECTED_DEFAULT_PALETTE["accent"]).get_truecolor() in filled_triplets
        assert Color.parse(EXPECTED_DEFAULT_PALETTE["track"]).get_truecolor() in track_triplets


def test_clip_text_sanitizes_separators_and_clips_by_cell_width() -> None:
    """R-PLG-005: clip_text strips separators/ANSI/bidi and truncates ASCII and wide CJK by cell width."""
    # T-202 exact example
    t202 = clip_text("ASAM\u2028CURVE.STD_AXIS", 10)
    assert cell_len(t202) <= 10
    assert "\u2028" not in t202
    assert len(t202.splitlines()) <= 1
    assert t202.endswith("…")

    # Strips \u2028, \u2029, \r, \n, ANSI escapes, and bidi controls.
    dirty = "\x1b[31mECU\x1b[0m\u2029MAP\r\n\u202eNAME"
    cleaned = clip_text(dirty, 64)
    for forbidden in ("\u2028", "\u2029", "\r", "\n", "\x1b", "\u202e"):
        assert forbidden not in cleaned
    assert len(cleaned.splitlines()) <= 1
    assert "ECU" in cleaned and "MAP" in cleaned and "NAME" in cleaned

    # Text within width is preserved without ellipsis.
    assert clip_text("BOOST_MAP", 9) == "BOOST_MAP"
    assert clip_text("BOOST_MAP", 20) == "BOOST_MAP"

    # ASCII truncation with ellipsis and width=1.
    clipped_ascii = clip_text("IGNITION_TIMING_MAP", 8)
    assert cell_len(clipped_ascii) <= 8
    assert clipped_ascii.endswith("…")
    assert clipped_ascii.startswith("IGNITIO")
    assert clip_text("IGNITION", 1) == "…"

    # Wide CJK glyphs (cell_len == 2 per character).
    cjk = "燃料噴射マップ制御"
    for w in (2, 5, 6, 7):
        clipped_cjk = clip_text(cjk, w)
        assert cell_len(clipped_cjk) <= w
        assert clipped_cjk.endswith("…")

    # Width clamping: 0, negative, bool, non-int -> ""; > 512 -> <= 512.
    for zero_w in (0, -3, True, False, None, "10"):
        assert clip_text("HELLO", zero_w) == ""  # type: ignore[arg-type]
    huge = clip_text("X" * 600, 999)
    assert cell_len(huge) <= 512
    assert huge.endswith("…")
    assert clip_text(None, 10) == ""


# ---------------------------------------------------------------------------
# R-PLG-006: Braille spatial memory atlas rendering
# ---------------------------------------------------------------------------


def test_braille_atlas_wide_bounded_and_aligned() -> None:
    """R-PLG-006: Wide atlas emits 3 prefixed bounded lines with aligned dividers and Braille density."""
    report = A2LReport(
        segments=[
            _make_segment("SEG_ALPHA", 0x00100000, 0x1000, occupancy_pct=0.0),
            _make_segment("SEG_BETA", 0x00200000, 0x1000, occupancy_pct=50.0),
            _make_segment("SEG_GAMMA", 0x00300000, 0x1000, occupancy_pct=100.0),
        ]
    )
    pal_dict = dict(DARKSIDE_PALETTE)
    snapshot = dict(pal_dict)

    wide_lines = render_braille_atlas(report, 100, pal_dict, compact=False)
    assert pal_dict == snapshot
    assert len(wide_lines) == 3

    for line in wide_lines:
        assert isinstance(line, Text)
        assert line.no_wrap is True
        assert line.overflow == "crop"
        assert cell_len(line.plain) <= 100
        assert "\n" not in line.plain
        assert "\u2028" not in line.plain
        assert "\u2029" not in line.plain
        _render_single_line(line, 100)

    # Vertical `│` dividers must align to identical terminal cell columns across all 3 rows.
    wide_cols = [_divider_columns(line) for line in wide_lines]
    assert len(wide_cols[0]) == 2
    assert wide_cols[0] == wide_cols[1] == wide_cols[2]

    # Wide mode (w >= 60, compact=False) renders an 11-cell prefix before the first zone.
    alpha_idx = wide_lines[0].plain.index("SEG_ALPHA")
    wide_prefix_cells = cell_len(wide_lines[0].plain[:alpha_idx])
    assert wide_prefix_cells >= 11
    assert any(line.plain[:alpha_idx].strip() for line in wide_lines)

    # Compact mode omits the 11-cell prefix and still aligns all dividers and Braille density.
    compact_lines = render_braille_atlas(report, 100, MappingProxyType(DARKSIDE_PALETTE), compact=True)
    assert len(compact_lines) == 3
    compact_cols = [_divider_columns(line) for line in compact_lines]
    assert len(compact_cols[0]) == 2
    assert compact_cols[0] == compact_cols[1] == compact_cols[2]
    compact_alpha_idx = compact_lines[0].plain.index("SEG_ALPHA")
    assert cell_len(compact_lines[0].plain[:compact_alpha_idx]) < wide_prefix_cells
    assert cell_len(compact_lines[0].plain[:compact_alpha_idx]) < 11

    # Width < 60 also omits the 11-cell prefix even when compact=False.
    medium_lines = render_braille_atlas(report, 50, DEFAULT_PALETTE, compact=False)
    assert len(medium_lines) == 3
    assert all(cell_len(line.plain) <= 50 for line in medium_lines)
    medium_alpha_idx = medium_lines[0].plain.index("SEG_ALPHA")
    assert cell_len(medium_lines[0].plain[:medium_alpha_idx]) < 11

    # Row 2 Braille occupancy per zone reflects 0% -> ⣀, 50% -> ⣿+⣀, 100% -> ⣿.
    zone_bars = compact_lines[1].plain.split("│")
    assert len(zone_bars) == 3
    assert "⣀" in zone_bars[0] and "⣿" not in zone_bars[0]
    assert "⣿" in zone_bars[1] and "⣀" in zone_bars[1]
    assert "⣿" in zone_bars[2] and "⣀" not in zone_bars[2]


def test_braille_atlas_compact_narrow_and_width_clamping() -> None:
    """R-PLG-006: Compact narrow widths (20, 28) and out-of-range/bool widths stay strictly bounded."""
    report = A2LReport(
        segments=[
            _make_segment("CALIB_FLASH_LONG_NAME", 0x00100000, 0x2000, occupancy_pct=75.0, overlap_count=2),
            _make_segment("CODE_TEXT_LONG_NAME", 0x00200000, 0x4000, occupancy_pct=35.0),
            _make_segment("RAM_VARS_LONG_NAME", 0x00300000, 0x1000, occupancy_pct=90.0),
        ]
    )

    for w in (20, 28):
        lines = render_braille_atlas(report, w, DEFAULT_PALETTE, compact=True)
        assert len(lines) == 3
        for line in lines:
            assert line.no_wrap is True
            assert line.overflow == "crop"
            assert cell_len(line.plain) <= w
            _render_single_line(line, w)

    # Widths below MIN_DOSSIER_WIDTH (20) clamp to 20.
    for low_w in (0, -10, 5, 19):
        lines = render_braille_atlas(report, low_w, DEFAULT_PALETTE, compact=True)
        assert len(lines) == 3
        for line in lines:
            assert cell_len(line.plain) <= 20
            _render_single_line(line, 20)

    # Non-int / bool widths fall back to 48 (not 1 or crash).
    for bad_w in (True, False, None, "40"):
        lines = render_braille_atlas(report, bad_w, DEFAULT_PALETTE, compact=True)  # type: ignore[arg-type]
        assert len(lines) == 3
        for line in lines:
            assert cell_len(line.plain) <= 48
            _render_single_line(line, 48)
        assert max(cell_len(line.plain) for line in lines) > 20

    # Widths above MAX_RENDER_WIDTH (512) clamp to 512.
    high_lines = render_braille_atlas(report, 999, DEFAULT_PALETTE, compact=False)
    assert len(high_lines) == 3
    for line in high_lines:
        assert cell_len(line.plain) <= 512
        _render_single_line(line, 512)


def test_braille_atlas_many_zones_overflow_and_segment_cap() -> None:
    """R-PLG-006: High zone counts cap visible zones <= 24, emit +{hidden}, and keep <= 256 segments/line."""
    for total_zones, widths in (
        (40, [(28, True), (120, False)]),
        (100, [(20, True), (28, True), (120, False), (240, False), (512, False)]),
    ):
        report = A2LReport(
            segments=[
                _make_segment(
                    f"S{i:02d}",
                    0x00100000 + i * 0x10000,
                    0x1000,
                    occupancy_pct=float((i * 17) % 101),
                    overlap_count=1 if i % 3 == 0 else 0,
                )
                for i in range(total_zones)
            ]
        )

        for w, compact in widths:
            lines = render_braille_atlas(report, w, DEFAULT_PALETTE, compact=compact)
            assert len(lines) == 3

            cols = [_divider_columns(line) for line in lines]
            assert cols[0] == cols[1] == cols[2]
            assert len(cols[0]) <= 24

            for line in lines:
                assert line.no_wrap is True
                assert line.overflow == "crop"
                assert cell_len(line.plain) <= w
                rendered_segments = _render_single_line(line, w)
                assert len(rendered_segments) <= 256

            overflow_counts = [
                int(m)
                for line in lines
                for m in re.findall(r"\+(\d+)", line.plain)
            ]
            assert overflow_counts, f"missing +{{hidden}} overflow token for {total_zones} zones at width={w}"
            hidden = overflow_counts[0]
            visible = total_zones - hidden
            assert 1 <= visible <= 24


def test_braille_atlas_overlap_unmapped_markers_and_ordering() -> None:
    """R-PLG-006: Renders overlap ▲ and unmapped ? markers, scopes unmapped overlaps, and orders zones."""
    # Segments intentionally provided out of address order to verify ascending sorting.
    report = A2LReport(
        segments=[
            _make_segment("SEG_HIGH", 0x00800000, 0x1000, occupancy_pct=25.0, overlap_count=0),
            _make_segment("SEG_LOW", 0x00100000, 0x1000, occupancy_pct=80.0, overlap_count=3),
        ],
        unmapped_ranges=[
            {"start": 0x00400000, "end": 0x00400400, "count": 4, "sample": ["u_a", "u_b"]},
        ],
        symbols=[
            _make_symbol("ovl_inside_unmapped", address=0x00400100, overlap_count=2),
            _make_symbol("clean_inside_unmapped", address=0x00400200, overlap_count=0),
        ],
    )

    lines = render_braille_atlas(report, 100, DEFAULT_PALETTE, compact=True)
    assert len(lines) == 3
    labels = lines[0].plain.split("│")
    markers = lines[2].plain.split("│")
    assert len(labels) == 3 and len(markers) == 3

    # Ascending address order: SEG_LOW (0x100000) -> unmapped (0x400000) -> SEG_HIGH (0x800000).
    assert "SEG_LOW" in labels[0]
    assert "SEG_HIGH" in labels[2]
    assert "▲" in markers[0] and "?" not in markers[0]
    assert "?" in markers[1] and "▲" in markers[1]
    assert "▲" not in markers[2] and "?" not in markers[2]

    # Differential check: overlapping symbol OUTSIDE the unmapped range must NOT trigger ▲ inside it.
    unmapped_clean_report = A2LReport(
        unmapped_ranges=[
            {"start": 0x00400000, "end": 0x00400400, "count": 2, "sample": ["u_a"]},
        ],
        symbols=[
            _make_symbol("clean_inside", address=0x00400100, overlap_count=0),
            _make_symbol("ovl_outside", address=0x00900000, overlap_count=5),
        ],
    )
    clean_lines = render_braille_atlas(unmapped_clean_report, 60, DEFAULT_PALETTE, compact=True)
    assert "?" in clean_lines[2].plain
    assert "▲" not in clean_lines[2].plain

    # Narrow zone marker priority: ◆ > ▲ > ? without overflowing width=20.
    narrow_report = A2LReport(
        segments=[
            _make_segment("A", 0x00100000, 0x1000, occupancy_pct=40.0),
            _make_segment("B", 0x00200000, 0x1000, occupancy_pct=40.0),
            _make_segment("D", 0x00500000, 0x1000, occupancy_pct=40.0),
            _make_segment("E", 0x00600000, 0x1000, occupancy_pct=40.0),
        ],
        unmapped_ranges=[
            {"start": 0x00300000, "end": 0x00300400, "count": 3, "sample": ["u_c"]},
        ],
        symbols=[_make_symbol("ovl_c", address=0x00300100, overlap_count=2)],
    )
    active_narrow = render_braille_atlas(
        narrow_report, 20, DEFAULT_PALETTE, active_address=0x00300100, compact=True
    )
    assert all(cell_len(line.plain) <= 20 for line in active_narrow)
    assert "◆" in active_narrow[2].plain

    inactive_narrow = render_braille_atlas(
        narrow_report, 20, DEFAULT_PALETTE, active_address=None, compact=True
    )
    assert all(cell_len(line.plain) <= 20 for line in inactive_narrow)
    assert "◆" not in inactive_narrow[2].plain
    assert "▲" in inactive_narrow[2].plain


def test_braille_atlas_active_cursor_windowed_pin() -> None:
    """R-PLG-006: Active-cursor windowing keeps ◆ visible past zone 24 and respects zone boundaries."""
    segments = [
        _make_segment(f"S{i:02d}", 0x00100000 + i * 0x10000, 0x1000, occupancy_pct=50.0)
        for i in range(40)
    ]
    report = A2LReport(segments=segments)

    # T-209: active_address inside segment #35 at narrow width=28, compact=True.
    addr_35 = segments[35].base + 0x40
    lines_narrow = render_braille_atlas(
        report, 28, DEFAULT_PALETTE, active_address=addr_35, compact=True
    )
    assert len(lines_narrow) == 3
    for line in lines_narrow:
        assert line.no_wrap is True
        assert line.overflow == "crop"
        assert cell_len(line.plain) <= 28
        _render_single_line(line, 28)
    assert "◆" in lines_narrow[2].plain

    # Wide view confirms window actually shifted to include S35 (and excluded S00).
    lines_wide = render_braille_atlas(
        report, 200, DEFAULT_PALETTE, active_address=addr_35, compact=False
    )
    assert len(lines_wide) == 3
    assert all(cell_len(line.plain) <= 200 for line in lines_wide)
    assert "◆" in lines_wide[2].plain
    assert "S35" in lines_wide[0].plain
    assert "S00" not in lines_wide[0].plain

    # First and last segment boundaries keep ◆ visible at narrow width.
    for idx in (0, 39):
        edge_lines = render_braille_atlas(
            report, 28, DEFAULT_PALETTE, active_address=segments[idx].base, compact=True
        )
        assert all(cell_len(line.plain) <= 28 for line in edge_lines)
        assert "◆" in edge_lines[2].plain

    # No active address or address outside all segments must NOT show ◆.
    no_pin = render_braille_atlas(report, 28, DEFAULT_PALETTE, active_address=None, compact=True)
    assert "◆" not in no_pin[2].plain
    miss_pin = render_braille_atlas(
        report, 28, DEFAULT_PALETTE, active_address=0xDEAD0000, compact=True
    )
    assert "◆" not in miss_pin[2].plain
    end_exclusive = render_braille_atlas(
        report, 28, DEFAULT_PALETTE, active_address=segments[0].end, compact=True
    )
    assert "◆" not in end_exclusive[2].plain

    # Zero-size segment (end == base) still matches active_address == base.
    zero_seg_report = A2LReport(
        segments=[_make_segment("Z0", 0x00500000, size=0, occupancy_pct=0.0)]
    )
    z_lines = render_braille_atlas(
        zero_seg_report, 40, DEFAULT_PALETTE, active_address=0x00500000, compact=True
    )
    assert "◆" in z_lines[2].plain


def test_braille_atlas_empty_fallback_and_untrusted_names_safe() -> None:
    """R-PLG-006: Empty report returns 1 bounded line; hostile segment names stay sanitized/literal."""
    # T-210: empty report at both normal and narrow widths.
    empty_report = A2LReport()
    for w in (20, 48, 100):
        lines = render_braille_atlas(empty_report, w, DEFAULT_PALETTE, compact=True)
        assert len(lines) == 1
        line = lines[0]
        assert isinstance(line, Text)
        assert line.no_wrap is True
        assert line.overflow == "crop"
        assert cell_len(line.plain) <= w
        assert line.plain.strip() != ""
        _render_single_line(line, w)

    # Hostile segment name with Unicode separators, ANSI, and Rich markup must not split or parse markup.
    hostile_report = A2LReport(
        segments=[
            _make_segment(
                "[strike magenta]CAL\u2028\u2029\x1b[31mSEG[/]",
                0x00100000,
                0x1000,
                occupancy_pct=50.0,
            )
        ]
    )
    hostile_lines = render_braille_atlas(hostile_report, 80, DEFAULT_PALETTE, compact=True)
    assert len(hostile_lines) == 3
    for line in hostile_lines:
        assert "\u2028" not in line.plain
        assert "\u2029" not in line.plain
        assert "\x1b" not in line.plain
        assert len(line.plain.splitlines()) <= 1
        rendered_segs = _render_single_line(line, 80)
        for seg in rendered_segs:
            if seg.style is not None:
                assert not seg.style.strike
    assert "[strike magenta]" in hostile_lines[0].plain
    assert "[/]" in hostile_lines[0].plain


# ---------------------------------------------------------------------------
# R-PLG-007 (partial): Render helper primitives used by Dossier preview
# ---------------------------------------------------------------------------


def test_panel_rule_bounded_themed_and_sanitized() -> None:
    """R-PLG-007: panel_rule builds non-wrapping bounded themed rules sanitized against markup/separators."""
    # T-203 exact example
    rule = panel_rule("ATLAS", 30, DEFAULT_PALETTE)
    assert isinstance(rule, Text)
    assert rule.no_wrap is True
    assert rule.overflow == "crop"
    assert cell_len(rule.plain) <= 30
    assert "ATLAS" in rule.plain
    assert "─" in rule.plain
    _render_single_line(rule, 30)

    # With right label and read-only custom palette.
    proxy = MappingProxyType(dict(DARKSIDE_PALETTE))
    rule_right = panel_rule("TELEMETRY", 48, proxy, right="3 zones")
    assert rule_right.no_wrap is True
    assert rule_right.overflow == "crop"
    assert cell_len(rule_right.plain) <= 48
    assert "TELEMETRY" in rule_right.plain
    assert "3 zones" in rule_right.plain
    _render_single_line(rule_right, 48)

    # Narrow, non-positive, bool, and oversize width clamping.
    narrow = panel_rule("VERY_LONG_SECTION_HEADER", 10, DEFAULT_PALETTE, right="EXTRA_INFO")
    assert cell_len(narrow.plain) <= 10
    _render_single_line(narrow, 10)

    for low_w in (1, 0, -5):
        tiny = panel_rule("X", low_w, DEFAULT_PALETTE)
        assert tiny.no_wrap is True
        assert tiny.overflow == "crop"
        assert cell_len(tiny.plain) <= 1

    for non_int_w in (True, False, None):
        safe = panel_rule("X", non_int_w, DEFAULT_PALETTE)  # type: ignore[arg-type]
        assert safe.no_wrap is True
        assert safe.overflow == "crop"
        assert cell_len(safe.plain) <= 512

    huge = panel_rule("WIDE", 999, DEFAULT_PALETTE, right="END")
    assert cell_len(huge.plain) <= 512

    # Untrusted title/right with \u2028, \u2029, ANSI, and Rich markup stays single-line and literal.
    hostile = panel_rule(
        "[strike magenta]HDR\u2028X[/]",
        60,
        DEFAULT_PALETTE,
        right="\x1b[32mR\u2029Y\x1b[0m",
    )
    assert cell_len(hostile.plain) <= 60
    assert "\u2028" not in hostile.plain
    assert "\u2029" not in hostile.plain
    assert "\x1b" not in hostile.plain
    assert "[strike magenta]" in hostile.plain
    assert "[/]" in hostile.plain
    assert len(hostile.plain.splitlines()) <= 1
    rendered_hostile = _render_single_line(hostile, 60)
    for seg in rendered_hostile:
        if seg.style is not None:
            assert not seg.style.strike


def test_format_addr_valid_64bit_and_invalid_inputs() -> None:
    """R-PLG-007: format_addr formats valid non-bool ints (including >= 2**32) and rejects invalid values."""
    # T-205 exact examples
    assert format_addr(0x810300) == "0x00810300"
    assert format_addr(None) == "   (none) "

    assert format_addr(0) == "0x00000000"
    assert format_addr(0xFFFFFFFF) == "0xFFFFFFFF"
    assert format_addr(1 << 32) == "0x100000000"
    assert format_addr(0x123456789ABCDEF) == "0x123456789ABCDEF"

    for invalid in (True, False, -1, -0x100, "0x810300", 3.14, object()):
        assert format_addr(invalid) == "   (none) "


def test_format_bytes_units_and_invalid_inputs() -> None:
    """R-PLG-007: format_bytes formats B/K/M/G units for non-negative ints and returns 0B on invalid input."""
    # T-206 exact examples
    assert format_bytes(65536) == "64.0K"
    assert format_bytes(-5) == "0B"

    assert format_bytes(0) == "0B"
    assert format_bytes(512) == "512B"
    assert format_bytes(1023) == "1023B"
    assert format_bytes(1024) == "1.0K"
    assert format_bytes(1024**2) == "1.0M"
    assert format_bytes(int(2.5 * (1024**2))) == "2.5M"
    assert format_bytes(1024**3) == "1.0G"
    assert format_bytes(3 * (1024**3)) == "3.0G"

    for invalid in (-1, True, False, None, "1024", 1024.0, object()):
        assert format_bytes(invalid) == "0B"
