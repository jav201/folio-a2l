"""Tests for content-hash caching (RAM + disk) and parser/sanitizer fast paths."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import re
from typing import Any
import zlib

import pytest

from folio_a2l import A2LReport, analyze_a2l, create_plugin
import folio_a2l.audit as audit_mod
import folio_a2l.cache as cache_mod
from folio_a2l.cache import (
    CACHE_SCHEMA_VERSION,
    cache_stats,
    clear_disk_cache,
    clear_memory_cache,
    compute_content_hash,
)
from folio_a2l.dossier import render_dossier_for_path
from folio_a2l.model import sanitize_text
from folio_a2l.parser import _scan_line_directives, _tokenize_a2l


def _sample_a2l_text(val_addr: int = 0x80000000, title: str = "DemoECU") -> str:
    return (
        "ASAP2_VERSION 1 71\n"
        f'/begin PROJECT {title} "Engine Calibration"\n'
        '  /begin HEADER "Calibration Header"\n'
        '    VERSION "1.2"\n'
        '    PROJECT_NO PRJ_42\n'
        "  /end HEADER\n"
        '  /begin MODULE ECU_MAIN "Main ECU"\n'
        '    /begin MOD_COMMON "Common"\n'
        "      BYTE_ORDER MSB_LAST\n"
        "      ALIGNMENT_BYTE 1\n"
        "      ALIGNMENT_WORD 2\n"
        "      ALIGNMENT_LONG 4\n"
        "      ALIGNMENT_FLOAT32_IEEE 4\n"
        "    /end MOD_COMMON\n"
        '    /begin MOD_PAR "Par"\n'
        '      SYSTEM_CONSTANT "K_PI" "3.14159"\n'
        '      /begin MEMORY_SEGMENT FLASH_CAL "Cal" DATA FLASH INTERN 0x80000000 0x00010000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        '      /begin MEMORY_SEGMENT RAM_MEAS "Meas" VARIABLES RAM INTERN 0x70000000 0x00010000 -1 -1 -1 -1 -1\n'
        "      /end MEMORY_SEGMENT\n"
        "    /end MOD_PAR\n"
        "    /begin RECORD_LAYOUT RL_F32\n"
        "      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
        '    /begin COMPU_METHOD CM_TORQUE "Torque" RAT_FUNC "%6.2" "Nm"\n'
        "      COEFFS 0 1 0 0 0 1\n"
        "    /end COMPU_METHOD\n"
        f'    /begin CHARACTERISTIC C_TRQ_MAX "Max torque" VALUE 0x{val_addr:08X} RL_F32 0 CM_TORQUE -500 500\n'
        "    /end CHARACTERISTIC\n"
        '    /begin MEASUREMENT M_RPM "Engine RPM" UWORD CM_TORQUE 0 0 0 12000\n'
        "      ECU_ADDRESS 0x70000010\n"
        "      BIT_MASK 0x0FFF\n"
        "    /end MEASUREMENT\n"
        '    /begin GROUP GRP_TORQUE "Torque group"\n'
        "      ROOT\n"
        "      /begin REF_CHARACTERISTIC C_TRQ_MAX /end REF_CHARACTERISTIC\n"
        "      /begin REF_MEASUREMENT M_RPM /end REF_MEASUREMENT\n"
        "    /end GROUP\n"
        '    /begin FUNCTION FN_CTRL "Control fn"\n'
        "      /begin DEF_CHARACTERISTIC C_TRQ_MAX /end DEF_CHARACTERISTIC\n"
        "      /begin IN_MEASUREMENT M_RPM /end IN_MEASUREMENT\n"
        "    /end FUNCTION\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def _strip_parse_ms(report: A2LReport) -> dict[str, Any]:
    d = report.to_dict()
    d.pop("parse_ms", None)
    return d


def test_ram_and_disk_cache_hit_and_exact_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unchanged files hit RAM cache and survive RAM clear via compressed-JSON disk cache losslessly."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.delenv("FOLIO_A2L_NO_CACHE", raising=False)
    clear_memory_cache()

    a2l_path = tmp_path / "ecu.a2l"
    a2l_path.write_text(_sample_a2l_text(), encoding="utf-8")

    parse_calls = 0
    real_build = audit_mod.build_section_tree

    def _counting_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return real_build(*args, **kwargs)

    monkeypatch.setattr(audit_mod, "build_section_tree", _counting_build)

    # 1. Cold miss: parses once and populates RAM + disk cache.
    r1 = analyze_a2l(a2l_path)
    assert parse_calls == 1
    assert cache_stats()["misses"] == 1
    cache_files = list(cache_dir.glob("*.a2lcache"))
    assert len(cache_files) == 1

    # 2. Hot RAM hit: zero additional parses.
    r2 = analyze_a2l(a2l_path)
    assert parse_calls == 1
    assert cache_stats()["ram_hits"] == 1
    assert _strip_parse_ms(r2) == _strip_parse_ms(r1)
    assert replace(r2, parse_ms=0.0) == replace(r1, parse_ms=0.0)

    # 3. Cold RAM / warm disk hit (simulates folio restart): zero additional parses & exact equality.
    clear_memory_cache()
    r3 = analyze_a2l(a2l_path)
    assert parse_calls == 1
    assert cache_stats()["disk_hits"] == 1
    assert _strip_parse_ms(r3) == _strip_parse_ms(r1)
    assert replace(r3, parse_ms=0.0) == replace(r1, parse_ms=0.0)


def test_content_hash_invalidates_on_single_byte_change_even_with_same_size_and_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Editing 1 byte while keeping identical file size and mtime forces recalculation."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.delenv("FOLIO_A2L_NO_CACHE", raising=False)
    clear_memory_cache()

    a2l_path = tmp_path / "same_mtime.a2l"
    original = _sample_a2l_text(val_addr=0x80000010)
    modified = _sample_a2l_text(val_addr=0x80000020)
    assert len(original.encode("utf-8")) == len(modified.encode("utf-8"))

    a2l_path.write_text(original, encoding="utf-8")
    orig_st = a2l_path.stat()

    r1 = analyze_a2l(a2l_path)
    assert r1.symbols[0].address == 0x80000010

    # Overwrite with same byte length and pin the exact original atime/mtime nanoseconds.
    a2l_path.write_text(modified, encoding="utf-8")
    os.utime(a2l_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
    new_st = a2l_path.stat()
    assert new_st.st_size == orig_st.st_size
    assert new_st.st_mtime_ns == orig_st.st_mtime_ns

    r2 = analyze_a2l(a2l_path)
    assert r2.symbols[0].address == 0x80000020
    assert cache_stats()["misses"] == 2


def test_copied_file_reuses_cache_and_updates_path_and_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A byte-identical copy at another path reuses cached analysis with updated path/filename."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    clear_memory_cache()

    src = tmp_path / "alpha.a2l"
    dst = tmp_path / "beta_copy.a2l"
    payload = _sample_a2l_text()
    src.write_text(payload, encoding="utf-8")
    dst.write_text(payload, encoding="utf-8")

    parse_calls = 0
    real_build = audit_mod.build_section_tree

    def _counting_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return real_build(*args, **kwargs)

    monkeypatch.setattr(audit_mod, "build_section_tree", _counting_build)

    r1 = analyze_a2l(src)
    r2 = analyze_a2l(dst)
    assert parse_calls == 1
    assert r1.filename == "alpha.a2l"
    assert r2.filename == "beta_copy.a2l"
    assert r2.path == str(dst.resolve())


def test_cached_report_mutation_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutating a returned A2LReport never corrupts cached entries for later callers."""
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(tmp_path / "cache"))
    clear_memory_cache()

    a2l_path = tmp_path / "iso.a2l"
    a2l_path.write_text(_sample_a2l_text(), encoding="utf-8")

    r1 = analyze_a2l(a2l_path)
    orig_sym_count = len(r1.symbols)
    assert orig_sym_count >= 2

    # Mutate every mutable top-level container on r1.
    r1.symbols.clear()
    r1.mod_common["POISON"] = "BAD"
    r1.mod_par["system_constants"].append("POISON")
    r1.parse_ms = float("nan")
    r1.firmware = object()

    r2 = analyze_a2l(a2l_path)
    assert len(r2.symbols) == orig_sym_count
    assert "POISON" not in r2.mod_common
    assert "POISON" not in r2.mod_par["system_constants"]
    assert r2.firmware is None


@pytest.mark.asyncio
async def test_dossier_resize_palette_and_screen_open_parse_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """render_dossier across widths/palettes + opening A2LInspectorScreen parses the file once."""
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(tmp_path / "cache"))
    clear_memory_cache()

    a2l_path = tmp_path / "shared_flow.a2l"
    a2l_path.write_text(_sample_a2l_text(), encoding="utf-8")

    parse_calls = 0
    real_build = audit_mod.build_section_tree

    def _counting_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return real_build(*args, **kwargs)

    monkeypatch.setattr(audit_mod, "build_section_tree", _counting_build)

    # 1. Dossier at width 44, default palette.
    t1 = render_dossier_for_path(a2l_path, 44, {"accent": "#22d3ee"})
    assert t1 is not None and "DemoECU" in t1.plain
    assert parse_calls == 1

    # 2. Dossier resized to width 72 and new palette -> hits RAM cache (0 new parses).
    t2 = render_dossier_for_path(a2l_path, 72, {"accent": "#f59e0b"})
    assert t2 is not None and "DemoECU" in t2.plain
    assert parse_calls == 1

    # 3. Opening A2LInspectorScreen via plugin -> reuses RAM cache (0 new parses).
    plugin = create_plugin()
    screen = plugin.open_screen(a2l_path, {"accent": "#22d3ee"})
    assert screen is not None
    screen._load_report_safely()
    assert screen._report is not None
    assert screen._report.project_name == "DemoECU"
    assert parse_calls == 1


def test_cache_escape_hatches_and_corrupt_or_unwritable_disk_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """use_cache=False, FOLIO_A2L_NO_CACHE=1, corrupt cache files, and unwritable cache dirs stay safe."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    clear_memory_cache()

    a2l_path = tmp_path / "resilient.a2l"
    raw = _sample_a2l_text().encode("utf-8")
    a2l_path.write_bytes(raw)
    digest = compute_content_hash(raw)

    # 1. Corrupt disk entry is purged and replaced cleanly on live parse.
    cache_dir.mkdir(parents=True, exist_ok=True)
    bad_entry = cache_dir / f"v{CACHE_SCHEMA_VERSION}_{digest}.a2lcache"
    bad_entry.write_bytes(b"NOT_ZLIB_CORRUPT_PAYLOAD")

    r1 = analyze_a2l(a2l_path)
    assert r1.project_name == "DemoECU"

    # 2. Wrong schema version inside valid zlib+JSON falls back cleanly.
    clear_memory_cache()
    bad_entry.write_bytes(zlib.compress(b'{"v":999,"h":"' + digest.encode("ascii") + b'"}'))
    r2 = analyze_a2l(a2l_path)
    assert r2.project_name == "DemoECU"

    # 3. Unwritable cache directory (points at a regular file) never breaks analyze_a2l.
    clear_memory_cache()
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("file", encoding="utf-8")
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(blocker))
    r3 = analyze_a2l(a2l_path)
    assert r3.project_name == "DemoECU"

    # 4. use_cache=False and FOLIO_A2L_NO_CACHE=1 force live parse.
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    parse_calls = 0
    real_build = audit_mod.build_section_tree

    def _counting_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return real_build(*args, **kwargs)

    monkeypatch.setattr(audit_mod, "build_section_tree", _counting_build)

    analyze_a2l(a2l_path, use_cache=False)
    assert parse_calls == 1

    monkeypatch.setenv("FOLIO_A2L_NO_CACHE", "1")
    analyze_a2l(a2l_path)
    assert parse_calls == 2


def test_disk_cache_lru_pruning_and_clear_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disk cache prunes oldest entries past MAX_DISK_CACHE_ENTRIES and clear_disk_cache empties it."""
    cache_dir = tmp_path / "prune_cache"
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(cache_dir))
    monkeypatch.setattr(cache_mod, "MAX_DISK_CACHE_ENTRIES", 3)
    clear_memory_cache()

    for idx in range(5):
        p = tmp_path / f"f_{idx}.a2l"
        p.write_text(_sample_a2l_text(val_addr=0x80000000 + idx * 4, title=f"P{idx}"), encoding="utf-8")
        analyze_a2l(p)

    remaining = list(cache_dir.glob("*.a2lcache"))
    assert len(remaining) <= 3
    removed = clear_disk_cache(cache_dir)
    assert removed == len(remaining)
    assert list(cache_dir.glob("*.a2lcache")) == []


def test_concurrent_analyze_a2l_thread_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multiple worker threads analyzing the same and distinct files share cache safely."""
    monkeypatch.setenv("FOLIO_A2L_CACHE_DIR", str(tmp_path / "mt_cache"))
    clear_memory_cache()

    files = []
    for idx in range(4):
        p = tmp_path / f"ecu_{idx}.a2l"
        p.write_text(_sample_a2l_text(val_addr=0x80000000 + idx * 8, title=f"ECU_{idx}"), encoding="utf-8")
        files.append(p)

    targets = [files[i % len(files)] for i in range(24)]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(analyze_a2l, targets))

    assert len(results) == 24
    for target, rep in zip(targets, results):
        idx = int(target.stem.split("_")[1])
        assert rep.project_name == f"ECU_{idx}"
        assert rep.filename == target.name


# ---------------------------------------------------------------------------
# Differential checks for parser / sanitizer fast paths
# ---------------------------------------------------------------------------


def _ref_tokenize_a2l(text: str) -> list[tuple[str, bool]]:
    tokens: list[tuple[str, bool]] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == '"':
            i += 1
            chars: list[str] = []
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt in ('"', "\\"):
                        chars.append(nxt)
                        i += 2
                        continue
                    chars.append(c)
                    i += 1
                    continue
                if c == '"':
                    i += 1
                    break
                chars.append(c)
                i += 1
            tokens.append(("".join(chars), True))
        else:
            start = i
            while i < n and not text[i].isspace() and text[i] != '"':
                i += 1
            tokens.append((text[start:i], False))
    return tokens


@pytest.mark.parametrize(
    "sample",
    [
        "",
        "   \t\r\n  ",
        'CHARACTERISTIC C_1 "Simple desc" VALUE 0x8000',
        r'A "escaped \"quote\" and \\backslash\\ and \n literal" B',
        r'foo"bar"baz',
        r'"trailing lone backslash\\',
        r'"trailing single backslash\\',
        '"trailing single backslash\\',
        r'"escaped quote at eof\"',
        r'"unterminated \" quote with tail',
        '"" "" ""',
        "unicode\u00a0space \"caf\u00e9\" \u3000end",
    ],
)
def test_tokenize_a2l_matches_reference_implementation(sample: str) -> None:
    """Regex _tokenize_a2l produces identical output to the original char-by-char reference."""
    assert _tokenize_a2l(sample) == _ref_tokenize_a2l(sample)


def test_scan_line_directives_matches_edge_cases() -> None:
    """Fast-path _scan_line_directives handles quotes, escapes, and directives identically."""
    ev1, in1 = _scan_line_directives("    ECU_ADDRESS 0x80001000", False)
    assert (ev1, in1) == ([], False)

    ev2, in2 = _scan_line_directives("still inside multiline string\\", True)
    assert (ev2, in2) == ([], True)

    ev3, in3 = _scan_line_directives('close " /begin MEASUREMENT M1', True)
    assert in3 is False
    assert ev3 == [(8, 26, "begin", "MEASUREMENT")]

    ev4, in4 = _scan_line_directives('  /begin CHARACTERISTIC "desc /end FOO" /end CHARACTERISTIC', False)
    assert in4 is False
    assert [(k, nm) for _, _, k, nm in ev4] == [
        ("begin", "CHARACTERISTIC"),
        ("end", "CHARACTERISTIC"),
    ]


def test_sanitize_text_fast_path_matches_full_path() -> None:
    """ASCII fast path in sanitize_text matches strict control/ANSI/bidi stripping on all edge cases."""
    ansi_re = re.compile(
        r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
        r"|(?:\x1b\]|\x9d)[^\x07\x1b\x80-\x9f]*(?:\x07|\x1b\\|\x9c)"
        r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x80-\x9f]*(?:\x1b\\|\x9c)"
        r"|\x1b[ -/]*[0-~]"
    )
    ctrl_s = re.compile(r"[\x00-\x1f\x7f-\x9f]")
    ctrl_m = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
    bidi = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

    def _ref(raw: object, *, max_len: int | None = None, multiline: bool = False) -> str:
        t = "" if raw is None else (raw if isinstance(raw, str) else str(raw))
        t = ansi_re.sub("", t)
        if multiline:
            t = t.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
            t = ctrl_m.sub("", t)
        else:
            t = t.replace("\t", " ")
            t = ctrl_s.sub("", t)
        t = bidi.sub("", t)
        if max_len is not None:
            return "" if max_len <= 0 else t[:max_len]
        return t

    cases: list[object] = [
        None,
        "",
        "Plain_ASCII_Symbol_0123",
        "Line1\r\n\tLine2\n",
        "\x1b[31mRED\x1b[0m",
        "\x9b31mC1RED\x9b0m",
        "bidi\u202etest\u2066end",
        "del\x7fnull\x00ok",
        "caf\u00e9 \u03a9",
        12345,
    ]
    for sample in cases:
        for ml in (False, True):
            for cap in (None, 0, 5, 50):
                assert sanitize_text(sample, max_len=cap, multiline=ml) == _ref(
                    sample, max_len=cap, multiline=ml
                )
