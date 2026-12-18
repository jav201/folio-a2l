"""Standalone command-line interface and built-in theme palettes for folio-a2l.

Headless commands (default summary, report export, and JSON summary) operate
strictly without importing ``textual``; the interactive TUI is imported lazily
only for ``--tui`` after input path, optional firmware image, and theme
validation succeed.
"""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
import json
import math
import os
from pathlib import Path
import re
import sys
from types import MappingProxyType
from typing import Any, NoReturn

from .audit import analyze_a2l
from .export_text import (
    SUPPORTED_EXPORT_FORMATS,
    export_report,
    summarize_audit_metrics,
)
from .firmware import attach_firmware, parse_firmware_file
from .model import (
    A2LReport,
    DEFAULT_MAX_A2L_BYTES,
    sanitize_text,
    validate_input_path,
)
from .render import DEFAULT_PALETTE, format_bytes, resolve_palette

__all__ = [
    "BUILTIN_THEMES",
    "MAX_CLI_BYTES",
    "STRICT_AUDIT_EXIT_CODE",
    "build_json_summary",
    "default_export_path",
    "format_cli_summary",
    "main",
    "theme_palette_for_name",
]

# Safe 1 GiB upper bound preventing OverflowError on fh.read(max_bytes + 1).
MAX_CLI_BYTES: int = 1 << 30
# Exit code returned under --strict when at least one ERROR or WARNING finding is present.
STRICT_AUDIT_EXIT_CODE: int = 3

# Exact 12-token built-in theme palettes.
BUILTIN_THEMES: MappingProxyType[str, MappingProxyType[str, str]] = MappingProxyType(
    {
        "corgi": DEFAULT_PALETTE,
        "darkside": MappingProxyType(
            {
                "ground": "#05070A",
                "panel": "#10141B",
                "elevated": "#18202B",
                "ink": "#F0F4F8",
                "dim": "#909BA8",
                "accent": "#4D9FFF",
                "source": "#6BD4B1",
                "ready": "#7FD47A",
                "warn": "#F5C43D",
                "alert": "#FF6363",
                "track": "#2C3645",
                "selected": "#14273E",
            }
        ),
        "ledger": MappingProxyType(
            {
                "ground": "#EAE2D0",
                "panel": "#F4EFE2",
                "elevated": "#DFD5BF",
                "ink": "#1C1A15",
                "dim": "#5E584B",
                "accent": "#23438C",
                "source": "#1B6B6B",
                "ready": "#2B6E3A",
                "warn": "#9A5B00",
                "alert": "#B32424",
                "track": "#BDB29B",
                "selected": "#D3C8B0",
            }
        ),
    }
)

_EXPORT_SUFFIXES: MappingProxyType[str, str] = MappingProxyType(
    {
        "html": "_report.html",
        "md": "_report.md",
        "csv": "_symbols.csv",
        "json": "_report.json",
    }
)
_MAX_EXPORT_STEM_BYTES: int = 180

_LINE_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")
_ILLEGAL_PATH_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]"
)
_PATH_SPLIT_RE = re.compile(r"[\\/]")
_STRICT_INT_RE = re.compile(r"\A[+-]?\d+\Z", re.ASCII)


def _clean_line(raw: object, *, max_len: int | None = None) -> str:
    """Sanitize arbitrary text into a single line free of ANSI, control, bidi, and line separators."""
    cleaned = _LINE_SEP_RE.sub("", sanitize_text(raw, multiline=False))
    if max_len is not None:
        if max_len <= 0:
            return ""
        if len(cleaned) > max_len:
            return cleaned[:max_len]
    return cleaned


def _safe_seq(value: object) -> tuple[Any, ...]:
    """Return a read-only tuple for iterable collections, excluding strings, bytes, and mappings."""
    if value is None or isinstance(value, (str, bytes, bytearray, memoryview, Mapping)):
        return ()
    if isinstance(value, tuple):
        return value
    if not isinstance(value, Iterable):
        return ()
    try:
        return tuple(value)
    except TypeError:
        return ()


def _safe_nonneg_int(value: object) -> int:
    """Coerce a non-bool finite integer or float to a non-negative ``int``."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, int(value))
    if isinstance(value, float):
        if math.isfinite(value):
            return max(0, int(value))
        return 0
    return 0


def _safe_nonneg_float(value: object) -> float:
    """Coerce a non-bool finite number to a non-negative ``float``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        fval = float(value)
    except (OverflowError, TypeError, ValueError):
        return 0.0
    if not math.isfinite(fval) or fval < 0.0:
        return 0.0
    return fval


def _clamp_utf8_bytes(text: str, max_bytes: int) -> str:
    """Slice ``text`` on character boundaries so its UTF-8 encoding is ``<= max_bytes``."""
    if max_bytes <= 0 or not text:
        return ""
    if len(text.encode("utf-8")) <= max_bytes:
        return text
    out: list[str] = []
    used = 0
    for ch in text:
        ch_bytes = len(ch.encode("utf-8"))
        if used + ch_bytes > max_bytes:
            break
        out.append(ch)
        used += ch_bytes
    return "".join(out)


def _firmware_format_label(fmt: object) -> str:
    """Normalize a firmware format identifier to a concise sanitized display label."""
    cleaned = _clean_line(fmt).strip()
    norm = cleaned.lower()
    if norm == "srec":
        return "S19"
    if norm == "ihex":
        return "HEX"
    return cleaned.upper() or "FW"


def _has_xcp(protocol: Any) -> bool:
    """Return True if the protocol report contains any XCP or IF_DATA telemetry."""
    if protocol is None:
        return False
    xcp_can = getattr(protocol, "xcp_can", None)
    has_xcp_can = isinstance(xcp_can, Mapping) and bool(xcp_can)
    protocol_layer = _clean_line(getattr(protocol, "protocol_layer", "")).strip()
    daq_summary = _clean_line(getattr(protocol, "daq_summary", "")).strip()
    events = _safe_seq(getattr(protocol, "events", None))
    if_data_count = _safe_nonneg_int(getattr(protocol, "if_data_count", 0))
    return bool(has_xcp_can or protocol_layer or daq_summary or events or if_data_count > 0)


def theme_palette_for_name(name: str) -> dict[str, str]:
    """Return a fresh resolved 12-token palette dict for a built-in theme name.

    Accepts ``"corgi"``, ``"darkside"``, or ``"ledger"`` (case-insensitive,
    whitespace-trimmed). Raises ``ValueError`` for non-string or unknown names.
    """
    if not isinstance(name, str):
        raise ValueError(
            "Theme name must be a string, got "
            f"{_clean_line(type(name).__name__, max_len=64)}"
        )
    key = str.strip(name).lower()
    palette = BUILTIN_THEMES.get(key)
    if palette is None:
        valid = ", ".join(BUILTIN_THEMES)
        raise ValueError(
            f"Unknown theme {_clean_line(name, max_len=64)!r}; expected one of: {valid}"
        )
    return resolve_palette(palette)


def _validate_raw_path_text(raw: str, *, label: str) -> None:
    """Reject empty, control/bidi, surrogate, trailing-separator, or dot-leaf path strings."""
    if not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{label} contains invalid UTF-8 surrogate characters") from None
    if _ILLEGAL_PATH_CHARS_RE.search(raw):
        raise ValueError(
            f"{label} contains illegal characters: {_clean_line(raw, max_len=128)}"
        )
    if raw.endswith(("/", "\\")):
        raise ValueError(
            f"{label} must not end with a directory separator: "
            f"{_clean_line(raw, max_len=256)}"
        )
    tail = _PATH_SPLIT_RE.split(raw)[-1]
    if tail in ("", ".", ".."):
        raise ValueError(
            f"{label} must refer to a file, not a dot segment: "
            f"{_clean_line(raw, max_len=256)}"
        )


def default_export_path(input_path: Path, fmt: str) -> Path:
    """Derive a safe deterministic export output path beside ``input_path``.

    Validates ``input_path`` as a ``Path`` instance (rejecting non-``Path``,
    empty, control/bidi/line-separator characters, trailing path separators, and
    ``.``/``..`` leaf names), normalizes ``fmt`` (``"markdown"`` -> ``"md"``)
    against ``SUPPORTED_EXPORT_FORMATS``, sanitizes and clamps the filename stem
    to ``<= 180`` UTF-8 bytes on character boundaries, and returns
    ``parent / f"{stem}{suffix}"``.
    """
    if not issubclass(type(input_path), Path):
        raise ValueError(
            "input_path must be a Path instance, got "
            f"{_clean_line(type(input_path).__name__, max_len=64)}"
        )

    raw_paths = getattr(input_path, "_raw_paths", None)
    if isinstance(raw_paths, (list, tuple)) and raw_paths:
        non_empty: list[str] = []
        for seg in raw_paths:
            if type(seg) is not str:
                raise ValueError("input_path must contain str path segments")
            if _ILLEGAL_PATH_CHARS_RE.search(seg):
                raise ValueError(
                    "input_path contains illegal characters: "
                    f"{_clean_line(seg, max_len=128)}"
                )
            if seg:
                non_empty.append(seg)
        if not non_empty:
            raise ValueError("input_path must not be empty")
        _validate_raw_path_text(non_empty[-1], label="input_path")

    raw = os.fspath(input_path)
    if type(raw) is not str:
        raise ValueError("input_path must resolve to a str path")
    _validate_raw_path_text(raw, label="input_path")

    clean_input = Path(raw)
    leaf = clean_input.name
    if not leaf or not leaf.strip() or leaf in (".", ".."):
        raise ValueError(
            f"input_path must include a valid filename: {_clean_line(raw, max_len=256)}"
        )

    if not isinstance(fmt, str):
        expected = ", ".join(SUPPORTED_EXPORT_FORMATS)
        raise ValueError(
            f"Unsupported export format {_clean_line(fmt, max_len=64)!r}; "
            f"expected one of: {expected}"
        )
    norm_fmt = str.strip(fmt).lower()
    if norm_fmt == "markdown":
        norm_fmt = "md"
    if norm_fmt not in SUPPORTED_EXPORT_FORMATS:
        expected = ", ".join(SUPPORTED_EXPORT_FORMATS)
        raise ValueError(
            f"Unsupported export format {_clean_line(fmt, max_len=64)!r}; "
            f"expected one of: {expected}"
        )

    suffix = _EXPORT_SUFFIXES[norm_fmt]
    stem = _PATH_SPLIT_RE.sub("", _clean_line(clean_input.stem))
    stem = _clamp_utf8_bytes(stem, _MAX_EXPORT_STEM_BYTES)
    if not stem or not stem.strip() or stem in (".", ".."):
        stem = "a2l"

    return clean_input.parent / f"{stem}{suffix}"


def _format_protocol_line(report: A2LReport) -> str:
    """Format a concise sanitized single-line XCP/CAN and ASAP2 1.7 protocol summary."""
    proto = getattr(report, "protocol", None)
    if proto is None:
        return "Protocol: No XCP / IF_DATA"

    parts: list[str] = []
    if _has_xcp(proto):
        parts.append("XCP")
        if_count = _safe_nonneg_int(getattr(proto, "if_data_count", 0))
        if if_count > 0:
            parts.append(f"IF_DATA={if_count}")
        layer = _clean_line(getattr(proto, "protocol_layer", "")).strip()
        if layer:
            parts.append(f"layer={layer}")
        xcp_can = getattr(proto, "xcp_can", None)
        if isinstance(xcp_can, Mapping) and xcp_can:
            can_items = [
                f"{_clean_line(k)}={_clean_line(v)}"
                for k, v in sorted(xcp_can.items(), key=lambda kv: str(kv[0]))
            ]
            parts.append("CAN(" + ", ".join(can_items) + ")")
        daq = _clean_line(getattr(proto, "daq_summary", "")).strip()
        if daq:
            parts.append(f"DAQ={daq}")
        events = _safe_seq(getattr(proto, "events", None))
        if events:
            parts.append(f"events={len(events)}")
    else:
        parts.append("No XCP / IF_DATA")

    adv_bits: list[str] = []
    for attr, label in (
        ("typedef_count", "TYPEDEF"),
        ("instance_count", "INSTANCE"),
        ("blob_count", "BLOB"),
        ("transformer_count", "TRANSFORMER"),
    ):
        cnt = _safe_nonneg_int(getattr(proto, attr, 0))
        if cnt > 0:
            adv_bits.append(f"{label}={cnt}")
    if adv_bits:
        parts.append("ASAP2 1.7(" + ", ".join(adv_bits) + ")")

    return "Protocol: " + " | ".join(parts)


def format_cli_summary(report: A2LReport) -> str:
    """Format a concise 5-line sanitized UTF-8 terminal summary of ``report``."""
    metrics = summarize_audit_metrics(report)

    filename = _clean_line(getattr(report, "filename", "")) or "(unnamed)"
    asap2_ver = _clean_line(getattr(report, "asap2_version", "")) or "-"
    project = _clean_line(getattr(report, "project_name", "")) or "-"
    module = _clean_line(getattr(report, "module_name", "")) or "-"

    mod_common = getattr(report, "mod_common", None)
    byte_order_raw = ""
    if isinstance(mod_common, Mapping):
        byte_order_raw = mod_common.get("BYTE_ORDER") or mod_common.get("byte_order") or ""
    byte_order = _clean_line(byte_order_raw) or "-"

    size_bytes = _safe_nonneg_int(getattr(report, "size_bytes", 0))
    line_count = _safe_nonneg_int(getattr(report, "line_count", 0))
    parse_ms = _safe_nonneg_float(getattr(report, "parse_ms", 0.0))

    segments = _safe_seq(getattr(report, "segments", None))
    symbols = _safe_seq(getattr(report, "symbols", None))
    groups = _safe_seq(getattr(report, "groups", None))
    functions = _safe_seq(getattr(report, "functions", None))
    compu_methods = _safe_seq(getattr(report, "compu_methods", None))
    record_layouts = _safe_seq(getattr(report, "record_layouts", None))

    severity_counts = metrics["severity_counts"]
    finding_count = metrics["finding_count"]
    overlaps = metrics["total_overlap_pairs"]
    aliases = metrics["total_alias_pairs"]
    unmapped = metrics["unmapped_count"]
    orphans = metrics["orphan_count"]

    trunc_suffix = ""
    if metrics["has_truncation"]:
        if metrics["total_parse_errors"] > metrics["emitted_parse_errors"]:
            trunc_suffix = f" | truncated (parse: {metrics['total_parse_errors']})"
        else:
            trunc_suffix = " | truncated"

    lines = [
        (
            f"File:     {filename} "
            f"({format_bytes(size_bytes)}, {line_count} lines, {parse_ms:.1f} ms)"
        ),
        (
            f"Identity: ASAP2 {asap2_ver} | Project: {project} | "
            f"Module: {module} | Byte Order: {byte_order}"
        ),
        (
            f"Counts:   {len(segments)} segments | {len(symbols)} symbols | "
            f"{len(groups)} groups | {len(functions)} functions | "
            f"{len(compu_methods)} COMPU_METHOD | {len(record_layouts)} RECORD_LAYOUT"
        ),
        (
            f"Audit:    {finding_count} findings "
            f"({severity_counts['ERROR']} ERROR, {severity_counts['WARNING']} WARNING, "
            f"{severity_counts['INFO']} INFO) | "
            f"overlaps: {overlaps} | aliases: {aliases} | "
            f"unmapped: {unmapped} | orphans: {orphans}{trunc_suffix}"
        ),
        _format_protocol_line(report),
    ]
    fw = getattr(report, "firmware", None)
    if fw is not None:
        fw_name = _clean_line(getattr(fw, "firmware_filename", "")) or "(unnamed)"
        fw_fmt = _firmware_format_label(getattr(fw, "firmware_format", ""))
        total_bytes = _safe_nonneg_int(getattr(fw, "total_data_bytes", 0))
        mapped = _safe_nonneg_int(getattr(fw, "mapped_symbols", 0))
        partial = _safe_nonneg_int(getattr(fw, "partial_symbols", 0))
        missing = _safe_nonneg_int(getattr(fw, "missing_symbols", 0))
        addr = mapped + partial + missing
        cov = min(100.0, _safe_nonneg_float(getattr(fw, "coverage_pct", 0.0)))
        erased = _safe_nonneg_int(getattr(fw, "erased_ff_symbols", 0))
        lines.append(
            f"Firmware: {fw_name} ({fw_fmt}, {format_bytes(total_bytes)}, "
            f"{mapped}/{addr} mapped {cov:.1f}%, {erased} erased)"
        )
    return "\n".join(lines)


def build_json_summary(report: A2LReport) -> dict[str, Any]:
    """Build a strict RFC 8259 22-key JSON-safe summary dictionary for ``report``."""
    metrics = summarize_audit_metrics(report)

    segments = _safe_seq(getattr(report, "segments", None))
    symbols = _safe_seq(getattr(report, "symbols", None))
    groups = _safe_seq(getattr(report, "groups", None))
    functions = _safe_seq(getattr(report, "functions", None))
    compu_methods = _safe_seq(getattr(report, "compu_methods", None))
    record_layouts = _safe_seq(getattr(report, "record_layouts", None))

    kind_merged: Counter[str] = Counter()
    raw_kind_counts = getattr(report, "kind_counts", None)
    if isinstance(raw_kind_counts, Mapping) and raw_kind_counts:
        for k, v in raw_kind_counts.items():
            clean_k = _clean_line(k).strip()
            if clean_k:
                kind_merged[clean_k] += _safe_nonneg_int(v)
    elif symbols:
        for sym in symbols:
            if sym is None:
                continue
            raw_kind = getattr(sym, "kind", "") or getattr(sym, "section", "") or "UNKNOWN"
            clean_k = _clean_line(raw_kind).strip() or "UNKNOWN"
            kind_merged[clean_k] += 1
    kind_counts = dict(sorted(kind_merged.items(), key=lambda kv: (-kv[1], kv[0])))

    summary: dict[str, Any] = {
        "filename": _clean_line(getattr(report, "filename", "")),
        "asap2_version": _clean_line(getattr(report, "asap2_version", "")),
        "project_name": _clean_line(getattr(report, "project_name", "")),
        "module_name": _clean_line(getattr(report, "module_name", "")),
        "size_bytes": _safe_nonneg_int(getattr(report, "size_bytes", 0)),
        "line_count": _safe_nonneg_int(getattr(report, "line_count", 0)),
        "segment_count": len(segments),
        "symbol_count": len(symbols),
        "group_count": len(groups),
        "function_count": len(functions),
        "compu_method_count": len(compu_methods),
        "record_layout_count": len(record_layouts),
        "finding_count": metrics["finding_count"],
        "severity_counts": metrics["severity_counts"],
        "code_counts": metrics["code_counts"],
        "kind_counts": kind_counts,
        "has_xcp": _has_xcp(getattr(report, "protocol", None)),
        "total_overlap_pairs": metrics["total_overlap_pairs"],
        "total_alias_pairs": metrics["total_alias_pairs"],
        "total_parse_errors": metrics["total_parse_errors"],
        "actionable_overlap_symbols": metrics["actionable_overlap_symbols"],
        "alias_overlap_symbols": metrics["alias_overlap_symbols"],
    }
    fw = getattr(report, "firmware", None)
    if fw is not None:
        summary["firmware"] = {
            "filename": _clean_line(getattr(fw, "firmware_filename", "")),
            "format": _clean_line(getattr(fw, "firmware_format", "")),
            "size_bytes": _safe_nonneg_int(getattr(fw, "size_bytes", 0)),
            "total_data_bytes": _safe_nonneg_int(getattr(fw, "total_data_bytes", 0)),
            "segment_count": _safe_nonneg_int(getattr(fw, "segment_count", 0)),
            "mapped_symbols": _safe_nonneg_int(getattr(fw, "mapped_symbols", 0)),
            "partial_symbols": _safe_nonneg_int(getattr(fw, "partial_symbols", 0)),
            "missing_symbols": _safe_nonneg_int(getattr(fw, "missing_symbols", 0)),
            "no_addr_symbols": _safe_nonneg_int(getattr(fw, "no_addr_symbols", 0)),
            "erased_ff_symbols": _safe_nonneg_int(getattr(fw, "erased_ff_symbols", 0)),
            "decoded_symbols": _safe_nonneg_int(getattr(fw, "decoded_symbols", 0)),
            "coverage_pct": min(100.0, _safe_nonneg_float(getattr(fw, "coverage_pct", 0.0))),
            "overlap_count": _safe_nonneg_int(getattr(fw, "overlap_count", 0)),
            "checksum_errors": _safe_nonneg_int(getattr(fw, "checksum_errors", 0)),
            "warning_count": len(getattr(fw, "warnings", ()) or ()),
        }
    return summary


def _configure_stdio() -> None:
    """Best-effort reconfigure stdout/stderr to UTF-8 with replacement error handling."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _emit_error(detail: object) -> None:
    """Write a sanitized single-line error diagnostic to stderr."""
    clean = _clean_line(detail, max_len=300) or "Unknown error"
    sys.stderr.write(f"folio-a2l: error: {clean}\n")


def _parse_format(value: str) -> str:
    """Argparse validator normalizing export format names case-insensitively."""
    norm = value.strip().lower()
    if norm == "markdown":
        return "md"
    if norm in SUPPORTED_EXPORT_FORMATS:
        return norm
    choices = ", ".join((*SUPPORTED_EXPORT_FORMATS, "markdown"))
    raise argparse.ArgumentTypeError(
        f"invalid format {_clean_line(value, max_len=64)!r} (choose from {choices})"
    )


def _parse_theme(value: str) -> str:
    """Argparse validator normalizing built-in theme names case-insensitively."""
    norm = value.strip().lower()
    if norm in BUILTIN_THEMES:
        return norm
    valid = ", ".join(BUILTIN_THEMES)
    raise argparse.ArgumentTypeError(
        f"invalid theme {_clean_line(value, max_len=64)!r} (choose from {valid})"
    )


def _parse_max_bytes(value: str) -> int:
    """Argparse validator enforcing a strict integer in ``[1, MAX_CLI_BYTES]``."""
    stripped = value.strip()
    if not _STRICT_INT_RE.fullmatch(stripped):
        raise argparse.ArgumentTypeError(
            f"max-bytes must be an integer in [1, {MAX_CLI_BYTES}], "
            f"got {_clean_line(value, max_len=64)!r}"
        )
    if len(stripped) > 15:
        raise argparse.ArgumentTypeError(
            f"max-bytes must be <= {MAX_CLI_BYTES} bytes (1 GiB)"
        )
    parsed = int(stripped, 10)
    if parsed < 1 or parsed > MAX_CLI_BYTES:
        raise argparse.ArgumentTypeError(
            f"max-bytes must be between 1 and {MAX_CLI_BYTES} bytes (1 GiB)"
        )
    return parsed


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that sanitizes all error diagnostics."""

    def error(self, message: str) -> NoReturn:
        _emit_error(message)
        self.exit(2)


def _build_parser() -> _SanitizingArgumentParser:
    """Construct the CLI argument parser for ``folio-a2l``."""
    parser = _SanitizingArgumentParser(
        prog="folio-a2l",
        description="Analyze ASAP2 (.a2l) ECU calibration files, export reports, or launch the interactive TUI.",
    )
    parser.add_argument(
        "file",
        help="Path to the ASAP2 (.a2l) file to analyze.",
    )
    parser.add_argument(
        "--pair",
        type=str,
        default=None,
        metavar="FIRMWARE",
        help="Optional Motorola S-record (.s19/.srec/.mot) or Intel HEX (.hex/.ihex) firmware image to pair.",
    )
    parser.add_argument(
        "--format",
        type=_parse_format,
        default=None,
        metavar="{html,md,markdown,csv,json}",
        help="Export report format (html, md, markdown, csv, json).",
    )
    parser.add_argument(
        "--out",
        type=str,
        default=None,
        help="Explicit output path for --format export (defaults beside input file).",
    )
    parser.add_argument(
        "--json-summary",
        action="store_true",
        help="Emit strict RFC 8259 JSON summary metrics to stdout.",
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch the interactive Textual A2L analyzer screen.",
    )
    parser.add_argument(
        "--theme",
        type=_parse_theme,
        default="corgi",
        metavar="{corgi,darkside,ledger}",
        help="Built-in color theme for --tui (default: corgi).",
    )
    parser.add_argument(
        "--max-bytes",
        type=_parse_max_bytes,
        default=DEFAULT_MAX_A2L_BYTES,
        help=f"Maximum A2L input size in bytes (1..{MAX_CLI_BYTES}; default: {DEFAULT_MAX_A2L_BYTES}).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            f"Exit with code {STRICT_AUDIT_EXIT_CODE} when at least one ERROR "
            "or WARNING audit finding is present."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone CLI entry point for ``folio-a2l`` returning exit code 0, 1, 2, or 3."""
    _configure_stdio()
    parser = _build_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.strict and args.tui:
            parser.error("--strict cannot be combined with --tui")
        if args.tui and (
            args.format is not None or args.out is not None or args.json_summary
        ):
            parser.error(
                "--tui cannot be combined with --format, --out, or --json-summary"
            )
        if args.format is not None and args.json_summary:
            parser.error("--format cannot be combined with --json-summary")
        if args.out is not None and args.format is None:
            parser.error("--out requires --format")
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int) and not isinstance(code, bool):
            return code
        _emit_error(code)
        return 2

    if args.tui:
        resolved_fw_path: Path | None = None
        try:
            resolved_path, _ = validate_input_path(args.file, max_bytes=args.max_bytes)
            pal = theme_palette_for_name(args.theme)
            if args.pair is not None:
                parse_firmware_file(args.pair, max_bytes=args.max_bytes)
                try:
                    resolved_fw_path = Path(args.pair).resolve()
                except OSError:
                    resolved_fw_path = Path(args.pair)
        except (OSError, ValueError) as exc:
            _emit_error(exc)
            return 1

        try:
            from .screen import A2LStandaloneApp
        except (ModuleNotFoundError, ImportError) as exc:
            _emit_error(f"Interactive TUI unavailable: {exc}")
            return 1

        try:
            if resolved_fw_path is not None:
                A2LStandaloneApp(
                    path=resolved_path,
                    pal=pal,
                    max_bytes=args.max_bytes,
                    firmware_path=resolved_fw_path,
                ).run()
            else:
                A2LStandaloneApp(
                    path=resolved_path,
                    pal=pal,
                    max_bytes=args.max_bytes,
                ).run()
        except (OSError, ValueError) as exc:
            _emit_error(exc)
            return 1
        return 0

    try:
        report = analyze_a2l(args.file, max_bytes=args.max_bytes)
        if args.pair is not None:
            fw_img = parse_firmware_file(args.pair, max_bytes=args.max_bytes)
            report = attach_firmware(report, fw_img)

        if args.json_summary:
            summary = build_json_summary(report)
            print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))
        elif args.format is not None:
            if args.out is not None:
                _validate_raw_path_text(args.out, label="Output path")
                out_path = Path(args.out)
            else:
                out_path = default_export_path(Path(args.file), args.format)

            written_path, byte_count = export_report(report, args.format, out_path)
            clean_out = _clean_line(written_path)
            print(
                f"Exported {args.format.upper()} report "
                f"({byte_count} bytes, {format_bytes(byte_count)}) to {clean_out}"
            )
        else:
            print(format_cli_summary(report))

        if args.strict:
            metrics = summarize_audit_metrics(report)
            sev = metrics["severity_counts"]
            err_count = sev["ERROR"]
            warn_count = sev["WARNING"]
            if err_count > 0 or warn_count > 0:
                _emit_error(
                    f"Strict audit failed: {err_count} ERROR and {warn_count} WARNING finding(s) found."
                )
                return STRICT_AUDIT_EXIT_CODE
        return 0
    except (OSError, ValueError) as exc:
        _emit_error(exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
