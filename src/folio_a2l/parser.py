"""Pure-Python ASAP2 A2L comment stripper, section tree parser, and domain extractors."""

from __future__ import annotations

import math
import re
from typing import Any

from folio_a2l.model import (
    MAX_ADDRESS_SPACE,
    MAX_ALIGNMENT_BYTES,
    MAX_PARSE_ERRORS,
    MAX_SECTION_DEPTH,
    MAX_SNIPPET_CHARS,
    MAX_SNIPPET_LINES,
    HierarchyNode,
    ParserDiagnostic,
    ProtocolReport,
    sanitize_text,
)

# Single-pass comment scanner regexes (zero backtracking, O(N) linear)
_COMMENT_START_RE = re.compile(r'"|/\*|//|\*/')
_STRING_END_RE = re.compile(r'\\.|"', re.DOTALL)
_TOKEN_RE = re.compile(r'"((?:\\.|[^"\\])*\\?)(?:"|$)|([^\s"]+)', re.DOTALL)
_TOKEN_UNESCAPE_RE = re.compile(r'\\(["\\])')
_DIRECTIVE_OR_QUOTE_RE = re.compile(r'["/]')

# ASAP2_VERSION header regexes
_ASAP2_VERSION_PAIR_RE = re.compile(r"\bASAP2_VERSION\s+(\d+)\s+(\d+)")
_ASAP2_VERSION_SINGLE_RE = re.compile(r"\bASAP2_VERSION\s+(\d+(?:\.\d+)?)")

# Standard ASAP2 scalar datatype widths in bytes
_DATATYPE_BYTES: dict[str, int] = {
    "UBYTE": 1,
    "SBYTE": 1,
    "UWORD": 2,
    "SWORD": 2,
    "ULONG": 4,
    "SLONG": 4,
    "A_UINT64": 8,
    "A_INT64": 8,
    "FLOAT16_IEEE": 2,
    "FLOAT32_IEEE": 4,
    "FLOAT64_IEEE": 8,
}

_MOD_COMMON_KEYS: frozenset[str] = frozenset(
    {
        "BYTE_ORDER",
        "DEPOSIT",
        "DATA_SIZE",
        "S_REC_LAYOUT",
        "ALIGNMENT_BYTE",
        "ALIGNMENT_WORD",
        "ALIGNMENT_LONG",
        "ALIGNMENT_INT64",
        "ALIGNMENT_FLOAT16_IEEE",
        "ALIGNMENT_FLOAT32_IEEE",
        "ALIGNMENT_FLOAT64_IEEE",
    }
)

_MOD_PAR_SINGLE_KEYS: frozenset[str] = frozenset(
    {
        "VERSION",
        "SUPPLIER",
        "CUSTOMER",
        "CUSTOMER_NO",
        "USER",
        "PHONE_NO",
        "ECU",
        "CPU_TYPE",
        "NO_OF_INTERFACES",
        "EPK",
        "ADDR_EPK",
        "CALIBRATION_ACCESS",
        "ECU_CALIBRATION_OFFSET",
    }
)

_RECORD_LAYOUT_ARITY: dict[str, int] = {
    "STATIC_RECORD_LAYOUT": 0,
    "STATIC_ADDRESS_OFFSETS": 0,
    "BYTE_ORDER": 1,
    "FIX_NO_AXIS_PTS_X": 1,
    "FIX_NO_AXIS_PTS_Y": 1,
    "FIX_NO_AXIS_PTS_Z": 1,
    "FIX_NO_AXIS_PTS_4": 1,
    "FIX_NO_AXIS_PTS_5": 1,
    "ALIGNMENT_BYTE": 1,
    "ALIGNMENT_WORD": 1,
    "ALIGNMENT_LONG": 1,
    "ALIGNMENT_INT64": 1,
    "ALIGNMENT_FLOAT16_IEEE": 1,
    "ALIGNMENT_FLOAT32_IEEE": 1,
    "ALIGNMENT_FLOAT64_IEEE": 1,
    "NO_AXIS_PTS_X": 2,
    "NO_AXIS_PTS_Y": 2,
    "NO_AXIS_PTS_Z": 2,
    "NO_AXIS_PTS_4": 2,
    "NO_AXIS_PTS_5": 2,
    "NO_RESCALE_X": 2,
    "NO_RESCALE_Y": 2,
    "NO_RESCALE_Z": 2,
    "NO_RESCALE_4": 2,
    "NO_RESCALE_5": 2,
    "SRC_ADDR_X": 2,
    "SRC_ADDR_Y": 2,
    "SRC_ADDR_Z": 2,
    "SRC_ADDR_4": 2,
    "SRC_ADDR_5": 2,
    "OFFSET_X": 2,
    "OFFSET_Y": 2,
    "OFFSET_Z": 2,
    "OFFSET_4": 2,
    "OFFSET_5": 2,
    "DIST_OP_X": 2,
    "DIST_OP_Y": 2,
    "DIST_OP_Z": 2,
    "DIST_OP_4": 2,
    "DIST_OP_5": 2,
    "SHIFT_OP_X": 2,
    "SHIFT_OP_Y": 2,
    "SHIFT_OP_Z": 2,
    "SHIFT_OP_4": 2,
    "SHIFT_OP_5": 2,
    "RIP_ADDR_W": 2,
    "RIP_ADDR_X": 2,
    "RIP_ADDR_Y": 2,
    "RIP_ADDR_Z": 2,
    "RIP_ADDR_4": 2,
    "RIP_ADDR_5": 2,
    "IDENTIFICATION": 2,
    "RESERVED": 2,
    "FNC_VALUES": 4,
    "AXIS_PTS_X": 4,
    "AXIS_PTS_Y": 4,
    "AXIS_PTS_Z": 4,
    "AXIS_PTS_4": 4,
    "AXIS_PTS_5": 4,
    "AXIS_RESCALE_X": 5,
    "AXIS_RESCALE_Y": 5,
    "AXIS_RESCALE_Z": 5,
    "AXIS_RESCALE_4": 5,
    "AXIS_RESCALE_5": 5,
}

_XCP_CAN_KEYS: frozenset[str] = frozenset(
    {
        "CAN_ID_BROADCAST",
        "CAN_ID_MASTER",
        "CAN_ID_SLAVE",
        "BAUDRATE",
        "SAMPLE_POINT",
        "SAMPLE_RATE",
        "BTL_CYCLES",
        "SJW",
        "SYNC_EDGE",
        "MAX_BUS_LOAD",
        "CAN_FD",
    }
)

_AXIS_SUFFIXES: tuple[str, ...] = ("X", "Y", "Z", "4", "5")

_PTR_ADDR_TYPE_BYTES: dict[str, int] = {
    "PBYTE": 1,
    "PWORD": 2,
    "PLONG": 4,
    "PLONGLONG": 8,
}

_PTR_ADDR_TYPE_ALIGN_KEY: dict[str, str] = {
    "PBYTE": "ALIGNMENT_BYTE",
    "PWORD": "ALIGNMENT_WORD",
    "PLONG": "ALIGNMENT_LONG",
    "PLONGLONG": "ALIGNMENT_INT64",
}

_RESERVED_SIZE_BYTES: dict[str, int] = {
    "BYTE": 1,
    "WORD": 2,
    "LONG": 4,
    "INT64": 8,
    "UINT64": 8,
    "FLOAT16_IEEE": 2,
    "FLOAT32_IEEE": 4,
    "FLOAT64_IEEE": 8,
    **_DATATYPE_BYTES,
}

_DATATYPE_ALIGN_KEY: dict[str, str] = {
    "UBYTE": "ALIGNMENT_BYTE",
    "SBYTE": "ALIGNMENT_BYTE",
    "BYTE": "ALIGNMENT_BYTE",
    "UWORD": "ALIGNMENT_WORD",
    "SWORD": "ALIGNMENT_WORD",
    "WORD": "ALIGNMENT_WORD",
    "ULONG": "ALIGNMENT_LONG",
    "SLONG": "ALIGNMENT_LONG",
    "LONG": "ALIGNMENT_LONG",
    "A_UINT64": "ALIGNMENT_INT64",
    "A_INT64": "ALIGNMENT_INT64",
    "INT64": "ALIGNMENT_INT64",
    "UINT64": "ALIGNMENT_INT64",
    "FLOAT16_IEEE": "ALIGNMENT_FLOAT16_IEEE",
    "FLOAT32_IEEE": "ALIGNMENT_FLOAT32_IEEE",
    "FLOAT64_IEEE": "ALIGNMENT_FLOAT64_IEEE",
}

_KNOWN_CHAR_KINDS: frozenset[str] = frozenset(
    {
        "VALUE",
        "VAL_BLK",
        "CURVE",
        "MAP",
        "CUBOID",
        "CUBE_4",
        "CUBE_5",
        "ASCII",
    }
)

_ALIGNMENT_KEYS: frozenset[str] = frozenset(
    {
        "ALIGNMENT_BYTE",
        "ALIGNMENT_WORD",
        "ALIGNMENT_LONG",
        "ALIGNMENT_INT64",
        "ALIGNMENT_FLOAT16_IEEE",
        "ALIGNMENT_FLOAT32_IEEE",
        "ALIGNMENT_FLOAT64_IEEE",
    }
)

_FIX_NO_AXIS_PTS_KEYS: frozenset[str] = frozenset(
    {
        "FIX_NO_AXIS_PTS_X",
        "FIX_NO_AXIS_PTS_Y",
        "FIX_NO_AXIS_PTS_Z",
        "FIX_NO_AXIS_PTS_4",
        "FIX_NO_AXIS_PTS_5",
    }
)

_SCALAR_LAYOUT_KEYWORDS: frozenset[str] = frozenset(
    {
        "IDENTIFICATION",
        "NO_AXIS_PTS_X",
        "NO_AXIS_PTS_Y",
        "NO_AXIS_PTS_Z",
        "NO_AXIS_PTS_4",
        "NO_AXIS_PTS_5",
        "NO_RESCALE_X",
        "NO_RESCALE_Y",
        "NO_RESCALE_Z",
        "NO_RESCALE_4",
        "NO_RESCALE_5",
        "SRC_ADDR_X",
        "SRC_ADDR_Y",
        "SRC_ADDR_Z",
        "SRC_ADDR_4",
        "SRC_ADDR_5",
        "OFFSET_X",
        "OFFSET_Y",
        "OFFSET_Z",
        "OFFSET_4",
        "OFFSET_5",
        "DIST_OP_X",
        "DIST_OP_Y",
        "DIST_OP_Z",
        "DIST_OP_4",
        "DIST_OP_5",
        "SHIFT_OP_X",
        "SHIFT_OP_Y",
        "SHIFT_OP_Z",
        "SHIFT_OP_4",
        "SHIFT_OP_5",
        "RIP_ADDR_W",
        "RIP_ADDR_X",
        "RIP_ADDR_Y",
        "RIP_ADDR_Z",
        "RIP_ADDR_4",
        "RIP_ADDR_5",
    }
)

_MAX_PARSED_INT_DIGITS: int = 32
_MIN_PARSED_INT: int = -(1 << 63)
_MAX_PARSED_INT: int = MAX_ADDRESS_SPACE


def _parse_int(token: str) -> int | None:
    """Parse bounded 64-bit decimal or 0x-prefixed hex integer without bignum DoS."""
    s = token.strip()
    if not s or len(s) > _MAX_PARSED_INT_DIGITS + 3:
        return None
    try:
        if s.startswith(("0x", "0X", "-0x", "-0X", "+0x", "+0X")):
            val = int(s, 16)
        else:
            val = int(s, 10)
    except ValueError:
        return None
    if val < _MIN_PARSED_INT or val > _MAX_PARSED_INT:
        return None
    return val


def _bounded_prod(values: list[int], cap: int = MAX_ADDRESS_SPACE) -> int | None:
    """Multiply positive integers safely, returning None if product exceeds cap."""
    acc = 1
    for v in values:
        if v <= 0:
            return None
        if v > cap or acc > cap // v:
            return None
        acc *= v
    return acc


def _bounded_mul(a: int, b: int, cap: int = MAX_ADDRESS_SPACE) -> int | None:
    """Multiply two non-negative integers safely, returning None if product exceeds cap."""
    if a < 0 or b < 0:
        return None
    if a == 0 or b == 0:
        return 0
    if a > cap // b:
        return None
    return a * b


def _parse_float(token: str) -> float | None:
    """Parse a finite IEEE float; reject NaN and infinities."""
    s = token.strip()
    if not s:
        return None
    try:
        val = float(s)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return val


def _format_num(val: float) -> str:
    """Format a finite numeric value concisely without trailing .0 on integers."""
    if val == 0.0:
        return "0"
    if val.is_integer() and abs(val) < 1e15:
        return str(int(val))
    return f"{val:g}"


def _tokenize_a2l(text: str) -> list[tuple[str, bool]]:
    """Tokenize ASAP2 text into ``(value, is_quoted)`` tuples."""
    tokens: list[tuple[str, bool]] = []
    append = tokens.append
    for m in _TOKEN_RE.finditer(text):
        quoted = m.group(1)
        if quoted is not None:
            if "\\" in quoted:
                quoted = _TOKEN_UNESCAPE_RE.sub(r"\1", quoted)
            append((quoted, True))
        else:
            append((m.group(2), False))
    return tokens


def _section_text(node: dict[str, Any]) -> str:
    """Combine a section node's own opening meta and body lines."""
    meta = node.get("meta", "")
    lines = node.get("lines", [])
    if meta and lines:
        return meta + "\n" + "\n".join(lines)
    if meta:
        return meta
    return "\n".join(lines)


def _section_tokens(node: dict[str, Any]) -> list[tuple[str, bool]]:
    """Tokenize a section node's own meta and body lines."""
    return _tokenize_a2l(_section_text(node))


def _build_raw_snippet(
    file_lines: list[str],
    line_start: int,
    line_end: int,
) -> str:
    """Slice and sanitize a bounded raw A2L snippet (<= 24 lines, <= 4096 chars)."""
    if not file_lines or line_start <= 0:
        return ""
    start_idx = max(0, line_start - 1)
    end_idx = min(len(file_lines), max(line_start, line_end))
    if start_idx >= end_idx:
        return ""
    selected = file_lines[start_idx : min(end_idx, start_idx + MAX_SNIPPET_LINES)]
    cleaned = sanitize_text("\n".join(selected), multiline=True)
    cleaned_lines = cleaned.split("\n")
    if len(cleaned_lines) > MAX_SNIPPET_LINES:
        cleaned = "\n".join(cleaned_lines[:MAX_SNIPPET_LINES])
    if len(cleaned) > MAX_SNIPPET_CHARS:
        cleaned = cleaned[:MAX_SNIPPET_CHARS]
    return cleaned


def _dedup_ordered(items: list[str]) -> list[str]:
    """Deduplicate non-empty strings while preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def detect_binary_or_utf16(
    raw_bytes: bytes,
) -> tuple[str, list[tuple[int | None, str]]]:
    """Detect UTF-16 BOM or embedded NUL bytes and decode raw bytes safely without NULs."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise TypeError(
            f"raw_bytes must be bytes, bytearray, or memoryview, got {type(raw_bytes).__name__}"
        )
    data = raw_bytes if isinstance(raw_bytes, bytes) else bytes(raw_bytes)
    has_utf16_bom = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    has_nul = b"\x00" in data

    if has_utf16_bom or has_nul:
        errors: list[tuple[int | None, str]] = [
            (
                1,
                "Input file contains UTF-16 encoding or binary NUL bytes; "
                "ASAP2 requires UTF-8 or ASCII text",
            )
        ]
        if has_utf16_bom:
            text = data.decode("utf-16", errors="replace")
        else:
            text = data.decode("utf-8", errors="replace")
        if text.startswith("\ufeff"):
            text = text[1:]
        text = text.replace("\x00", "")
        return (text, errors)

    text = data.decode("utf-8", errors="replace")
    return (text, [])


def strip_a2l_comments(
    text: str,
    *,
    max_errors: int = MAX_PARSE_ERRORS,
    error_stats: dict[str, int] | None = None,
) -> tuple[str, list[tuple[int | None, str]]]:
    """Strip ``/* ... */`` and ``// ...`` comments outside double-quoted strings.

    Single-pass O(N) scanner honoring ``\\"`` and ``\\\\`` escapes, preserving
    newline counts for 1-based line accuracy, replacing inline block comments
    with a single space for token separation, and reporting unterminated block
    comments, unterminated quoted strings, and stray ``*/`` delimiters capped
    at ``max_errors`` with optional uncapped totals in ``error_stats``.
    """
    out: list[str] = []
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    errors: list[tuple[int | None, str]] = []
    effective_max_errors = max(0, max_errors)
    total_errors = 0
    omitted_errors = 0

    def add_error(line_no: int | None, message: str) -> None:
        nonlocal total_errors, omitted_errors
        total_errors += 1
        if len(errors) < effective_max_errors:
            errors.append((line_no, message))
        else:
            omitted_errors += 1

    pos = 0
    line = 1
    n = len(text)

    while pos < n:
        match = _COMMENT_START_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break

        start = match.start()
        if start > pos:
            chunk = text[pos:start]
            out.append(chunk)
            line += chunk.count("\n")

        tok = match.group(0)
        if tok == '"':
            open_line = line
            scan = start + 1
            end_pos = n
            closed = False
            while scan < n:
                sm = _STRING_END_RE.search(text, scan)
                if sm is None:
                    end_pos = n
                    break
                if sm.group(0) == '"':
                    end_pos = sm.end()
                    closed = True
                    break
                scan = sm.end()
            if not closed:
                add_error(open_line, "Unterminated quoted string")
            str_chunk = text[start:end_pos]
            out.append(str_chunk)
            line += str_chunk.count("\n")
            pos = end_pos
        elif tok == "//":
            nl = text.find("\n", start + 2)
            if nl == -1:
                pos = n
            else:
                pos = nl
        elif tok == "*/":
            add_error(line, "Stray closing block comment delimiter '*/'")
            out.append(" ")
            pos = start + 2
        else:  # "/*"
            end = text.find("*/", start + 2)
            if end == -1:
                add_error(line, "Unterminated block comment")
                nl_count = text.count("\n", start + 2)
                if nl_count:
                    out.append("\n" * nl_count)
                    line += nl_count
                pos = n
            else:
                nl_count = text.count("\n", start + 2, end)
                if nl_count:
                    out.append("\n" * nl_count)
                    line += nl_count
                else:
                    out.append(" ")
                pos = end + 2

    if error_stats is not None:
        error_stats["total"] = total_errors
        error_stats["omitted"] = omitted_errors

    return ("".join(out), errors)


def _parse_include_target_on_line(
    line: str,
    kw_end: int,
) -> tuple[int, str, bool]:
    """Parse an optional quoted or unquoted ``/include`` target on the current line.

    Returns ``(end_idx, raw_target, opened_unclosed_string)``.
    """
    n = len(line)
    j = kw_end
    while j < n and line[j].isspace():
        j += 1
    if j >= n:
        return (j, "", False)
    if line[j] == '"':
        j += 1
        chars: list[str] = []
        closed = False
        while j < n:
            c = line[j]
            if c == "\\" and j + 1 < n:
                nxt = line[j + 1]
                if nxt in ('"', "\\"):
                    chars.append(nxt)
                    j += 2
                    continue
                chars.append(c)
                j += 1
                continue
            if c == '"':
                j += 1
                closed = True
                break
            chars.append(c)
            j += 1
        return (j, "".join(chars), not closed)

    t_start = j
    while j < n and not line[j].isspace() and line[j] != '"':
        j += 1
    return (j, line[t_start:j], False)


def extract_includes(text: str) -> list[tuple[int, str]]:
    """Extract ordered ``(1-based line_no, sanitized_target)`` pairs for unquoted ``/include``."""
    if not text or "/include" not in text:
        return []
    if text.startswith("\ufeff"):
        text = text[1:]
    raw_lines = (
        text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if text else []
    )
    includes: list[tuple[int, str]] = []
    in_string = False

    for line_no, line in enumerate(raw_lines, start=1):
        n = len(line)
        i = 0
        while i < n:
            ch = line[i]
            if in_string:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue

            if ch == '"':
                in_string = True
                i += 1
                continue

            if (
                ch == "/"
                and (i == 0 or line[i - 1].isspace() or line[i - 1] == '"')
                and line.startswith("/include", i)
                and (i + 8 == n or line[i + 8].isspace())
            ):
                end_idx, raw_target, unclosed = _parse_include_target_on_line(
                    line, i + 8
                )
                if unclosed:
                    in_string = True
                target = sanitize_text(raw_target, max_len=256)
                if target:
                    includes.append((line_no, target))
                i = end_idx
                continue

            i += 1

    return includes


def _scan_line_directives(
    line: str,
    in_string: bool,
    start: int = 0,
) -> tuple[list[tuple[int, int, str, str]], bool]:
    """Scan a single line for unquoted ``/begin``, ``/end``, and ``/include`` directives."""
    if in_string:
        if '"' not in line:
            return ([], True)
    elif '"' not in line and "/" not in line:
        return ([], False)

    events: list[tuple[int, int, str, str]] = []
    n = len(line)
    i = start

    while i < n:
        if in_string:
            sm = _STRING_END_RE.search(line, i)
            if sm is None:
                break
            if sm.group(0) == '"':
                in_string = False
            i = sm.end()
            continue

        dm = _DIRECTIVE_OR_QUOTE_RE.search(line, i)
        if dm is None:
            break
        i = dm.start()
        ch = line[i]

        if ch == '"':
            in_string = True
            i += 1
            continue

        if ch == "/" and (i == 0 or line[i - 1].isspace() or line[i - 1] == '"'):
            if line.startswith("/include", i) and (
                i + 8 == n or line[i + 8].isspace()
            ):
                end_idx, raw_target, unclosed = _parse_include_target_on_line(
                    line, i + 8
                )
                if unclosed:
                    in_string = True
                events.append((i, end_idx, "include", raw_target))
                i = end_idx
                continue

            kind = ""
            kw_end = i
            if line.startswith("/begin", i) and (
                i + 6 == n or line[i + 6].isspace()
            ):
                kind = "begin"
                kw_end = i + 6
            elif line.startswith("/end", i) and (
                i + 4 == n or line[i + 4].isspace()
            ):
                kind = "end"
                kw_end = i + 4

            if kind:
                j = kw_end
                while j < n and line[j].isspace():
                    j += 1
                if j >= n:
                    events.append((i, j, f"pending_{kind}", ""))
                    i = j
                    continue
                if line[j] == '"':
                    events.append((i, j, f"bad_{kind}_quote", ""))
                    i = j
                    continue
                name_start = j
                while j < n and not line[j].isspace() and line[j] != '"':
                    j += 1
                raw_name = line[name_start:j]
                if raw_name in ("/begin", "/end", "/include"):
                    events.append((i, name_start, f"bad_{kind}_dir", raw_name))
                    i = name_start
                    continue
                events.append((i, j, kind, raw_name))
                i = j
                continue

        i += 1

    return (events, in_string)


def _tag_section_modules(sections: list[dict[str, Any]]) -> None:
    """Iteratively resolve and propagate module_index and module_name from MODULE blocks."""
    next_mod_idx = 0
    stack: list[tuple[dict[str, Any], int, str]] = [
        (node, -1, "") for node in reversed(sections)
    ]
    while stack:
        node, mod_idx, mod_name = stack.pop()
        if node.get("name") == "MODULE":
            cur_idx = next_mod_idx
            next_mod_idx += 1
            toks = _section_tokens(node)
            resolved_name = sanitize_text(toks[0][0]) if toks else ""
            if not resolved_name and node.get("module_name"):
                resolved_name = sanitize_text(node["module_name"])
            cur_name = resolved_name
            node["module_index"] = cur_idx
            node["module_name"] = cur_name
        elif mod_idx >= 0:
            cur_idx = mod_idx
            cur_name = mod_name
            node["module_index"] = cur_idx
            node["module_name"] = cur_name
        else:
            existing_idx = node.get("module_index")
            if isinstance(existing_idx, int) and not isinstance(existing_idx, bool) and existing_idx >= 0:
                cur_idx = existing_idx
                cur_name = sanitize_text(node.get("module_name", ""))
            else:
                cur_idx = -1
                cur_name = ""
            node["module_index"] = cur_idx
            node["module_name"] = cur_name

        children = node.get("children")
        if children:
            for child in reversed(children):
                stack.append((child, cur_idx, cur_name))


def build_section_tree(
    text: str,
    *,
    max_depth: int = MAX_SECTION_DEPTH,
    max_errors: int = MAX_PARSE_ERRORS,
    error_stats: dict[str, int] | None = None,
) -> tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]]:
    """Iteratively build an ASAP2 section tree from comment-stripped text.

    Supports single-line and multi-line ``/begin`` and ``/end`` directives,
    ignores directives inside double-quoted strings, strips unquoted ``/include``
    directives from section body lines without filesystem I/O, resolves and
    propagates ``module_index`` and ``module_name`` from every ``MODULE`` block,
    enforces ``max_depth`` without recursion, and records uncapped totals in
    ``error_stats`` when supplied.
    """
    if text.startswith("\ufeff"):
        text = text[1:]

    effective_max_depth = max(1, max_depth)
    effective_max_errors = max(0, max_errors)

    roots: list[dict[str, Any]] = []
    stack: list[dict[str, Any]] = []
    skipped_stack: list[tuple[str, int]] = []
    skipped_counts: dict[str, int] = {}
    errors: list[tuple[int | None, str]] = []
    section_counts: dict[str, int] = {}
    total_errors = 0
    error_overflow = 0

    def add_error(line_no: int | None, message: str) -> None:
        nonlocal total_errors, error_overflow
        total_errors += 1
        if len(errors) < effective_max_errors:
            errors.append((line_no, sanitize_text(message, max_len=256)))
        else:
            error_overflow += 1

    def handle_end(end_name: str, line_no: int) -> None:
        if skipped_stack:
            if skipped_stack[-1][0] == end_name:
                popped_name, _ = skipped_stack.pop()
                rem = skipped_counts.get(popped_name, 0) - 1
                if rem > 0:
                    skipped_counts[popped_name] = rem
                else:
                    skipped_counts.pop(popped_name, None)
                return
            if skipped_counts.get(end_name, 0) > 0:
                while skipped_stack:
                    popped_name, _ = skipped_stack.pop()
                    rem = skipped_counts.get(popped_name, 0) - 1
                    if rem > 0:
                        skipped_counts[popped_name] = rem
                    else:
                        skipped_counts.pop(popped_name, None)
                    if popped_name == end_name:
                        return
            # Check whether this /end closes an open ancestor on the real stack (depth <= max_depth)
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx]["name"] == end_name:
                    skipped_stack.clear()
                    skipped_counts.clear()
                    break
            else:
                add_error(line_no, f"Stray /end {end_name} without matching /begin")
                return

        if not stack:
            add_error(line_no, f"Stray /end {end_name} without matching /begin")
            return

        if stack[-1]["name"] == end_name:
            node = stack.pop()
            node["line_end"] = line_no
            return

        match_idx = -1
        for idx in range(len(stack) - 1, -1, -1):
            if stack[idx]["name"] == end_name:
                match_idx = idx
                break

        if match_idx == -1:
            add_error(
                line_no,
                f"Stray /end {end_name} (expected /end {stack[-1]['name']})",
            )
            return

        while len(stack) - 1 > match_idx:
            unclosed = stack.pop()
            unclosed["line_end"] = line_no
            add_error(
                unclosed["line_start"],
                f"Unclosed /begin {unclosed['name']} before /end {end_name} at line {line_no}",
            )
        closed = stack.pop()
        closed["line_end"] = line_no

    raw_lines = (
        text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if text else []
    )
    total_lines = len(raw_lines)
    in_string = False
    pending: tuple[str, int] | None = None

    for line_no, raw_line in enumerate(raw_lines, start=1):
        pending_start_line: int | None = None
        events: list[tuple[int, int, str, str]] = []

        if pending is not None:
            p_kind, p_line = pending
            n_line = len(raw_line)
            k = 0
            while k < n_line and raw_line[k].isspace():
                k += 1
            if k >= n_line:
                continue
            if raw_line[k] == '"':
                add_error(
                    p_line,
                    f"Malformed /{p_kind} directive: expected section name, got quoted string",
                )
                pending = None
                events, in_string = _scan_line_directives(raw_line, in_string)
            else:
                m = k
                while m < n_line and not raw_line[m].isspace() and raw_line[m] != '"':
                    m += 1
                cand = raw_line[k:m]
                if cand in ("/begin", "/end", "/include"):
                    add_error(
                        p_line,
                        f"Malformed /{p_kind} directive: expected section name before '{cand}'",
                    )
                    pending = None
                    events, in_string = _scan_line_directives(raw_line, in_string)
                else:
                    pending = None
                    pending_start_line = p_line
                    rest_events, in_string = _scan_line_directives(
                        raw_line, in_string, start=m
                    )
                    events = [(k, m, p_kind, cand), *rest_events]
        else:
            events, in_string = _scan_line_directives(raw_line, in_string)

        if not events:
            if stack and not skipped_stack:
                stack[-1]["lines"].append(raw_line)
            continue

        pre = raw_line[: events[0][0]]
        if pre.strip() and stack and not skipped_stack:
            stack[-1]["lines"].append(pre)

        event_count = len(events)
        for ev_idx, (_, ev_end, ev_kind, raw_name) in enumerate(events):
            next_start = (
                events[ev_idx + 1][0] if ev_idx + 1 < event_count else len(raw_line)
            )
            after = raw_line[ev_end:next_start]

            if ev_kind == "pending_begin":
                pending = ("begin", line_no)
            elif ev_kind == "pending_end":
                pending = ("end", line_no)
            elif ev_kind in ("bad_begin_quote", "bad_end_quote"):
                bad_k = "begin" if ev_kind == "bad_begin_quote" else "end"
                add_error(
                    line_no,
                    f"Malformed /{bad_k} directive: expected section name, got quoted string",
                )
            elif ev_kind in ("bad_begin_dir", "bad_end_dir"):
                bad_k = "begin" if ev_kind == "bad_begin_dir" else "end"
                add_error(
                    line_no,
                    f"Malformed /{bad_k} directive: expected section name before '{sanitize_text(raw_name)}'",
                )
            elif ev_kind == "include":
                target = sanitize_text(raw_name, max_len=256)
                if target and stack and not skipped_stack:
                    stack[-1]["includes"].append((line_no, target))
                if after.strip() and stack and not skipped_stack:
                    stack[-1]["lines"].append(after)
            elif ev_kind == "begin":
                begin_line = (
                    pending_start_line
                    if (ev_idx == 0 and pending_start_line is not None)
                    else line_no
                )
                sec_name = sanitize_text(raw_name)
                if not sec_name:
                    add_error(begin_line, "Malformed /begin without section name")
                    continue
                if skipped_stack or len(stack) >= effective_max_depth:
                    add_error(
                        begin_line,
                        f"Maximum section nesting depth ({effective_max_depth}) "
                        f"exceeded at /begin {sec_name}",
                    )
                    skipped_stack.append((sec_name, begin_line))
                    skipped_counts[sec_name] = skipped_counts.get(sec_name, 0) + 1
                    continue
                node: dict[str, Any] = {
                    "name": sec_name,
                    "meta": sanitize_text(after.strip()),
                    "lines": [],
                    "children": [],
                    "includes": [],
                    "line_start": begin_line,
                    "line_end": begin_line,
                    "module_index": -1,
                    "module_name": "",
                }
                section_counts[sec_name] = section_counts.get(sec_name, 0) + 1
                if stack:
                    stack[-1]["children"].append(node)
                else:
                    roots.append(node)
                stack.append(node)
            else:  # "end"
                end_name = sanitize_text(raw_name)
                if not end_name:
                    add_error(line_no, "Malformed /end without section name")
                else:
                    handle_end(end_name, line_no)
                if after.strip() and stack and not skipped_stack:
                    stack[-1]["lines"].append(after)

    if pending is not None:
        p_kind, p_line = pending
        add_error(p_line, f"Malformed /{p_kind} without section name")

    for unclosed in reversed(stack):
        unclosed["line_end"] = max(unclosed["line_start"], total_lines)
        add_error(
            unclosed["line_start"],
            f"Unclosed /begin {unclosed['name']} (reached end of file)",
        )

    _tag_section_modules(roots)

    if error_overflow > 0:
        errors.append(
            (
                None,
                sanitize_text(
                    f"Additional parse errors truncated ({error_overflow} more not shown; "
                    f"cap {effective_max_errors})",
                    max_len=256,
                ),
            )
        )

    if error_stats is not None:
        error_stats["total"] = total_errors
        error_stats["omitted"] = error_overflow

    return (roots, errors, section_counts)


def flatten_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Iteratively flatten a section tree into pre-order DFS sequence with module tagging."""
    _tag_section_modules(sections)
    flat: list[dict[str, Any]] = []
    stack: list[dict[str, Any]] = list(reversed(sections))
    while stack:
        node = stack.pop()
        flat.append(node)
        children = node.get("children")
        if children:
            stack.extend(reversed(children))
    return flat


def _mask_quoted_strings(text: str) -> str:
    """Replace double-quoted string contents with spaces using an escape-aware O(N) scan."""
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        q = text.find('"', pos)
        if q == -1:
            out.append(text[pos:])
            break
        if q > pos:
            out.append(text[pos:q])
        scan = q + 1
        end_pos = n
        while scan < n:
            sm = _STRING_END_RE.search(text, scan)
            if sm is None:
                end_pos = n
                break
            if sm.group(0) == '"':
                end_pos = sm.end()
                break
            scan = sm.end()
        nl_count = text.count("\n", q, end_pos)
        out.append("\n" * nl_count if nl_count else " ")
        pos = end_pos
    return "".join(out)


def _parse_mod_common_section(sec: dict[str, Any]) -> dict[str, str]:
    """Parse key-value pairs from a MOD_COMMON section."""
    parsed: dict[str, str] = {}
    toks = _section_tokens(sec)
    idx = 1 if (toks and toks[0][1]) else 0
    while idx < len(toks):
        tok, is_q = toks[idx]
        if not is_q and tok in _MOD_COMMON_KEYS and idx + 1 < len(toks):
            parsed[sanitize_text(tok)] = sanitize_text(toks[idx + 1][0])
            idx += 2
            continue
        idx += 1
    return parsed


def _parse_mod_par_section(sec: dict[str, Any]) -> dict[str, Any]:
    """Parse single-value attributes and SYSTEM_CONSTANTs from a MOD_PAR section."""
    parsed: dict[str, Any] = {"system_constants": []}
    toks = _section_tokens(sec)
    idx = 1 if (toks and toks[0][1]) else 0
    while idx < len(toks):
        tok, is_q = toks[idx]
        if not is_q and tok == "SYSTEM_CONSTANT" and idx + 2 < len(toks):
            c_name = sanitize_text(toks[idx + 1][0])
            c_val = sanitize_text(toks[idx + 2][0])
            parsed["system_constants"].append(f"{c_name} = {c_val}")
            idx += 3
            continue
        if not is_q and tok in _MOD_PAR_SINGLE_KEYS and idx + 1 < len(toks):
            parsed[sanitize_text(tok)] = sanitize_text(toks[idx + 1][0])
            idx += 2
            continue
        idx += 1
    return parsed


def extract_metadata(
    raw_text: str,
    flat_sections: list[dict[str, Any]],
    *,
    comments_stripped: bool = False,
) -> dict[str, Any]:
    """Extract and sanitize ASAP2 header, project, per-module, MOD_COMMON, and MOD_PAR metadata."""
    clean_raw = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
    if comments_stripped:
        uncommented = clean_raw
    else:
        uncommented, _ = strip_a2l_comments(clean_raw)

    asap2_version = ""
    if "ASAP2_VERSION" in uncommented:
        first_q = uncommented.find('"')
        prefix = uncommented if first_q == -1 else uncommented[:first_q]
        vm = _ASAP2_VERSION_PAIR_RE.search(prefix)
        if vm:
            asap2_version = sanitize_text(f"{vm.group(1)}.{vm.group(2)}")
        elif first_q == -1:
            vs = _ASAP2_VERSION_SINGLE_RE.search(prefix)
            if vs:
                asap2_version = sanitize_text(vs.group(1))
        else:
            masked = _mask_quoted_strings(uncommented)
            vm = _ASAP2_VERSION_PAIR_RE.search(masked)
            if vm:
                asap2_version = sanitize_text(f"{vm.group(1)}.{vm.group(2)}")
            else:
                vs = _ASAP2_VERSION_SINGLE_RE.search(masked)
                if vs:
                    asap2_version = sanitize_text(vs.group(1))

    project_name = ""
    project_comment = ""
    header_comment = ""
    header_version = ""
    project_no = ""
    module_name = ""
    mod_common: dict[str, str] = {}
    mod_par: dict[str, Any] = {"system_constants": []}

    modules_by_idx: dict[int, dict[str, Any]] = {}
    seen_mc_by_mod: set[int] = set()
    seen_mp_by_mod: set[int] = set()

    seen_project = False
    seen_header = False
    seen_module = False
    seen_mod_common = False
    seen_mod_par = False

    for sec in flat_sections:
        sec_name = sec.get("name", "")
        sec_mod_idx = sec.get("module_index", -1)
        mod_idx = (
            int(sec_mod_idx)
            if isinstance(sec_mod_idx, int) and not isinstance(sec_mod_idx, bool)
            else -1
        )

        if sec_name == "PROJECT" and not seen_project:
            seen_project = True
            toks = _section_tokens(sec)
            if len(toks) >= 1:
                project_name = sanitize_text(toks[0][0])
            if len(toks) >= 2:
                project_comment = sanitize_text(toks[1][0])

        elif sec_name == "HEADER" and not seen_header:
            seen_header = True
            toks = _section_tokens(sec)
            idx = 0
            if toks and (toks[0][1] or toks[0][0] not in ("VERSION", "PROJECT_NO")):
                header_comment = sanitize_text(toks[0][0])
                idx = 1
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "VERSION" and idx + 1 < len(toks):
                    header_version = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "PROJECT_NO" and idx + 1 < len(toks):
                    project_no = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                idx += 1

        elif sec_name == "MODULE":
            toks = _section_tokens(sec)
            m_name = sanitize_text(toks[0][0]) if toks else sanitize_text(sec.get("module_name", ""))
            if not seen_module:
                seen_module = True
                module_name = m_name
            eff_idx = mod_idx if mod_idx >= 0 else len(modules_by_idx)
            if eff_idx not in modules_by_idx:
                cal_off = 0
                t_i = 2
                while t_i < len(toks):
                    t_val, t_q = toks[t_i]
                    if not t_q and t_val == "ECU_CALIBRATION_OFFSET" and t_i + 1 < len(toks):
                        parsed_off = _parse_int(toks[t_i + 1][0])
                        if parsed_off is not None:
                            cal_off = parsed_off
                        t_i += 2
                        continue
                    t_i += 1
                modules_by_idx[eff_idx] = {
                    "module_index": eff_idx,
                    "module_name": m_name,
                    "mod_common": {},
                    "mod_par": {"system_constants": []},
                    "ecu_calibration_offset": cal_off,
                }

        elif sec_name == "MOD_COMMON":
            parsed_mc = _parse_mod_common_section(sec)
            if not seen_mod_common:
                seen_mod_common = True
                mod_common = dict(parsed_mc)
            if mod_idx in modules_by_idx and mod_idx not in seen_mc_by_mod:
                seen_mc_by_mod.add(mod_idx)
                modules_by_idx[mod_idx]["mod_common"] = dict(parsed_mc)

        elif sec_name == "MOD_PAR":
            parsed_mp = _parse_mod_par_section(sec)
            if not seen_mod_par:
                seen_mod_par = True
                mod_par = {
                    "system_constants": list(parsed_mp["system_constants"]),
                    **{k: v for k, v in parsed_mp.items() if k != "system_constants"},
                }
            if mod_idx in modules_by_idx and mod_idx not in seen_mp_by_mod:
                seen_mp_by_mod.add(mod_idx)
                modules_by_idx[mod_idx]["mod_par"] = parsed_mp
                raw_off = parsed_mp.get("ECU_CALIBRATION_OFFSET")
                if isinstance(raw_off, str):
                    parsed_off = _parse_int(raw_off)
                    if parsed_off is not None:
                        modules_by_idx[mod_idx]["ecu_calibration_offset"] = parsed_off

    modules = [modules_by_idx[k] for k in sorted(modules_by_idx)]

    return {
        "asap2_version": asap2_version,
        "project_name": project_name,
        "project_comment": project_comment,
        "header_comment": header_comment,
        "header_version": header_version,
        "project_no": project_no,
        "module_name": module_name,
        "mod_common": mod_common,
        "mod_par": mod_par,
        "modules": modules,
    }


def extract_memory_segments(
    flat_sections: list[dict[str, Any]],
    *,
    diagnostics: list[ParserDiagnostic] | None = None,
) -> list[dict[str, Any]]:
    """Extract valid MEMORY_SEGMENT and MEMORY_LAYOUT blocks sorted by base address."""
    segments: list[dict[str, Any]] = []

    for sec in flat_sections:
        sec_name = sec.get("name", "")
        if sec_name not in ("MEMORY_SEGMENT", "MEMORY_LAYOUT"):
            continue
        toks = _section_tokens(sec)
        line_start = int(sec.get("line_start", 0))
        line_end = int(sec.get("line_end", 0))
        mod_idx = int(sec.get("module_index", -1))
        mod_name = sanitize_text(sec.get("module_name", ""))

        if sec_name == "MEMORY_SEGMENT":
            if len(toks) < 7:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"MEMORY_SEGMENT at line {line_start} has {len(toks)} tokens; require at least 7."
                            ),
                        )
                    )
                continue
            name = sanitize_text(toks[0][0])
            usage = sanitize_text(toks[2][0])
            kind = sanitize_text(toks[3][0])
            base = _parse_int(toks[5][0])
            size = _parse_int(toks[6][0])
            tail = toks[7:]
            source = "MEMORY_SEGMENT"
        else:
            if len(toks) < 3:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"MEMORY_LAYOUT at line {line_start} has {len(toks)} tokens; require at least 3."
                            ),
                        )
                    )
                continue
            prg_type = sanitize_text(toks[0][0])
            base = _parse_int(toks[1][0])
            size = _parse_int(toks[2][0])
            name = (
                sanitize_text(f"{prg_type}_0x{base:X}")
                if (base is not None and base >= 0)
                else prg_type
            )
            usage = prg_type
            prg_upper = prg_type.upper()
            if prg_upper in ("PRG_CODE", "PRG_DATA"):
                kind = "FLASH"
            elif prg_upper == "PRG_RESERVED":
                kind = "RAM"
            else:
                kind = "UNKNOWN"
            tail = toks[3:]
            source = "MEMORY_LAYOUT"

        if base is None or size is None:
            if diagnostics is not None:
                diagnostics.append(
                    ParserDiagnostic(
                        code="MALFORMED_BLOCK",
                        line=line_start or None,
                        symbol=name,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"{sec_name} '{name}' at line {line_start} defines non-integer base or size."
                        ),
                    )
                )
            continue

        if base < 0 or size <= 0 or base + size > MAX_ADDRESS_SPACE:
            if diagnostics is not None:
                diagnostics.append(
                    ParserDiagnostic(
                        code="MALFORMED_BLOCK",
                        line=line_start or None,
                        symbol=name,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"{sec_name} '{name}' at line {line_start} violates bounds "
                            f"(base={base}, size={size}, max_end={MAX_ADDRESS_SPACE})."
                        ),
                    )
                )
            continue

        end = base + size

        # Stop offset integer scanning at the first non-integer keyword token
        # so ECU_ADDRESS_EXTENSION / ADDRESS_EXTENSION values never bleed into offset.
        offset: int | None = None
        tail_idx = 0
        off_count = 0
        while tail_idx < len(tail) and off_count < 5:
            off_tok, off_q = tail[tail_idx]
            if off_q:
                break
            parsed_off = _parse_int(off_tok)
            if parsed_off is None:
                break
            if offset is None and parsed_off >= 0:
                offset = parsed_off
            tail_idx += 1
            off_count += 1

        address_extension = 0
        kw_idx = tail_idx
        while kw_idx < len(tail):
            kw_tok, kw_q = tail[kw_idx]
            if (
                not kw_q
                and kw_tok in ("ECU_ADDRESS_EXTENSION", "ADDRESS_EXTENSION")
                and kw_idx + 1 < len(tail)
            ):
                ext_val = _parse_int(tail[kw_idx + 1][0])
                if ext_val is not None:
                    address_extension = ext_val
                kw_idx += 2
                continue
            kw_idx += 1

        segments.append(
            {
                "name": name,
                "usage": usage,
                "kind": kind,
                "base": base,
                "size": size,
                "end": end,
                "offset": offset,
                "line_start": line_start,
                "line_end": line_end,
                "module_index": mod_idx,
                "module_name": mod_name,
                "address_extension": address_extension,
                "source": source,
            }
        )

    segments.sort(key=lambda s: (s["base"], s["size"], s["name"]))
    return segments


def _parse_compu_tab(sec: dict[str, Any]) -> dict[str, Any] | None:
    """Parse COMPU_TAB, COMPU_VTAB, or COMPU_VTAB_RANGE into raw dict."""
    sec_name = sanitize_text(sec.get("name", ""))
    toks = _section_tokens(sec)
    if len(toks) < 3:
        return None

    name = sanitize_text(toks[0][0])
    if not name:
        return None

    entries: list[str] = []

    if sec_name == "COMPU_VTAB_RANGE":
        count = _parse_int(toks[2][0])
        idx = 3
        parsed = 0
        while idx < len(toks):
            tok, is_q = toks[idx]
            if not is_q and tok in ("DEFAULT_VALUE", "DEFAULT_VALUE_NUMERIC"):
                if idx + 1 < len(toks):
                    entries.append(f"default = {sanitize_text(toks[idx + 1][0])}")
                idx += 2
                continue
            if count is not None and parsed >= count:
                idx += 1
                continue
            if idx + 2 < len(toks):
                lo = _parse_float(toks[idx][0])
                hi = _parse_float(toks[idx + 1][0])
                label = sanitize_text(toks[idx + 2][0])
                if lo is not None and hi is not None:
                    entries.append(
                        f"[{_format_num(lo)}..{_format_num(hi)}] = {label}"
                    )
                parsed += 1
                idx += 3
                continue
            break
    else:
        # COMPU_TAB and COMPU_VTAB: <Name> <Desc> <ConvType> <Count> <pairs...>
        if len(toks) < 4:
            return None
        count = _parse_int(toks[3][0])
        idx = 4
        parsed = 0
        is_vtab = sec_name == "COMPU_VTAB"
        while idx < len(toks):
            tok, is_q = toks[idx]
            if not is_q and tok in ("DEFAULT_VALUE", "DEFAULT_VALUE_NUMERIC"):
                if idx + 1 < len(toks):
                    sep = "=" if is_vtab else "->"
                    entries.append(
                        f"default {sep} {sanitize_text(toks[idx + 1][0])}"
                    )
                idx += 2
                continue
            if count is not None and parsed >= count:
                idx += 1
                continue
            if idx + 1 < len(toks):
                in_num = _parse_float(toks[idx][0])
                if is_vtab:
                    out_label = sanitize_text(toks[idx + 1][0])
                    if in_num is not None:
                        entries.append(f"{_format_num(in_num)} = {out_label}")
                else:
                    out_num = _parse_float(toks[idx + 1][0])
                    if in_num is not None and out_num is not None:
                        entries.append(
                            f"{_format_num(in_num)} -> {_format_num(out_num)}"
                        )
                parsed += 1
                idx += 2
                continue
            break

    return {
        "name": name,
        "section": sec_name,
        "entries": tuple(entries),
        "line_start": int(sec.get("line_start", 0)),
        "line_end": int(sec.get("line_end", 0)),
        "module_index": int(sec.get("module_index", -1)),
        "module_name": sanitize_text(sec.get("module_name", "")),
    }


def _is_valid_alignment(val: object) -> bool:
    """Return True iff val is a positive power-of-two integer at most MAX_ALIGNMENT_BYTES."""
    return (
        isinstance(val, int)
        and not isinstance(val, bool)
        and 1 <= val <= MAX_ALIGNMENT_BYTES
        and (val & (val - 1)) == 0
    )


def _parse_mod_common_alignments(
    mod_common: dict[str, str],
    *,
    diagnostics: list[ParserDiagnostic] | None = None,
    module_name: str = "",
) -> dict[str, int]:
    """Parse and validate ALIGNMENT_* directives from a MOD_COMMON mapping."""
    parsed: dict[str, int] = {}
    for key in _ALIGNMENT_KEYS:
        if key not in mod_common:
            continue
        raw_val = mod_common[key]
        val = _parse_int(str(raw_val))
        if val is not None and _is_valid_alignment(val):
            parsed[key] = val
        elif diagnostics is not None:
            diagnostics.append(
                ParserDiagnostic(
                    code="INVALID_ALIGNMENT",
                    line=None,
                    symbol="MOD_COMMON",
                    module_name=module_name,
                    message=sanitize_text(
                        f"MOD_COMMON defines invalid {key} '{sanitize_text(raw_val, max_len=64)}'; "
                        f"require power of two from 1 to {MAX_ALIGNMENT_BYTES}."
                    ),
                )
            )
    return parsed


def _format_compu_formula(
    conversion_type: str,
    coeffs_linear: tuple[float, float] | None,
    coeffs: tuple[float, float, float, float, float, float] | None,
    formula_expr: str,
    tab_ref: str,
    tab_entries: tuple[str, ...],
) -> str:
    """Build a human-readable formula summary for a COMPU_METHOD."""
    if conversion_type == "IDENTICAL":
        return "phys = raw"
    if conversion_type == "LINEAR":
        if coeffs_linear is not None:
            a, b = coeffs_linear
            return f"phys = {_format_num(a)} * raw + {_format_num(b)}"
        return "LINEAR (invalid or missing COEFFS_LINEAR)"
    if conversion_type == "RAT_FUNC":
        if coeffs is not None:
            a, b, c, d, e, f_val = coeffs
            if a == 0.0 and d == 0.0 and e == 0.0 and b != 0.0:
                scale = f_val / b
                offset = -c / b
                if math.isfinite(scale) and math.isfinite(offset):
                    if offset == 0.0:
                        return f"phys = {_format_num(scale)} * raw"
                    return f"phys = {_format_num(scale)} * raw + {_format_num(offset)}"
            formatted = ", ".join(_format_num(v) for v in coeffs)
            return f"RAT_FUNC({formatted})"
        return "RAT_FUNC (invalid or missing COEFFS)"
    if conversion_type == "FORM":
        if formula_expr:
            if "=" in formula_expr:
                return formula_expr
            return f"phys = {formula_expr}"
        return "FORM (no formula)"
    if conversion_type == "TAB_VERB":
        if tab_ref:
            if tab_entries:
                return f"enum {tab_ref} ({len(tab_entries)} entries)"
            return f"enum {tab_ref}"
        return "TAB_VERB"
    if conversion_type in ("TAB_INTP", "TAB_NOINTP"):
        if tab_ref:
            if tab_entries:
                return f"{conversion_type} {tab_ref} ({len(tab_entries)} entries)"
            return f"{conversion_type} {tab_ref}"
        return conversion_type
    return conversion_type


def extract_compu_and_layouts(
    flat_sections: list[dict[str, Any]],
    file_lines: list[str],
    *,
    diagnostics: list[ParserDiagnostic] | None = None,
    scoped_out: dict[str, dict[tuple[int, str], dict[str, Any]]] | None = None,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    """Extract module-scoped COMPU_METHOD, COMPU_TAB/VTAB/VTAB_RANGE, and RECORD_LAYOUT dicts."""
    compu_tabs_raw: dict[str, dict[str, Any]] = {}
    compu_methods_raw: dict[str, dict[str, Any]] = {}
    record_layouts_raw: dict[str, dict[str, Any]] = {}

    scoped_tabs: dict[tuple[int, str], dict[str, Any]] = {}
    scoped_compu: dict[tuple[int, str], dict[str, Any]] = {}
    scoped_layouts: dict[tuple[int, str], dict[str, Any]] = {}

    # Pass 1: conversion lookup tables so COMPU_METHOD can link regardless of file order
    for sec in flat_sections:
        sec_name = sec.get("name", "")
        if sec_name not in ("COMPU_TAB", "COMPU_VTAB", "COMPU_VTAB_RANGE"):
            continue
        line_start = int(sec.get("line_start", 0))
        mod_idx = int(sec.get("module_index", -1))
        mod_name = sanitize_text(sec.get("module_name", ""))
        parsed_tab = _parse_compu_tab(sec)
        if parsed_tab is None:
            if diagnostics is not None:
                toks = _section_tokens(sec)
                raw_sym = sanitize_text(toks[0][0]) if toks else ""
                diagnostics.append(
                    ParserDiagnostic(
                        code="MALFORMED_BLOCK",
                        line=line_start or None,
                        symbol=raw_sym,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"{sec_name} at line {line_start} has truncated header."
                        ),
                    )
                )
            continue
        t_name = parsed_tab["name"]
        key = (mod_idx, t_name)
        if key in scoped_tabs:
            if diagnostics is not None:
                prev_line = int(scoped_tabs[key].get("line_start", 0))
                diagnostics.append(
                    ParserDiagnostic(
                        code="DUPLICATE_DEFINITION",
                        line=line_start or None,
                        symbol=t_name,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"Duplicate {sec_name} '{t_name}' at line {line_start} "
                            f"conflicts with line {prev_line}; parser keeps first definition."
                        ),
                    )
                )
            continue
        scoped_tabs[key] = parsed_tab
        if t_name not in compu_tabs_raw:
            compu_tabs_raw[t_name] = parsed_tab

    # Pass 2: COMPU_METHOD and RECORD_LAYOUT definitions
    for sec in flat_sections:
        sec_name = sec.get("name", "")
        line_start = int(sec.get("line_start", 0))
        line_end = int(sec.get("line_end", 0))
        mod_idx = int(sec.get("module_index", -1))
        mod_name = sanitize_text(sec.get("module_name", ""))

        if sec_name == "COMPU_METHOD":
            toks = _section_tokens(sec)
            if len(toks) < 5:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"COMPU_METHOD at line {line_start} has {len(toks)} tokens; require at least 5."
                            ),
                        )
                    )
                continue

            name = sanitize_text(toks[0][0])
            if not name:
                continue
            key = (mod_idx, name)
            if key in scoped_compu:
                if diagnostics is not None:
                    prev_line = int(scoped_compu[key].get("line_start", 0))
                    diagnostics.append(
                        ParserDiagnostic(
                            code="DUPLICATE_DEFINITION",
                            line=line_start or None,
                            symbol=name,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"Duplicate COMPU_METHOD '{name}' at line {line_start} "
                                f"conflicts with line {prev_line}; parser keeps first definition."
                            ),
                        )
                    )
                continue

            conversion_type = sanitize_text(toks[2][0])
            format_str = sanitize_text(toks[3][0])
            unit = sanitize_text(toks[4][0])

            coeffs_linear: tuple[float, float] | None = None
            coeffs: tuple[float, float, float, float, float, float] | None = None
            compu_tab_ref = ""
            status_string_ref = ""
            formula_expr = ""

            idx = 5
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "COEFFS_LINEAR" and idx + 2 < len(toks):
                    a = _parse_float(toks[idx + 1][0])
                    b = _parse_float(toks[idx + 2][0])
                    if a is not None and b is not None:
                        coeffs_linear = (a, b)
                    idx += 3
                    continue
                if not is_q and tok == "COEFFS" and idx + 6 < len(toks):
                    vals = [_parse_float(toks[idx + k][0]) for k in range(1, 7)]
                    if all(v is not None for v in vals):
                        coeffs = (
                            vals[0],  # type: ignore[misc]
                            vals[1],  # type: ignore[misc]
                            vals[2],  # type: ignore[misc]
                            vals[3],  # type: ignore[misc]
                            vals[4],  # type: ignore[misc]
                            vals[5],  # type: ignore[misc]
                        )
                    idx += 7
                    continue
                if not is_q and tok == "COMPU_TAB_REF" and idx + 1 < len(toks):
                    compu_tab_ref = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "STATUS_STRING_REF" and idx + 1 < len(toks):
                    status_string_ref = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "FORMULA" and idx + 1 < len(toks):
                    formula_expr = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                idx += 1

            # Check child FORMULA section if present
            if not formula_expr:
                for child in sec.get("children", []):
                    if child.get("name") == "FORMULA":
                        ftoks = _section_tokens(child)
                        if ftoks:
                            formula_expr = sanitize_text(ftoks[0][0])
                        break

            effective_tab_ref = compu_tab_ref or status_string_ref
            tab_entries: tuple[str, ...] = ()
            for candidate_ref in (compu_tab_ref, status_string_ref):
                if candidate_ref and (mod_idx, candidate_ref) in scoped_tabs:
                    tab_entries = scoped_tabs[(mod_idx, candidate_ref)]["entries"]
                    break

            formula_summary = sanitize_text(
                _format_compu_formula(
                    conversion_type,
                    coeffs_linear,
                    coeffs,
                    formula_expr,
                    effective_tab_ref,
                    tab_entries,
                )
            )

            exact_coeffs: tuple[float, ...] = ()
            if conversion_type == "LINEAR" and coeffs_linear is not None:
                exact_coeffs = coeffs_linear
            elif conversion_type == "RAT_FUNC" and coeffs is not None:
                exact_coeffs = coeffs

            cm_record: dict[str, Any] = {
                "name": name,
                "conversion_type": conversion_type,
                "format_str": format_str,
                "unit": unit,
                "formula_summary": formula_summary,
                "tab_ref": effective_tab_ref,
                "compu_tab_ref": compu_tab_ref,
                "status_string_ref": status_string_ref,
                "tab_entries": tab_entries,
                "coeffs": exact_coeffs,
                "line_start": line_start,
                "line_end": line_end,
                "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                "module_index": mod_idx,
                "module_name": mod_name,
            }
            scoped_compu[key] = cm_record
            if name not in compu_methods_raw:
                compu_methods_raw[name] = cm_record

        elif sec_name == "RECORD_LAYOUT":
            toks = _section_tokens(sec)
            if not toks:
                if diagnostics is not None:
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol="",
                            module_name=mod_name,
                            message=sanitize_text(
                                f"RECORD_LAYOUT at line {line_start} defines no name."
                            ),
                        )
                    )
                continue
            name = sanitize_text(toks[0][0])
            if not name:
                continue
            key = (mod_idx, name)
            if key in scoped_layouts:
                if diagnostics is not None:
                    prev_line = int(scoped_layouts[key].get("line_start", 0))
                    diagnostics.append(
                        ParserDiagnostic(
                            code="DUPLICATE_DEFINITION",
                            line=line_start or None,
                            symbol=name,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"Duplicate RECORD_LAYOUT '{name}' at line {line_start} "
                                f"conflicts with line {prev_line}; parser keeps first definition."
                            ),
                        )
                    )
                continue

            fields_list: list[str] = []
            deposit_parts: list[str] = []
            byte_order = ""
            fnc_elem_size: int | None = None
            axis_elem_size: int | None = None
            fnc_addr_type = "DIRECT"
            layout_items: list[dict[str, Any]] = []
            alignments: dict[str, int] = {}
            fix_no_axis_pts: dict[str, int] = {}

            idx = 1
            while idx < len(toks):
                kw_raw, is_q = toks[idx]
                kw = sanitize_text(kw_raw)
                if not is_q and kw in _RECORD_LAYOUT_ARITY:
                    arity = _RECORD_LAYOUT_ARITY[kw]
                    arg_tokens: list[str] = []
                    for step in range(1, arity + 1):
                        if idx + step >= len(toks):
                            break
                        nxt_tok, nxt_q = toks[idx + step]
                        if not nxt_q and nxt_tok in _RECORD_LAYOUT_ARITY:
                            break
                        arg_tokens.append(sanitize_text(nxt_tok))

                    field_str = " ".join([kw, *arg_tokens])
                    fields_list.append(field_str)

                    if kw == "BYTE_ORDER" and arg_tokens:
                        byte_order = arg_tokens[0]
                    elif kw in _ALIGNMENT_KEYS:
                        raw_align = arg_tokens[0] if arg_tokens else ""
                        align_val = _parse_int(raw_align)
                        if align_val is not None and _is_valid_alignment(align_val):
                            alignments[kw] = align_val
                        elif diagnostics is not None:
                            diagnostics.append(
                                ParserDiagnostic(
                                    code="INVALID_ALIGNMENT",
                                    line=line_start or None,
                                    symbol=name,
                                    module_name=mod_name,
                                    message=sanitize_text(
                                        f"RECORD_LAYOUT '{name}' at line {line_start} defines "
                                        f"invalid {kw} '{sanitize_text(raw_align, max_len=64)}'; "
                                        f"require power of two from 1 to {MAX_ALIGNMENT_BYTES}.",
                                        max_len=256,
                                    ),
                                )
                            )
                    elif kw in _FIX_NO_AXIS_PTS_KEYS:
                        suffix = kw[len("FIX_NO_AXIS_PTS_") :]
                        raw_fix = arg_tokens[0] if arg_tokens else ""
                        fix_val = _parse_int(raw_fix)
                        if fix_val is not None and fix_val > 0:
                            fix_no_axis_pts[suffix] = fix_val
                        elif diagnostics is not None:
                            diagnostics.append(
                                ParserDiagnostic(
                                    code="MALFORMED_BLOCK",
                                    line=line_start or None,
                                    symbol=name,
                                    module_name=mod_name,
                                    message=sanitize_text(
                                        f"RECORD_LAYOUT '{name}' at line {line_start} defines "
                                        f"non-positive {kw} '{sanitize_text(raw_fix, max_len=64)}'; "
                                        f"require positive integer.",
                                        max_len=256,
                                    ),
                                )
                            )
                    elif kw == "FNC_VALUES" and len(arg_tokens) >= 2:
                        pos_val = _parse_int(arg_tokens[0])
                        dt = arg_tokens[1]
                        mode = arg_tokens[2] if len(arg_tokens) >= 3 else ""
                        addr_t = (
                            arg_tokens[3].upper()
                            if len(arg_tokens) >= 4 and arg_tokens[3]
                            else "DIRECT"
                        )
                        fnc_elem_size = _DATATYPE_BYTES.get(dt)
                        fnc_addr_type = addr_t
                        deposit_parts.append(
                            f"FNC:{dt}({mode})" if mode else f"FNC:{dt}"
                        )
                        if pos_val is not None and pos_val >= 0:
                            layout_items.append(
                                {
                                    "keyword": kw,
                                    "position": pos_val,
                                    "datatype": dt,
                                    "index_mode": mode,
                                    "addr_type": addr_t,
                                    "max_pairs": None,
                                }
                            )
                    elif kw.startswith("AXIS_PTS_") and len(arg_tokens) >= 2:
                        pos_val = _parse_int(arg_tokens[0])
                        dt = arg_tokens[1]
                        mode = arg_tokens[2] if len(arg_tokens) >= 3 else ""
                        addr_t = (
                            arg_tokens[3].upper()
                            if len(arg_tokens) >= 4 and arg_tokens[3]
                            else "DIRECT"
                        )
                        if axis_elem_size is None:
                            axis_elem_size = _DATATYPE_BYTES.get(dt)
                        deposit_parts.append(f"{kw}:{dt}")
                        if pos_val is not None and pos_val >= 0:
                            layout_items.append(
                                {
                                    "keyword": kw,
                                    "position": pos_val,
                                    "datatype": dt,
                                    "index_mode": mode,
                                    "addr_type": addr_t,
                                    "max_pairs": None,
                                }
                            )
                    elif kw.startswith("AXIS_RESCALE_") and len(arg_tokens) >= 2:
                        # Exact arity-5: Pos, Datatype, MaxRescalePairs, IndexIncr, AddrType
                        pos_val = _parse_int(arg_tokens[0])
                        dt = arg_tokens[1]
                        max_pairs = (
                            _parse_int(arg_tokens[2]) if len(arg_tokens) >= 3 else None
                        )
                        mode = arg_tokens[3] if len(arg_tokens) >= 4 else ""
                        addr_t = (
                            arg_tokens[4].upper()
                            if len(arg_tokens) >= 5 and arg_tokens[4]
                            else "DIRECT"
                        )
                        if axis_elem_size is None:
                            axis_elem_size = _DATATYPE_BYTES.get(dt)
                        deposit_parts.append(f"{kw}:{dt}")
                        if pos_val is not None and pos_val >= 0:
                            layout_items.append(
                                {
                                    "keyword": kw,
                                    "position": pos_val,
                                    "datatype": dt,
                                    "index_mode": mode,
                                    "addr_type": addr_t,
                                    "max_pairs": (
                                        max_pairs
                                        if (max_pairs is not None and max_pairs > 0)
                                        else None
                                    ),
                                }
                            )
                    elif (kw == "RESERVED" or kw in _SCALAR_LAYOUT_KEYWORDS) and len(arg_tokens) >= 2:
                        pos_val = _parse_int(arg_tokens[0])
                        dt = arg_tokens[1]
                        if kw.startswith("NO_AXIS_PTS_"):
                            deposit_parts.append(f"{kw}:{dt}")
                        if pos_val is not None and pos_val >= 0:
                            layout_items.append(
                                {
                                    "keyword": kw,
                                    "position": pos_val,
                                    "datatype": dt,
                                    "index_mode": "",
                                    "addr_type": "DIRECT",
                                    "max_pairs": None,
                                }
                            )

                    idx += 1 + len(arg_tokens)
                else:
                    idx += 1

            elem_size = fnc_elem_size if fnc_elem_size is not None else axis_elem_size
            deposit_summary = sanitize_text(
                ", ".join(deposit_parts)
                if deposit_parts
                else ", ".join(fields_list[:3])
            )

            rl_record: dict[str, Any] = {
                "name": name,
                "deposit_summary": deposit_summary,
                "byte_order": byte_order,
                "fields": tuple(fields_list),
                "elem_size": elem_size,
                "line_start": line_start,
                "line_end": line_end,
                "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                "module_index": mod_idx,
                "module_name": mod_name,
                "layout_items": layout_items,
                "alignments": alignments,
                "fix_no_axis_pts": fix_no_axis_pts,
                "fnc_addr_type": fnc_addr_type,
            }
            scoped_layouts[key] = rl_record
            if name not in record_layouts_raw:
                record_layouts_raw[name] = rl_record

    if scoped_out is not None:
        scoped_out["compu_methods"] = scoped_compu
        scoped_out["compu_tabs"] = scoped_tabs
        scoped_out["record_layouts"] = scoped_layouts

    return (compu_methods_raw, compu_tabs_raw, record_layouts_raw)


def _layout_field_datatype(layout_info: dict[str, Any] | None, prefix: str) -> str:
    """Return the datatype token of the first layout field starting with ``prefix``."""
    if not layout_info:
        return ""
    for entry in layout_info.get("fields", ()):
        parts = entry.split()
        if len(parts) >= 3 and parts[0] == prefix:
            return parts[2]
    return ""


def _extract_matrix_dims(toks: list[tuple[str, bool]], start_idx: int) -> tuple[list[int], int]:
    """Consume consecutive dimension tokens after MATRIX_DIM and return ``(dims, next_idx)``.

    Preserves trailing-zero ASAP2 1.6 tuples (e.g. ``4 1 0`` -> ``[4, 1]``).
    Returns ``[0]`` sentinel when an explicit ``MATRIX_DIM`` declares zero positive
    dimensions, a negative dimension, or an unparseable/overflowing numeric token so
    sizing reports ``size_unknown=True`` instead of silently falling back to scalar 1.
    """
    raw_dims: list[int] = []
    saw_invalid = False
    idx = start_idx
    while idx < len(toks):
        tok, is_q = toks[idx]
        if is_q:
            break
        val = _parse_int(tok)
        if val is None:
            looks_numeric = bool(tok) and (
                tok[0].isdigit() or tok[0] in ("+", "-")
            )
            if looks_numeric:
                saw_invalid = True
                idx += 1
                continue
            break
        if val < 0:
            saw_invalid = True
            idx += 1
            continue
        raw_dims.append(val)
        idx += 1
    positive_dims = [d for d in raw_dims if d > 0]
    if saw_invalid or not positive_dims:
        return ([0], idx)
    return (positive_dims, idx)


def _align_offset(offset: int, align: int) -> int | None:
    """Align non-negative offset up to a positive power-of-two boundary within MAX_ADDRESS_SPACE."""
    if align <= 1:
        return offset
    rem = offset % align
    if rem == 0:
        return offset
    pad = align - rem
    if offset > MAX_ADDRESS_SPACE - pad:
        return None
    return offset + pad


def compute_symbol_byte_length(
    section: str,
    kind: str,
    layout_info: dict[str, Any] | None,
    *,
    datatype: str = "",
    address_type: str = "DIRECT",
    virtual: bool = False,
    number_val: int | None = None,
    matrix_dims: list[int] | None = None,
    array_size: int | None = None,
    axis_entries: list[tuple[str, int | None, str]] | None = None,
    axis_pts_lookup: dict[tuple[int, str], int] | None = None,
    module_index: int = 0,
    mod_common_alignments: dict[str, int] | None = None,
    max_pts: int | None = None,
    record_layout_name: str = "",
) -> tuple[int | None, bool, str]:
    """Compute spec-faithful byte footprint returning ``(byte_length, size_unknown, size_reason)``."""
    if virtual:
        return (None, False, "")

    norm_addr_type = address_type.strip().upper() if address_type else "DIRECT"
    if norm_addr_type in _PTR_ADDR_TYPE_BYTES:
        return (_PTR_ADDR_TYPE_BYTES[norm_addr_type], False, "")

    if section == "MEASUREMENT":
        elem_size = _DATATYPE_BYTES.get(datatype)
        if elem_size is None:
            return (
                None,
                True,
                sanitize_text(
                    f"MEASUREMENT uses unknown datatype '{datatype}'; byte length cannot be computed."
                ),
            )
        if matrix_dims:
            m_count = _bounded_prod(matrix_dims)
            if m_count is None:
                return (
                    None,
                    True,
                    "MEASUREMENT MATRIX_DIM exceeds maximum address space or contains non-positive dimension.",
                )
        elif array_size is not None:
            if array_size <= 0:
                return (
                    None,
                    True,
                    f"MEASUREMENT ARRAY_SIZE {array_size} is not positive; byte length cannot be computed.",
                )
            m_count = array_size
        else:
            m_count = 1
        total = _bounded_mul(elem_size, m_count)
        if total is None:
            return (
                None,
                True,
                "MEASUREMENT byte length exceeds maximum address space.",
            )
        return (total, False, "")

    if section == "CHARACTERISTIC" and kind == "ASCII":
        if number_val is not None:
            if 0 < number_val <= MAX_ADDRESS_SPACE:
                return (number_val, False, "")
            return (
                None,
                True,
                f"ASCII CHARACTERISTIC NUMBER {number_val} is outside valid byte range.",
            )
        if matrix_dims:
            total = _bounded_prod(matrix_dims)
            if total is None:
                return (
                    None,
                    True,
                    "ASCII CHARACTERISTIC MATRIX_DIM exceeds maximum address space or contains non-positive dimension.",
                )
            return (total, False, "")
        return (
            None,
            True,
            "ASCII CHARACTERISTIC lacks positive NUMBER or MATRIX_DIM; byte length cannot be computed.",
        )

    if section == "CHARACTERISTIC":
        if kind not in _KNOWN_CHAR_KINDS:
            return (
                None,
                True,
                sanitize_text(
                    f"CHARACTERISTIC uses unknown kind '{kind}'; byte length cannot be computed."
                ),
            )
    elif section != "AXIS_PTS":
        return (
            None,
            True,
            sanitize_text(
                f"Section '{section}' does not support record-layout byte sizing."
            ),
        )

    rl_label = sanitize_text(
        record_layout_name or (layout_info.get("name", "") if layout_info else "") or "(none)"
    )
    if layout_info is None:
        return (
            None,
            True,
            sanitize_text(
                f"{section} references undefined RECORD_LAYOUT '{rl_label}'; byte length cannot be computed."
            ),
        )

    raw_items = layout_info.get("layout_items")
    if not raw_items:
        return (
            None,
            True,
            sanitize_text(
                f"RECORD_LAYOUT '{rl_label}' defines no sized components; byte length cannot be computed."
            ),
        )

    eff_alignments: dict[str, int] = {}
    if mod_common_alignments:
        for k, v in mod_common_alignments.items():
            if _is_valid_alignment(v):
                eff_alignments[k] = v
    raw_layout_aligns = layout_info.get("alignments")
    if isinstance(raw_layout_aligns, dict):
        for k, v in raw_layout_aligns.items():
            if _is_valid_alignment(v):
                eff_alignments[k] = v

    raw_fix = layout_info.get("fix_no_axis_pts") or {}
    fix_no_axis_pts: dict[str, int] = {
        str(k): int(v)
        for k, v in raw_fix.items()
        if isinstance(v, int) and not isinstance(v, bool) and v > 0
    }

    sorted_items = [
        item
        for _, item in sorted(
            enumerate(raw_items),
            key=lambda pair: (int(pair[1].get("position", 0)), pair[0]),
        )
    ]

    has_axis_pts_or_rescale_x = any(
        item.get("keyword") in ("AXIS_PTS_X", "AXIS_RESCALE_X")
        for item in sorted_items
    )

    offset = 0
    sized_any = False

    for item in sorted_items:
        kw = str(item.get("keyword", ""))
        item_dt = str(item.get("datatype", ""))
        item_addr_type = str(item.get("addr_type", "DIRECT") or "DIRECT").strip().upper()

        if kw == "RESERVED":
            elem_size = _RESERVED_SIZE_BYTES.get(item_dt)
            if elem_size is None:
                return (
                    None,
                    True,
                    sanitize_text(
                        f"RECORD_LAYOUT '{rl_label}' RESERVED uses unknown data size '{item_dt}'."
                    ),
                )
            align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
            aligned = _align_offset(offset, align)
            if aligned is None or aligned > MAX_ADDRESS_SPACE - elem_size:
                return (
                    None,
                    True,
                    f"RECORD_LAYOUT '{rl_label}' RESERVED exceeds maximum address space.",
                )
            offset = aligned + elem_size
            sized_any = True
            continue

        if kw in _SCALAR_LAYOUT_KEYWORDS:
            elem_size = _DATATYPE_BYTES.get(item_dt)
            if elem_size is None:
                return (
                    None,
                    True,
                    sanitize_text(
                        f"RECORD_LAYOUT '{rl_label}' {kw} uses unknown datatype '{item_dt}'."
                    ),
                )
            align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
            aligned = _align_offset(offset, align)
            if aligned is None or aligned > MAX_ADDRESS_SPACE - elem_size:
                return (
                    None,
                    True,
                    f"RECORD_LAYOUT '{rl_label}' {kw} exceeds maximum address space.",
                )
            offset = aligned + elem_size
            sized_any = True
            continue

        if kw.startswith("AXIS_PTS_"):
            suffix = kw[len("AXIS_PTS_") :]
            if suffix not in _AXIS_SUFFIXES:
                continue
            if section == "AXIS_PTS":
                if suffix != "X":
                    continue
                if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                    ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                    align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                    aligned = _align_offset(offset, align)
                    if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                        return (
                            None,
                            True,
                            f"AXIS_PTS pointer {kw} exceeds maximum address space.",
                        )
                    offset = aligned + ptr_bytes
                    sized_any = True
                    continue
                elem_size = _DATATYPE_BYTES.get(item_dt)
                if elem_size is None:
                    return (
                        None,
                        True,
                        sanitize_text(
                            f"RECORD_LAYOUT '{rl_label}' {kw} uses unknown datatype '{item_dt}'."
                        ),
                    )
                pts = (
                    fix_no_axis_pts["X"]
                    if "X" in fix_no_axis_pts
                    else (max_pts if (max_pts is not None and max_pts > 0) else None)
                )
                if pts is None:
                    return (
                        None,
                        True,
                        f"AXIS_PTS lacks positive point count for {kw}; byte length cannot be computed.",
                    )
                align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
                aligned = _align_offset(offset, align)
                span = _bounded_mul(elem_size, pts)
                if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                    return (
                        None,
                        True,
                        f"AXIS_PTS {kw} byte span exceeds maximum address space.",
                    )
                offset = aligned + span
                sized_any = True
                continue

            # CHARACTERISTIC: inline AXIS_PTS_<suffix> applies only when axis is STD_AXIS
            ax_i = _AXIS_SUFFIXES.index(suffix)
            if not axis_entries or ax_i >= len(axis_entries):
                continue
            ax_attr, ax_desc_pts, _ax_ref = axis_entries[ax_i]
            if ax_attr != "STD_AXIS":
                continue
            if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                aligned = _align_offset(offset, align)
                if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                    return (
                        None,
                        True,
                        f"CHARACTERISTIC pointer {kw} exceeds maximum address space.",
                    )
                offset = aligned + ptr_bytes
                sized_any = True
                continue
            elem_size = _DATATYPE_BYTES.get(item_dt)
            if elem_size is None:
                return (
                    None,
                    True,
                    sanitize_text(
                        f"RECORD_LAYOUT '{rl_label}' {kw} uses unknown datatype '{item_dt}'."
                    ),
                )
            pts = (
                fix_no_axis_pts[suffix]
                if suffix in fix_no_axis_pts
                else (ax_desc_pts if (ax_desc_pts is not None and ax_desc_pts > 0) else None)
            )
            if pts is None:
                return (
                    None,
                    True,
                    f"CHARACTERISTIC STD_AXIS {suffix} lacks positive point count for {kw}.",
                )
            align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
            aligned = _align_offset(offset, align)
            span = _bounded_mul(elem_size, pts)
            if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                return (
                    None,
                    True,
                    f"CHARACTERISTIC {kw} byte span exceeds maximum address space.",
                )
            offset = aligned + span
            sized_any = True
            continue

        if kw.startswith("AXIS_RESCALE_"):
            suffix = kw[len("AXIS_RESCALE_") :]
            if suffix not in _AXIS_SUFFIXES:
                continue
            item_max_pairs = item.get("max_pairs")
            valid_item_pairs = (
                int(item_max_pairs)
                if isinstance(item_max_pairs, int)
                and not isinstance(item_max_pairs, bool)
                and item_max_pairs > 0
                else None
            )
            if section == "AXIS_PTS":
                if suffix != "X":
                    continue
                if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                    ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                    align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                    aligned = _align_offset(offset, align)
                    if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                        return (
                            None,
                            True,
                            f"AXIS_PTS pointer {kw} exceeds maximum address space.",
                        )
                    offset = aligned + ptr_bytes
                    sized_any = True
                    continue
                elem_size = _DATATYPE_BYTES.get(item_dt)
                if elem_size is None:
                    return (
                        None,
                        True,
                        sanitize_text(
                            f"RECORD_LAYOUT '{rl_label}' {kw} uses unknown datatype '{item_dt}'."
                        ),
                    )
                pairs: int | None = None
                if "X" in fix_no_axis_pts:
                    pairs = fix_no_axis_pts["X"]
                elif max_pts is not None and max_pts > 0:
                    pairs = max_pts
                elif valid_item_pairs is not None:
                    pairs = valid_item_pairs
                if pairs is None:
                    return (
                        None,
                        True,
                        f"AXIS_PTS lacks positive rescale pair count for {kw}.",
                    )
                pair_elems = _bounded_mul(2, pairs)
                span = (
                    _bounded_mul(elem_size, pair_elems)
                    if pair_elems is not None
                    else None
                )
                align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
                aligned = _align_offset(offset, align)
                if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                    return (
                        None,
                        True,
                        f"AXIS_PTS {kw} byte span exceeds maximum address space.",
                    )
                offset = aligned + span
                sized_any = True
                continue

            # CHARACTERISTIC inline AXIS_RESCALE_<suffix>
            ax_i = _AXIS_SUFFIXES.index(suffix)
            ax_entry = (
                axis_entries[ax_i]
                if (axis_entries and ax_i < len(axis_entries))
                else None
            )
            if ax_entry is None or ax_entry[0] not in ("STD_AXIS", "RES_AXIS"):
                continue
            if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                aligned = _align_offset(offset, align)
                if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                    return (
                        None,
                        True,
                        f"CHARACTERISTIC pointer {kw} exceeds maximum address space.",
                    )
                offset = aligned + ptr_bytes
                sized_any = True
                continue
            elem_size = _DATATYPE_BYTES.get(item_dt)
            if elem_size is None:
                return (
                    None,
                    True,
                    sanitize_text(
                        f"RECORD_LAYOUT '{rl_label}' {kw} uses unknown datatype '{item_dt}'."
                    ),
                )
            pairs = None
            if suffix in fix_no_axis_pts:
                pairs = fix_no_axis_pts[suffix]
            elif (
                ax_entry is not None
                and ax_entry[0] == "RES_AXIS"
                and ax_entry[2]
                and axis_pts_lookup is not None
                and (module_index, ax_entry[2]) in axis_pts_lookup
            ):
                ref_pairs = axis_pts_lookup[(module_index, ax_entry[2])]
                if ref_pairs > 0:
                    pairs = ref_pairs
            if pairs is None and valid_item_pairs is not None:
                pairs = valid_item_pairs
            if pairs is None and ax_entry is not None and ax_entry[1] is not None and ax_entry[1] > 0:
                pairs = ax_entry[1]
            if pairs is None:
                return (
                    None,
                    True,
                    f"CHARACTERISTIC lacks positive rescale pair count for {kw}.",
                )
            pair_elems = _bounded_mul(2, pairs)
            span = (
                _bounded_mul(elem_size, pair_elems)
                if pair_elems is not None
                else None
            )
            align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
            aligned = _align_offset(offset, align)
            if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                return (
                    None,
                    True,
                    f"CHARACTERISTIC {kw} byte span exceeds maximum address space.",
                )
            offset = aligned + span
            sized_any = True
            continue

        if kw == "FNC_VALUES":
            if section == "AXIS_PTS":
                if has_axis_pts_or_rescale_x:
                    continue
                if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                    ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                    align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                    aligned = _align_offset(offset, align)
                    if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                        return (
                            None,
                            True,
                            "AXIS_PTS pointer FNC_VALUES exceeds maximum address space.",
                        )
                    offset = aligned + ptr_bytes
                    sized_any = True
                    continue
                elem_size = _DATATYPE_BYTES.get(item_dt)
                if elem_size is None:
                    return (
                        None,
                        True,
                        sanitize_text(
                            f"RECORD_LAYOUT '{rl_label}' FNC_VALUES uses unknown datatype '{item_dt}'."
                        ),
                    )
                pts = (
                    fix_no_axis_pts["X"]
                    if "X" in fix_no_axis_pts
                    else (max_pts if (max_pts is not None and max_pts > 0) else None)
                )
                if pts is None:
                    return (
                        None,
                        True,
                        "AXIS_PTS lacks positive point count for FNC_VALUES; byte length cannot be computed.",
                    )
                align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
                aligned = _align_offset(offset, align)
                span = _bounded_mul(elem_size, pts)
                if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                    return (
                        None,
                        True,
                        "AXIS_PTS FNC_VALUES byte span exceeds maximum address space.",
                    )
                offset = aligned + span
                sized_any = True
                continue

            # CHARACTERISTIC FNC_VALUES
            if item_addr_type in _PTR_ADDR_TYPE_BYTES:
                ptr_bytes = _PTR_ADDR_TYPE_BYTES[item_addr_type]
                align = eff_alignments.get(_PTR_ADDR_TYPE_ALIGN_KEY[item_addr_type], 1)
                aligned = _align_offset(offset, align)
                if aligned is None or aligned > MAX_ADDRESS_SPACE - ptr_bytes:
                    return (
                        None,
                        True,
                        "CHARACTERISTIC pointer FNC_VALUES exceeds maximum address space.",
                    )
                offset = aligned + ptr_bytes
                sized_any = True
                continue

            elem_size = _DATATYPE_BYTES.get(item_dt)
            if elem_size is None:
                return (
                    None,
                    True,
                    sanitize_text(
                        f"RECORD_LAYOUT '{rl_label}' FNC_VALUES uses unknown datatype '{item_dt}'."
                    ),
                )

            val_count: int | None = None
            if kind == "VALUE":
                val_count = 1
            elif kind == "VAL_BLK":
                if matrix_dims:
                    val_count = _bounded_prod(matrix_dims)
                    if val_count is None:
                        return (
                            None,
                            True,
                            "VAL_BLK MATRIX_DIM exceeds maximum address space or contains non-positive dimension.",
                        )
                elif number_val is not None and number_val > 0:
                    val_count = number_val
                else:
                    return (
                        None,
                        True,
                        "VAL_BLK lacks positive NUMBER or MATRIX_DIM; byte length cannot be computed.",
                    )
            else:
                # CURVE, MAP, CUBOID, CUBE_4, CUBE_5
                if matrix_dims:
                    val_count = _bounded_prod(matrix_dims)
                    if val_count is None:
                        return (
                            None,
                            True,
                            f"{kind} MATRIX_DIM exceeds maximum address space or contains non-positive dimension.",
                        )
                elif axis_entries:
                    resolved_dims: list[int] = []
                    for ax_i, (ax_attr, ax_desc_pts, ax_ref) in enumerate(axis_entries):
                        suffix = (
                            _AXIS_SUFFIXES[ax_i] if ax_i < len(_AXIS_SUFFIXES) else ""
                        )
                        dim: int | None = None
                        if suffix and suffix in fix_no_axis_pts:
                            dim = fix_no_axis_pts[suffix]
                        elif (
                            ax_attr == "COM_AXIS"
                            and ax_ref
                            and axis_pts_lookup is not None
                            and (module_index, ax_ref) in axis_pts_lookup
                        ):
                            ref_pts = axis_pts_lookup[(module_index, ax_ref)]
                            if ref_pts > 0:
                                dim = ref_pts
                        if dim is None and ax_desc_pts is not None and ax_desc_pts > 0:
                            dim = ax_desc_pts
                        if dim is None:
                            return (
                                None,
                                True,
                                sanitize_text(
                                    f"{kind} axis {ax_i + 1} ({ax_attr}) lacks positive point count; "
                                    f"byte length cannot be computed."
                                ),
                            )
                        resolved_dims.append(dim)
                    val_count = _bounded_prod(resolved_dims)
                    if val_count is None:
                        return (
                            None,
                            True,
                            f"{kind} axis point product exceeds maximum address space.",
                        )
                elif number_val is not None and number_val > 0:
                    val_count = number_val
                elif fix_no_axis_pts:
                    fix_vals = [
                        fix_no_axis_pts[s]
                        for s in _AXIS_SUFFIXES
                        if s in fix_no_axis_pts
                    ]
                    val_count = _bounded_prod(fix_vals) if fix_vals else None
                    if val_count is None:
                        return (
                            None,
                            True,
                            f"{kind} FIX_NO_AXIS_PTS product exceeds maximum address space.",
                        )
                else:
                    return (
                        None,
                        True,
                        f"{kind} lacks positive axis dimensions, NUMBER, or MATRIX_DIM; "
                        f"byte length cannot be computed.",
                    )

            align = eff_alignments.get(_DATATYPE_ALIGN_KEY.get(item_dt, ""), 1)
            aligned = _align_offset(offset, align)
            span = _bounded_mul(elem_size, val_count)
            if aligned is None or span is None or aligned > MAX_ADDRESS_SPACE - span:
                return (
                    None,
                    True,
                    f"{kind} FNC_VALUES byte span exceeds maximum address space.",
                )
            offset = aligned + span
            sized_any = True

    if not sized_any or offset <= 0:
        return (
            None,
            True,
            sanitize_text(
                f"RECORD_LAYOUT '{rl_label}' produced no positive byte footprint for {section}."
            ),
        )

    return (offset, False, "")


def _validate_ecu_address(
    raw_token: str,
    *,
    sec_name: str,
    sym_name: str,
    line_start: int,
    mod_name: str,
    diagnostics: list[ParserDiagnostic] | None,
) -> tuple[int | None, bool]:
    """Validate declared ECU address in ``[0, 2^64 - 1]`` and emit INVALID_ADDR on failure."""
    val = _parse_int(raw_token)
    if val is not None and 0 <= val < MAX_ADDRESS_SPACE:
        return (val, False)
    if diagnostics is not None:
        diagnostics.append(
            ParserDiagnostic(
                code="INVALID_ADDR",
                line=line_start or None,
                symbol=sym_name,
                module_name=mod_name,
                message=sanitize_text(
                    f"{sec_name} '{sym_name}' at line {line_start} declares invalid ECU address "
                    f"'{sanitize_text(raw_token, max_len=64)}'; require integer in [0, 2^64 - 1]."
                ),
            )
        )
    return (None, True)


def _parse_bit_operation_block(node: dict[str, Any]) -> str:
    """Parse canonical BIT_OPERATION child block (inline tokens and nested shift/sign sub-blocks)."""
    parts: list[str] = []
    btoks = _section_tokens(node)
    b_idx = 0
    while b_idx < len(btoks):
        btok, b_q = btoks[b_idx]
        if not b_q and btok in ("RIGHT_SHIFT", "LEFT_SHIFT"):
            if b_idx + 1 < len(btoks):
                parts.append(f"{btok} {sanitize_text(btoks[b_idx + 1][0])}")
                b_idx += 2
            else:
                parts.append(btok)
                b_idx += 1
            continue
        if not b_q and btok == "SIGN_EXTEND":
            parts.append("SIGN_EXTEND")
            b_idx += 1
            continue
        b_idx += 1

    for sub in node.get("children", []):
        sname = sanitize_text(sub.get("name", ""))
        if sname in ("RIGHT_SHIFT", "LEFT_SHIFT"):
            stoks = _section_tokens(sub)
            if stoks:
                parts.append(f"{sname} {sanitize_text(stoks[0][0])}")
            else:
                parts.append(sname)
        elif sname == "SIGN_EXTEND":
            parts.append("SIGN_EXTEND")

    return sanitize_text(" ".join(parts))


def extract_symbols(
    flat_sections: list[dict[str, Any]],
    file_lines: list[str],
    mod_common: dict[str, str],
    compu_methods_raw: dict[str, dict[str, Any]],
    record_layouts_raw: dict[str, dict[str, Any]],
    *,
    diagnostics: list[ParserDiagnostic] | None = None,
    modules_meta: list[dict[str, Any]] | None = None,
    scoped_compu: dict[tuple[int, str], dict[str, Any]] | None = None,
    scoped_layouts: dict[tuple[int, str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Extract sanitized CHARACTERISTIC, MEASUREMENT, and AXIS_PTS raw symbol dicts."""
    default_endian = sanitize_text(mod_common.get("BYTE_ORDER", ""))
    mod_common_by_idx: dict[int, dict[str, str]] = {}
    mod_alignments_by_idx: dict[int, dict[str, int]] = {}

    if modules_meta:
        for m_entry in modules_meta:
            m_i = m_entry.get("module_index")
            if isinstance(m_i, int) and not isinstance(m_i, bool):
                mc = m_entry.get("mod_common")
                if isinstance(mc, dict):
                    mod_common_by_idx[m_i] = mc
                    mod_alignments_by_idx[m_i] = _parse_mod_common_alignments(
                        mc,
                        diagnostics=diagnostics,
                        module_name=sanitize_text(m_entry.get("module_name", "")),
                    )
        default_mod_alignments = _parse_mod_common_alignments(mod_common)
    else:
        default_mod_alignments = _parse_mod_common_alignments(
            mod_common, diagnostics=diagnostics
        )

    def resolve_layout(mod_idx: int, rl_name: str) -> dict[str, Any] | None:
        if not rl_name:
            return None
        if scoped_layouts is not None:
            return scoped_layouts.get((mod_idx, rl_name))
        return record_layouts_raw.get(rl_name)

    def resolve_compu(mod_idx: int, cm_name: str) -> dict[str, Any] | None:
        if not cm_name:
            return None
        if scoped_compu is not None:
            return scoped_compu.get((mod_idx, cm_name))
        return compu_methods_raw.get(cm_name)

    # Pass 1: index AXIS_PTS point counts by (module_index, name) for same-module COM_AXIS lookup
    axis_pts_lookup: dict[tuple[int, str], int] = {}
    for sec in flat_sections:
        if sec.get("name") != "AXIS_PTS":
            continue
        toks = _section_tokens(sec)
        if len(toks) < 10:
            continue
        ax_name = sanitize_text(toks[0][0])
        if not ax_name:
            continue
        ax_mod_idx = int(sec.get("module_index", -1))
        ax_key = (ax_mod_idx, ax_name)
        if ax_key in axis_pts_lookup:
            continue
        ax_rl_name = sanitize_text(toks[4][0])
        ax_layout = resolve_layout(ax_mod_idx, ax_rl_name)
        ax_pts: int | None = None
        if ax_layout:
            fix_map = ax_layout.get("fix_no_axis_pts") or {}
            fix_x = fix_map.get("X")
            if isinstance(fix_x, int) and not isinstance(fix_x, bool) and fix_x > 0:
                ax_pts = fix_x
        if ax_pts is None:
            hdr_pts = _parse_int(toks[7][0])
            if hdr_pts is not None and hdr_pts > 0:
                ax_pts = hdr_pts
        if ax_pts is not None:
            axis_pts_lookup[ax_key] = ax_pts

    # Pass 2: extract all symbols in original file order
    symbols: list[dict[str, Any]] = []

    for sec in flat_sections:
        sec_name = sec.get("name", "")
        if sec_name not in ("CHARACTERISTIC", "MEASUREMENT", "AXIS_PTS"):
            continue

        line_start = int(sec.get("line_start", 0))
        line_end = int(sec.get("line_end", 0))
        mod_idx = int(sec.get("module_index", -1))
        mod_name = sanitize_text(sec.get("module_name", ""))
        if mod_idx in mod_common_by_idx:
            sym_mod_common = mod_common_by_idx[mod_idx]
            sym_default_endian = sanitize_text(sym_mod_common.get("BYTE_ORDER", ""))
        else:
            sym_mod_common = mod_common
            sym_default_endian = default_endian
        sym_mod_alignments = mod_alignments_by_idx.get(mod_idx, default_mod_alignments)
        toks = _section_tokens(sec)

        if sec_name == "CHARACTERISTIC":
            if len(toks) < 9:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"CHARACTERISTIC at line {line_start} has {len(toks)} tokens; require at least 9."
                            ),
                        )
                    )
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            kind = sanitize_text(toks[2][0])
            address, address_invalid = _validate_ecu_address(
                toks[3][0],
                sec_name="CHARACTERISTIC",
                sym_name=name,
                line_start=line_start,
                mod_name=mod_name,
                diagnostics=diagnostics,
            )
            record_layout = sanitize_text(toks[4][0])
            compu_method = sanitize_text(toks[6][0])
            lower_limit = sanitize_text(toks[7][0])
            upper_limit = sanitize_text(toks[8][0])

            if kind not in _KNOWN_CHAR_KINDS and diagnostics is not None:
                diagnostics.append(
                    ParserDiagnostic(
                        code="MALFORMED_BLOCK",
                        line=line_start or None,
                        symbol=name,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"CHARACTERISTIC '{name}' at line {line_start} declares unknown kind '{kind}'."
                        ),
                    )
                )

            byte_order = ""
            number_val: int | None = None
            matrix_dims: list[int] = []
            phys_unit = ""
            display_identifier = ""
            symbol_link = ""
            symbol_link_offset: int | None = None
            access = "READ_WRITE"
            virtual = False
            address_extension = 0
            address_type = "DIRECT"
            bit_mask: int | None = None
            bit_operation = ""

            idx = 9
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "BYTE_ORDER" and idx + 1 < len(toks):
                    byte_order = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "NUMBER" and idx + 1 < len(toks):
                    number_val = _parse_int(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "MATRIX_DIM":
                    matrix_dims, idx = _extract_matrix_dims(toks, idx + 1)
                    continue
                if not is_q and tok == "PHYS_UNIT" and idx + 1 < len(toks):
                    phys_unit = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "DISPLAY_IDENTIFIER" and idx + 1 < len(toks):
                    display_identifier = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "SYMBOL_LINK" and idx + 1 < len(toks):
                    symbol_link = sanitize_text(toks[idx + 1][0])
                    if idx + 2 < len(toks):
                        off_val = _parse_int(toks[idx + 2][0])
                        if off_val is not None:
                            symbol_link_offset = off_val
                            idx += 3
                            continue
                    idx += 2
                    continue
                if not is_q and tok == "READ_ONLY":
                    access = "READ_ONLY"
                    idx += 1
                    continue
                if not is_q and tok == "VIRTUAL":
                    virtual = True
                    idx += 1
                    continue
                if not is_q and tok == "CALIBRATION_ACCESS" and idx + 1 < len(toks):
                    access = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if (
                    not is_q
                    and tok in ("ECU_ADDRESS_EXTENSION", "ADDRESS_EXTENSION")
                    and idx + 1 < len(toks)
                ):
                    ext_val = _parse_int(toks[idx + 1][0])
                    if ext_val is not None:
                        address_extension = ext_val
                    idx += 2
                    continue
                if not is_q and tok == "ADDRESS_TYPE" and idx + 1 < len(toks):
                    parsed_at = sanitize_text(toks[idx + 1][0]).upper()
                    if parsed_at:
                        address_type = parsed_at
                    idx += 2
                    continue
                if not is_q and tok == "BIT_MASK" and idx + 1 < len(toks):
                    raw_bm = toks[idx + 1][0]
                    bm_val = _parse_int(raw_bm)
                    if bm_val is not None and 0 < bm_val < MAX_ADDRESS_SPACE:
                        bit_mask = bm_val
                    else:
                        bit_mask = None
                        if diagnostics is not None:
                            diagnostics.append(
                                ParserDiagnostic(
                                    code="INVALID_BIT_MASK",
                                    line=line_start or None,
                                    symbol=name,
                                    module_name=mod_name,
                                    message=sanitize_text(
                                        f"CHARACTERISTIC '{name}' at line {line_start} declares "
                                        f"invalid BIT_MASK '{sanitize_text(raw_bm, max_len=64)}'; "
                                        f"require positive integer."
                                    ),
                                )
                            )
                    idx += 2
                    continue
                if not is_q and tok == "BIT_OPERATION":
                    bo_parts: list[str] = []
                    b_idx = idx + 1
                    while b_idx < len(toks):
                        btok, b_q = toks[b_idx]
                        if not b_q and btok in ("RIGHT_SHIFT", "LEFT_SHIFT"):
                            if b_idx + 1 < len(toks):
                                bo_parts.append(
                                    f"{btok} {sanitize_text(toks[b_idx + 1][0])}"
                                )
                                b_idx += 2
                            else:
                                bo_parts.append(btok)
                                b_idx += 1
                            continue
                        if not b_q and btok == "SIGN_EXTEND":
                            bo_parts.append("SIGN_EXTEND")
                            b_idx += 1
                            continue
                        break
                    if bo_parts:
                        bit_operation = sanitize_text(" ".join(bo_parts))
                    idx = b_idx
                    continue
                idx += 1

            axes_summaries: list[str] = []
            axis_compu_refs: list[str] = []
            axis_refs_list: list[str] = []
            axis_entries: list[tuple[str, int | None, str]] = []

            for child in sec.get("children", []):
                cname = child.get("name", "")
                if cname in ("VIRTUAL_CHARACTERISTIC", "DEPENDENT_CHARACTERISTIC", "VIRTUAL"):
                    virtual = True
                elif cname == "BIT_OPERATION":
                    parsed_bo = _parse_bit_operation_block(child)
                    if parsed_bo:
                        bit_operation = parsed_bo
                elif cname == "AXIS_DESCR":
                    atoks = _section_tokens(child)
                    if len(atoks) < 4:
                        continue
                    attr = sanitize_text(atoks[0][0])
                    input_qty = sanitize_text(atoks[1][0])
                    ax_compu = sanitize_text(atoks[2][0])
                    max_pts = _parse_int(atoks[3][0])
                    ax_lo = sanitize_text(atoks[4][0]) if len(atoks) >= 5 else ""
                    ax_hi = sanitize_text(atoks[5][0]) if len(atoks) >= 6 else ""

                    ax_ref = ""
                    a_idx = 6 if len(atoks) >= 6 else len(atoks)
                    while a_idx < len(atoks):
                        atok, a_is_q = atoks[a_idx]
                        if (
                            not a_is_q
                            and atok in ("AXIS_PTS_REF", "CURVE_AXIS_REF")
                            and a_idx + 1 < len(atoks)
                        ):
                            ax_ref = sanitize_text(atoks[a_idx + 1][0])
                            a_idx += 2
                            continue
                        a_idx += 1

                    pts_txt = str(max_pts) if max_pts is not None else "?"
                    summary = f"{attr} {input_qty} [{pts_txt} pts, {ax_lo}..{ax_hi}] ({ax_compu})"
                    if ax_ref:
                        summary = f"{summary} ref={ax_ref}"
                        axis_refs_list.append(ax_ref)
                    axes_summaries.append(sanitize_text(summary))

                    if ax_compu and ax_compu != "NO_COMPU_METHOD":
                        axis_compu_refs.append(ax_compu)
                    valid_pts = max_pts if (max_pts is not None and max_pts > 0) else None
                    axis_entries.append((attr, valid_pts, ax_ref))

            layout_info = resolve_layout(mod_idx, record_layout)
            fnc_dt = _layout_field_datatype(layout_info, "FNC_VALUES")

            if kind == "ASCII":
                datatype = "ASCII"
            elif fnc_dt:
                datatype = fnc_dt
            else:
                datatype = record_layout

            length, size_unknown, size_reason = compute_symbol_byte_length(
                "CHARACTERISTIC",
                kind,
                layout_info,
                datatype=datatype,
                address_type=address_type,
                virtual=virtual,
                number_val=number_val,
                matrix_dims=matrix_dims or None,
                axis_entries=axis_entries or None,
                axis_pts_lookup=axis_pts_lookup,
                module_index=mod_idx,
                mod_common_alignments=sym_mod_alignments,
                record_layout_name=record_layout,
            )

            cm_info = resolve_compu(mod_idx, compu_method)
            unit = phys_unit or sanitize_text((cm_info or {}).get("unit", ""))
            endian = (
                byte_order
                or (layout_info.get("byte_order", "") if layout_info else "")
                or sym_default_endian
            )

            symbols.append(
                {
                    "name": name,
                    "section": "CHARACTERISTIC",
                    "kind": kind,
                    "address": address,
                    "address_invalid": address_invalid,
                    "length": length,
                    "size_unknown": size_unknown,
                    "size_reason": size_reason,
                    "datatype": datatype,
                    "unit": unit,
                    "lower_limit": lower_limit,
                    "upper_limit": upper_limit,
                    "compu_method": compu_method,
                    "record_layout": record_layout,
                    "endian": endian,
                    "access": access,
                    "virtual": virtual,
                    "symbol_link": symbol_link,
                    "symbol_link_offset": symbol_link_offset,
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": tuple(axes_summaries),
                    "axis_descr_count": len(axis_entries),
                    "axis_compu_refs": tuple(axis_compu_refs),
                    "axis_refs": tuple(_dedup_ordered(axis_refs_list)),
                    "module_index": mod_idx,
                    "module_name": mod_name,
                    "address_extension": address_extension,
                    "address_type": address_type,
                    "bit_mask": bit_mask,
                    "bit_operation": bit_operation,
                    "line_start": line_start,
                    "line_end": line_end,
                    "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                }
            )

        elif sec_name == "MEASUREMENT":
            if len(toks) < 8:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"MEASUREMENT at line {line_start} has {len(toks)} tokens; require at least 8."
                            ),
                        )
                    )
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            datatype = sanitize_text(toks[2][0])
            compu_method = sanitize_text(toks[3][0])
            lower_limit = sanitize_text(toks[6][0])
            upper_limit = sanitize_text(toks[7][0])

            if datatype not in _DATATYPE_BYTES and diagnostics is not None:
                diagnostics.append(
                    ParserDiagnostic(
                        code="MALFORMED_BLOCK",
                        line=line_start or None,
                        symbol=name,
                        module_name=mod_name,
                        message=sanitize_text(
                            f"MEASUREMENT '{name}' at line {line_start} declares unknown datatype '{datatype}'."
                        ),
                    )
                )

            address = None
            address_invalid = False
            byte_order = ""
            array_size: int | None = None
            matrix_dims = []
            phys_unit = ""
            display_identifier = ""
            symbol_link = ""
            symbol_link_offset = None
            access = "READ_ONLY"
            virtual = False
            address_extension = 0
            address_type = "DIRECT"
            bit_mask = None
            bit_operation = ""

            idx = 8
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "ECU_ADDRESS" and idx + 1 < len(toks):
                    address, address_invalid = _validate_ecu_address(
                        toks[idx + 1][0],
                        sec_name="MEASUREMENT",
                        sym_name=name,
                        line_start=line_start,
                        mod_name=mod_name,
                        diagnostics=diagnostics,
                    )
                    idx += 2
                    continue
                if not is_q and tok == "BYTE_ORDER" and idx + 1 < len(toks):
                    byte_order = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "ARRAY_SIZE" and idx + 1 < len(toks):
                    parsed_arr = _parse_int(toks[idx + 1][0])
                    array_size = parsed_arr if parsed_arr is not None else 0
                    idx += 2
                    continue
                if not is_q and tok == "MATRIX_DIM":
                    matrix_dims, idx = _extract_matrix_dims(toks, idx + 1)
                    continue
                if (
                    not is_q
                    and tok in ("ECU_ADDRESS_EXTENSION", "ADDRESS_EXTENSION")
                    and idx + 1 < len(toks)
                ):
                    ext_val = _parse_int(toks[idx + 1][0])
                    if ext_val is not None:
                        address_extension = ext_val
                    idx += 2
                    continue
                if not is_q and tok == "ADDRESS_TYPE" and idx + 1 < len(toks):
                    parsed_at = sanitize_text(toks[idx + 1][0]).upper()
                    if parsed_at:
                        address_type = parsed_at
                    idx += 2
                    continue
                if not is_q and tok == "BIT_MASK" and idx + 1 < len(toks):
                    raw_bm = toks[idx + 1][0]
                    bm_val = _parse_int(raw_bm)
                    if bm_val is not None and 0 < bm_val < MAX_ADDRESS_SPACE:
                        bit_mask = bm_val
                    else:
                        bit_mask = None
                        if diagnostics is not None:
                            diagnostics.append(
                                ParserDiagnostic(
                                    code="INVALID_BIT_MASK",
                                    line=line_start or None,
                                    symbol=name,
                                    module_name=mod_name,
                                    message=sanitize_text(
                                        f"MEASUREMENT '{name}' at line {line_start} declares "
                                        f"invalid BIT_MASK '{sanitize_text(raw_bm, max_len=64)}'; "
                                        f"require positive integer."
                                    ),
                                )
                            )
                    idx += 2
                    continue
                if not is_q and tok == "BIT_OPERATION":
                    bo_parts = []
                    b_idx = idx + 1
                    while b_idx < len(toks):
                        btok, b_q = toks[b_idx]
                        if not b_q and btok in ("RIGHT_SHIFT", "LEFT_SHIFT"):
                            if b_idx + 1 < len(toks):
                                bo_parts.append(
                                    f"{btok} {sanitize_text(toks[b_idx + 1][0])}"
                                )
                                b_idx += 2
                            else:
                                bo_parts.append(btok)
                                b_idx += 1
                            continue
                        if not b_q and btok == "SIGN_EXTEND":
                            bo_parts.append("SIGN_EXTEND")
                            b_idx += 1
                            continue
                        break
                    if bo_parts:
                        bit_operation = sanitize_text(" ".join(bo_parts))
                    idx = b_idx
                    continue
                if not is_q and tok == "PHYS_UNIT" and idx + 1 < len(toks):
                    phys_unit = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "DISPLAY_IDENTIFIER" and idx + 1 < len(toks):
                    display_identifier = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "SYMBOL_LINK" and idx + 1 < len(toks):
                    symbol_link = sanitize_text(toks[idx + 1][0])
                    if idx + 2 < len(toks):
                        off_val = _parse_int(toks[idx + 2][0])
                        if off_val is not None:
                            symbol_link_offset = off_val
                            idx += 3
                            continue
                    idx += 2
                    continue
                if not is_q and tok == "READ_WRITE":
                    access = "READ_WRITE"
                    idx += 1
                    continue
                if not is_q and tok == "VIRTUAL":
                    virtual = True
                    idx += 1
                    continue
                idx += 1

            for child in sec.get("children", []):
                cname = child.get("name", "")
                if cname == "VIRTUAL":
                    virtual = True
                elif cname == "BIT_OPERATION":
                    parsed_bo = _parse_bit_operation_block(child)
                    if parsed_bo:
                        bit_operation = parsed_bo

            length, size_unknown, size_reason = compute_symbol_byte_length(
                "MEASUREMENT",
                "MEASUREMENT",
                None,
                datatype=datatype,
                address_type=address_type,
                virtual=virtual,
                matrix_dims=matrix_dims or None,
                array_size=array_size,
                module_index=mod_idx,
                mod_common_alignments=sym_mod_alignments,
            )

            cm_info = resolve_compu(mod_idx, compu_method)
            unit = phys_unit or sanitize_text((cm_info or {}).get("unit", ""))
            endian = byte_order or sym_default_endian

            symbols.append(
                {
                    "name": name,
                    "section": "MEASUREMENT",
                    "kind": "MEASUREMENT",
                    "address": address,
                    "address_invalid": address_invalid,
                    "length": length,
                    "size_unknown": size_unknown,
                    "size_reason": size_reason,
                    "datatype": datatype,
                    "unit": unit,
                    "lower_limit": lower_limit,
                    "upper_limit": upper_limit,
                    "compu_method": compu_method,
                    "record_layout": "",
                    "endian": endian,
                    "access": access,
                    "virtual": virtual,
                    "symbol_link": symbol_link,
                    "symbol_link_offset": symbol_link_offset,
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": (),
                    "axis_compu_refs": (),
                    "axis_refs": (),
                    "module_index": mod_idx,
                    "module_name": mod_name,
                    "address_extension": address_extension,
                    "address_type": address_type,
                    "bit_mask": bit_mask,
                    "bit_operation": bit_operation,
                    "line_start": line_start,
                    "line_end": line_end,
                    "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                }
            )

        elif sec_name == "AXIS_PTS":
            if len(toks) < 10:
                if diagnostics is not None:
                    raw_sym = sanitize_text(toks[0][0]) if toks else ""
                    diagnostics.append(
                        ParserDiagnostic(
                            code="MALFORMED_BLOCK",
                            line=line_start or None,
                            symbol=raw_sym,
                            module_name=mod_name,
                            message=sanitize_text(
                                f"AXIS_PTS at line {line_start} has {len(toks)} tokens; require at least 10."
                            ),
                        )
                    )
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            address, address_invalid = _validate_ecu_address(
                toks[2][0],
                sec_name="AXIS_PTS",
                sym_name=name,
                line_start=line_start,
                mod_name=mod_name,
                diagnostics=diagnostics,
            )
            input_qty = sanitize_text(toks[3][0])
            record_layout = sanitize_text(toks[4][0])
            compu_method = sanitize_text(toks[6][0])
            max_pts = _parse_int(toks[7][0])
            lower_limit = sanitize_text(toks[8][0])
            upper_limit = sanitize_text(toks[9][0])

            byte_order = ""
            phys_unit = ""
            display_identifier = ""
            symbol_link = ""
            symbol_link_offset = None
            access = "READ_WRITE"
            address_extension = 0
            address_type = "DIRECT"

            idx = 10
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "BYTE_ORDER" and idx + 1 < len(toks):
                    byte_order = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "PHYS_UNIT" and idx + 1 < len(toks):
                    phys_unit = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "DISPLAY_IDENTIFIER" and idx + 1 < len(toks):
                    display_identifier = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "SYMBOL_LINK" and idx + 1 < len(toks):
                    symbol_link = sanitize_text(toks[idx + 1][0])
                    if idx + 2 < len(toks):
                        off_val = _parse_int(toks[idx + 2][0])
                        if off_val is not None:
                            symbol_link_offset = off_val
                            idx += 3
                            continue
                    idx += 2
                    continue
                if not is_q and tok == "READ_ONLY":
                    access = "READ_ONLY"
                    idx += 1
                    continue
                if not is_q and tok == "CALIBRATION_ACCESS" and idx + 1 < len(toks):
                    access = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if (
                    not is_q
                    and tok in ("ECU_ADDRESS_EXTENSION", "ADDRESS_EXTENSION")
                    and idx + 1 < len(toks)
                ):
                    ext_val = _parse_int(toks[idx + 1][0])
                    if ext_val is not None:
                        address_extension = ext_val
                    idx += 2
                    continue
                if not is_q and tok == "ADDRESS_TYPE" and idx + 1 < len(toks):
                    parsed_at = sanitize_text(toks[idx + 1][0]).upper()
                    if parsed_at:
                        address_type = parsed_at
                    idx += 2
                    continue
                idx += 1

            layout_info = resolve_layout(mod_idx, record_layout)
            ax_dt = (
                _layout_field_datatype(layout_info, "AXIS_PTS_X")
                or _layout_field_datatype(layout_info, "AXIS_RESCALE_X")
                or _layout_field_datatype(layout_info, "FNC_VALUES")
            )
            datatype = ax_dt if ax_dt else record_layout

            length, size_unknown, size_reason = compute_symbol_byte_length(
                "AXIS_PTS",
                "AXIS_PTS",
                layout_info,
                datatype=datatype,
                address_type=address_type,
                virtual=False,
                module_index=mod_idx,
                mod_common_alignments=sym_mod_alignments,
                max_pts=max_pts,
                record_layout_name=record_layout,
            )

            cm_info = resolve_compu(mod_idx, compu_method)
            unit = phys_unit or sanitize_text((cm_info or {}).get("unit", ""))
            endian = (
                byte_order
                or (layout_info.get("byte_order", "") if layout_info else "")
                or sym_default_endian
            )
            axes_tuple = (
                (sanitize_text(f"AXIS_PTS {input_qty} [{max_pts} pts]"),)
                if max_pts is not None
                else ()
            )

            symbols.append(
                {
                    "name": name,
                    "section": "AXIS_PTS",
                    "kind": "AXIS_PTS",
                    "address": address,
                    "address_invalid": address_invalid,
                    "length": length,
                    "size_unknown": size_unknown,
                    "size_reason": size_reason,
                    "datatype": datatype,
                    "unit": unit,
                    "lower_limit": lower_limit,
                    "upper_limit": upper_limit,
                    "compu_method": compu_method,
                    "record_layout": record_layout,
                    "endian": endian,
                    "access": access,
                    "virtual": False,
                    "symbol_link": symbol_link,
                    "symbol_link_offset": symbol_link_offset,
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": axes_tuple,
                    "axis_compu_refs": (),
                    "axis_refs": (),
                    "module_index": mod_idx,
                    "module_name": mod_name,
                    "address_extension": address_extension,
                    "address_type": address_type,
                    "bit_mask": None,
                    "bit_operation": "",
                    "line_start": line_start,
                    "line_end": line_end,
                    "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                }
            )

    return symbols


def _extract_name_list(node: dict[str, Any]) -> list[str]:
    """Extract sanitized identifier tokens from a membership child block."""
    return _dedup_ordered([sanitize_text(tok) for tok, _ in _section_tokens(node)])


def extract_hierarchy(
    flat_sections: list[dict[str, Any]],
    *,
    scoped_maps_out: dict[str, dict[tuple[int, str], list[str]]] | None = None,
) -> tuple[
    list[HierarchyNode],
    list[HierarchyNode],
    dict[str, list[str]],
    dict[str, list[str]],
]:
    """Extract GROUP and FUNCTION hierarchies and module-scoped reverse symbol maps."""
    groups: list[HierarchyNode] = []
    functions: list[HierarchyNode] = []
    sym_groups: dict[str, list[str]] = {}
    sym_funcs: dict[str, list[str]] = {}
    scoped_sym_groups: dict[tuple[int, str], list[str]] = {}
    scoped_sym_funcs: dict[tuple[int, str], list[str]] = {}

    for sec in flat_sections:
        sec_name = sec.get("name", "")
        if sec_name not in ("GROUP", "FUNCTION"):
            continue

        toks = _section_tokens(sec)
        if not toks:
            continue

        name = sanitize_text(toks[0][0])
        if not name:
            continue
        description = sanitize_text(toks[1][0]) if len(toks) >= 2 else ""
        is_root = any(tok == "ROOT" and not is_q for tok, is_q in toks[2:])
        mod_idx = int(sec.get("module_index", -1))
        mod_name = sanitize_text(sec.get("module_name", ""))

        children: list[str] = []
        def_chars: list[str] = []
        ref_chars: list[str] = []
        in_meas: list[str] = []
        out_meas: list[str] = []
        ref_meas: list[str] = []

        for child in sec.get("children", []):
            cname = child.get("name", "")
            items = _extract_name_list(child)
            if cname in ("SUB_GROUP", "SUB_FUNCTION"):
                children.extend(items)
            elif cname == "DEF_CHARACTERISTIC":
                def_chars.extend(items)
            elif cname == "REF_CHARACTERISTIC":
                ref_chars.extend(items)
            elif cname == "IN_MEASUREMENT":
                in_meas.extend(items)
            elif cname == "OUT_MEASUREMENT":
                out_meas.extend(items)
            elif cname in ("REF_MEASUREMENT", "LOC_MEASUREMENT"):
                ref_meas.extend(items)

        children = _dedup_ordered(children)
        def_chars = _dedup_ordered(def_chars)
        ref_chars = _dedup_ordered(ref_chars)
        in_meas = _dedup_ordered(in_meas)
        out_meas = _dedup_ordered(out_meas)
        ref_meas = _dedup_ordered(ref_meas)

        node = HierarchyNode(
            kind=sec_name,
            name=name,
            description=description,
            is_root=is_root,
            children=tuple(children),
            def_chars=tuple(def_chars),
            ref_chars=tuple(ref_chars),
            in_meas=tuple(in_meas),
            out_meas=tuple(out_meas),
            ref_meas=tuple(ref_meas),
            line_start=int(sec.get("line_start", 0)),
            line_end=int(sec.get("line_end", 0)),
            module_name=mod_name,
            module_index=mod_idx,
        )

        members = _dedup_ordered(
            [*def_chars, *ref_chars, *in_meas, *out_meas, *ref_meas]
        )
        if sec_name == "GROUP":
            groups.append(node)
            for sym in members:
                bucket = sym_groups.setdefault(sym, [])
                if name not in bucket:
                    bucket.append(name)
                s_bucket = scoped_sym_groups.setdefault((mod_idx, sym), [])
                if name not in s_bucket:
                    s_bucket.append(name)
        else:
            functions.append(node)
            for sym in members:
                bucket = sym_funcs.setdefault(sym, [])
                if name not in bucket:
                    bucket.append(name)
                s_bucket = scoped_sym_funcs.setdefault((mod_idx, sym), [])
                if name not in s_bucket:
                    s_bucket.append(name)

    if scoped_maps_out is not None:
        scoped_maps_out["sym_groups"] = scoped_sym_groups
        scoped_maps_out["sym_funcs"] = scoped_sym_funcs

    return (groups, functions, sym_groups, sym_funcs)


def extract_protocol(
    flat_sections: list[dict[str, Any]],
    section_counts: dict[str, int],
) -> ProtocolReport:
    """Extract A2ML, IF_DATA, XCP-on-CAN, DAQ, EVENT, and ASAP2 1.7 protocol inventory."""
    has_a2ml = section_counts.get("A2ML", 0) > 0 or any(
        sec.get("name") == "A2ML" for sec in flat_sections
    )
    if_data_count = section_counts.get(
        "IF_DATA",
        sum(1 for sec in flat_sections if sec.get("name") == "IF_DATA"),
    )

    protocol_layer = ""
    xcp_can: dict[str, str] = {}
    daq_summary = ""
    events: list[str] = []
    typedef_count = 0
    instance_count = 0
    blob_count = 0
    transformer_count = 0
    advanced_items: list[dict[str, Any]] = []

    for sec in flat_sections:
        sec_name = sec.get("name", "")

        if sec_name == "PROTOCOL_LAYER" and not protocol_layer:
            toks = _section_tokens(sec)
            if (
                len(toks) >= 10
                and _parse_int(toks[0][0]) is not None
                and _parse_int(toks[8][0]) is not None
                and _parse_int(toks[9][0]) is not None
            ):
                ver = sanitize_text(toks[0][0])
                max_cto = sanitize_text(toks[8][0])
                max_dto = sanitize_text(toks[9][0])
                parts = [f"XCP {ver}", f"MAX_CTO={max_cto}", f"MAX_DTO={max_dto}"]
                for tok, is_q in toks[10:]:
                    if not is_q and (
                        tok.startswith("BYTE_ORDER_")
                        or tok.startswith("ADDRESS_GRANULARITY_")
                    ):
                        parts.append(sanitize_text(tok))
                protocol_layer = sanitize_text(", ".join(parts), max_len=256)
            elif toks:
                protocol_layer = sanitize_text(
                    " ".join(t for t, _ in toks[:16]), max_len=256
                )

        elif sec_name in ("XCP_ON_CAN", "CAN_PARAMETERS"):
            toks = _section_tokens(sec)
            idx = 0
            if toks and not toks[0][1] and toks[0][0] not in _XCP_CAN_KEYS:
                if _parse_int(toks[0][0]) is not None and "VERSION" not in xcp_can:
                    xcp_can["VERSION"] = sanitize_text(toks[0][0])
                    idx = 1
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok in _XCP_CAN_KEYS and idx + 1 < len(toks):
                    key = sanitize_text(tok)
                    raw_val = sanitize_text(toks[idx + 1][0])
                    if key == "BAUDRATE":
                        br_val = _parse_int(raw_val)
                        if br_val is not None:
                            if raw_val.startswith(("0x", "0X")):
                                xcp_can[key] = f"{br_val:,} bps ({raw_val})"
                            else:
                                xcp_can[key] = f"{br_val:,} bps"
                        else:
                            xcp_can[key] = raw_val
                    else:
                        xcp_can[key] = raw_val
                    idx += 2
                    continue
                idx += 1

        elif sec_name == "DAQ" and not daq_summary:
            toks = _section_tokens(sec)
            if len(toks) >= 4:
                daq_summary = sanitize_text(
                    f"{toks[0][0]}, MAX_DAQ={toks[1][0]}, "
                    f"MAX_EVENT={toks[2][0]}, MIN_DAQ={toks[3][0]}",
                    max_len=256,
                )
            elif toks:
                daq_summary = sanitize_text(
                    " ".join(t for t, _ in toks[:12]), max_len=256
                )

        elif sec_name == "EVENT":
            toks = _section_tokens(sec)
            if len(toks) >= 4:
                ev_name = sanitize_text(toks[0][0])
                ev_ch = sanitize_text(toks[2][0])
                ev_dir = sanitize_text(toks[3][0])
                if len(toks) >= 7:
                    ev_cycle = sanitize_text(toks[5][0])
                    ev_unit = sanitize_text(toks[6][0])
                    events.append(
                        sanitize_text(
                            f"{ev_name} (ch={ev_ch}, {ev_dir}, cycle={ev_cycle}x10^{ev_unit})"
                        )
                    )
                else:
                    events.append(sanitize_text(f"{ev_name} (ch={ev_ch}, {ev_dir})"))
            elif toks:
                events.append(
                    sanitize_text(" ".join(t for t, _ in toks[:6]), max_len=128)
                )

        elif sec_name.startswith("TYPEDEF_") or sec_name in (
            "INSTANCE",
            "BLOB",
            "TRANSFORMER",
            "OVERWRITE",
        ):
            toks = _section_tokens(sec)
            item_name = sanitize_text(toks[0][0]) if toks else ""
            item_desc = (
                ""
                if sec_name == "OVERWRITE"
                else (sanitize_text(toks[1][0]) if len(toks) >= 2 else "")
            )
            mod_idx = int(sec.get("module_index", -1))
            mod_name = sanitize_text(sec.get("module_name", ""))

            typedef_refs_list: list[str] = []
            compu_refs_list: list[str] = []
            layout_refs_list: list[str] = []
            item_addr: int | None = None
            item_size: int | None = None
            item_addr_ext: int = 0
            item_read_only: bool = False
            item_char_kind: str = ""
            item_elem_count: int | None = None

            if sec_name == "TYPEDEF_CHARACTERISTIC":
                if len(toks) >= 3:
                    item_char_kind = sanitize_text(toks[2][0]).upper()
                if len(toks) >= 4:
                    rl_ref = sanitize_text(toks[3][0])
                    if rl_ref:
                        layout_refs_list.append(rl_ref)
                if len(toks) >= 6:
                    cm_ref = sanitize_text(toks[5][0])
                    if cm_ref and cm_ref != "NO_COMPU_METHOD":
                        compu_refs_list.append(cm_ref)
                td_num: int | None = None
                td_dims: list[int] = []
                idx_tc = 6
                while idx_tc < len(toks):
                    t_v, t_q = toks[idx_tc]
                    if not t_q and t_v == "NUMBER" and idx_tc + 1 < len(toks):
                        n_val = _parse_int(toks[idx_tc + 1][0])
                        if n_val is not None and n_val > 0:
                            td_num = n_val
                        idx_tc += 2
                        continue
                    if not t_q and t_v == "MATRIX_DIM":
                        idx_tc += 1
                        while idx_tc < len(toks):
                            dv = _parse_int(toks[idx_tc][0])
                            if dv is None or dv <= 0:
                                break
                            td_dims.append(dv)
                            idx_tc += 1
                        continue
                    if not t_q and t_v == "READ_ONLY":
                        item_read_only = True
                    idx_tc += 1
                if td_dims:
                    prod = 1
                    for dv in td_dims:
                        prod *= dv
                    if 0 < prod <= MAX_ADDRESS_SPACE:
                        item_elem_count = prod
                elif td_num is not None and td_num <= MAX_ADDRESS_SPACE:
                    item_elem_count = td_num
                for child in sec.get("children", []):
                    if child.get("name") == "AXIS_DESCR":
                        atoks = _section_tokens(child)
                        if len(atoks) >= 3:
                            ax_cm = sanitize_text(atoks[2][0])
                            if ax_cm and ax_cm != "NO_COMPU_METHOD":
                                compu_refs_list.append(ax_cm)

            elif sec_name == "TYPEDEF_MEASUREMENT":
                td_dt = sanitize_text(toks[2][0]).upper() if len(toks) >= 3 else ""
                if len(toks) >= 4:
                    cm_ref = sanitize_text(toks[3][0])
                    if cm_ref and cm_ref != "NO_COMPU_METHOD":
                        compu_refs_list.append(cm_ref)
                td_dims_m: list[int] = []
                td_arr_sz: int | None = None
                idx_tm = 4
                while idx_tm < len(toks):
                    t_v, t_q = toks[idx_tm]
                    if not t_q and t_v == "ARRAY_SIZE" and idx_tm + 1 < len(toks):
                        av = _parse_int(toks[idx_tm + 1][0])
                        if av is not None and av > 0:
                            td_arr_sz = av
                        idx_tm += 2
                        continue
                    if not t_q and t_v == "MATRIX_DIM":
                        idx_tm += 1
                        while idx_tm < len(toks):
                            dv = _parse_int(toks[idx_tm][0])
                            if dv is None or dv <= 0:
                                break
                            td_dims_m.append(dv)
                            idx_tm += 1
                        continue
                    if not t_q and t_v == "READ_WRITE":
                        item_read_only = False
                    idx_tm += 1
                dt_w = _DATATYPE_BYTES.get(td_dt)
                if dt_w is not None:
                    cnt = 1
                    if td_dims_m:
                        for dv in td_dims_m:
                            cnt *= dv
                    elif td_arr_sz is not None:
                        cnt = td_arr_sz
                    total_sz = dt_w * cnt
                    if 0 < total_sz <= MAX_ADDRESS_SPACE:
                        item_size = total_sz

            elif sec_name == "TYPEDEF_AXIS":
                if len(toks) >= 4:
                    rl_ref = sanitize_text(toks[3][0])
                    if rl_ref:
                        layout_refs_list.append(rl_ref)
                if len(toks) >= 6:
                    cm_ref = sanitize_text(toks[5][0])
                    if cm_ref and cm_ref != "NO_COMPU_METHOD":
                        compu_refs_list.append(cm_ref)

            elif sec_name == "TYPEDEF_BLOB":
                if len(toks) >= 3:
                    sz = _parse_int(toks[2][0])
                    if sz is not None and 0 < sz <= MAX_ADDRESS_SPACE:
                        item_size = sz

            elif sec_name == "TYPEDEF_STRUCTURE":
                if len(toks) >= 3:
                    sz = _parse_int(toks[2][0])
                    if sz is not None and 0 < sz <= MAX_ADDRESS_SPACE:
                        item_size = sz
                for child in sec.get("children", []):
                    if child.get("name") == "STRUCTURE_COMPONENT":
                        ctoks = _section_tokens(child)
                        if len(ctoks) >= 2:
                            td_ref = sanitize_text(ctoks[1][0])
                            if td_ref:
                                typedef_refs_list.append(td_ref)

            elif sec_name == "INSTANCE":
                if len(toks) >= 3:
                    td_ref = sanitize_text(toks[2][0])
                    if td_ref:
                        typedef_refs_list.append(td_ref)
                if len(toks) >= 4:
                    a_val = _parse_int(toks[3][0])
                    if a_val is not None and 0 <= a_val < MAX_ADDRESS_SPACE:
                        item_addr = a_val
                inst_dims: list[int] = []
                idx_i = 3 if item_addr is None else 4
                while idx_i < len(toks):
                    t_v, t_q = toks[idx_i]
                    if not t_q and t_v == "ECU_ADDRESS" and item_addr is None and idx_i + 1 < len(toks):
                        a_val = _parse_int(toks[idx_i + 1][0])
                        if a_val is not None and 0 <= a_val < MAX_ADDRESS_SPACE:
                            item_addr = a_val
                        idx_i += 2
                        continue
                    if not t_q and t_v == "ECU_ADDRESS_EXTENSION" and idx_i + 1 < len(toks):
                        e_val = _parse_int(toks[idx_i + 1][0])
                        if e_val is not None and 0 <= e_val <= 0xFFFF:
                            item_addr_ext = e_val
                        idx_i += 2
                        continue
                    if not t_q and t_v == "MATRIX_DIM":
                        idx_i += 1
                        while idx_i < len(toks):
                            dv = _parse_int(toks[idx_i][0])
                            if dv is None or dv <= 0:
                                break
                            inst_dims.append(dv)
                            idx_i += 1
                        continue
                    if not t_q and t_v == "READ_ONLY":
                        item_read_only = True
                    idx_i += 1
                if inst_dims:
                    prod = 1
                    for dv in inst_dims:
                        prod *= dv
                    if 0 < prod <= MAX_ADDRESS_SPACE:
                        item_elem_count = prod

            elif sec_name == "BLOB":
                if len(toks) >= 3:
                    a_val = _parse_int(toks[2][0])
                    if a_val is not None and 0 <= a_val < MAX_ADDRESS_SPACE:
                        item_addr = a_val
                if len(toks) >= 4:
                    sz = _parse_int(toks[3][0])
                    if sz is not None and 0 < sz <= MAX_ADDRESS_SPACE:
                        item_size = sz
                idx_b = 4
                while idx_b < len(toks):
                    t_v, t_q = toks[idx_b]
                    if not t_q and t_v == "ECU_ADDRESS_EXTENSION" and idx_b + 1 < len(toks):
                        e_val = _parse_int(toks[idx_b + 1][0])
                        if e_val is not None and 0 <= e_val <= 0xFFFF:
                            item_addr_ext = e_val
                        idx_b += 2
                        continue
                    if not t_q and t_v == "READ_ONLY":
                        item_read_only = True
                    idx_b += 1

            elif sec_name == "OVERWRITE":
                # OVERWRITE <Name> <AxisNumber> [CONVERSION <CM>] ...
                idx_o = 2
                while idx_o < len(toks):
                    t_v, t_q = toks[idx_o]
                    if not t_q and t_v == "CONVERSION" and idx_o + 1 < len(toks):
                        cm_ref = sanitize_text(toks[idx_o + 1][0])
                        if cm_ref and cm_ref != "NO_COMPU_METHOD":
                            compu_refs_list.append(cm_ref)
                        idx_o += 2
                        continue
                    if not t_q and t_v == "RECORD_LAYOUT" and idx_o + 1 < len(toks):
                        rl_ref = sanitize_text(toks[idx_o + 1][0])
                        if rl_ref:
                            layout_refs_list.append(rl_ref)
                        idx_o += 2
                        continue
                    idx_o += 1

            if sec_name.startswith("TYPEDEF_"):
                typedef_count += 1
            elif sec_name == "INSTANCE":
                instance_count += 1
            elif sec_name == "BLOB":
                blob_count += 1
            elif sec_name == "TRANSFORMER":
                transformer_count += 1

            td_refs_tuple = tuple(_dedup_ordered(typedef_refs_list))
            cm_refs_tuple = tuple(_dedup_ordered(compu_refs_list))
            rl_refs_tuple = tuple(_dedup_ordered(layout_refs_list))

            advanced_items.append(
                {
                    "kind": sanitize_text(sec_name),
                    "name": item_name,
                    "description": item_desc,
                    "line": int(sec.get("line_start", 0)),
                    "module_index": mod_idx,
                    "module_name": mod_name,
                    "typedef_ref": td_refs_tuple[0] if td_refs_tuple else "",
                    "typedef_refs": td_refs_tuple,
                    "compu_refs": cm_refs_tuple,
                    "layout_refs": rl_refs_tuple,
                    "address": item_addr,
                    "size": item_size,
                    "address_extension": item_addr_ext,
                    "read_only": item_read_only,
                    "char_kind": item_char_kind,
                    "elem_count": item_elem_count,
                }
            )

    return ProtocolReport(
        has_a2ml=has_a2ml,
        if_data_count=int(if_data_count),
        protocol_layer=protocol_layer,
        xcp_can=xcp_can,
        daq_summary=daq_summary,
        events=tuple(events),
        typedef_count=typedef_count,
        instance_count=instance_count,
        blob_count=blob_count,
        transformer_count=transformer_count,
        advanced_items=tuple(advanced_items),
    )
