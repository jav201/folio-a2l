"""Pure-Python ASAP2 A2L comment stripper, section tree parser, and domain extractors."""

from __future__ import annotations

import math
import re
from typing import Any

from folio_a2l.model import (
    MAX_ADDRESS_SPACE,
    MAX_PARSE_ERRORS,
    MAX_SECTION_DEPTH,
    MAX_SNIPPET_CHARS,
    MAX_SNIPPET_LINES,
    HierarchyNode,
    ProtocolReport,
    sanitize_text,
)

# Single-pass comment scanner regexes (zero backtracking, O(N) linear)
_COMMENT_START_RE = re.compile(r'"|/\*|//')
_STRING_END_RE = re.compile(r'\\.|"', re.DOTALL)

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


_MAX_PARSED_INT_DIGITS: int = 32
_MIN_PARSED_INT: int = -(1 << 63)
_MAX_PARSED_INT: int = (1 << 64) - 1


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


def strip_a2l_comments(text: str) -> tuple[str, list[tuple[int | None, str]]]:
    """Strip ``/* ... */`` and ``// ...`` comments outside double-quoted strings.

    Single-pass O(N) scanner honoring ``\\"`` and ``\\\\`` escapes, preserving
    newline counts for 1-based line accuracy, replacing inline block comments
    with a single space for token separation, and reporting unterminated block
    comments with their 1-based opening line number.
    """
    out: list[str] = []
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    errors: list[tuple[int | None, str]] = []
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
            scan = start + 1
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
        else:  # "/*"
            end = text.find("*/", start + 2)
            if end == -1:
                errors.append((line, "Unterminated block comment"))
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

    return ("".join(out), errors)


def _scan_line_directives(
    line: str,
    in_string: bool,
) -> tuple[list[tuple[int, int, str, str]], bool]:
    """Scan a single line for unquoted ``/begin <NAME>`` and ``/end <NAME>`` directives."""
    events: list[tuple[int, int, str, str]] = []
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

        if ch == "/" and (i == 0 or line[i - 1].isspace() or line[i - 1] == '"'):
            kind = ""
            kw_end = i
            if line.startswith("/begin", i) and (
                i + 6 == n or line[i + 6] in " \t"
            ):
                kind = "begin"
                kw_end = i + 6
            elif line.startswith("/end", i) and (
                i + 4 == n or line[i + 4] in " \t"
            ):
                kind = "end"
                kw_end = i + 4

            if kind:
                j = kw_end
                while j < n and line[j] in " \t":
                    j += 1
                name_start = j
                while j < n and not line[j].isspace() and line[j] != '"':
                    j += 1
                raw_name = line[name_start:j]
                events.append((i, j, kind, raw_name))
                i = j
                continue

        i += 1

    return (events, in_string)


def build_section_tree(
    text: str,
    *,
    max_depth: int = MAX_SECTION_DEPTH,
    max_errors: int = MAX_PARSE_ERRORS,
) -> tuple[list[dict[str, Any]], list[tuple[int | None, str]], dict[str, int]]:
    """Iteratively build an ASAP2 section tree from comment-stripped text.

    Ignores ``/begin`` and ``/end`` inside double-quoted strings, stores only
    each section's own lines (never duplicating child text), preserves 1-based
    ``line_start`` and ``line_end``, enforces ``max_depth`` without recursion,
    and caps parse errors at ``max_errors`` with a single truncation notice.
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
    error_overflow = 0

    def add_error(line_no: int | None, message: str) -> None:
        nonlocal error_overflow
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

    for line_no, raw_line in enumerate(raw_lines, start=1):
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

            if ev_kind == "begin":
                sec_name = sanitize_text(raw_name)
                if not sec_name:
                    add_error(line_no, "Malformed /begin without section name")
                    continue
                if skipped_stack or len(stack) >= effective_max_depth:
                    add_error(
                        line_no,
                        f"Maximum section nesting depth ({effective_max_depth}) "
                        f"exceeded at /begin {sec_name}",
                    )
                    skipped_stack.append((sec_name, line_no))
                    skipped_counts[sec_name] = skipped_counts.get(sec_name, 0) + 1
                    continue
                node: dict[str, Any] = {
                    "name": sec_name,
                    "meta": sanitize_text(after.strip()),
                    "lines": [],
                    "children": [],
                    "line_start": line_no,
                    "line_end": line_no,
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

    for unclosed in reversed(stack):
        unclosed["line_end"] = max(unclosed["line_start"], total_lines)
        add_error(
            unclosed["line_start"],
            f"Unclosed /begin {unclosed['name']} (reached end of file)",
        )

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

    return (roots, errors, section_counts)


def flatten_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Iteratively flatten a section tree into pre-order depth-first sequence."""
    flat: list[dict[str, Any]] = []
    stack: list[dict[str, Any]] = list(reversed(sections))
    while stack:
        node = stack.pop()
        flat.append(node)
        children = node.get("children")
        if children:
            stack.extend(reversed(children))
    return flat


def extract_metadata(
    raw_text: str,
    flat_sections: list[dict[str, Any]],
) -> dict[str, Any]:
    """Extract and sanitize ASAP2 header, project, module, MOD_COMMON, and MOD_PAR metadata."""
    clean_raw = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
    uncommented, _ = strip_a2l_comments(clean_raw)

    asap2_version = ""
    vm = _ASAP2_VERSION_PAIR_RE.search(uncommented)
    if vm:
        asap2_version = sanitize_text(f"{vm.group(1)}.{vm.group(2)}")
    else:
        vs = _ASAP2_VERSION_SINGLE_RE.search(uncommented)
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

    seen_project = False
    seen_header = False
    seen_module = False
    seen_mod_common = False
    seen_mod_par = False

    for sec in flat_sections:
        sec_name = sec.get("name", "")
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

        elif sec_name == "MODULE" and not seen_module:
            seen_module = True
            toks = _section_tokens(sec)
            if len(toks) >= 1:
                module_name = sanitize_text(toks[0][0])

        elif sec_name == "MOD_COMMON" and not seen_mod_common:
            seen_mod_common = True
            toks = _section_tokens(sec)
            idx = 1 if (toks and toks[0][1]) else 0
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok in _MOD_COMMON_KEYS and idx + 1 < len(toks):
                    mod_common[sanitize_text(tok)] = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                idx += 1

        elif sec_name == "MOD_PAR" and not seen_mod_par:
            seen_mod_par = True
            toks = _section_tokens(sec)
            idx = 1 if (toks and toks[0][1]) else 0
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "SYSTEM_CONSTANT" and idx + 2 < len(toks):
                    c_name = sanitize_text(toks[idx + 1][0])
                    c_val = sanitize_text(toks[idx + 2][0])
                    mod_par["system_constants"].append(f"{c_name} = {c_val}")
                    idx += 3
                    continue
                if not is_q and tok in _MOD_PAR_SINGLE_KEYS and idx + 1 < len(toks):
                    mod_par[sanitize_text(tok)] = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                idx += 1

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
    }


def extract_memory_segments(
    flat_sections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Extract valid MEMORY_SEGMENT declarations sorted by base address."""
    segments: list[dict[str, Any]] = []

    for sec in flat_sections:
        if sec.get("name") != "MEMORY_SEGMENT":
            continue
        toks = _section_tokens(sec)
        if len(toks) < 7:
            continue

        name = sanitize_text(toks[0][0])
        usage = sanitize_text(toks[2][0])
        kind = sanitize_text(toks[3][0])
        base = _parse_int(toks[5][0])
        size = _parse_int(toks[6][0])

        if base is None or size is None:
            continue
        if base < 0 or size <= 0:
            continue
        end = base + size
        if end > MAX_ADDRESS_SPACE:
            continue

        offset: int | None = None
        for off_tok, _ in toks[7:12]:
            parsed_off = _parse_int(off_tok)
            if parsed_off is not None and parsed_off >= 0:
                offset = parsed_off
                break

        segments.append(
            {
                "name": name,
                "usage": usage,
                "kind": kind,
                "base": base,
                "size": size,
                "end": end,
                "offset": offset,
                "line_start": int(sec.get("line_start", 0)),
                "line_end": int(sec.get("line_end", 0)),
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
    }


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
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    """Extract sanitized COMPU_METHOD, COMPU_TAB/VTAB/VTAB_RANGE, and RECORD_LAYOUT dicts."""
    compu_tabs_raw: dict[str, dict[str, Any]] = {}
    compu_methods_raw: dict[str, dict[str, Any]] = {}
    record_layouts_raw: dict[str, dict[str, Any]] = {}

    # Pass 1: conversion lookup tables so COMPU_METHOD can link regardless of file order
    for sec in flat_sections:
        if sec.get("name") in ("COMPU_TAB", "COMPU_VTAB", "COMPU_VTAB_RANGE"):
            parsed_tab = _parse_compu_tab(sec)
            if parsed_tab is not None:
                compu_tabs_raw[parsed_tab["name"]] = parsed_tab

    # Pass 2: COMPU_METHOD and RECORD_LAYOUT definitions
    for sec in flat_sections:
        sec_name = sec.get("name", "")
        line_start = int(sec.get("line_start", 0))
        line_end = int(sec.get("line_end", 0))

        if sec_name == "COMPU_METHOD":
            toks = _section_tokens(sec)
            if len(toks) < 5:
                continue

            name = sanitize_text(toks[0][0])
            if not name:
                continue
            conversion_type = sanitize_text(toks[2][0])
            format_str = sanitize_text(toks[3][0])
            unit = sanitize_text(toks[4][0])

            coeffs_linear: tuple[float, float] | None = None
            coeffs: tuple[float, float, float, float, float, float] | None = None
            tab_ref = ""
            status_ref = ""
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
                    tab_ref = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "STATUS_STRING_REF" and idx + 1 < len(toks):
                    status_ref = sanitize_text(toks[idx + 1][0])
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

            effective_tab_ref = tab_ref or status_ref
            tab_entries: tuple[str, ...] = ()
            if effective_tab_ref and effective_tab_ref in compu_tabs_raw:
                tab_entries = compu_tabs_raw[effective_tab_ref]["entries"]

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

            compu_methods_raw[name] = {
                "name": name,
                "conversion_type": conversion_type,
                "format_str": format_str,
                "unit": unit,
                "formula_summary": formula_summary,
                "tab_ref": effective_tab_ref,
                "tab_entries": tab_entries,
                "coeffs": exact_coeffs,
                "line_start": line_start,
                "line_end": line_end,
                "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
            }

        elif sec_name == "RECORD_LAYOUT":
            toks = _section_tokens(sec)
            if not toks:
                continue
            name = sanitize_text(toks[0][0])
            if not name:
                continue

            fields_list: list[str] = []
            deposit_parts: list[str] = []
            byte_order = ""
            fnc_elem_size: int | None = None
            axis_elem_size: int | None = None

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
                    elif kw == "FNC_VALUES" and len(arg_tokens) >= 2:
                        dt = arg_tokens[1]
                        fnc_elem_size = _DATATYPE_BYTES.get(dt)
                        mode = arg_tokens[2] if len(arg_tokens) >= 3 else ""
                        deposit_parts.append(
                            f"FNC:{dt}({mode})" if mode else f"FNC:{dt}"
                        )
                    elif kw.startswith("AXIS_PTS_") and len(arg_tokens) >= 2:
                        dt = arg_tokens[1]
                        if axis_elem_size is None:
                            axis_elem_size = _DATATYPE_BYTES.get(dt)
                        deposit_parts.append(f"{kw}:{dt}")
                    elif kw.startswith("NO_AXIS_PTS_") and len(arg_tokens) >= 2:
                        deposit_parts.append(f"{kw}:{arg_tokens[1]}")

                    idx += 1 + len(arg_tokens)
                else:
                    idx += 1

            elem_size = fnc_elem_size if fnc_elem_size is not None else axis_elem_size
            deposit_summary = sanitize_text(
                ", ".join(deposit_parts)
                if deposit_parts
                else ", ".join(fields_list[:3])
            )

            record_layouts_raw[name] = {
                "name": name,
                "deposit_summary": deposit_summary,
                "byte_order": byte_order,
                "fields": tuple(fields_list),
                "elem_size": elem_size,
                "line_start": line_start,
                "line_end": line_end,
                "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
            }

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
    """Consume consecutive integer tokens after MATRIX_DIM and return ``(positive_dims, next_idx)``."""
    raw_dims: list[int] = []
    idx = start_idx
    while idx < len(toks):
        tok, is_q = toks[idx]
        if is_q:
            break
        val = _parse_int(tok)
        if val is None or val < 0:
            break
        raw_dims.append(val)
        idx += 1
    positive_dims = [d for d in raw_dims if d > 0]
    return (positive_dims, idx)


def extract_symbols(
    flat_sections: list[dict[str, Any]],
    file_lines: list[str],
    mod_common: dict[str, str],
    compu_methods_raw: dict[str, dict[str, Any]],
    record_layouts_raw: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Extract sanitized CHARACTERISTIC, MEASUREMENT, and AXIS_PTS raw symbol dicts."""
    default_endian = sanitize_text(mod_common.get("BYTE_ORDER", ""))
    symbols: list[dict[str, Any]] = []

    for sec in flat_sections:
        sec_name = sec.get("name", "")
        if sec_name not in ("CHARACTERISTIC", "MEASUREMENT", "AXIS_PTS"):
            continue

        line_start = int(sec.get("line_start", 0))
        line_end = int(sec.get("line_end", 0))
        toks = _section_tokens(sec)

        if sec_name == "CHARACTERISTIC":
            if len(toks) < 9:
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            kind = sanitize_text(toks[2][0])
            address = _parse_int(toks[3][0])
            record_layout = sanitize_text(toks[4][0])
            compu_method = sanitize_text(toks[6][0])
            lower_limit = sanitize_text(toks[7][0])
            upper_limit = sanitize_text(toks[8][0])

            byte_order = ""
            number_val: int | None = None
            matrix_dims: list[int] = []
            phys_unit = ""
            display_identifier = ""
            symbol_link = ""
            access = "READ_WRITE"
            virtual = False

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
                    idx += 3 if (idx + 2 < len(toks) and _parse_int(toks[idx + 2][0]) is not None) else 2
                    continue
                if not is_q and tok == "READ_ONLY":
                    access = "READ_ONLY"
                    idx += 1
                    continue
                if not is_q and tok == "CALIBRATION_ACCESS" and idx + 1 < len(toks):
                    access = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "ECU_ADDRESS" and address is None and idx + 1 < len(toks):
                    address = _parse_int(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "BIT_MASK" and idx + 1 < len(toks):
                    idx += 2
                    continue
                idx += 1

            axes_summaries: list[str] = []
            axis_compu_refs: list[str] = []
            axis_entries: list[tuple[str, int | None]] = []

            for child in sec.get("children", []):
                cname = child.get("name", "")
                if cname == "VIRTUAL_CHARACTERISTIC":
                    virtual = True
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
                    axes_summaries.append(sanitize_text(summary))

                    if ax_compu and ax_compu != "NO_COMPU_METHOD":
                        axis_compu_refs.append(ax_compu)
                    valid_pts = max_pts if (max_pts is not None and max_pts > 0) else None
                    axis_entries.append((attr, valid_pts))

            axis_points = [pts for _, pts in axis_entries if pts is not None]

            layout_info = record_layouts_raw.get(record_layout)
            fnc_dt = _layout_field_datatype(layout_info, "FNC_VALUES")

            if kind == "ASCII":
                datatype = "ASCII"
                elem_size: int | None = 1
            elif fnc_dt:
                datatype = fnc_dt
                elem_size = _DATATYPE_BYTES.get(fnc_dt)
            elif record_layout in _DATATYPE_BYTES:
                datatype = record_layout
                elem_size = _DATATYPE_BYTES[record_layout]
            else:
                datatype = record_layout
                elem_size = layout_info.get("elem_size") if layout_info else None

            length: int | None = None
            if kind == "ASCII":
                if number_val is not None and 0 < number_val <= MAX_ADDRESS_SPACE:
                    length = number_val
                elif matrix_dims:
                    length = _bounded_prod(matrix_dims)
            elif elem_size is not None:
                if kind == "VALUE":
                    length = elem_size
                elif kind == "VAL_BLK":
                    count: int | None = (
                        _bounded_prod(matrix_dims)
                        if matrix_dims
                        else (number_val if (number_val is not None and number_val > 0) else 1)
                    )
                    length = _bounded_mul(elem_size, count) if count is not None else None
                else:
                    # CURVE, MAP, CUBOID, CUBE_4, CUBE_5, or other structured kind
                    if matrix_dims:
                        val_count: int | None = _bounded_prod(matrix_dims)
                    elif axis_points:
                        val_count = _bounded_prod(axis_points)
                    elif number_val is not None and number_val > 0:
                        val_count = number_val
                    else:
                        val_count = 1
                    total_bytes = _bounded_mul(elem_size, val_count) if val_count is not None else None
                    # Add inline STD_AXIS storage declared inside the record layout (preserving positional index)
                    if total_bytes is not None and layout_info and axis_entries:
                        for ax_i, (ax_attr, ax_pts) in enumerate(axis_entries):
                            if ax_i >= len(_AXIS_SUFFIXES):
                                break
                            if ax_attr != "STD_AXIS" or ax_pts is None:
                                continue
                            suffix = _AXIS_SUFFIXES[ax_i]
                            no_dt = _layout_field_datatype(layout_info, f"NO_AXIS_PTS_{suffix}")
                            if no_dt in _DATATYPE_BYTES:
                                total_bytes += _DATATYPE_BYTES[no_dt]
                            ax_dt = _layout_field_datatype(layout_info, f"AXIS_PTS_{suffix}")
                            if ax_dt in _DATATYPE_BYTES:
                                extra = _bounded_mul(_DATATYPE_BYTES[ax_dt], ax_pts)
                                if extra is None or total_bytes + extra > MAX_ADDRESS_SPACE:
                                    total_bytes = None
                                    break
                                total_bytes += extra
                    length = total_bytes

            unit = phys_unit or sanitize_text(
                compu_methods_raw.get(compu_method, {}).get("unit", "")
            )
            endian = (
                byte_order
                or (layout_info.get("byte_order", "") if layout_info else "")
                or default_endian
            )

            symbols.append(
                {
                    "name": name,
                    "section": "CHARACTERISTIC",
                    "kind": kind,
                    "address": address,
                    "length": length,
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
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": tuple(axes_summaries),
                    "axis_compu_refs": tuple(axis_compu_refs),
                    "line_start": line_start,
                    "line_end": line_end,
                    "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                }
            )

        elif sec_name == "MEASUREMENT":
            if len(toks) < 8:
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            datatype = sanitize_text(toks[2][0])
            compu_method = sanitize_text(toks[3][0])
            lower_limit = sanitize_text(toks[6][0])
            upper_limit = sanitize_text(toks[7][0])

            address = None
            byte_order = ""
            array_size: int | None = None
            matrix_dims = []
            phys_unit = ""
            display_identifier = ""
            symbol_link = ""
            access = "READ_ONLY"
            virtual = any(c.get("name") == "VIRTUAL" for c in sec.get("children", []))

            idx = 8
            while idx < len(toks):
                tok, is_q = toks[idx]
                if not is_q and tok == "ECU_ADDRESS" and idx + 1 < len(toks):
                    address = _parse_int(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "BYTE_ORDER" and idx + 1 < len(toks):
                    byte_order = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "ARRAY_SIZE" and idx + 1 < len(toks):
                    array_size = _parse_int(toks[idx + 1][0])
                    idx += 2
                    continue
                if not is_q and tok == "MATRIX_DIM":
                    matrix_dims, idx = _extract_matrix_dims(toks, idx + 1)
                    continue
                if not is_q and tok == "BIT_MASK" and idx + 1 < len(toks):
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
                    idx += 3 if (idx + 2 < len(toks) and _parse_int(toks[idx + 2][0]) is not None) else 2
                    continue
                if not is_q and tok == "READ_WRITE":
                    access = "READ_WRITE"
                    idx += 1
                    continue
                idx += 1

            elem_size = _DATATYPE_BYTES.get(datatype)
            if elem_size is not None:
                if matrix_dims:
                    m_count: int | None = _bounded_prod(matrix_dims)
                elif array_size is not None and array_size > 0:
                    m_count = array_size
                else:
                    m_count = 1
                length = _bounded_mul(elem_size, m_count) if m_count is not None else None
            else:
                length = None

            unit = phys_unit or sanitize_text(
                compu_methods_raw.get(compu_method, {}).get("unit", "")
            )
            endian = byte_order or default_endian

            symbols.append(
                {
                    "name": name,
                    "section": "MEASUREMENT",
                    "kind": "MEASUREMENT",
                    "address": address,
                    "length": length,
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
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": (),
                    "axis_compu_refs": (),
                    "line_start": line_start,
                    "line_end": line_end,
                    "raw_snippet": _build_raw_snippet(file_lines, line_start, line_end),
                }
            )

        elif sec_name == "AXIS_PTS":
            if len(toks) < 10:
                continue

            name = sanitize_text(toks[0][0])
            description = sanitize_text(toks[1][0])
            address = _parse_int(toks[2][0])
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
            access = "READ_WRITE"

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
                    idx += 3 if (idx + 2 < len(toks) and _parse_int(toks[idx + 2][0]) is not None) else 2
                    continue
                if not is_q and tok == "READ_ONLY":
                    access = "READ_ONLY"
                    idx += 1
                    continue
                if not is_q and tok == "CALIBRATION_ACCESS" and idx + 1 < len(toks):
                    access = sanitize_text(toks[idx + 1][0])
                    idx += 2
                    continue
                idx += 1

            layout_info = record_layouts_raw.get(record_layout)
            ax_dt = _layout_field_datatype(layout_info, "AXIS_PTS_X") or _layout_field_datatype(
                layout_info, "FNC_VALUES"
            )
            if ax_dt:
                datatype = ax_dt
                elem_size = _DATATYPE_BYTES.get(ax_dt)
            elif record_layout in _DATATYPE_BYTES:
                datatype = record_layout
                elem_size = _DATATYPE_BYTES[record_layout]
            else:
                datatype = record_layout
                elem_size = layout_info.get("elem_size") if layout_info else None

            length = None
            if elem_size is not None:
                pts = max_pts if (max_pts is not None and max_pts > 0) else 1
                base_len = _bounded_mul(elem_size, pts)
                if base_len is not None:
                    length = base_len
                    no_dt = _layout_field_datatype(layout_info, "NO_AXIS_PTS_X")
                    if no_dt in _DATATYPE_BYTES and length + _DATATYPE_BYTES[no_dt] <= MAX_ADDRESS_SPACE:
                        length += _DATATYPE_BYTES[no_dt]

            unit = phys_unit or sanitize_text(
                compu_methods_raw.get(compu_method, {}).get("unit", "")
            )
            endian = (
                byte_order
                or (layout_info.get("byte_order", "") if layout_info else "")
                or default_endian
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
                    "length": length,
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
                    "display_identifier": display_identifier,
                    "description": description,
                    "axes": axes_tuple,
                    "axis_compu_refs": (),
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
) -> tuple[
    list[HierarchyNode],
    list[HierarchyNode],
    dict[str, list[str]],
    dict[str, list[str]],
]:
    """Extract GROUP and FUNCTION hierarchies and reverse symbol membership maps."""
    groups: list[HierarchyNode] = []
    functions: list[HierarchyNode] = []
    sym_groups: dict[str, list[str]] = {}
    sym_funcs: dict[str, list[str]] = {}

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
        )

        if sec_name == "GROUP":
            groups.append(node)
            for sym in _dedup_ordered([*def_chars, *ref_chars, *in_meas, *out_meas, *ref_meas]):
                bucket = sym_groups.setdefault(sym, [])
                if name not in bucket:
                    bucket.append(name)
        else:
            functions.append(node)
            for sym in _dedup_ordered([*def_chars, *ref_chars, *in_meas, *out_meas, *ref_meas]):
                bucket = sym_funcs.setdefault(sym, [])
                if name not in bucket:
                    bucket.append(name)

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
        ):
            toks = _section_tokens(sec)
            item_name = sanitize_text(toks[0][0]) if toks else ""
            item_desc = sanitize_text(toks[1][0]) if len(toks) >= 2 else ""
            if sec_name.startswith("TYPEDEF_"):
                typedef_count += 1
            elif sec_name == "INSTANCE":
                instance_count += 1
            elif sec_name == "BLOB":
                blob_count += 1
            elif sec_name == "TRANSFORMER":
                transformer_count += 1
            advanced_items.append(
                {
                    "kind": sanitize_text(sec_name),
                    "name": item_name,
                    "description": item_desc,
                    "line": int(sec.get("line_start", 0)),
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
