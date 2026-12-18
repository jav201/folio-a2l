"""Mutant runner for folio-a2l v1.2 inc-1 (11 negative controls)."""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "src/folio_a2l"
TEST_ARGV = [
    "/home/javiergranados/miniforge3/envs/deskenv/bin/python",
    "-B",
    "-m",
    "pytest",
    "-q",
    "tests/test_v12_inc1_parser.py",
    "tests/test_parse.py",
    "tests/test_audit.py",
    "tests/test_law_guards.py",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-A2L-003",
        "audit.py",
        "raw_occupied = _merge_interval_bytes(seg_intervals[i])",
        "raw_occupied = sum(e - s for s, e in seg_intervals[i])",
    ),
    (
        "R-VAL-001",
        "parser.py",
        "if has_utf16_bom or has_nul:",
        "if False and (has_utf16_bom or has_nul):",
    ),
    (
        "R-VAL-002",
        "parser.py",
        'add_error(line, "Stray closing block comment delimiter \'*/\'")',
        "pass",
    ),
    (
        "R-VAL-003",
        "parser.py",
        'if ev_kind == "pending_begin":\n                pending = ("begin", line_no)',
        'if ev_kind == "pending_begin":\n                add_error(line_no, "Malformed /begin without section name")',
    ),
    (
        "R-VAL-004",
        "parser.py",
        "masked = _mask_quoted_strings(uncommented)",
        "masked = uncommented",
    ),
    (
        "R-VAL-005",
        "parser.py",
        'if sec_name not in ("MEMORY_SEGMENT", "MEMORY_LAYOUT"):',
        'if sec_name not in ("MEMORY_SEGMENT",):',
    ),
    (
        "R-VAL-006",
        "parser.py",
        '                    if bm_val is not None and 0 < bm_val < MAX_ADDRESS_SPACE:\n                        bit_mask = bm_val\n                    else:\n                        bit_mask = None\n                        if diagnostics is not None:\n                            diagnostics.append(\n                                ParserDiagnostic(\n                                    code="INVALID_BIT_MASK",\n                                    line=line_start or None,\n                                    symbol=name,\n                                    module_name=mod_name,\n                                    message=sanitize_text(\n                                        f"CHARACTERISTIC',
        '                    if bm_val is not None and 0 < bm_val < MAX_ADDRESS_SPACE:\n                        bit_mask = None\n                    else:\n                        bit_mask = None\n                        if diagnostics is not None:\n                            diagnostics.append(\n                                ParserDiagnostic(\n                                    code="INVALID_BIT_MASK",\n                                    line=line_start or None,\n                                    symbol=name,\n                                    module_name=mod_name,\n                                    message=sanitize_text(\n                                        f"CHARACTERISTIC',
    ),
    (
        "R-VAL-007",
        "parser.py",
        "            key=lambda pair: (int(pair[1].get(\"position\", 0)), pair[0]),",
        "            key=lambda pair: pair[0],",
    ),
    (
        "R-VAL-008",
        "parser.py",
        "    if norm_addr_type in _PTR_ADDR_TYPE_BYTES:\n        return (_PTR_ADDR_TYPE_BYTES[norm_addr_type], False, \"\")",
        "    if False and norm_addr_type in _PTR_ADDR_TYPE_BYTES:\n        return (_PTR_ADDR_TYPE_BYTES[norm_addr_type], False, \"\")",
    ),
    (
        "R-VAL-009",
        "parser.py",
        '                else:\n                    return (\n                        None,\n                        True,\n                        "VAL_BLK lacks positive NUMBER or MATRIX_DIM; byte length cannot be computed.",\n                    )',
        "                else:\n                    val_count = 1",
    ),
    (
        "R-VAL-010",
        "parser.py",
        "            scoped_layouts[key] = rl_record\n            if name not in record_layouts_raw:",
        "            scoped_layouts[(0, name)] = rl_record\n            if True or name not in record_layouts_raw:",
    ),
]


def validate(root):
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})")
    return bad


def scratch_run(root, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root):
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    name, rel, old, new = anchor

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def unknown_names(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


def write(path, root, rerun):
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_mutants.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    rerun = os.path.isfile(args[0]) and os.path.getsize(args[0]) > 0
    bad = validate(os.getcwd()) + (unknown_names(args[0]) if rerun else [])
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    why = baseline(os.getcwd())
    if why:
        print(f"the tests do not pass on the unmutated copy: fix the test command ({why})", file=sys.stderr)
        return 2
    return write(args[0], os.getcwd(), rerun)


if __name__ == "__main__":
    sys.exit(main())
