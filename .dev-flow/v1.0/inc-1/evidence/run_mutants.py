"""Mutant runner template (E4-5; failure F23). Copy it into the project, fill the three placeholders and ANCHORS, run it.

  python3 mutant_runner_template.py <batch>/<inc>/evidence/mutants.txt

Each mutant swaps one anchor text for another in ONE file of a scratch copy of the tree (never the working tree), runs the test
command there, and gets a verdict: KILLED (the tests fail), SURVIVED (they pass), TIMEOUT (never a kill). Every anchor is
validated before the first run: one that is missing or not unique stops the run with exit 2 and writes nothing. Then the test
command runs once on the unmutated scratch copy: it must exit 0 within TIMEOUT, otherwise the run stops with exit 2 (`the tests do
not pass on the unmutated copy: fix the test command`) and writes nothing, so a KILLED always follows a green baseline. The command
is an argv list run without a shell. The transcript is the closed grammar of mutant_check.py:

  mutant-run: <N> mutant(s)
  <requirement id>[/<n>]: KILLED|SURVIVED|TIMEOUT|ANCHOR-MISSING[ <free text>]
      <detail>

A transcript path that does not exist or is empty is a first run (the header and one block per anchor). A transcript that holds
lines is a re-run after a fix: after the same validation and baseline, the blocks are APPENDED with no header and nothing already
in the file changes (a name's verdict is its last line). Every name of ANCHORS must already have a verdict line there; if one has
not, the run exits 2 and writes nothing: a changed battery is run whole into a new transcript.
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "src/folio_a2l"
TEST_ARGV = ["/home/javiergranados/miniforge3/envs/deskenv/bin/python", "-B", "-m", "pytest", "-q"]
TIMEOUT = 60
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    (
        "R-A2L-001",
        "parser.py",
        'mod_par["system_constants"].append(f"{c_name} = {c_val}")',
        "pass",
    ),
    (
        "R-A2L-002",
        "parser.py",
        '        if ch == \'"\':\n            in_string = True',
        '        if ch == \'"\':\n            in_string = False',
    ),
    (
        "R-A2L-003",
        "audit.py",
        "raw_occupied = _merge_interval_bytes(seg_intervals[i])",
        "raw_occupied = sum(e - s for s, e in seg_intervals[i])",
    ),
    (
        "R-A2L-004",
        "parser.py",
        "axes_summaries.append(sanitize_text(summary))",
        "pass",
    ),
    (
        "R-A2L-005",
        "parser.py",
        'elif sec_name == "AXIS_PTS":',
        'elif sec_name == "__SKIP_AXIS_PTS__":',
    ),
    (
        "R-A2L-006",
        "parser.py",
        "return (groups, functions, sym_groups, sym_funcs)",
        "return (groups, functions, {}, {})",
    ),
    (
        "R-A2L-007",
        "audit.py",
        "compu_ref_counts[axis_cm] += 1",
        "pass",
    ),
    (
        "R-A2L-008",
        "parser.py",
        'if key == "BAUDRATE":',
        'if False and key == "BAUDRATE":',
    ),
    (
        "R-A2L-009",
        "audit.py",
        "return overlap_counts, overlap_peers_sorted, findings",
        "return overlap_counts, {}, findings",
    ),
    (
        "R-A2L-010",
        "audit.py",
        "unmapped_ranges = _cluster_unmapped(unmapped_spans)",
        "unmapped_ranges = []",
    ),
    (
        "R-A2L-011",
        "audit.py",
        '_COMPU_SENTINELS: frozenset[str] = frozenset({"", "NO_COMPU_METHOD"})',
        '_COMPU_SENTINELS: frozenset[str] = frozenset({""})',
    ),
    (
        "R-A2L-012",
        "audit.py",
        "            f.line or 0,\n            f.message,\n        )\n    )",
        "            f.line or 0,\n            f.message,\n        ),\n        reverse=True,\n    )",
    ),
    (
        "R-A2L-013",
        "model.py",
        "if _CTRL_SINGLELINE_RE.search(raw_path):",
        "if False and _CTRL_SINGLELINE_RE.search(raw_path):",
    ),
    (
        "R-A2L-014",
        "model.py",
        "if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:",
        "if not isinstance(max_bytes, int) or max_bytes <= 0:",
    ),
    (
        "R-A2L-015",
        "parser.py",
        "errors.append((line_no, sanitize_text(message, max_len=256)))",
        "errors.append((None, sanitize_text(message, max_len=256)))",
    ),
    (
        "R-A2L-016",
        "model.py",
        'text = _BIDI_RE.sub("", text)',
        "pass",
    ),
]


def validate(root):
    """-> the anchors that are not exactly once in their file."""
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once")
    return bad


def scratch_run(root, edit=None):
    """-> (exit code, last output line) of the test command in a scratch copy of root, after edit(work) if given; TimeoutExpired and
    OSError pass through."""
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        if edit:
            edit(work)
        run = subprocess.run(TEST_ARGV, cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace",
                             stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root):
    """-> the reason the test command is not green on the unmutated copy, or ''."""
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    """-> (verdict, detail) of one mutant, run in a scratch copy of root."""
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
    """-> one line per name of ANCHORS that the existing transcript has no verdict line for."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
            for a in ANCHORS if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))]


def write(path, root, rerun):
    """Run every anchor; write the blocks (with the header on a first run) to path, appending on a re-run."""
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
        print("usage: mutant_runner_template.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    if PACKAGE == "<package>" or any(a[2] == "<text to replace>" for a in ANCHORS):
        print("mutant_runner_template: fill PACKAGE and ANCHORS first", file=sys.stderr)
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
