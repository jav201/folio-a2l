"""Mutant runner for folio-a2l v1.2 inc-4 (5 negative controls)."""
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
    "tests/test_v12_inc4_ui_dossier.py",
    "tests/test_render.py",
    "tests/test_plugin_dossier.py",
    "tests/test_law_guards.py",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-VAL-021",
        "render.py",
        '        if seg_norm not in ("", "(unmapped)"):\n            continue',
        '        if False and seg_norm not in ("", "(unmapped)"):\n            continue',
    ),
    (
        "R-VAL-022",
        "dossier.py",
        '    ovl_count = _safe_nonneg_int(metrics.get("total_overlap_pairs", 0))',
        '    ovl_count = _safe_nonneg_int(metrics.get("code_counts", {}).get("ADDR_OVERLAP", 0))',
    ),
    (
        "R-VAL-023",
        "widgets.py",
        "    row_code_w = 26 if w >= 64 else (20 if w >= 52 else 12)",
        "    row_code_w = 14 if w >= 64 else 10",
    ),
    (
        "R-VAL-024",
        "widgets.py",
        '                if idx < ovl_cnt:\n                    pl.add(" ▲ ", peer_act_style)\n                    pl.add(peer, p["ink"])\n                else:\n                    pl.add(" ≈ ", p["dim"])\n                    pl.add(peer, p["dim"])',
        '                if True:\n                    pl.add(" ▲ ", f"bold {p[\'alert\']}")\n                    pl.add(peer, p["ink"])',
    ),
    (
        "R-VAL-025",
        "screen.py",
        "                    found = exact_match or addr_match or line_match or name_match",
        "                    found = name_match",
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
