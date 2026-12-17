"""Mechanical mutant battery for folio-a2l v1.1 inc-3 (TUI Pair Bar, Decoded Values & CLI --pair).

Usage:
    /home/javiergranados/miniforge3/envs/deskenv/bin/python \
        .dev-flow/v1.1/inc-3/evidence/run_mutants.py \
        .dev-flow/v1.1/inc-3/evidence/mutants.txt
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "src/folio_a2l"
TEST_ARGV = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "tests/test_pair_ui_cli.py",
    "tests/test_law_guards.py",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-UI-011",
        "screen.py",
        '        Binding("b", "toggle_pair", "Pair", show=True),\n',
        '        # mutated: pair bar toggle binding dropped\n',
    ),
    (
        "R-UI-012",
        "widgets.py",
        "    if sym_value is not None:\n",
        "    if False:  # mutated: param card firmware value line omitted\n",
    ),
    (
        "R-CLI-006",
        "cli.py",
        "        if args.pair is not None:\n            fw_img = parse_firmware_file(args.pair, max_bytes=args.max_bytes)\n            report = attach_firmware(report, fw_img)\n",
        "        if False:  # mutated: CLI --pair ignored in headless modes\n            fw_img = parse_firmware_file(args.pair, max_bytes=args.max_bytes)\n            report = attach_firmware(report, fw_img)\n",
    ),
]


def validate(root: str) -> list[str]:
    bad: list[str] = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (found {text.count(old)})")
    return bad


def _verify_isolated_import(work: str, env: dict[str, str]) -> None:
    """Fail loud if editable install leaks instead of importing scratch copy."""
    expected_src = str(Path(work, "src").resolve())
    probe = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import pathlib, folio_a2l.widgets as w; "
                "p = pathlib.Path(w.__file__).resolve(); "
                "exp = pathlib.Path(%r).resolve(); "
                "assert p.is_relative_to(exp), f'ISOLATION BREACH: {p} not under {exp}'; "
                "print(p)"
            )
            % expected_src,
        ],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    if probe.returncode != 0:
        raise RuntimeError(f"Scratch isolation failed: {probe.stdout} {probe.stderr}")


def scratch_run(root: str, edit=None) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
        if edit:
            edit(work)
        env = dict(os.environ)
        work_src = os.path.join(work, "src")
        env["PYTHONPATH"] = work_src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        _verify_isolated_import(work, env)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root: str) -> str:
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except (OSError, RuntimeError) as e:
        return str(e)
    return f"exit {code}: {last}" if code else ""


def run_one(root: str, anchor: tuple[str, str, str, str]) -> tuple[str, str]:
    name, rel, old, new = anchor

    def mutate(work: str) -> None:
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        assert text.count(old) == 1, f"{name}: anchor count mismatch in scratch"
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def unknown_names(path: str) -> list[str]:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


def write(path: str, root: str, rerun: bool) -> int:
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
        print(f"{anchor[0]}: {verdict} ({detail})", flush=True)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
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
