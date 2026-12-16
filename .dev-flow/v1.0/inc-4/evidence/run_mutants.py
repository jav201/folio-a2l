"""E4 mechanical mutant battery runner for folio-a2l v1.0 inc-4.

Usage:
    python .dev-flow/v1.0/inc-4/evidence/run_mutants.py .dev-flow/v1.0/inc-4/evidence/mutants.txt

Runs 12 concrete, behavior-breaking single-anchor mutants (one per active
requirement R-UI-001..R-UI-008 and R-CLI-001..R-CLI-004) in isolated scratch
TemporaryDirectory copies with PYTHONPATH=<work>/src and strict import-path
verification. Never mutates the live repository tree.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "src/folio_a2l"
TIMEOUT = 120
BASELINE_TESTS = (
    "tests/test_cli.py",
    "tests/test_law_guards.py",
    "tests/test_screen.py",
)


@dataclass(frozen=True, slots=True)
class MutantSpec:
    index: int
    req_id: str
    rel_file: str
    old: str
    new: str
    test_targets: tuple[str, ...]
    description: str


UI_TESTS = ("tests/test_screen.py", "tests/test_law_guards.py")
CLI_TESTS = ("tests/test_cli.py", "tests/test_law_guards.py")

ANCHORS: tuple[MutantSpec, ...] = (
    MutantSpec(
        index=1,
        req_id="R-UI-001",
        rel_file="widgets.py",
        old="    return [row1.build(), row2.build()]",
        new="    return [row1.build()]",
        test_targets=UI_TESTS,
        description="Drop second health row in build_kpi_strip",
    ),
    MutantSpec(
        index=2,
        req_id="R-UI-002",
        rel_file="widgets.py",
        old=(
            "    if isinstance(expanded_branches, (set, frozenset)):\n"
            "        expanded = frozenset(expanded_branches)\n"
            "    else:\n"
            "        expanded = frozenset()"
        ),
        new="    expanded = frozenset()",
        test_targets=UI_TESTS,
        description="Ignore expanded_branches in build_tree_entries",
    ),
    MutantSpec(
        index=3,
        req_id="R-UI-003",
        rel_file="widgets.py",
        old=(
            "def _render_overview_view(\n"
            "    report: A2LReport,\n"
            "    w: int,\n"
            "    h: int,\n"
            "    p: dict[str, str],\n"
            "    cursor_idx: int,\n"
            "    active_sym: SymbolReport | None,\n"
            "    focused: bool,\n"
            ") -> tuple[list[Text], int]:\n"
            '    segments = list(getattr(report, "segments", ()) or ())'
        ),
        new=(
            "def _render_overview_view(\n"
            "    report: A2LReport,\n"
            "    w: int,\n"
            "    h: int,\n"
            "    p: dict[str, str],\n"
            "    cursor_idx: int,\n"
            "    active_sym: SymbolReport | None,\n"
            "    focused: bool,\n"
            ") -> tuple[list[Text], int]:\n"
            '    render_braille_bar = lambda _v, _m, bw, *_a, **_kw: Text(" " * bw)\n'
            '    segments = list(getattr(report, "segments", ()) or ())'
        ),
        test_targets=UI_TESTS,
        description="Replace Braille density bars with plain spaces in overview view",
    ),
    MutantSpec(
        index=4,
        req_id="R-UI-004",
        rel_file="widgets.py",
        old='    q = query.strip().lower() if isinstance(query, str) else ""',
        new='    q = ""',
        test_targets=UI_TESTS,
        description="Ignore query in filter_symbols",
    ),
    MutantSpec(
        index=5,
        req_id="R-UI-005",
        rel_file="screen.py",
        old=(
            "        show_right = w >= RIGHT_DOCK_MIN_WIDTH\n"
            "        right_dock.display = show_right"
        ),
        new=(
            "        show_right = True\n"
            "        right_dock.display = True"
        ),
        test_targets=UI_TESTS,
        description="Keep #a2l-right always visible even below 132 columns",
    ),
    MutantSpec(
        index=6,
        req_id="R-UI-006",
        rel_file="screen.py",
        old=(
            "        self.dismiss(self._exported_any)\n"
            "\n"
            "    def action_dismiss_screen(self) -> None:\n"
            "        if isinstance(self.focused, Input):\n"
            "            return\n"
            "        self.dismiss(self._exported_any)"
        ),
        new=(
            "        self.dismiss(False)\n"
            "\n"
            "    def action_dismiss_screen(self) -> None:\n"
            "        if isinstance(self.focused, Input):\n"
            "            return\n"
            "        self.dismiss(False)"
        ),
        test_targets=UI_TESTS,
        description="Hardcode self.dismiss(False) ignoring successful exports",
    ),
    MutantSpec(
        index=7,
        req_id="R-UI-007",
        rel_file="screen.py",
        old=(
            "        try:\n"
            "            self._report = analyze_a2l(self._raw_path, max_bytes=self._max_bytes)  # type: ignore[arg-type]\n"
            "            self._filename = _safe_display_filename(self._raw_path, self._report)\n"
            "        except (OSError, ValueError, TypeError, OverflowError) as exc:\n"
            "            self._report = None\n"
            '            self._load_error = _clean_screen_text(str(exc) or type(exc).__name__, max_len=300)'
        ),
        new=(
            "        self._report = analyze_a2l(self._raw_path, max_bytes=self._max_bytes)  # type: ignore[arg-type]\n"
            "        self._filename = _safe_display_filename(self._raw_path, self._report)"
        ),
        test_targets=UI_TESTS,
        description="Remove OSError/ValueError/TypeError guard around analyze_a2l on mount",
    ),
    MutantSpec(
        index=8,
        req_id="R-UI-008",
        rel_file="screen.py",
        old=(
            "    def action_jump_section(self, section: str) -> None:\n"
            "        if isinstance(self.focused, Input) or self._report is None:\n"
            "            return\n"
            "        if section not in SECTION_IDS:\n"
            "            return\n"
            "        self._active_section = section"
        ),
        new=(
            "    def action_jump_section(self, section: str) -> None:\n"
            "        return"
        ),
        test_targets=UI_TESTS,
        description="Break section switching 1..6 in action_jump_section",
    ),
    MutantSpec(
        index=9,
        req_id="R-CLI-001",
        rel_file="cli.py",
        old="import re\nimport sys",
        new="import re\nimport sys\nimport textual  # noqa: F401",
        test_targets=CLI_TESTS,
        description="Add top-level import textual in cli.py",
    ),
    MutantSpec(
        index=10,
        req_id="R-CLI-002",
        rel_file="cli.py",
        old=(
            "        if args.out is not None and args.format is None:\n"
            '            parser.error("--out requires --format")'
        ),
        new="        pass",
        test_targets=CLI_TESTS,
        description="Remove --out requires --format check in main",
    ),
    MutantSpec(
        index=11,
        req_id="R-CLI-003",
        rel_file="cli.py",
        old=(
            '        "kind_counts": kind_counts,\n'
            '        "has_xcp": _has_xcp(getattr(report, "protocol", None)),\n'
            "    }"
        ),
        new=(
            '        "kind_counts": kind_counts,\n'
            "    }"
        ),
        test_targets=CLI_TESTS,
        description='Omit "has_xcp" key from build_json_summary',
    ),
    MutantSpec(
        index=12,
        req_id="R-CLI-004",
        rel_file="cli.py",
        old=(
            "    if args.tui:\n"
            "        try:\n"
            "            resolved_path, _ = validate_input_path(args.file, max_bytes=args.max_bytes)\n"
            "            pal = theme_palette_for_name(args.theme)\n"
            "        except (OSError, ValueError) as exc:\n"
            "            _emit_error(exc)\n"
            "            return 1\n"
            "\n"
            "        try:\n"
            "            from .screen import A2LStandaloneApp\n"
            "        except (ModuleNotFoundError, ImportError) as exc:\n"
            '            _emit_error(f"Interactive TUI unavailable: {exc}")\n'
            "            return 1"
        ),
        new=(
            "    if args.tui:\n"
            "        try:\n"
            "            from .screen import A2LStandaloneApp\n"
            "        except (ModuleNotFoundError, ImportError) as exc:\n"
            '            _emit_error(f"Interactive TUI unavailable: {exc}")\n'
            "            return 1\n"
            "\n"
            "        try:\n"
            "            resolved_path, _ = validate_input_path(args.file, max_bytes=args.max_bytes)\n"
            "            pal = theme_palette_for_name(args.theme)\n"
            "        except (OSError, ValueError) as exc:\n"
            "            _emit_error(exc)\n"
            "            return 1"
        ),
        test_targets=CLI_TESTS,
        description="Import A2LStandaloneApp before validate_input_path in --tui branch",
    ),
)


def validate(root: Path) -> list[str]:
    """Return error lines for any anchor not occurring exactly once in its source file."""
    bad: list[str] = []
    for spec in ANCHORS:
        path = root / PACKAGE / spec.rel_file
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        count = text.count(spec.old)
        if count != 1:
            bad.append(
                f"{spec.req_id}: {PACKAGE}/{spec.rel_file} holds anchor {count} time(s), expected 1"
            )
    return bad


def _copy_scratch(root: Path, work: Path) -> None:
    """Copy source, tests, and metadata into an isolated scratch directory."""
    shutil.copytree(
        root / "src",
        work / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    shutil.copytree(
        root / "tests",
        work / "tests",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    for fname in ("pyproject.toml", "README.md", "AGENTS.md"):
        src_f = root / fname
        if src_f.is_file():
            shutil.copy2(src_f, work / fname)


def _scratch_env(work: Path) -> dict[str, str]:
    env = os.environ.copy()
    src_dir = str((work / "src").resolve())
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{prev}" if prev else src_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _verify_isolated_import(work: Path, env: dict[str, str]) -> None:
    """Assert folio_a2l resolves strictly inside <work>/src/folio_a2l."""
    probe = (
        "import pathlib, folio_a2l; "
        "mod = pathlib.Path(folio_a2l.__file__).resolve(); "
        "expected = (pathlib.Path.cwd() / 'src' / 'folio_a2l').resolve(); "
        "assert expected in mod.parents, f'isolation breach: {mod} not under {expected}'"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(work),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    if res.returncode != 0:
        detail = (res.stdout + res.stderr).strip() or f"exit {res.returncode}"
        raise RuntimeError(f"scratch import isolation check failed: {detail}")


def _extract_summary_line(stdout: str, stderr: str) -> str:
    """Pick the most informative pytest summary line for transcript detail."""
    lines = [ln.strip() for ln in (stdout + "\n" + stderr).splitlines() if ln.strip()]
    if not lines:
        return "no output"
    for ln in reversed(lines):
        if any(tok in ln for tok in ("failed", "passed", "error", "ERROR")):
            return ln
    return lines[-1]


def scratch_run(
    root: Path,
    test_targets: tuple[str, ...],
    *,
    fail_fast: bool = True,
    mutator: MutantSpec | None = None,
) -> tuple[int, str]:
    """Run pytest in an isolated TemporaryDirectory copy of root."""
    with tempfile.TemporaryDirectory(prefix="folio_a2l_mut_") as tmp:
        work = Path(tmp) / "tree"
        work.mkdir(parents=True, exist_ok=True)
        _copy_scratch(root, work)

        if mutator is not None:
            target_file = work / PACKAGE / mutator.rel_file
            original = target_file.read_text(encoding="utf-8")
            assert original.count(mutator.old) == 1
            mutated = original.replace(mutator.old, mutator.new, 1)
            target_file.write_text(mutated, encoding="utf-8", newline="\n")

        env = _scratch_env(work)
        _verify_isolated_import(work, env)

        argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
        if fail_fast:
            argv.append("-x")
        argv.extend(test_targets)

        run = subprocess.run(
            argv,
            cwd=str(work),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    return run.returncode, _extract_summary_line(run.stdout, run.stderr)


def baseline(root: Path) -> str:
    """Return empty string when baseline passes on unmutated scratch copy, else reason."""
    try:
        code, last = scratch_run(root, BASELINE_TESTS, fail_fast=False, mutator=None)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except (OSError, RuntimeError) as exc:
        return str(exc)
    return f"exit {code}: {last}" if code else ""


def run_one(root: Path, spec: MutantSpec) -> tuple[MutantSpec, str, str]:
    """Run one mutant in its own isolated scratch copy."""
    try:
        code, summary = scratch_run(root, spec.test_targets, fail_fast=True, mutator=spec)
    except subprocess.TimeoutExpired:
        return spec, "TIMEOUT", f"[M{spec.index} {PACKAGE}/{spec.rel_file}] no verdict within {TIMEOUT} s"
    verdict = "KILLED" if code != 0 else "SURVIVED"
    detail = f"[M{spec.index} {PACKAGE}/{spec.rel_file}] {summary}"
    return spec, verdict, detail


def unknown_names(path: Path) -> list[str]:
    """Return error lines for any anchor missing from an existing transcript."""
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")
    return [
        f"{spec.req_id}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for spec in ANCHORS
        if not any(line.startswith(f"{spec.req_id}: ") for line in lines)
    ]


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_mutants.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2

    root = Path.cwd().resolve()
    out_path = Path(args[0])
    rerun = out_path.is_file() and out_path.stat().st_size > 0

    bad = validate(root) + (unknown_names(out_path) if rerun else [])
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2

    why = baseline(root)
    if why:
        print(f"the tests do not pass on the unmutated copy: fix the test command ({why})", file=sys.stderr)
        return 2

    max_workers = min(4, len(ANCHORS))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(lambda sp: run_one(root, sp), ANCHORS))

    lines: list[str] = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    killed = 0
    for spec, verdict, detail in results:
        if verdict == "KILLED":
            killed += 1
        lines.extend([f"{spec.req_id}: {verdict}", f"    {detail}", ""])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if rerun else "w"
    with out_path.open(mode, encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"Mutant run complete: {killed}/{len(ANCHORS)} KILLED -> {out_path}")
    for spec, verdict, detail in results:
        print(f"  {spec.req_id}: {verdict} {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
