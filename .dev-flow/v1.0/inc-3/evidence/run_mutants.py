"""E4 mechanical 8-mutant battery runner for folio-a2l v1.0 inc-3.

Adapted from dev-flow mutant_runner_template.py (E4-5; failure F23).
Runs exclusively on isolated scratch copies under tempfile.TemporaryDirectory();
never mutates the live workspace.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = "/home/javiergranados/Github/folio-a2l"
PACKAGE = "src/folio_a2l"
PYTHON_BIN = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
TEST_ARGV = [
    PYTHON_BIN,
    "-B",
    "-m",
    "pytest",
    "-q",
    "tests/test_render.py",
    "tests/test_plugin_dossier.py",
    "tests/test_law_guards.py",
]
TIMEOUT = 120

# (requirement_id, mutant_tag, file_under_PACKAGE, old_anchor, new_replacement)
ANCHORS: list[tuple[str, str, str, str, str]] = [
    (
        "R-PLG-001",
        "M1",
        "__init__.py",
        "PLUGIN_API_VERSION: int = 1",
        "PLUGIN_API_VERSION: int = 2",
    ),
    (
        "R-PLG-002",
        "M2",
        "dossier.py",
        "    if not issubclass(type(path), Path):",
        "    if not isinstance(path, Path):",
    ),
    (
        "R-PLG-003",
        "M3",
        "__init__.py",
        (
            "    def open_screen(self, path: Path, pal: Mapping[str, str]) -> Any:\n"
            '        """Lazily open the A2L inspector screen for a supported ``.a2l`` path."""\n'
            "        canon = coerce_supported_a2l_path(path)"
        ),
        (
            "    def open_screen(self, path: Path, pal: Mapping[str, str]) -> Any:\n"
            '        """Lazily open the A2L inspector screen for a supported ``.a2l`` path."""\n'
            "        import textual\n"
            "        canon = coerce_supported_a2l_path(path)"
        ),
    ),
    (
        "R-PLG-004",
        "M4",
        "render.py",
        (
            "    if _SAFE_COLOR_RE.fullmatch(val) is None:\n"
            "        return False\n"
            "    try:\n"
            "        Color.parse(val)\n"
            "    except (ColorParseError, Exception):\n"
            "        return False\n"
            "    return True"
        ),
        (
            '    if re.match(r"\\A(?:#(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})|[a-zA-Z][a-zA-Z0-9_]{1,23})$", val) is None:\n'
            "        return False\n"
            "    return True"
        ),
    ),
    (
        "R-PLG-005",
        "M5",
        "render.py",
        "    empty = w - full - half",
        "    empty = w + 1 - full - half",
    ),
    (
        "R-PLG-006",
        "M6",
        "render.py",
        (
            "        if active_idx is None:\n"
            "            start_idx = 0\n"
            "        else:\n"
            "            start_idx = max(0, min(n - k, active_idx - (k // 2)))\n"
            "        visible = zones[start_idx : start_idx + k]"
        ),
        "        visible = zones[:k]",
    ),
    (
        "R-PLG-007",
        "M7",
        "dossier.py",
        (
            "    # 4. Compact Braille Spatial Memory Atlas\n"
            "    atlas_lines = render_braille_atlas(report, w, p, compact=True)\n"
            "    for atlas_line in atlas_lines:\n"
            '        lines.append(_ensure_line_bounds(atlas_line, w, p["dim"]))'
        ),
        "    # 4. Compact Braille Spatial Memory Atlas (mutated: omitted)",
    ),
    (
        "R-PLG-008",
        "M8",
        "dossier.py",
        (
            "    try:\n"
            "        report = analyze_a2l(canon, max_bytes=max_bytes)\n"
            "    except (OSError, ValueError) as exc:\n"
            "        return _render_error_notice(canon, exc, w, p)"
        ),
        "    report = analyze_a2l(canon, max_bytes=max_bytes)",
    ),
]


def _make_env(work: str) -> dict[str, str]:
    env = os.environ.copy()
    src_dir = os.path.join(work, "src")
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + prev if prev else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def validate(root: str) -> list[str]:
    bad: list[str] = []
    for req_id, tag, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        count = text.count(old)
        if count != 1:
            bad.append(f"{req_id} ({tag}): {rel} holds anchor {count} time(s), expected 1")
    return bad


def scratch_run(root: str, edit=None) -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory(prefix="folio_a2l_mut_") as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"),
        )
        if edit is not None:
            edit(work)
        env = _make_env(work)
        # Verify isolation: folio_a2l must import from scratch worktree, never live repo.
        probe = subprocess.run(
            [PYTHON_BIN, "-B", "-c", "import folio_a2l; print(folio_a2l.__file__)"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
        resolved = probe.stdout.strip()
        expected_prefix = os.path.realpath(os.path.join(work, "src", "folio_a2l"))
        if probe.returncode != 0 or not os.path.realpath(resolved).startswith(expected_prefix):
            raise RuntimeError(
                f"Scratch isolation failed: resolved={resolved!r}, expected prefix={expected_prefix!r}, stderr={probe.stderr!r}"
            )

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
    combined = (run.stdout + run.stderr).strip()
    lines = combined.splitlines()
    last = lines[-1] if lines else "no output"
    return run.returncode, last, combined


def baseline(root: str) -> tuple[str, str]:
    try:
        code, last, _ = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s", ""
    except OSError as e:
        return f"the test command cannot start: {e.strerror}", ""
    return (f"exit {code}: {last}" if code else ""), last


def run_one(root: str, anchor: tuple[str, str, str, str, str]) -> tuple[str, str, str]:
    req_id, tag, rel, old, new = anchor

    def mutate(work: str) -> None:
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        assert text.count(old) == 1, f"{req_id} ({tag}): anchor count != 1 in scratch"
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last, combined = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"[{tag} {PACKAGE}/{rel}] no verdict within {TIMEOUT} s", ""

    verdict = "KILLED" if code != 0 else "SURVIVED"
    # Extract failing test IDs for stdout diagnostics
    failed_lines = [ln for ln in combined.splitlines() if ln.startswith("FAILED ")]
    detail = f"[{tag} {PACKAGE}/{rel}] {last}"
    return verdict, detail, "; ".join(failed_lines[:3])


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_inc3_mutants.py <output_transcript_path>", file=sys.stderr)
        return 2

    out_path = args[0]
    bad = validate(REPO_ROOT)
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2

    why, base_last = baseline(REPO_ROOT)
    if why:
        print(
            f"the tests do not pass on the unmutated copy: fix the test command ({why})",
            file=sys.stderr,
        )
        return 2

    print(f"Baseline (unmutated scratch copy): PASS — {base_last}")

    transcript_lines: list[str] = [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    killed = 0
    survived = 0
    timeout = 0

    for anchor in ANCHORS:
        req_id, tag, rel, _, _ = anchor
        verdict, detail, failed_sample = run_one(REPO_ROOT, anchor)
        if verdict == "KILLED":
            killed += 1
        elif verdict == "SURVIVED":
            survived += 1
        else:
            timeout += 1
        print(f"  {req_id} ({tag}, {rel}): {verdict} — {detail}")
        if failed_sample:
            print(f"      killed by: {failed_sample}")
        transcript_lines += [f"{req_id}: {verdict}", f"    {detail}", ""]

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(transcript_lines) + "\n")

    print(
        f"Summary: KILLED={killed}/{len(ANCHORS)} SURVIVED={survived} TIMEOUT={timeout}"
    )
    return 0 if survived == 0 and timeout == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
