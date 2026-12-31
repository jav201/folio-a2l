"""Repository architecture law guards (AGENTS.md invariants) for folio_a2l.

Enforces via AST inspection and isolated subprocess import verification:
1. Zero imports of host (`folio`) or sibling (`s19_app`) across all `src/folio_a2l/**/*.py`.
2. Non-UI modules (`__init__.py`, `model.py`, `parser.py`, `audit.py`) never import `textual`.
3. Every text-mode `open(...)`, `Path.open(...)`, `read_text(...)`, and `write_text(...)`
   call under `src/folio_a2l/` specifies explicit `encoding="utf-8"` (binary modes exempt).
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src" / "folio_a2l"

FORBIDDEN_HOST_OR_SIBLING = frozenset({"folio", "s19_app"})
FORBIDDEN_UI_MODULES = frozenset({"textual"})
NON_UI_FILENAMES = (
    "__init__.py",
    "model.py",
    "rule_catalog.py",
    "clustering.py",
    "cache.py",
    "parser.py",
    "audit.py",
    "firmware.py",
    "export_text.py",
    "export_html.py",
    "render.py",
    "dossier.py",
    "widgets.py",
    "cli.py",
)


# ---------------------------------------------------------------------------
# AST scanning helpers
# ---------------------------------------------------------------------------


def _source_py_files() -> list[Path]:
    files = sorted(SRC_DIR.rglob("*.py"))
    assert files, f"No Python files found under {SRC_DIR}"
    return files


def _find_forbidden_imports(source: str, filename: str, forbidden: frozenset[str]) -> list[str]:
    """Return human-readable violation strings for any import targeting `forbidden` root packages."""
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in forbidden:
                    violations.append(f"{filename}:{node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                root = node.module.split(".", 1)[0]
                if root in forbidden:
                    violations.append(f"{filename}:{node.lineno}: from {node.module} import ...")
        elif isinstance(node, ast.Call):
            func_name: str | None = None
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in {"__import__", "import_module"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    root = arg0.value.split(".", 1)[0]
                    if root in forbidden:
                        violations.append(
                            f"{filename}:{node.lineno}: {func_name}({arg0.value!r})"
                        )

    return violations


def _kwarg_value(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_utf8_constant(expr: ast.expr | None) -> bool:
    return (
        isinstance(expr, ast.Constant)
        and isinstance(expr.value, str)
        and expr.value.lower() == "utf-8"
    )


def _is_binary_mode_constant(expr: ast.expr | None) -> bool:
    return (
        isinstance(expr, ast.Constant)
        and isinstance(expr.value, str)
        and "b" in expr.value
    )


def _find_missing_utf8_encoding(source: str, filename: str) -> list[str]:
    """Return violations for text-mode open/read_text/write_text calls lacking encoding='utf-8'."""
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # Case 1: builtin open(...) or io.open(...)
        if isinstance(node.func, ast.Name) and node.func.id == "open":
            mode_node = _kwarg_value(node, "mode")
            if mode_node is None and len(node.args) >= 2:
                mode_node = node.args[1]
            if _is_binary_mode_constant(mode_node):
                continue
            enc_node = _kwarg_value(node, "encoding")
            if enc_node is None and len(node.args) >= 4:
                enc_node = node.args[3]
            if not _is_utf8_constant(enc_node):
                violations.append(
                    f"{filename}:{node.lineno}: text-mode open() missing encoding='utf-8'"
                )
            continue

        if not isinstance(node.func, ast.Attribute):
            continue

        attr = node.func.attr

        # Case 2: io.open(...) or Path.open(...)
        if attr == "open":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "webbrowser":
                continue
            is_io_open = isinstance(node.func.value, ast.Name) and node.func.value.id == "io"
            mode_node = _kwarg_value(node, "mode")
            if mode_node is None:
                mode_idx = 1 if is_io_open else 0
                if len(node.args) > mode_idx:
                    mode_node = node.args[mode_idx]
            if _is_binary_mode_constant(mode_node):
                continue
            enc_node = _kwarg_value(node, "encoding")
            if enc_node is None:
                enc_idx = 3 if is_io_open else 2
                if len(node.args) > enc_idx:
                    enc_node = node.args[enc_idx]
            if not _is_utf8_constant(enc_node):
                violations.append(
                    f"{filename}:{node.lineno}: text-mode .{attr}() missing encoding='utf-8'"
                )
            continue

        # Case 3: Path.read_text(...) / Path.write_text(...)
        if attr in {"read_text", "write_text"}:
            enc_node = _kwarg_value(node, "encoding")
            if enc_node is None:
                enc_idx = 0 if attr == "read_text" else 1
                if len(node.args) > enc_idx:
                    enc_node = node.args[enc_idx]
            if not _is_utf8_constant(enc_node):
                violations.append(
                    f"{filename}:{node.lineno}: .{attr}() missing encoding='utf-8'"
                )

    return violations


# ---------------------------------------------------------------------------
# Law-guard tests over src/folio_a2l/
# ---------------------------------------------------------------------------


def test_law_guard_zero_folio_or_s19_app_imports() -> None:
    """AGENTS.md invariant 1: No module under src/folio_a2l/ may import `folio` or `s19_app`."""
    violations: list[str] = []
    for path in _source_py_files():
        rel = str(path.relative_to(REPO_ROOT))
        source = path.read_text(encoding="utf-8")
        violations.extend(_find_forbidden_imports(source, rel, FORBIDDEN_HOST_OR_SIBLING))

    assert violations == [], "Forbidden host/sibling imports detected:\n" + "\n".join(violations)


def test_law_guard_core_modules_never_import_textual() -> None:
    """AGENTS.md invariant 2: __init__.py, model.py, parser.py, and audit.py must never import textual."""
    missing = [name for name in NON_UI_FILENAMES if not (SRC_DIR / name).is_file()]
    assert missing == [], f"Expected core modules under {SRC_DIR} missing: {missing}"

    violations: list[str] = []
    for name in NON_UI_FILENAMES:
        path = SRC_DIR / name
        rel = str(path.relative_to(REPO_ROOT))
        source = path.read_text(encoding="utf-8")
        violations.extend(_find_forbidden_imports(source, rel, FORBIDDEN_UI_MODULES))

    assert violations == [], "Forbidden textual imports in core modules:\n" + "\n".join(violations)


def test_law_guard_explicit_utf8_on_all_text_io() -> None:
    """AGENTS.md invariant 5: Every text-mode open/read_text/write_text call must pass encoding='utf-8'."""
    violations: list[str] = []
    for path in _source_py_files():
        rel = str(path.relative_to(REPO_ROOT))
        source = path.read_text(encoding="utf-8")
        violations.extend(_find_missing_utf8_encoding(source, rel))

    assert violations == [], "Text I/O calls missing explicit encoding='utf-8':\n" + "\n".join(
        violations
    )


def test_law_guard_runtime_lazy_imports_subprocess() -> None:
    """AGENTS.md invariants 1 & 2: Importing core folio_a2l modules never pulls in textual, folio, or s19_app."""
    env = dict(os.environ)
    src_parent = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_parent}{os.pathsep}{existing}" if existing else src_parent

    code = (
        "import sys\n"
        "import folio_a2l\n"
        "import folio_a2l.model\n"
        "import folio_a2l.clustering\n"
        "import folio_a2l.cache\n"
        "import folio_a2l.parser\n"
        "import folio_a2l.audit\n"
        "import folio_a2l.firmware\n"
        "import folio_a2l.export_text\n"
        "import folio_a2l.export_html\n"
        "import folio_a2l.render\n"
        "import folio_a2l.dossier\n"
        "import folio_a2l.widgets\n"
        "import folio_a2l.cli\n"
        "leaked = [m for m in ('textual', 'folio', 's19_app') if m in sys.modules]\n"
        "assert not leaked, f'Forbidden modules loaded: {leaked}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


# ---------------------------------------------------------------------------
# Negative-control self-tests proving the AST law-guard scanners are non-vacuous
# ---------------------------------------------------------------------------


def test_law_guard_scanners_catch_violations_and_allow_valid_patterns() -> None:
    """Negative control: AST scanners catch forbidden imports & missing UTF-8, while allowing binary mode & folio_a2l."""
    bad_imports = (
        "import folio\n"
        "from folio.plugins import Plugin\n"
        "import s19_app.cli\n"
        "import importlib\n"
        "importlib.import_module('folio.theme')\n"
    )
    assert len(_find_forbidden_imports(bad_imports, "bad.py", FORBIDDEN_HOST_OR_SIBLING)) == 4

    ok_imports = (
        "import folio_a2l\n"
        "from folio_a2l.model import A2LReport\n"
        "from .parser import extract_symbols\n"
    )
    assert _find_forbidden_imports(ok_imports, "ok.py", FORBIDDEN_HOST_OR_SIBLING) == []

    bad_ui = "from textual.app import App\n"
    assert len(_find_forbidden_imports(bad_ui, "core.py", FORBIDDEN_UI_MODULES)) == 1

    bad_io = (
        "open('a.txt', 'r')\n"
        "open('b.txt')\n"
        "open('c.txt', 'w', encoding='latin-1')\n"
        "p.open('r')\n"
        "p.read_text()\n"
        "p.write_text('hi')\n"
    )
    assert len(_find_missing_utf8_encoding(bad_io, "bad_io.py")) == 6

    ok_io = (
        "open('a.a2l', 'rb')\n"
        "open('b.a2l', mode='wb')\n"
        "open('c.txt', 'r', encoding='utf-8')\n"
        "p.open('rb')\n"
        "p.open('w', encoding='utf-8')\n"
        "p.read_text(encoding='utf-8')\n"
        "p.write_text('hi', encoding='utf-8')\n"
    )
    assert _find_missing_utf8_encoding(ok_io, "ok_io.py") == []
