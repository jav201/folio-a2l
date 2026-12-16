# folio-a2l — Repository Engineering Rules

## Architecture invariants (law guards)
1. **Zero coupling to host or sibling tools:** `folio_a2l` must never import `folio` or `s19_app`. It implements the duck-typed `folio.plugins` v1 contract (`api_version = 1`, `id = "a2l"`, `label`, `extensions`, `matches`, `render_dossier`, `open_screen`).
2. **Lazy UI imports:** Importing `folio_a2l` or calling `create_plugin()` / `matches()` must not import `textual`. `textual` is imported only inside `open_screen()` or `cli` when interactive TUI is requested.
3. **Read-only host palette & safe paths:** Never mutate the `pal` mapping passed by the host; reject embedded NUL bytes, control characters, and oversize files cleanly without crashing.
4. **Offline zero-CDN HTML reports:** Generated HTML reports must contain zero external `http://` or `https://` asset URLs and must escape all A2L-sourced text safely.
5. **Cross-platform UTF-8 hygiene:** Pass `encoding="utf-8"` explicitly on all text file reads and writes; keep tests green on both Linux and Windows (Python 3.12+).

## Law-guard tests
- `tests/test_law_guards.py` (enforces invariants 1–5 across all `src/folio_a2l/` modules).
