<p align="center">
  <img src="docs/assets/folio-a2l-logo.gif" width="152" alt="folio-a2l animated logo — running amber pixel folder with glasses and glowing ECU microchip" />
</p>

<h1 align="center">folio-a2l</h1>

<p align="center">
  <strong>Inspect any ASAP2 <code>.a2l</code> file, pair it with <code>.s19</code> or <code>.hex</code> dumps, and export interactive offline ECU reports — in seconds, with zero external parsers.</strong>
</p>

<p align="center">
  <sub>Standalone pure-Python ASAP2 + Motorola S-record + Intel HEX engine · Works inside <a href="https://github.com/jav201/folio">folio</a> or standalone CLI · Zero telemetry</sub>
</p>

<p align="center">
  <a href="https://github.com/jav201/folio-a2l/actions/workflows/ci.yml"><img src="https://github.com/jav201/folio-a2l/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776ab?style=flat" alt="Python 3.12+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ff8a2b?style=flat" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-5ce1e6?style=flat" alt="Windows and Linux" />
  <img src="https://img.shields.io/badge/folio.plugins-v1-ff8a2b?style=flat" alt="folio.plugins v1" />
</p>

<p align="center">
  <img src="docs/assets/folio-a2l-hero.gif" width="880" alt="folio-a2l Hero animation — turning a 40,000-line raw A2L file and Intel HEX dump into a live decoded ECU inspector and offline report" />
</p>

---

## Why `folio-a2l`?

| Calibration engineering friction | What `folio-a2l` does instead |
|---|---|
| **Reading 40,000-line `.a2l` files** in Notepad or waiting on dongle-locked desktop suites | Pure-Python ASAP2 parser (up to ASAP2 1.71) parses segments, symbols, hierarchies, conversions, layouts, XCP/DAQ, and audits integrity in milliseconds |
| **Manual hex math** across separate `.s19` / `.hex` flash dumps | Built-in **Motorola S-record** (`.s19/.s28/.s37/.srec/.mot`) & **Intel HEX** (`.hex/.ihex`) parser decodes live raw & physical values using exact `COMPU_METHOD` coefficients and byte order — without ever evaluating untrusted `FORM` expressions |
| **Hidden flash bugs** (erased `0xFF` blocks, address overlaps, broken/orphan refs) | Sweep-line `ADDR_OVERLAP`, `UNMAPPED_ADDR`, `DUPLICATE_SYMBOL`, `BROKEN_REF`, `ORPHAN_*` audit + zero-copy erased `0xFF` detection |
| **Unshareable calibration findings** across teams & reviews | Atomic **100% offline single-file HTML** report (paired `#fwBanner`, clickable inline SVG memory map, 9-col Symbol Explorer, Detail Drawer, Dark/Light + Print, 19-col formula-safe CSV slice) plus **Markdown**, **CSV**, and strict RFC 8259 **JSON** |
| **Slow plugin startup or fragile host coupling** | Duck-typed `folio.plugins` v1 entry point with **zero imports of `folio` or `textual`** during discovery, dossier previews, or headless CLI runs |

---

## Walkthrough

<p align="center">
  <img src="docs/assets/folio-a2l-walkthrough.gif" width="880" alt="folio-a2l 4-act living-screencast walkthrough — folio Braille Dossier preview, interactive Inspector and Audit, Slide-Down S19/HEX Pair Bar, and Clickable Export Bar to Offline HTML Report" />
</p>

1. **Instant `folio` Dossier Preview (`I`)** — Highlight any `.a2l` file inside [`folio`](https://github.com/jav201/folio) to see a compact Braille dot-matrix Spatial Memory Atlas, symbol & audit telemetry, and top curves/maps before opening the full screen.
2. **Interactive TUI Inspector & Audit (`/` · `1`–`6` · `Tab`)** — Explore the 2-row Executive KPI Strip, collapsible ASAP2 structural tree, filterable symbol stream with expanded Parameter Cards & raw A2L snippets, right Cross-Refs dock (auto-folding below `132` cols), and Integrity Audit findings.
3. **Live S19 / Intel HEX Pairing (`b` / `B`)** — Toggle the non-blocking Slide-Down **Pair Bar** (auto-suggests sibling `.s19`/`.hex` files), press `Enter` or click `[Enter Pair]`, and inspect live decoded physical values, raw hex previews, coverage percentages, and erased `0xFF` flash spans directly in the KPI strip, Parameter Card, and Cross-Refs dock.
4. **Clickable Atomic Report Export (`e` / `E`)** — Toggle the non-blocking Slide-Down **Export Bar**, switch formats with mouse clicks, `←`/`→`, or `h`/`m`/`c`/`x`, edit target paths freely, and write paired or unpaired **HTML**, **Markdown**, **CSV**, or **JSON** reports atomically with full XSS and spreadsheet-formula protection.

---

## Quick Start

**Requirements:** Python `3.12+` · Windows 10/11 or Linux · zero external parser libraries (`rich` + `textual` only).

### Install (inside the same Python / Conda environment as `folio`)

```bash
# Directly from GitHub
pip install "git+https://github.com/jav201/folio-a2l.git"
```

Or from a local checkout / downloaded GitHub ZIP (ideal on offline/restricted Windows PCs):

```bash
cd folio-a2l
pip install -e .
```

`folio` discovers `folio-a2l` automatically via Python's `folio.plugins` entry-point group — no configuration edits needed. Verify discovery with:

```bash
python -c "import importlib.metadata as m; print([ep for ep in m.entry_points(group='folio.plugins')])"
```

### Standalone CLI Usage

`folio-a2l` works completely standalone without `folio` (and never imports `textual` during headless commands):

```bash
# Concise terminal summary (unpaired or paired with .s19 / .hex)
folio-a2l ecu_master.a2l
folio-a2l ecu_master.a2l --pair cal_image.hex

# Export standalone offline HTML, Markdown, CSV (19-col when paired), or strict JSON
folio-a2l ecu_master.a2l --pair cal_image.hex --format html --out ecu_report.html
folio-a2l ecu_master.a2l --pair cal_image.s19 --format md   --out ecu_report.md
folio-a2l ecu_master.a2l --pair cal_image.hex --format csv  --out ecu_symbols.csv
folio-a2l ecu_master.a2l --pair cal_image.hex --format json --out ecu_report.json

# Machine-readable RFC 8259 JSON summary for CI pipelines
folio-a2l ecu_master.a2l --pair cal_image.hex --json-summary

# Launch the standalone interactive TUI (themes: corgi | darkside | ledger)
folio-a2l ecu_master.a2l --pair cal_image.hex --tui --theme ledger
```

---

## Reference

<details>
<summary>Interactive TUI Keymap (inside <code>folio</code> via <code>I</code> or standalone <code>--tui</code>)</summary>

| Context | Key | Action |
|---|---|---|
| **Navigation** | `j`/`k` · `↑`/`↓` · `Tab` · `Enter`/`Space` | Move cursor · Switch Tree ↔ Center pane · Expand / collapse branch |
| **Sections** | `1` · `2` · `3` · `4` · `5` · `6` | Jump to Overview · Symbols · Conversions · Layouts · Protocol · Audit |
| **Filter & Search** | `f` · `/` | Cycle symbol category filter · Live case-insensitive symbol search |
| **Pair Bar (S19/HEX)** | `b`/`B` · `a`/`A` · `u`/`U` · `p`/`P` · `Enter` | Toggle Pair Bar · Apply firmware · Unpair · Edit path · Apply from input (mouse clicks supported) |
| **Export Bar** | `e`/`E` · `h`/`m`/`c`/`x` · `←`/`→` · `p`/`P` · `w`/`W` | Toggle Export Bar · Select HTML/MD/CSV/JSON · Cycle format · Edit path · Write atomically (mouse clicks supported) |
| **Exit** | `Esc` · `q` | Prioritized close (Search → Pair/Export Bar → Screen) · Quit screen |

</details>

<details>
<summary>CLI Options (<code>folio-a2l --help</code>)</summary>

| Option | Purpose |
|---|---|
| `file` | Path to the ASAP2 (`.a2l`) input file |
| `--pair FIRMWARE` | Optional Motorola S-record (`.s19`, `.s28`, `.s37`, `.srec`, `.mot`) or Intel HEX (`.hex`, `.ihex`) firmware image |
| `--format {html,md,markdown,csv,json}` | Write an atomic report in the selected format |
| `--out PATH` | Explicit output file path (defaults beside the `.a2l` input file when omitted) |
| `--json-summary` | Print strict RFC 8259 JSON summary metrics (including paired firmware coverage when `--pair` is given) to stdout |
| `--tui` | Launch the standalone interactive Textual analyzer screen |
| `--theme {corgi,darkside,ledger}` | Built-in color theme for `--tui` (default: `corgi`) |
| `--max-bytes N` | Upper file-size guard in bytes (`1..1073741824`; default `64 MiB`) |

</details>

<details>
<summary>Architecture (<code>src/folio_a2l/</code> — 12 modules)</summary>

```text
src/folio_a2l/
├── __init__.py      # Duck-typed folio.plugins v1 entry point (zero textual/folio imports)
├── model.py         # Frozen dataclasses, strict RFC 8259 to_dict(), control/ANSI/bidi sanitization
├── parser.py        # Linear-time pure-Python ASAP2 tokenizer & extractor (segments, symbols, COMPU, XCP, 1.7)
├── audit.py         # Sweep-line ADDR_OVERLAP, UNMAPPED_ADDR, duplicate, broken-ref & orphan integrity auditor
├── firmware.py      # Standalone Motorola S-record & Intel HEX parser, O(log S) lookup, 0xFF erase & value decoder
├── export_text.py   # Atomic Markdown, formula-safe CSV (16/19-col), strict JSON & unified export_report()
├── export_html.py   # Zero-CDN offline 8-section HTML report (SVG map, #fwBanner, Symbol Explorer, Detail Drawer)
├── render.py        # Host palette validation & Braille dot-matrix bar / Spatial Memory Atlas renderers
├── dossier.py       # Pure lexical .a2l matching & bounded Option-B Dossier preview for folio
├── widgets.py       # KPI strip, ASAP2 tree, Parameter Card, Cross-Refs dock, Pair Bar & Export Bar renderers + hit-testing
├── screen.py        # Interactive Textual A2LInspectorScreen & A2LStandaloneApp (host-themed, fault-isolated)
└── cli.py           # Standalone folio-a2l CLI with lazy Textual isolation and sanitized error exits
```

</details>

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v   # 360 unit, security, Node.js DOM & Textual Pilot tests across 13 files
```

Full canonical requirements live in [REQUIREMENTS.md](REQUIREMENTS.md) (`61` subsystem requirements).

## License

MIT — see [LICENSE](LICENSE).
