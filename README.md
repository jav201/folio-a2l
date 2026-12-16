# folio-a2l

Standalone **ASAP2 (`.a2l`) Analyzer & Report plugin** for [folio](https://github.com/jav201/folio) — zero external parser dependencies, duck-typed to the `folio.plugins` v1 seam, and usable both inside `folio` and as a standalone CLI report generator.

## Features

- **Pure-Python ASAP2 Analyzer:** Extracts `ASAP2_VERSION`, `PROJECT`, `HEADER`, `MODULE`, `MOD_COMMON`, `MOD_PAR` (including `SYSTEM_CONSTANT`s), `MEMORY_SEGMENT`s with interval-union byte occupancy, `CHARACTERISTIC` (`VALUE`/`CURVE`/`MAP`/`VAL_BLK`/`CUBOID`/`CUBE_4`/`CUBE_5`/`ASCII` + `AXIS_DESCR`), `MEASUREMENT`, `AXIS_PTS`, `GROUP` & `FUNCTION` hierarchies, `COMPU_METHOD` + `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE`, `RECORD_LAYOUT`, `IF_DATA` (`XCP_ON_CAN`, `PROTOCOL_LAYER`, `DAQ`, `EVENT`, `A2ML`), and ASAP2 1.7 blocks (`TYPEDEF_*`, `INSTANCE`, `BLOB`, `TRANSFORMER`).
- **Integrity & Hygiene Audit:** Flags syntax/parse errors, duplicate symbols, address span overlaps, out-of-segment addresses, missing ECU addresses, broken `GROUP`/`FUNCTION`/`COMPU_METHOD`/`RECORD_LAYOUT` references, and orphan/unused conversions & layouts.
- **Compact `folio` Dossier Preview:** Renders a Braille dot-matrix Spatial Memory Atlas, live telemetry & audit counts, and top curves/maps whenever an `.a2l` file is highlighted in `folio`.
- **Interactive TUI Inspector (`I` in `folio`):** Compact 2-row Executive KPI Strip, collapsible ASAP2 Structural Tree, Center Report/Symbol Stream with Braille dot-matrix bars, full Parameter Detail Card + Raw A2L block snippet, Right Cross-References pane (folding cleanly at `120x34`), and a non-blocking Slide-Down Export Bar (`E`).
- **Standalone Offline Exporters:** Zero-CDN single-file interactive HTML report (8 sections, clickable inline SVG memory map, paginated multi-facet Symbol Explorer, cross-linked hierarchy, audit filter, Dark/Light + Print, client-side CSV/JSON slice export) plus Markdown (`.md`), CSV (`.csv`), and JSON (`.json`).

## Installation

Install `folio-a2l` into the **same Python environment** where `folio` is installed. `folio` discovers it automatically via Python's `folio.plugins` entry-point group — no config edits required.

### From GitHub (recommended once published)

```bash
pip install "git+https://github.com/jav201/folio-a2l.git"
```

### From a local checkout (editable / development)

```bash
git clone https://github.com/jav201/folio-a2l.git
cd folio-a2l
pip install -e ".[dev]"
```

### Verify `folio` plugin discovery

```bash
python -c "import importlib.metadata as m; print([ep for ep in m.entry_points(group='folio.plugins')])"
```

You should see `EntryPoint(name='a2l', value='folio_a2l:create_plugin', group='folio.plugins')`. Then open `folio`, highlight any `.a2l` file to see the live Braille Atlas Dossier preview, and press `I` to launch the full A2L Analyzer (or `E` inside it to export an offline HTML/Markdown/CSV/JSON report).

## Standalone CLI Usage

```bash
# Generate a standalone offline HTML report directly from the terminal
folio-a2l path/to/ecu.a2l --format html --out ecu_report.html

# Export Markdown, CSV, or JSON
folio-a2l path/to/ecu.a2l --format md --out ecu_report.md
folio-a2l path/to/ecu.a2l --format csv --out ecu_symbols.csv
folio-a2l path/to/ecu.a2l --format json --out ecu_report.json
```

## License

MIT — see [LICENSE](LICENSE).
