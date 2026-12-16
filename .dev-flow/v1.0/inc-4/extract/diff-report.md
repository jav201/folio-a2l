# Code-Wire extractor report

- Marks found: 41
- Graph nodes parsed: 41
- Real calls between marked nodes: 73
- Findings: 5 (5 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 0
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Default value mismatch | 5 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `A2LFolioPlugin.matches` | `is_supported_a2l_path` | src/folio_a2l/__init__.py:56 |
| `A2LFolioPlugin.open_screen` | `coerce_supported_a2l_path` | src/folio_a2l/__init__.py:71 |
| `A2LFolioPlugin.open_screen` | `resolve_palette` | src/folio_a2l/__init__.py:80 |
| `A2LFolioPlugin.render_dossier` | `render_dossier_for_path` | src/folio_a2l/__init__.py:66 |
| `A2LReport.to_dict` | `sanitize_text` | src/folio_a2l/model.py:297, src/folio_a2l/model.py:301, src/folio_a2l/model.py:302, src/folio_a2l/model.py:306, src/folio_a2l/model.py:312 |
| `analyze_a2l` | `audit_a2l_data` | src/folio_a2l/audit.py:889 |
| `analyze_a2l` | `build_section_tree` | src/folio_a2l/audit.py:860 |
| `analyze_a2l` | `extract_compu_and_layouts` | src/folio_a2l/audit.py:868 |
| `analyze_a2l` | `extract_hierarchy` | src/folio_a2l/audit.py:878 |
| `analyze_a2l` | `extract_memory_segments` | src/folio_a2l/audit.py:867 |
| `analyze_a2l` | `extract_metadata` | src/folio_a2l/audit.py:863 |
| `analyze_a2l` | `extract_protocol` | src/folio_a2l/audit.py:879 |
| `analyze_a2l` | `extract_symbols` | src/folio_a2l/audit.py:871 |
| `analyze_a2l` | `flatten_sections` | src/folio_a2l/audit.py:861 |
| `analyze_a2l` | `sanitize_text` | src/folio_a2l/audit.py:839, src/folio_a2l/audit.py:915, src/folio_a2l/audit.py:916 |
| `analyze_a2l` | `strip_a2l_comments` | src/folio_a2l/audit.py:859 |
| `analyze_a2l` | `validate_input_path` | src/folio_a2l/audit.py:833 |
| `atomic_write_text` | `sanitize_text` | src/folio_a2l/export_text.py:199 |
| `atomic_write_text` | `validate_output_path` | src/folio_a2l/export_text.py:194 |
| `audit_a2l_data` | `sanitize_text` | src/folio_a2l/audit.py:210, src/folio_a2l/audit.py:267, src/folio_a2l/audit.py:409, src/folio_a2l/audit.py:439, src/folio_a2l/audit.py:476, src/folio_a2l/audit.py:500, src/folio_a2l/audit.py:521, src/folio_a2l/audit.py:551, src/folio_a2l/audit.py:590, src/folio_a2l/audit.py:607, src/folio_a2l/audit.py:626, src/folio_a2l/audit.py:638, src/folio_a2l/audit.py:648, src/folio_a2l/audit.py:762, src/folio_a2l/audit.py:797 |
| `build_memory_svg` | `sanitize_text` | src/folio_a2l/export_html.py:168, src/folio_a2l/export_html.py:169 |
| `build_section_tree` | `sanitize_text` | src/folio_a2l/parser.py:477, src/folio_a2l/parser.py:568, src/folio_a2l/parser.py:583, src/folio_a2l/parser.py:596, src/folio_a2l/parser.py:615 |
| `clip_text` | `sanitize_text` | src/folio_a2l/render.py:125 |
| `export_csv_symbols` | `atomic_write_text` | src/folio_a2l/export_text.py:866 |
| `export_csv_symbols` | `render_csv_symbols` | src/folio_a2l/export_text.py:866 |
| `export_csv_symbols` | `validate_output_path` | src/folio_a2l/export_text.py:865 |
| `export_html_report` | `atomic_write_text` | src/folio_a2l/export_html.py:1775 |
| `export_html_report` | `render_html_report` | src/folio_a2l/export_html.py:1774 |
| `export_html_report` | `validate_output_path` | src/folio_a2l/export_html.py:1773 |
| `export_json_report` | `atomic_write_text` | src/folio_a2l/export_text.py:873 |
| `export_json_report` | `render_json_report` | src/folio_a2l/export_text.py:873 |
| `export_json_report` | `validate_output_path` | src/folio_a2l/export_text.py:872 |
| `export_markdown_report` | `atomic_write_text` | src/folio_a2l/export_text.py:859 |
| `export_markdown_report` | `render_markdown_report` | src/folio_a2l/export_text.py:859 |
| `export_markdown_report` | `validate_output_path` | src/folio_a2l/export_text.py:858 |
| `export_report` | `export_csv_symbols` | src/folio_a2l/export_text.py:905 |
| `export_report` | `export_html_report` | src/folio_a2l/export_text.py:901 |
| `export_report` | `export_json_report` | src/folio_a2l/export_text.py:906 |
| `export_report` | `export_markdown_report` | src/folio_a2l/export_text.py:903 |
| `export_report` | `sanitize_text` | src/folio_a2l/export_text.py:887, src/folio_a2l/export_text.py:893 |
| `export_report` | `validate_output_path` | src/folio_a2l/export_text.py:896 |
| `extract_compu_and_layouts` | `sanitize_text` | src/folio_a2l/parser.py:1007, src/folio_a2l/parser.py:1011, src/folio_a2l/parser.py:1015, src/folio_a2l/parser.py:1026, src/folio_a2l/parser.py:1034, src/folio_a2l/parser.py:1062, src/folio_a2l/parser.py:1075, src/folio_a2l/parser.py:1085, src/folio_a2l/parser.py:1112, src/folio_a2l/parser.py:298, src/folio_a2l/parser.py:806, src/folio_a2l/parser.py:811, src/folio_a2l/parser.py:825, src/folio_a2l/parser.py:834, src/folio_a2l/parser.py:857, src/folio_a2l/parser.py:867, src/folio_a2l/parser.py:970, src/folio_a2l/parser.py:973, src/folio_a2l/parser.py:974, src/folio_a2l/parser.py:975 |
| `extract_hierarchy` | `sanitize_text` | src/folio_a2l/parser.py:1614, src/folio_a2l/parser.py:1641, src/folio_a2l/parser.py:1644 |
| `extract_memory_segments` | `sanitize_text` | src/folio_a2l/parser.py:765, src/folio_a2l/parser.py:766, src/folio_a2l/parser.py:767 |
| `extract_metadata` | `sanitize_text` | src/folio_a2l/parser.py:652, src/folio_a2l/parser.py:656, src/folio_a2l/parser.py:679, src/folio_a2l/parser.py:681, src/folio_a2l/parser.py:688, src/folio_a2l/parser.py:693, src/folio_a2l/parser.py:697, src/folio_a2l/parser.py:706, src/folio_a2l/parser.py:715, src/folio_a2l/parser.py:727, src/folio_a2l/parser.py:728, src/folio_a2l/parser.py:733 |
| `extract_metadata` | `strip_a2l_comments` | src/folio_a2l/parser.py:647 |
| `extract_protocol` | `sanitize_text` | src/folio_a2l/parser.py:1743, src/folio_a2l/parser.py:1744, src/folio_a2l/parser.py:1745, src/folio_a2l/parser.py:1752, src/folio_a2l/parser.py:1753, src/folio_a2l/parser.py:1755, src/folio_a2l/parser.py:1764, src/folio_a2l/parser.py:1769, src/folio_a2l/parser.py:1770, src/folio_a2l/parser.py:1789, src/folio_a2l/parser.py:1795, src/folio_a2l/parser.py:1802, src/folio_a2l/parser.py:1803, src/folio_a2l/parser.py:1804, src/folio_a2l/parser.py:1806, src/folio_a2l/parser.py:1807, src/folio_a2l/parser.py:1809, src/folio_a2l/parser.py:1814, src/folio_a2l/parser.py:1817, src/folio_a2l/parser.py:1826, src/folio_a2l/parser.py:1827, src/folio_a2l/parser.py:1838 |
| `extract_symbols` | `sanitize_text` | src/folio_a2l/parser.py:1169, src/folio_a2l/parser.py:1185, src/folio_a2l/parser.py:1186, src/folio_a2l/parser.py:1187, src/folio_a2l/parser.py:1189, src/folio_a2l/parser.py:1190, src/folio_a2l/parser.py:1191, src/folio_a2l/parser.py:1192, src/folio_a2l/parser.py:1207, src/folio_a2l/parser.py:1218, src/folio_a2l/parser.py:1222, src/folio_a2l/parser.py:1226, src/folio_a2l/parser.py:1234, src/folio_a2l/parser.py:1258, src/folio_a2l/parser.py:1259, src/folio_a2l/parser.py:1260, src/folio_a2l/parser.py:1262, src/folio_a2l/parser.py:1263, src/folio_a2l/parser.py:1274, src/folio_a2l/parser.py:1283, src/folio_a2l/parser.py:1355, src/folio_a2l/parser.py:1395, src/folio_a2l/parser.py:1396, src/folio_a2l/parser.py:1397, src/folio_a2l/parser.py:1398, src/folio_a2l/parser.py:1399, src/folio_a2l/parser.py:1400, src/folio_a2l/parser.py:1420, src/folio_a2l/parser.py:1434, src/folio_a2l/parser.py:1438, src/folio_a2l/parser.py:1442, src/folio_a2l/parser.py:1463, src/folio_a2l/parser.py:1499, src/folio_a2l/parser.py:1500, src/folio_a2l/parser.py:1502, src/folio_a2l/parser.py:1503, src/folio_a2l/parser.py:1504, src/folio_a2l/parser.py:1506, src/folio_a2l/parser.py:1507, src/folio_a2l/parser.py:1519, src/folio_a2l/parser.py:1523, src/folio_a2l/parser.py:1527, src/folio_a2l/parser.py:1531, src/folio_a2l/parser.py:1539, src/folio_a2l/parser.py:1568, src/folio_a2l/parser.py:1577, src/folio_a2l/parser.py:298 |
| `is_supported_a2l_path` | `coerce_supported_a2l_path` | src/folio_a2l/dossier.py:145 |
| `kind_color` | `resolve_palette` | src/folio_a2l/render.py:258 |
| `panel_rule` | `clip_text` | src/folio_a2l/render.py:208, src/folio_a2l/render.py:210, src/folio_a2l/render.py:229, src/folio_a2l/render.py:240, src/folio_a2l/render.py:247 |
| `panel_rule` | `resolve_palette` | src/folio_a2l/render.py:196 |
| `panel_rule` | `sanitize_text` | src/folio_a2l/render.py:125 |
| `render_braille_atlas` | `clip_text` | src/folio_a2l/render.py:179, src/folio_a2l/render.py:469, src/folio_a2l/render.py:510, src/folio_a2l/render.py:524 |
| `render_braille_atlas` | `render_braille_bar` | src/folio_a2l/render.py:574 |
| `render_braille_atlas` | `resolve_palette` | src/folio_a2l/render.py:462 |
| `render_braille_atlas` | `sanitize_text` | src/folio_a2l/render.py:125 |
| `render_dossier_for_path` | `analyze_a2l` | src/folio_a2l/dossier.py:630 |
| `render_dossier_for_path` | `clip_text` | src/folio_a2l/dossier.py:232, src/folio_a2l/dossier.py:260, src/folio_a2l/dossier.py:281, src/folio_a2l/dossier.py:300, src/folio_a2l/dossier.py:332, src/folio_a2l/dossier.py:348, src/folio_a2l/dossier.py:386, src/folio_a2l/dossier.py:532, src/folio_a2l/dossier.py:543, src/folio_a2l/dossier.py:558, src/folio_a2l/dossier.py:592, src/folio_a2l/dossier.py:598, src/folio_a2l/dossier.py:642, src/folio_a2l/dossier.py:685 |
| `render_dossier_for_path` | `coerce_supported_a2l_path` | src/folio_a2l/dossier.py:622 |
| `render_dossier_for_path` | `format_addr` | src/folio_a2l/dossier.py:539 |
| `render_dossier_for_path` | `kind_color` | src/folio_a2l/dossier.py:534 |
| `render_dossier_for_path` | `panel_rule` | src/folio_a2l/dossier.py:343, src/folio_a2l/dossier.py:655, src/folio_a2l/dossier.py:668, src/folio_a2l/dossier.py:676 |
| `render_dossier_for_path` | `render_braille_atlas` | src/folio_a2l/dossier.py:660 |
| `render_dossier_for_path` | `resolve_palette` | src/folio_a2l/dossier.py:627 |
| `render_dossier_for_path` | `sanitize_text` | src/folio_a2l/dossier.py:163 |
| `render_html_report` | `A2LReport.to_dict` | src/folio_a2l/export_html.py:353 |
| `render_html_report` | `build_memory_svg` | src/folio_a2l/export_html.py:1484 |
| `render_html_report` | `sanitize_text` | src/folio_a2l/export_html.py:1489, src/folio_a2l/export_html.py:1492, src/folio_a2l/export_html.py:38 |
| `render_json_report` | `A2LReport.to_dict` | src/folio_a2l/export_text.py:851 |
| `render_markdown_report` | `sanitize_text` | src/folio_a2l/export_text.py:243 |
| `validate_input_path` | `sanitize_text` | src/folio_a2l/model.py:100, src/folio_a2l/model.py:115, src/folio_a2l/model.py:124, src/folio_a2l/model.py:132, src/folio_a2l/model.py:136, src/folio_a2l/model.py:137, src/folio_a2l/model.py:142 |
| `validate_output_path` | `sanitize_text` | src/folio_a2l/export_text.py:102, src/folio_a2l/export_text.py:108, src/folio_a2l/export_text.py:115, src/folio_a2l/export_text.py:122, src/folio_a2l/export_text.py:130, src/folio_a2l/export_text.py:134, src/folio_a2l/export_text.py:138, src/folio_a2l/export_text.py:139, src/folio_a2l/export_text.py:144, src/folio_a2l/export_text.py:154, src/folio_a2l/export_text.py:158, src/folio_a2l/export_text.py:159, src/folio_a2l/export_text.py:164, src/folio_a2l/export_text.py:168, src/folio_a2l/export_text.py:172, src/folio_a2l/export_text.py:93 |

## Default value mismatch

- `src/folio_a2l/model.py:85` — `max_bytes`: graph default `67108864` vs code default `DEFAULT_MAX_A2L_BYTES`
- `src/folio_a2l/parser.py:446` — `max_depth`: graph default `32` vs code default `MAX_SECTION_DEPTH`
- `src/folio_a2l/parser.py:446` — `max_errors`: graph default `200` vs code default `MAX_PARSE_ERRORS`
- `src/folio_a2l/audit.py:824` — `max_bytes`: graph default `67108864` vs code default `DEFAULT_MAX_A2L_BYTES`
- `src/folio_a2l/dossier.py:606` — `max_bytes`: graph default `67108864` vs code default `DEFAULT_MAX_A2L_BYTES`
