# DependencyShield

Find vulnerable Python dependencies and know which one to fix first.

![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green)

![Dashboard](docs/dashboard.png)

Most scanners tell you *what* is vulnerable. DependencyShield also tells you *what matters*: it ranks every finding by how the package is used in your project, explains the score, and shows how the package got there.

## Features

- Resolves the full dependency tree, including transitive packages
- Checks every version against [OSV.dev](https://osv.dev) and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog
- Context-aware priority score (direct vs transitive, prod vs dev, actively exploited)
- Plain-language explanation and upgrade advice for each finding
- Reads `requirements*.txt`, `pyproject.toml` (PEP 621 and Poetry) or an installed venv
- CLI, local web dashboard, HTML and JSON reports
- Offline mode with a local cache

## Install

```bash
git clone https://github.com/Talal0777/dependencyshield.git
cd dependencyshield
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

## Usage

```bash
dependencyshield scan path/to/project
dependencyshield scan path/to/project --venv path/to/.venv   # exact installed versions
dependencyshield scan . --html report.html --json report.json
dependencyshield scan . --fail-on high                        # non-zero exit for CI
dependencyshield web                                          # http://127.0.0.1:5000
dependencyshield sample                                       # demo, no network needed
```

```
  PACKAGE          VERSION   TYPE        USE   ISSUES  PRIORITY  SCORE  FIX
  package-a [KEV]  1.2.3     Direct      Prod  1       Critical     90  1.2.5
  package-b        0.9.1     Trans.(d2)  Prod  1       High         75  0.9.4
  package-c        3.4.0     Direct      Prod  2       Medium       55  3.4.2
```

## How the score works

| Factor | Points |
|---|---|
| Severity | Critical 45, High 30, Medium 20, Low 10 |
| Dependency | Direct 15, depth 2: 10, deeper 5 |
| Usage | Production 15, dev/test 0 |
| In CISA KEV | +25 |
| Fix available | +5 |

**80+** Critical · **60–79** High · **40–59** Medium · **<40** Low

## Development

```bash
pip install -e ".[dev]"
pytest
```

`test-projects/` contains small sample projects for manual testing.

## Limitations

- Matches package versions only; it does not analyse whether your code calls the vulnerable function.
- Version ranges (`>=`) are resolved to the newest match. Use `--venv` for exact results.
- Python only.

## License

MIT
