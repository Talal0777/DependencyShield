# Test projects

Small projects for checking the scanner by hand. Run from the repository root.

| Project | What to expect |
|---|---|
| `01-vulnerable-web-app` | Many findings across old Django, Pillow, urllib3, PyYAML, Jinja2 |
| `02-safe-project` | No (or almost no) findings |
| `03-dev-vs-prod` | Dev packages score lower than the prod one; `py` has no fixed release |
| `04-transitive-only` | Vulnerable `urllib3` found through `requests` |
| `05-pyproject-pep621` | PEP 621 dependencies, extras and dependency groups |
| `06-poetry-project` | Poetry dependencies and dev group |
| `07-edge-cases` | Includes, markers, hashes, URL packages; invalid lines become warnings |
| `08-broken-file` | Clean error for invalid TOML |
| `09-no-dependency-files` | Clean "no dependencies found" error |
| `10-web-paste` | Input for the dashboard's paste form |

```bash
dependencyshield scan test-projects/04-transitive-only
dependencyshield scan test-projects/01-vulnerable-web-app --offline   # after one online run
```

Exact CVEs and scores come from live OSV data and change over time. These folders pin old, vulnerable versions on purpose: scan them, don't install them.
