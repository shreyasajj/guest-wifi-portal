# Rules for this repository

CI comes from the shared workflows in [shreyasajj/ci](https://github.com/shreyasajj/ci).

- Use conventional commit messages (`feat:`, `fix:`, `docs:` ...); they drive releases.
- Never mention Claude, Claude Code or Anthropic in commits, pull requests, code or docs. Do not add
  `Co-Authored-By` lines or "Generated with" lines.
- Third-party actions are pinned to a full commit SHA and run on node24.
- Every dependency CI installs is pinned, indirect ones included: lock files (`package-lock.json`,
  pip-compile output with hashes, Gradle versions), never a bare `pip install <name>` or a `>=`
  range at install time. New releases arrive only through Dependabot, after its 7-day cooldown.
- Reporting stays read-only: report jobs read and comment, they never change the repository.

## Tests

Three levels, one folder each; `tests/conftest.py` and `tests/fakes.py` are shared by all of them.

| Level | Folder | Run locally |
|---|---|---|
| unit | `tests/unit/` | `pytest tests/unit --cov=app --cov-branch --cov-fail-under=100` |
| component | `tests/component/` | `pytest tests/component` |
| integration | `tests/integration/` | `docker build -t guest-wifi-portal:test . && CI_IMAGE=guest-wifi-portal:test pytest tests/integration` |

`pytest` alone runs all three (the integration tests skip themselves without `CI_IMAGE`).

- New code needs unit tests that cover every line and branch of `app/`. Code that can never run is
  removed, not excluded from coverage.
- The coverage gates live in the shared `report` job (`gates:` in `.github/workflows/ci.yml`):
  `unit=100` and `combined=100`, line coverage of `app/`. The unit job's `--cov-fail-under=100` adds
  branch coverage, which the report gates don't count.
