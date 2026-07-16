# Contributing to Netra

Thanks for your interest in improving Netra! This guide covers how to set up a
dev environment, the project conventions, and how to add new detection logic.

## Development setup

```bash
git clone https://github.com/nitingavhane/netra.git
cd netra
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Running tests and lint

```bash
pytest                      # run the full suite
pytest --cov=scanner        # with coverage
ruff check scanner tests    # lint
```

All tests must pass before a pull request is merged. New behavior needs new
tests.

## Code style

- **Python 3.9+**, with **type hints** on public functions and methods.
- Write concise **docstrings** for modules, classes, and non-trivial functions.
- Match the surrounding style — the codebase favors small, focused functions and
  the shared data model in `scanner/reporting/models.py`.
- Keep line length ≤ 100 (see `pyproject.toml`).
- Prefer the shared helpers (`scanner/utils/`) over re-implementing URL parsing,
  HTTP sessions, or logging.

## Adding a detection module

See [`docs/DESIGN.md`](docs/DESIGN.md#extending-netra--adding-a-detection-module)
for the full walkthrough. In short:

1. Subclass `BaseModule` and implement `scan(self, target) -> list[Finding]`.
2. Build findings with `self.create_finding(...)` so they carry severity,
   confidence, CWE, evidence, remediation, and references.
3. Register the module in `MODULE_REGISTRY` (`scanner/modules/__init__.py`).
4. Add tests, **including a false-positive case** that must stay silent.

### Detection quality bar

Netra prioritizes **precision over recall**. New detection logic must be
false-positive-conscious:

- Prefer direct evidence (error signatures, verbatim unencoded reflection,
  confirmed out-of-band interactions) over fuzzy heuristics.
- Never match on content that could simply be the injected payload reflected
  back — strip/exclude the payload first.
- Set `confidence` honestly: `high` only for strong, direct proof.
- Populate `evidence` and `proof_of_concept` so findings are human-verifiable.

## Commits and pull requests

- Use clear, imperative commit messages (e.g. "Add boolean-based SQLi detection").
- Keep PRs focused; describe **what** changed and **why**, and note any new
  dependencies.
- Reference related issues where applicable.

## Reporting security issues

Netra is a testing tool, but if you find a vulnerability **in Netra itself**,
please report it privately rather than opening a public issue.

## Code of conduct

Be respectful and constructive. Remember that Netra is for **authorized** testing
only — contributions that facilitate abuse (e.g. removing safety/authorization
messaging) will not be accepted.
