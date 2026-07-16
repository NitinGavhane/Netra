# Design & Architecture

This document explains how Netra is structured, how detection works, and how to
extend it.

## High-level flow

```
CLI (main.py)
   │  parse args, load config
   ▼
TargetManager ──► validated list of URLs
   │
   ▼
ScanEngine ──► ThreadPoolExecutor (one task per target × module)
   │             each task: module.scan(url) -> List[Finding]
   ▼
ReportGenerator ──► HTML or JSON report
```

## Components

| Component | File | Responsibility |
|-----------|------|----------------|
| CLI | `scanner/main.py` | Argument parsing, config loading, orchestration, exit codes |
| Target manager | `scanner/core/target_manager.py` | Accept a URL or a file of URLs; validate scheme/host |
| Engine | `scanner/core/engine.py` | Build modules, run them concurrently, attribute & dedupe findings |
| Scheduler | `scanner/core/scheduler.py` | Recurring scans via APScheduler (interval or cron) |
| Modules | `scanner/modules/*.py` | Detection logic; each implements `BaseModule` |
| Interfaces | `scanner/interfaces/*.py` | Thin wrappers for SQLMap, ZAP, Nuclei |
| Reporting | `scanner/reporting/*` | Data model, report generation, HTML template |
| Utils | `scanner/utils/*.py` | HTTP session, URL helpers, HTML parsing, logging |

## Data model

Defined in `scanner/reporting/models.py`; everything speaks this schema.

- **`Severity`** — a string enum (`critical`…`info`) with `from_string()` (safely
  coerces arbitrary values, e.g. Nuclei's, defaulting to `info`) and a `rank`
  used for sorting. Because reporting counts by enum members, an unexpected
  severity can never raise `KeyError`.
- **`Confidence`** — `high` / `medium` / `low`; how sure the scanner is.
- **`Finding`** — one vulnerability: `type`, `severity`, `confidence`, `url`,
  `parameter`, `payload`, `evidence`, `description`, `remediation`, `cwe`,
  `references`, `proof_of_concept`, plus `target`/`module` (set by the engine).
- **`ScanResult`** — the outcome of one module against one target: status,
  findings, error, and duration.

## Threading model

`ScanEngine.scan()` submits one task per `(target, module)` pair to a
`ThreadPoolExecutor` (size from `--threads` or `general.max_threads`). Modules
are stateless per scan and share nothing mutable, so the fan-out is safe. Each
module owns a `requests.Session` (built in `BaseModule`) with light retry logic —
retries are intentionally minimal because a scanner issues thousands of requests
and aggressive connect/read retries would make scans crawl.

## Detection methodology

Netra deliberately favors **precision over recall**: a noisy scanner that cries
wolf is worse than useless. The previous naive heuristics were removed:

| Module | Old (false-positive-prone) | New approach |
|--------|----------------------------|--------------|
| SQLi | "response length changed > 100 bytes" flagged nearly every dynamic page | **Error-based**: match known DB error signatures (high confidence). **Boolean-based**: a logically-true payload must mirror the baseline while a false one diverges (medium confidence). |
| XSS | "page contains `<script>`/`alert(` anywhere" | Inject a **unique canary** and require **verbatim, unencoded reflection** of the payload (high confidence). Reflected-but-filtered input is reported only at low confidence. |
| SSRF | matched metadata keywords that also appear in the payload | Match **strong evidence** (`/etc/passwd` contents, `Metadata-Flavor: Google`, IAM creds) **after stripping the reflected payload**, so an echoed URL cannot trigger a hit. |

Every finding carries `evidence` (the concrete signal observed) and a
`proof_of_concept` so a human can verify it quickly.

### De-duplication

`utils/helpers.dedupe_findings()` collapses findings that share
`(type, target, parameter, payload)`. This keeps, for example, header-based SSRF
from producing one near-identical finding per forwarding header.

## Reporting pipeline

`ReportGenerator` flattens all `ScanResult.findings`, sorts them by severity
rank, computes a summary (counts per severity + task stats), and renders either:

- **HTML** — a self-contained, severity-coded template
  (`reporting/templates/report_template.html`) with autoescaping enabled.
- **JSON** — the same data as a machine-readable document for pipelines.

## Extending Netra — adding a detection module

1. Create `scanner/modules/my_check.py` and subclass `BaseModule`:

   ```python
   from scanner.modules.base_module import BaseModule
   from scanner.reporting.models import Confidence, Finding, Severity

   class MyCheckModule(BaseModule):
       name = "My Check"

       def scan(self, target: str) -> list[Finding]:
           findings = []
           # ... use self.session / self.timeout; build via self.create_finding(...)
           return findings
   ```

2. Register it in `scanner/modules/__init__.py`:

   ```python
   MODULE_REGISTRY = {..., "mycheck": MyCheckModule}
   ```

3. It is now available as `-t mycheck` and is picked up by `full` scans if you
   add `"mycheck"` to `scanning.scan_types` in the config.

4. Add tests under `tests/` (use the `mock_server` fixture in `conftest.py`),
   including a **false-positive case** that must stay silent.
