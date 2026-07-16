# User Guide

A practical guide to running scans, reading reports, and scheduling recurring
assessments with Netra.

> ⚠️ Only scan systems you are authorized to test. See
> [`DISCLAIMER.md`](DISCLAIMER.md).

## Quick start

```bash
# Full scan, HTML report (default)
python -m scanner.main "https://example.com/product?id=1"

# Single module, JSON output
python -m scanner.main "https://example.com/search?q=test" -t xss -f json

# Many targets from a file
python -m scanner.main examples/targets.txt -t full -o ./outputs/reports
```

## Command-line options

| Flag | Description | Default |
|------|-------------|---------|
| `target` | A URL, or a path to a file with one URL per line | — |
| `-t, --type` | `full`, `sql`, `xss`, `ssrf`, `nuclei` | `full` |
| `-f, --format` | `html`, `json` | `html` |
| `-o, --output` | Directory for the report | `./outputs/reports` |
| `-c, --config` | Path to the YAML config file | `config/config.yaml` |
| `--threads` | Concurrent workers (overrides config) | from config |
| `-v, --verbose` | Enable debug logging | off |
| `--no-banner` | Suppress the startup banner | off |

**Exit codes** (useful in CI):

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no findings |
| `1` | No valid targets / bad input |
| `2` | Configuration error |
| `3` | Scan completed, **findings present** |

## Scan types

| Type | What it does |
|------|--------------|
| `sql` | Error-based and boolean-based SQL injection on URL parameters |
| `xss` | Reflected XSS via a uniquely-tagged, unencoded-reflection canary |
| `ssrf` | SSRF on parameters and forwarding headers, confirmed by response evidence |
| `nuclei` | Runs Nuclei (if installed) and normalizes its findings |
| `full` | Runs every module listed under `scanning.scan_types` in the config |

## Scanning multiple targets

Create a file with one URL per line (`#` comments and blank lines are ignored —
see [`examples/targets.txt`](../examples/targets.txt)):

```
# authorized targets only
https://staging.example.com/product?id=1
https://staging.example.com/search?q=test
```

```bash
python -m scanner.main targets.txt -t full
```

## Reading the report

Both HTML and JSON reports contain a **summary** (counts by severity) and a list
of **findings** sorted most-severe first. Each finding includes:

| Field | Meaning |
|-------|---------|
| `type` | Vulnerability class (e.g. "SQL Injection") |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `confidence` | How sure the scanner is — see below |
| `cwe` | Associated CWE identifier (e.g. `CWE-89`) |
| `parameter` | The injection point, when applicable |
| `evidence` | Why the scanner flagged it (the observed signal) |
| `proof_of_concept` | A reproducible request/URL |
| `remediation` | How to fix it |
| `references` | Authoritative links (OWASP, cheat sheets) |

Open the HTML report in a browser; use **Print → Save as PDF** for a shareable
copy. The JSON report is ideal for pipelines and further processing.

## Understanding confidence levels

Netra separates **severity** (how bad the issue is) from **confidence** (how
sure it is a true positive):

- **high** — strong, direct evidence (e.g. a database error signature, or a
  payload reflected verbatim and unencoded). Validate, then act.
- **medium** — behavioral or indirect evidence (e.g. boolean-based SQLi, an SSRF
  confirmed only by response content). Validate before reporting.
- **low** — a weaker signal worth manual review (e.g. input reflected but with
  special characters filtered).

**Always manually validate findings** before remediation or disclosure.
Netra is built to minimize false positives (it discards payload-reflection
artifacts and length-only heuristics), but no automated scanner is perfect.

## Tuning performance

In `config/config.yaml`:

- `general.max_threads` — raise for more parallelism, lower to be gentler.
- `general.request_timeout` — lower for faster scans against slow/dead endpoints.

Or override threads per run with `--threads`.

## Scheduling recurring scans

`scanner.core.scheduler.ScanScheduler` runs the same scan on a schedule (for
continuous monitoring) and writes a report after each run.

```python
from scanner.core.scheduler import ScanScheduler
import yaml, time

config = yaml.safe_load(open("config/config.yaml"))
targets = ["https://staging.example.com/product?id=1"]

scheduler = ScanScheduler(config, output_dir="./outputs/reports", fmt="html")

# Every 60 minutes:
scheduler.add_interval_job(targets, scan_type="full", minutes=60)

# Or daily at 03:00 (5-field cron):
scheduler.add_cron_job(targets, scan_type="full", cron="0 3 * * *")

scheduler.start()
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    scheduler.shutdown()
```
