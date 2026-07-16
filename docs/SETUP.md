# Setup Guide

This guide covers installing Netra, its optional external tools, and Docker
usage.

## Prerequisites

- **Python 3.9 or newer** (`python --version`)
- **pip** and, recommended, a virtual environment
- Optional: [Nuclei](https://github.com/projectdiscovery/nuclei),
  [SQLMap](https://sqlmap.org/), and [OWASP ZAP](https://www.zaproxy.org/) if you
  want the corresponding integrations

## 1. Clone and create a virtual environment

**Linux / macOS**
```bash
git clone https://github.com/nitingavhane/netra.git
cd netra
python -m venv venv
source venv/bin/activate
```

**Windows (PowerShell)**
```powershell
git clone https://github.com/nitingavhane/netra.git
cd netra
python -m venv venv
venv\Scripts\Activate.ps1
```

## 2. Install dependencies

```bash
pip install -r requirements.txt
```

For development (tests + linting):
```bash
pip install -r requirements-dev.txt
```

You can also install Netra as a package (this exposes the `netra` console
command via `pyproject.toml`):
```bash
pip install -e .
```

## 3. Verify the installation

```bash
python -m scanner.main --help
```

You should see the CLI usage banner.

## 4. Optional external tools

Netra auto-detects these on your `PATH`; no extra configuration is required if
they are installed.

| Tool | Purpose | Install pointer |
|------|---------|-----------------|
| Nuclei | Template-based scanning (5,000+ checks) | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| SQLMap | Deep SQL injection exploitation | `pip install sqlmap` or clone the repo |
| OWASP ZAP | Active scanning / spidering | Download from zaproxy.org |

If Nuclei is not found, the Nuclei module logs a hint and returns no findings —
the rest of the scan continues normally.

To update the Nuclei template store:
```python
from scanner.interfaces.nuclei_api import NucleiAPI
NucleiAPI({"modules": {"nuclei": {}}}).update_templates()
```

## 5. Configuration

Default settings live in [`config/config.yaml`](../config/config.yaml). Point at
a different file with `-c/--config`.

| Section | Key | Meaning |
|---------|-----|---------|
| `general` | `max_threads` | Default concurrent workers |
| | `request_timeout` | Per-request timeout (seconds) |
| | `user_agent` | User-Agent sent with every request |
| `scanning` | `scan_types` | Modules run by a `full` scan |
| `reporting` | `format`, `output_dir` | Default report format & location |
| `modules.nuclei` | `templates_path`, `rate_limit`, `timeout`, `severity` | Nuclei tuning |
| `modules.sqlmap` | `api_url`, `args` | SQLMap API integration |
| `modules.zap` | `api_key`, `proxy` | ZAP API integration |

## 6. Docker

A `Dockerfile` is included. The image runs Netra as its entry point.

```bash
docker build -t netra .

# Scan a target (reports are written inside the container at /app/outputs)
docker run --rm netra "https://example.com/?id=1" -t full

# Mount a host directory to keep the reports
docker run --rm -v "$(pwd)/outputs:/app/outputs" netra "https://example.com/?id=1"
```

The container runs as a non-root `netra` user and sets `PYTHONPATH=/app` so the
`scanner.*` package resolves correctly.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'scanner'`** — run from the project
  root using `python -m scanner.main ...`, or `pip install -e .`.
- **Nuclei findings missing** — confirm `nuclei` is on your `PATH`
  (`nuclei -version`).
- **Slow scans** — lower `request_timeout` or reduce `max_threads` in the config.
