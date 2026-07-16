# Netra — Web Vulnerability Scanner

> **Netra** (Sanskrit for *"eye"*) is a modular, multi-threaded web application
> vulnerability scanner focused on the **OWASP Top 10**. It ships its own
> detection engine for the most common injection classes and integrates with
> best-in-class open-source tools such as **Nuclei**, **SQLMap**, and **OWASP ZAP**.

<p align="left">
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Status" src="https://img.shields.io/badge/status-beta-orange">
</p>

---

## ⚖️ Legal & Ethical Use

**Netra is intended solely for authorized security testing and educational use.**
Only scan systems you own or have **explicit, written permission** to test.
Unauthorized scanning is illegal in most jurisdictions and may carry criminal
penalties. You are responsible for how you use this tool. See
[`docs/DISCLAIMER.md`](docs/DISCLAIMER.md).

---

## ✨ Features

- **Built-in detection modules** with false-positive-aware logic:
  - **SQL Injection** — error-based *and* boolean-based confirmation
  - **Cross-Site Scripting (XSS)** — canary-tagged, unencoded-reflection detection
  - **SSRF** — evidence-based detection with payload-reflection filtering
- **Nuclei integration** — normalizes 5,000+ community templates into unified findings
- **Multi-threaded engine** — scan many targets/modules concurrently
- **Rich findings** — severity, confidence, CWE, evidence, proof-of-concept, remediation, references
- **Clean reports** — self-contained HTML or machine-readable JSON
- **Scheduling** — recurring scans (interval or cron) for continuous monitoring
- **CI-friendly** — non-zero exit code when findings are present

## 📦 Installation

```bash
git clone https://github.com/nitingavhane/netra.git
cd netra
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Optional external tools (auto-detected on `PATH` when installed):
[Nuclei](https://github.com/projectdiscovery/nuclei),
[SQLMap](https://sqlmap.org/), [OWASP ZAP](https://www.zaproxy.org/).

See [`docs/SETUP.md`](docs/SETUP.md) for detailed setup, including Docker.

## 🚀 Usage

```bash
# Full scan of a single URL (HTML report)
python -m scanner.main "https://example.com/page?id=1"

# Run one module and emit JSON
python -m scanner.main "https://example.com/search?q=test" -t xss -f json

# Scan many targets from a file
python -m scanner.main targets.txt -t full -o ./outputs/reports
```

| Flag | Description | Default |
|------|-------------|---------|
| `target` | URL, or file with one URL per line | — |
| `-t, --type` | `full`, `sql`, `xss`, `ssrf`, `nuclei` | `full` |
| `-f, --format` | `html`, `json` | `html` |
| `-o, --output` | Report output directory | `./outputs/reports` |
| `-c, --config` | Path to config YAML | `config/config.yaml` |
| `--threads` | Concurrent workers | from config |
| `-v, --verbose` | Debug logging | off |

**Exit codes:** `0` clean · `1` bad input · `2` config error · `3` findings present.

Full walkthrough: [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).

## 🧱 Architecture

```
scanner/
├── main.py              # CLI entry point
├── core/
│   ├── engine.py        # Thread-pooled scan orchestration
│   ├── target_manager.py# Target parsing & validation
│   └── scheduler.py     # Recurring scans (APScheduler)
├── modules/             # Detection modules (implement BaseModule)
│   ├── sql_injection.py
│   ├── xss.py
│   ├── ssrf.py
│   └── nuclei_integration.py
├── interfaces/          # Wrappers for SQLMap / ZAP / Nuclei
├── reporting/
│   ├── models.py        # Finding / ScanResult / Severity data model
│   ├── report_generator.py
│   └── templates/
└── utils/               # HTTP session, parsing, helpers, logging
```

Design rationale and detection methodology: [`docs/DESIGN.md`](docs/DESIGN.md).

## 🧪 Development & Testing

```bash
pip install -r requirements-dev.txt
pytest                     # run the test suite
ruff check scanner tests   # lint
```

## 🗺️ Roadmap

- Authenticated scanning (cookie/header/session replay)
- Crawler for automatic form & endpoint discovery
- Out-of-band (OOB) confirmation for blind SSRF/XXE
- PDF export and PostgreSQL result storage
- REST API and web dashboard

## 🤝 Contributing

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 📄 License

Released under the [MIT License](LICENSE).
