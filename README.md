# Netra - Web Vulnerability Scanner

Netra (Sanskrit for "eye") is a comprehensive web application vulnerability scanner designed to identify OWASP Top 10 vulnerabilities.

## Features

- Automated scanning for SQL Injection, XSS, SSRF vulnerabilities
- Integration with industry tools like SQLMap, Nuclei, and OWASP ZAP
- Multi-threaded scanning capabilities
- Detailed reporting with CVSS scores and remediation guidance
- Scheduling support for continuous security assessment

## Installation

```bash
git clone https://github.com/yourusername/netra.git
cd netra
pip install -r requirements.txt
```

## Usage
```bash
python scanner/main.py -u https://example.com -a full
```

## Next Steps
1. Initialize your repository with the structure above
2. Begin implementing the core functionality in the `scanner/` directory
3. Set up your external tool integrations (SQLMap, Nuclei, ZAP)
4. Implement the reporting module with Jinja2 templates
5. Add comprehensive tests to the `tests/` directory