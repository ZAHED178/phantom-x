# PHANTOM-X

```
██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗      ██╗  ██╗
██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║      ╚██╗██╔╝
██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║       ╚███╔╝
██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║       ██╔██╗
██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║      ██╔╝ ██╗
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝      ╚═╝  ╚═╝
```

**Advanced Attack Surface Discovery & Security Intelligence Framework**

> ⚠️ **For authorized penetration testing, bug bounty programs, security research, and educational purposes ONLY.**

---

## Features

### 🔍 Reconnaissance Engine
- Subdomain discovery via **crt.sh**, **HackerTarget**, **subfinder**, **amass**
- DNS record analysis (A, CNAME, MX, TXT, PTR)
- ASN / IP intelligence via ipinfo.io
- HTTP/HTTPS probing for alive hosts
- Optional DNS brute force

### 🕷️ Advanced Crawling (Playwright)
- Dynamic JS rendering — crawls SPAs and React/Vue/Angular apps
- Endpoint and route discovery
- Form detection and parameter extraction
- robots.txt + sitemap.xml parsing
- Network request interception for API discovery
- Screenshot capture

### 🧠 JavaScript Intelligence
- **AWS** access/secret key detection
- **Firebase** configuration extraction
- **JWT tokens** hardcoded in JS
- **Stripe**, **SendGrid**, **Twilio**, **GitHub** API keys
- **Google OAuth** client IDs
- Database connection strings
- Private key material
- GraphQL endpoint detection
- Cloud storage (S3, GCS, Azure Blob) references
- Source map detection

### 🛡️ Vulnerability Assessment
- Missing security headers (HSTS, CSP, X-Frame-Options, etc.)
- CORS misconfiguration (wildcard, origin reflection)
- Clickjacking detection
- Exposed admin panels
- Directory listing
- Backup/sensitive file exposure
- Debug/actuator endpoints
- API documentation exposure (Swagger, OpenAPI)
- GraphQL introspection
- Public cloud storage buckets
- Verbose error page / stack trace disclosure
- **nuclei** integration (optional)

### 📊 Intelligence Layer
- Cross-finding correlation
- Automatic deduplication
- CVSS score enrichment
- Risk scoring (0–10 scale)
- Attack surface graph (NetworkX)
- Prioritized remediation plan

### 📄 Reporting
- **HTML** — hacker-style dark theme report
- **JSON** — machine-readable for CI/CD integration
- **Markdown** — GitHub-friendly format
- Timestamps, screenshots, remediation guidance

---

## Installation

### Prerequisites
- Python 3.12+
- pip

### Quick Install

```bash
git clone https://github.com/yourusername/phantom-x.git
cd phantom-x
pip install -r requirements.txt
playwright install chromium
python phantom_x.py --help
```

### Optional External Tools (enhance results)

```bash
# subfinder — subdomain discovery
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# nuclei — vulnerability scanner
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# amass — subdomain enumeration
go install -v github.com/owasp-amass/amass/v4/...@master
```

Check installed tools:
```bash
python phantom_x.py check-tools
```

---

## Usage

### Full Scan
```bash
python phantom_x.py scan example.com
```

### Scan with Custom Modules
```bash
# Only recon + crawl
python phantom_x.py scan example.com --modules recon,crawl,report

# Skip nuclei (faster)
python phantom_x.py scan example.com --no-nuclei

# Custom depth and threads
python phantom_x.py scan example.com --depth 3 --threads 30 --rate-limit 50
```

### Quick Scan (Recon + Crawl only)
```bash
python phantom_x.py quick example.com
```

### Scan History
```bash
# List recent scans
python phantom_x.py history list

# Show scan details
python phantom_x.py history show <scan_id>

# Compare two scans
python phantom_x.py history compare <scan_id_1> <scan_id_2>
```

### Custom Config
```bash
python phantom_x.py scan example.com --config config/default.yaml
```

---

## CLI Reference

```
Commands:
  scan          Full security assessment
  quick         Fast scan (recon + crawl, no vuln checks)
  history list  List recent scans
  history show  Show scan details
  history compare  Compare two scans
  check-tools   Check external tool availability
  version       Show version info

Scan Options:
  --modules       Modules: recon,crawl,js,vuln,report
  --formats       Report formats: html,json,markdown
  --depth         Crawl depth (default: 4)
  --threads       Concurrent threads (default: 50)
  --timeout       Request timeout seconds (default: 30)
  --rate-limit    Requests per second (default: 100)
  --max-pages     Max pages to crawl (default: 500)
  --no-brute      Disable DNS brute force
  --no-screenshot Disable screenshots
  --no-nuclei     Disable nuclei scan
  --config        YAML config file path
  --verbose       Verbose logging
```

---

## Output Structure

```
output/
├── reports/
│   ├── phantom_x_example_com_abc12345.html     ← Full HTML report
│   ├── phantom_x_example_com_abc12345.json     ← Machine-readable JSON
│   └── phantom_x_example_com_abc12345.md       ← Markdown report
├── screenshots/
│   └── <scan_id>/
│       └── screenshot_*.png
└── logs/
    └── <scan_id>.log
```

---

## Docker

```bash
docker build -t phantom-x .
docker run -v $(pwd)/output:/app/output phantom-x scan example.com
```

---

## Project Structure

```
phantom-x/
├── phantom_x.py              ← CLI entry point
├── config/
│   ├── settings.py           ← Configuration manager
│   └── default.yaml          ← Default config
├── core/
│   ├── models.py             ← Data models
│   ├── http_client.py        ← Async HTTP client
│   └── logging_config.py     ← Logging setup
├── engine/
│   └── scan_engine.py        ← Main orchestration engine
├── modules/
│   ├── recon/
│   │   ├── subdomain.py      ← Subdomain enumeration
│   │   └── fingerprint.py    ← Tech fingerprinting + DNS
│   ├── crawler/
│   │   └── web_crawler.py    ← Playwright crawler
│   ├── analysis/
│   │   └── js_analyzer.py    ← JS intelligence
│   ├── vuln/
│   │   └── checker.py        ← Vuln checks + nuclei
│   └── intelligence/
│       └── correlator.py     ← Intelligence engine
├── reporting/
│   ├── reporter.py           ← Report generator
│   └── templates/
│       └── report.html.j2    ← HTML report template
├── storage/
│   └── database.py           ← SQLite storage
├── ui/
│   └── terminal.py           ← Rich terminal UI
├── requirements.txt
├── Dockerfile
└── README.md
```

---

## Legal Disclaimer

**PHANTOM-X is designed exclusively for:**
- Authorized penetration testing engagements
- Bug bounty programs (within defined scope)
- Security research on systems you own or have written permission to test
- Educational and CTF environments

**You are responsible for ensuring you have proper authorization before scanning any target.**
Unauthorized use may violate computer fraud laws in your jurisdiction.

---

*Built with Python 3.12 · asyncio · aiohttp · httpx · playwright · rich · networkx*
