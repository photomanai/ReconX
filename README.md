# ReconX 🚀

**ReconX** is a powerful, multi-threaded cybersecurity reconnaissance tool designed for fast port discovery and deep per-service enumeration. It automates the transition from initial scanning to detailed service analysis, making it an essential asset for penetration testers and security researchers.

## ✨ Features

- **Port Scanning**: Multi-threaded TCP and UDP scanning using `nmap`.
- **Deep Enumeration**: Automatically triggers service-specific modules based on discovered ports:
  - **HTTP/HTTPS**: Directory brute-forcing (`dirsearch`), SSL certificate analysis, and header inspection.
  - **FTP**: Anonymous login checks and file listing.
  - **SSH**: Banner grabbing and version identification.
  - **SMB**: Share enumeration using `smbclient` and `enum4linux`.
  - **DNS**: Zone transfer attempts and version checks.
  - **Database**: Version detection for MySQL, MSSQL, and PostgreSQL.
- **Visual Output**: Beautifully formatted terminal output using the `rich` library (optional).
- **Comprehensive Reporting**: Generates a detailed Markdown report at the end of every scan.
- **Intelligent Advice**: Provides actionable post-scan advice for further manual testing.

## 🛠️ Prerequisites

The tool leverages several industry-standard security tools. For best results, ensure the following are installed:

- **Python 3.7+**
- **Nmap** (Required)
- **dirsearch** (Optional, for web discovery)
- **smbclient / enum4linux** (Optional, for SMB enumeration)

## 🚀 Installation

1. Clone the repository:
```bash
git clone https://github.com/photomanai/ReconX.git
cd ReconX
```

2. Install Python dependencies:

```bash
pip install -r requirements.txt
```


*Note: If `rich` or `cryptography` are not installed, the tool will fall back to standard text output.*

## 📖 Usage

Basic scan on a target host:

```bash
python3 reconx.py 192.168.1.100
```

### Advanced Options

```bash
usage: reconx.py [-h] [--timeout TIMEOUT] [--aggressive] [--no-dirsearch] host

positional arguments:
  host                 Target IP address or hostname

optional arguments:
  -h, --help           show this help message and exit
  --timeout TIMEOUT    Timeout for service scans (default: 30s)
  --aggressive         Enable aggressive scanning (deeper scripts)
  --no-dirsearch       Disable directory brute-forcing

```

## 📊 Output Structure

Scans are organized into a dedicated workspace:

```text
recon_results/
└── <target_ip>/
    ├── nmap/          # Raw nmap scan results
    ├── services/      # Specific output from service modules (HTTP, SMB, etc.)
    └── report.md      # Final consolidated summary report

```

## 🛡️ Disclaimer

This tool is intended for legal, authorized security testing and educational purposes only. The author is not responsible for any misuse or damage caused by this tool. Always obtain written permission before testing any systems you do not own.

---

**Author:** Combined & enhanced from Search.py + basicscanner