#!/usr/bin/env python3
"""
ReconX - Comprehensive Cybersecurity Reconnaissance Tool
Fast port discovery + deep per-service enumeration
Author: Combined & enhanced from Search.py + basicscanner
"""

import subprocess, shutil, argparse, sys, re, os, ftplib, requests
import json, tempfile, socket, ssl, time, threading
from datetime import timezone, datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─── Optional Rich ────────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.rule import Rule
    from rich.padding import Padding
    from rich import box as rbox
    _console = Console()
    RICH = True
except ImportError:
    RICH = False
    _console = None

# ─── Optional cryptography ─────────────────────────────────────────────────────
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    CRYPTO = True
except ImportError:
    CRYPTO = False


# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

BANNER = r"""
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
   Comprehensive Cybersecurity Reconnaissance Tool
                                ~ photomanai
"""


class Out:
    """Unified pretty output — uses Rich if available, ANSI otherwise."""

    COLORS = {
        "green": "\033[92m", "red": "\033[91m", "yellow": "\033[93m",
        "cyan": "\033[96m",  "blue": "\033[94m", "magenta": "\033[95m",
        "white": "\033[97m", "bold": "\033[1m",  "reset": "\033[0m",
        "dim": "\033[2m",
    }

    _lock = threading.Lock()
    _log_lines: list[str] = []

    @classmethod
    def _record(cls, text: str):
        plain = re.sub(r"\033\[[0-9;]*m", "", text)
        plain = re.sub(r"\[/?[a-z_ ]+\]", "", plain)
        cls._log_lines.append(plain)

    @classmethod
    def _c(cls, color: str, msg: str) -> str:
        if RICH:
            return msg
        return f"{cls.COLORS.get(color,'')}{msg}{cls.COLORS['reset']}"

    @classmethod
    def _print(cls, msg: str, markup: str = ""):
        with cls._lock:
            cls._record(msg)
            if RICH:
                _console.print(markup or msg)
            else:
                print(msg)

    @classmethod
    def banner(cls):
        if RICH:
            _console.print(f"[bold cyan]{BANNER}[/bold cyan]")
        else:
            print(f"{cls.COLORS['cyan']}{cls.COLORS['bold']}{BANNER}{cls.COLORS['reset']}")

    @classmethod
    def section(cls, title: str):
        line = f"\n{'═'*60}\n  {title}\n{'═'*60}"
        if RICH:
            cls._print("", f"\n[bold blue]{'═'*60}[/bold blue]")
            cls._print("", f"[bold white]  {title}[/bold white]")
            cls._print("", f"[bold blue]{'═'*60}[/bold blue]")
        else:
            cls._print(f"\n{cls.COLORS['blue']}{cls.COLORS['bold']}{line}{cls.COLORS['reset']}")

    @classmethod
    def subsection(cls, title: str):
        if RICH:
            cls._print("", f"\n[bold cyan]  ▶  {title}[/bold cyan]")
        else:
            cls._print(f"\n{cls.COLORS['cyan']}  ▶  {title}{cls.COLORS['reset']}")

    @classmethod
    def ok(cls, msg: str):
        cls._print(f"[+] {msg}", f"[bold green][+][/bold green] {msg}")

    @classmethod
    def info(cls, msg: str):
        cls._print(f"[*] {msg}", f"[bold cyan][*][/bold cyan] {msg}")

    @classmethod
    def warn(cls, msg: str):
        cls._print(f"[!] {msg}", f"[bold yellow][!][/bold yellow] {msg}")

    @classmethod
    def err(cls, msg: str):
        cls._print(f"[-] {msg}", f"[bold red][-][/bold red] {msg}")

    @classmethod
    def data(cls, msg: str):
        cls._print(f"    {msg}", f"[dim]    {msg}[/dim]")

    @classmethod
    def kv(cls, key: str, val: str):
        if RICH:
            cls._print("", f"    [bold white]{key}:[/bold white] [green]{val}[/green]")
        else:
            cls._print(f"    {key}: {val}")

    @classmethod
    def table(cls, title: str, headers: list[str], rows: list[list[str]]):
        cls._record(f"\n--- {title} ---")
        for h in headers:
            cls._record(h)
        for r in rows:
            cls._record("  ".join(str(c) for c in r))
        if RICH:
            t = Table(title=title, box=rbox.ROUNDED, show_lines=True,
                      header_style="bold magenta")
            for h in headers:
                t.add_column(h)
            for row in rows:
                t.add_row(*[str(c) for c in row])
            _console.print(t)
        else:
            print(f"\n  {title}")
            print("  " + "  ".join(headers))
            print("  " + "-" * 60)
            for row in rows:
                print("  " + "  ".join(str(c) for c in row))

    @classmethod
    def get_log(cls) -> str:
        return "\n".join(cls._log_lines)


# ══════════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ══════════════════════════════════════════════════════════════════════════════

def parse_args():
    default_out = os.path.join(os.getcwd(), "reconx_results")
    p = argparse.ArgumentParser(
        prog="reconx",
        description="ReconX — Comprehensive Cybersecurity Reconnaissance Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 reconx.py 10.10.10.10
  python3 reconx.py 10.10.10.10 -A
  python3 reconx.py 10.10.10.10 -o /tmp/scan --speed 4
  python3 reconx.py 10.10.10.10 --udp --no-dirsearch
  python3 reconx.py 10.10.10.10 --ports 22,80,443 --skip-discovery
        """,
    )
    p.add_argument("host", help="Target IP or hostname")
    p.add_argument("-o", "--output", metavar="DIR", default=default_out,
                   help=f"Output directory (default: {default_out})")
    p.add_argument("-A", "--aggressive", action="store_true",
                   help="Aggressive mode: skip all prompts, run everything")
    p.add_argument("--udp", action="store_true",
                   help="Also run UDP scan (slow)")
    p.add_argument("-T", "--speed", type=int, choices=range(0, 6), default=4,
                   metavar="0-5", help="Nmap timing template (default: 4)")
    p.add_argument("--ports", metavar="PORTS",
                   help="Comma-separated ports to scan (skip discovery)")
    p.add_argument("--skip-discovery", action="store_true",
                   help="Skip port discovery (requires --ports)")
    p.add_argument("--no-dirsearch", action="store_true",
                   help="Skip dirsearch web directory brute-force")
    p.add_argument("--no-aggressive-scan", action="store_true",
                   help="Skip nmap -A aggressive scan")
    p.add_argument("--threads", type=int, default=4,
                   help="Threads for parallel service scans (default: 4)")
    p.add_argument("--timeout", type=int, default=10,
                   help="Socket/HTTP timeout in seconds (default: 10)")
    args = p.parse_args()

    if args.skip_discovery and not args.ports:
        p.error("--skip-discovery requires --ports")

    return args


# ══════════════════════════════════════════════════════════════════════════════
#  DEPENDENCY CHECK
# ══════════════════════════════════════════════════════════════════════════════

REQUIRED_TOOLS = ["nmap"]
OPTIONAL_TOOLS = {
    "rustscan": "Fast TCP port discovery (recommended)",
    "dirsearch": "Web directory brute-force",
    "enum4linux-ng": "SMB/NetBIOS enumeration",
    "smbclient": "SMB share listing",
    "ldapsearch": "LDAP enumeration",
    "snmpwalk": "SNMP enumeration",
    "showmount": "NFS mount listing",
    "redis-cli": "Redis interaction",
    "mysql": "MySQL client",
    "netcat": "General connectivity (nc)",
}


def check_dependencies() -> dict[str, bool]:
    Out.section("DEPENDENCY CHECK")
    available = {}

    missing_required = []
    for tool in REQUIRED_TOOLS:
        found = bool(shutil.which(tool))
        available[tool] = found
        if found:
            Out.ok(f"{tool:20s} ✓")
        else:
            Out.err(f"{tool:20s} ✗  [REQUIRED]")
            missing_required.append(tool)

    for tool, desc in OPTIONAL_TOOLS.items():
        found = bool(shutil.which(tool))
        available[tool] = found
        if found:
            Out.ok(f"{tool:20s} ✓  {desc}")
        else:
            Out.warn(f"{tool:20s} ✗  {desc}")

    if missing_required:
        Out.err(f"Required tools missing: {', '.join(missing_required)}")
        Out.info("Install with: sudo apt install -y " + " ".join(missing_required))
        sys.exit(1)

    return available


# ══════════════════════════════════════════════════════════════════════════════
#  PORT DISCOVERY
# ══════════════════════════════════════════════════════════════════════════════

class PortDiscovery:
    def __init__(self, host: str, outdir: str, speed: int, tools: dict[str, bool],
                 timeout: int = 10):
        self.host = host
        self.outdir = outdir
        self.speed = speed
        self.tools = tools
        self.timeout = timeout
        self.tcp_ports: list[int] = []
        self.udp_ports: list[int] = []

    def _run(self, args: list[str], label: str, outfile: str | None = None) -> str:
        Out.info(f"Running: {' '.join(args)}")
        try:
            cmd_args = args.copy()
            if outfile:
                cmd_args += ["-oN", outfile]
            r = subprocess.run(cmd_args, capture_output=True, text=True, timeout=600)
            if r.returncode not in (0, 1) and r.stderr:
                Out.warn(f"{label} stderr: {r.stderr.strip()[:200]}")
            return r.stdout
        except subprocess.TimeoutExpired:
            Out.err(f"{label} timed out")
            return ""
        except Exception as e:
            Out.err(f"{label} failed: {e}")
            return ""

    def _parse_ports(self, text: str) -> list[int]:
        """Extract open port numbers from nmap greppable or normal output."""
        ports = set()
        # nmap greppable: Ports: 22/open/tcp...
        for m in re.finditer(r"(\d+)/open", text):
            ports.add(int(m.group(1)))
        # nmap normal: 22/tcp  open  ssh
        for m in re.finditer(r"^(\d+)/(tcp|udp)\s+open", text, re.MULTILINE):
            ports.add(int(m.group(1)))
        return sorted(ports)

    def discover_tcp(self) -> list[int]:
        Out.section("TCP PORT DISCOVERY")
        rust_ports: set[int] = set()
        nmap_ports: set[int] = set()

        # ── RustScan (fast full-range sweep) ──────────────────────────────
        if self.tools.get("rustscan"):
            Out.subsection("RustScan — full port sweep")
            rust_out = self._run(
                ["rustscan", "-a", self.host, "--ulimit", "5000",
                 "--range", "1-65535", "-g"],
                "rustscan"
            )
            # rustscan -g output: host -> [p1,p2,...]
            for m in re.finditer(r"\[([0-9, ]+)\]", rust_out):
                for p in m.group(1).split(","):
                    p = p.strip()
                    if p.isdigit():
                        rust_ports.add(int(p))
            if rust_ports:
                Out.ok(f"RustScan found {len(rust_ports)} open TCP ports")
                for p in sorted(rust_ports):
                    Out.data(str(p))
            else:
                Out.warn("RustScan found no open ports")
        else:
            Out.warn("RustScan not available — using nmap only")

        # ── Nmap top-1000 fallback / verification ─────────────────────────
        Out.subsection("Nmap — top 1000 TCP ports")
        nmap_file = os.path.join(self.outdir, "tcp_top1000.txt")
        nmap_out = self._run(
            ["nmap", "-Pn", "-n", "--top-ports", "1000", "--open",
             f"-T{self.speed}", self.host],
            "nmap-top1000", nmap_file
        )
        nmap_ports.update(self._parse_ports(nmap_out))

        # If rustscan found extra ports not in nmap top-1000, do a targeted nmap
        extra = rust_ports - nmap_ports
        if extra:
            extra_str = ",".join(str(p) for p in sorted(extra))
            Out.subsection(f"Nmap — verifying {len(extra)} extra RustScan ports")
            extra_file = os.path.join(self.outdir, "tcp_extra.txt")
            extra_out = self._run(
                ["nmap", "-Pn", "-n", "--open", f"-T{self.speed}",
                 "-p", extra_str, self.host],
                "nmap-extra", extra_file
            )
            nmap_ports.update(self._parse_ports(extra_out))

        all_ports = sorted(rust_ports | nmap_ports)

        if not all_ports:
            Out.warn("No open TCP ports found")
        else:
            Out.ok(f"Total open TCP ports: {len(all_ports)}")
            port_str = ", ".join(str(p) for p in all_ports)
            Out.kv("Ports", port_str)

        self.tcp_ports = all_ports
        # Save to file
        ports_file = os.path.join(self.outdir, "tcp_ports.txt")
        Path(ports_file).write_text("\n".join(str(p) for p in all_ports))
        return all_ports

    def discover_udp(self) -> list[int]:
        Out.section("UDP PORT DISCOVERY")
        Out.warn("UDP scan requires root — may be slow")
        udp_file = os.path.join(self.outdir, "udp_top200.txt")
        out = self._run(
            ["nmap", "-Pn", "-n", "-sU", "--top-ports", "200", "--open",
             f"-T{self.speed}", self.host],
            "nmap-udp", udp_file
        )
        ports = self._parse_ports(out)
        if ports:
            Out.ok(f"Open/filtered UDP ports: {', '.join(str(p) for p in ports)}")
        else:
            Out.warn("No open UDP ports found")
        self.udp_ports = ports
        return ports

    def deep_tcp_scan(self, ports: list[int]) -> str:
        """Comprehensive nmap scan: version + scripts + OS."""
        if not ports:
            return ""
        port_str = ",".join(str(p) for p in ports)
        Out.section("DEEP TCP SCAN  (-sV -sC -O)")

        # Version + default scripts
        Out.subsection("Version & Script scan")
        ver_file = os.path.join(self.outdir, "tcp_version_script.txt")
        self._run(
            ["nmap", "-Pn", "-n", "-sV", "-sC", "--version-intensity", "9",
             f"-T{self.speed}", "-p", port_str, self.host],
            "nmap-verscan", ver_file
        )
        Out.ok(f"Saved → {ver_file}")

        # OS detection + traceroute (aggressive)
        Out.subsection("OS Detection + Aggressive scan (-A)")
        agg_file = os.path.join(self.outdir, "tcp_aggressive.txt")
        self._run(
            ["nmap", "-Pn", "-n", "-A", "-O",
             f"-T{self.speed}", "-p", port_str, self.host],
            "nmap-aggressive", agg_file
        )
        Out.ok(f"Saved → {agg_file}")

        # Vuln scripts
        Out.subsection("Vulnerability scripts (--script vuln)")
        vuln_file = os.path.join(self.outdir, "tcp_vuln.txt")
        self._run(
            ["nmap", "-Pn", "-n", "--script", "vuln",
             f"-T{self.speed}", "-p", port_str, self.host],
            "nmap-vuln", vuln_file
        )
        Out.ok(f"Saved → {vuln_file}")

        return ver_file

    def parse_services(self, ports: list[int]) -> dict[int, str]:
        """Run a targeted service scan and return {port: service_name}."""
        if not ports:
            return {}
        port_str = ",".join(str(p) for p in ports)
        svc_file = os.path.join(self.outdir, "tcp_services.txt")
        out = self._run(
            ["nmap", "-Pn", "-n", "-sV", f"-T{self.speed}",
             "-p", port_str, self.host],
            "nmap-services", svc_file
        )
        services: dict[int, str] = {}
        for line in out.splitlines():
            m = re.match(r"^(\d+)/tcp\s+open\s+(\S+)", line)
            if m:
                services[int(m.group(1))] = m.group(2).lower()
        return services


# ══════════════════════════════════════════════════════════════════════════════
#  SERVICE MODULES
# ══════════════════════════════════════════════════════════════════════════════

def _run_cmd(args: list[str], timeout: int = 60) -> str:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout + r.stderr
    except Exception as e:
        return f"[error] {e}"


class FtpScanner:
    NAME = "FTP"
    PORTS = {21}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port, self.outdir, self.timeout = host, int(port), outdir, timeout
        self.local_dir = os.path.join(outdir, "ftp_files")

    def run(self):
        Out.section(f"FTP ENUMERATION  (port {self.port})")
        self._banner_grab()
        anon = self._anonymous_login()
        if anon:
            self._list_files()
            self._download_files()

    def _banner_grab(self):
        Out.subsection("Banner Grab")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            banner = s.recv(1024).decode(errors="replace").strip()
            s.close()
            Out.kv("Banner", banner)
        except Exception as e:
            Out.err(str(e))

    def _anonymous_login(self) -> bool:
        Out.subsection("Anonymous Login")
        try:
            ftp = ftplib.FTP()
            ftp.set_pasv(True)
            ftp.connect(host=self.host, port=self.port, timeout=self.timeout)
            ftp.login("anonymous", "anonymous@example.com")
            Out.ok("Anonymous FTP login SUCCESSFUL")
            ftp.quit()
            return True
        except ftplib.all_errors as e:
            Out.err(f"Anonymous login failed: {e}")
            return False

    def _list_files(self):
        Out.subsection("Directory Listing")
        try:
            ftp = ftplib.FTP()
            ftp.set_pasv(True)
            ftp.connect(host=self.host, port=self.port, timeout=self.timeout)
            ftp.login("anonymous", "anonymous@example.com")
            lines = []
            ftp.dir(lambda x: lines.append(x))
            for l in lines:
                Out.data(l)
            ftp.quit()
            listing_file = os.path.join(self.outdir, "ftp_listing.txt")
            Path(listing_file).write_text("\n".join(lines))
            Out.ok(f"Saved → {listing_file}")
        except Exception as e:
            Out.err(str(e))

    def _download_files(self):
        Out.subsection("Downloading Files")
        os.makedirs(self.local_dir, exist_ok=True)
        try:
            ftp = ftplib.FTP()
            ftp.set_pasv(True)
            ftp.connect(host=self.host, port=self.port, timeout=self.timeout)
            ftp.login("anonymous", "anonymous@example.com")
            self._recurse(ftp, "/", self.local_dir)
            ftp.quit()
            Out.ok(f"Files saved → {self.local_dir}")
        except Exception as e:
            Out.err(str(e))

    def _recurse(self, ftp, remote_dir, local_dir):
        items = []
        ftp.dir(lambda x: items.append(x))
        for item in items:
            parts = item.split()
            name = parts[-1]
            if name in (".", ".."):
                continue
            is_dir = item.startswith("d")
            local_path = os.path.join(local_dir, name)
            remote_path = f"{remote_dir}/{name}".replace("//", "/")
            if is_dir:
                os.makedirs(local_path, exist_ok=True)
                try:
                    ftp.cwd(remote_path)
                    self._recurse(ftp, remote_path, local_path)
                    ftp.cwd("..")
                except Exception as e:
                    Out.warn(f"Cannot enter {remote_path}: {e}")
            else:
                try:
                    with open(local_path, "wb") as f:
                        ftp.retrbinary(f"RETR {name}", f.write)
                    Out.ok(f"Downloaded {remote_path}")
                except Exception as e:
                    Out.err(f"Failed {remote_path}: {e}")


class SshScanner:
    NAME = "SSH"
    PORTS = {22}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port, self.outdir, self.timeout = host, int(port), outdir, timeout

    def run(self):
        Out.section(f"SSH ENUMERATION  (port {self.port})")
        self._banner()
        self._auth_methods()
        self._nmap_scripts()

    def _banner(self):
        Out.subsection("Banner / Version")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            banner = s.recv(1024).decode(errors="replace").strip()
            s.close()
            Out.kv("Banner", banner)
        except Exception as e:
            Out.err(str(e))

    def _auth_methods(self):
        Out.subsection("Auth Methods (nmap ssh-auth-methods)")
        out_file = os.path.join(self.outdir, "ssh_auth.txt")
        out = _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "ssh-auth-methods,ssh2-enum-algos",
            self.host, "-oN", out_file
        ])
        for line in out.splitlines():
            if any(k in line.lower() for k in ["auth", "algorithm", "kex", "mac", "cipher"]):
                Out.data(line.strip())
        Out.ok(f"Saved → {out_file}")

    def _nmap_scripts(self):
        Out.subsection("Nmap SSH scripts (hostkey, publickey-acceptance)")
        out_file = os.path.join(self.outdir, "ssh_scripts.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "ssh-hostkey,ssh-publickey-acceptance",
            self.host, "-oN", out_file
        ])
        Out.ok(f"Saved → {out_file}")


class SmtpScanner:
    NAME = "SMTP"
    PORTS = {25, 465, 587, 2525}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port, self.outdir, self.timeout = host, int(port), outdir, timeout

    def run(self):
        Out.section(f"SMTP ENUMERATION  (port {self.port})")
        self._banner()
        self._commands()
        self._user_enum()
        self._nmap_scripts()

    def _banner(self):
        Out.subsection("Banner")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            banner = s.recv(1024).decode(errors="replace").strip()
            s.close()
            Out.kv("Banner", banner)
        except Exception as e:
            Out.err(str(e))

    def _commands(self):
        Out.subsection("EHLO / Supported Commands")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            s.recv(1024)
            s.sendall(b"EHLO recon\r\n")
            resp = s.recv(4096).decode(errors="replace")
            s.sendall(b"QUIT\r\n")
            s.close()
            for line in resp.splitlines():
                Out.data(line)
        except Exception as e:
            Out.err(str(e))

    def _user_enum(self):
        Out.subsection("User Enumeration (VRFY / EXPN)")
        common_users = ["root", "admin", "postmaster", "mail", "test", "user", "info"]
        for user in common_users:
            try:
                s = socket.create_connection((self.host, self.port), timeout=self.timeout)
                s.recv(1024)
                s.sendall(f"VRFY {user}\r\n".encode())
                resp = s.recv(1024).decode(errors="replace").strip()
                s.close()
                if resp.startswith("2"):
                    Out.ok(f"VRFY {user}: {resp}")
                else:
                    Out.data(f"VRFY {user}: {resp}")
            except Exception:
                pass

    def _nmap_scripts(self):
        Out.subsection("Nmap SMTP scripts")
        out_file = os.path.join(self.outdir, f"smtp_{self.port}_scripts.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-cve2010-4344",
            "--script-args", "smtp-enum-users.methods={VRFY,EXPN,RCPT}",
            self.host, "-oN", out_file
        ])
        Out.ok(f"Saved → {out_file}")


class DnsScanner:
    NAME = "DNS"
    PORTS = {53}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port, self.outdir, self.timeout = host, int(port), outdir, timeout

    def run(self):
        Out.section(f"DNS ENUMERATION  (port {self.port})")
        self._version()
        self._zone_transfer()
        self._nmap_scripts()

    def _version(self):
        Out.subsection("DNS Version")
        out = _run_cmd(["nmap", "-Pn", "-n", "-p", str(self.port),
                        "--script", "dns-nsid,dns-recursion", self.host])
        for line in out.splitlines():
            if any(k in line.lower() for k in ["version", "bind", "nsid", "recursion"]):
                Out.data(line.strip())

    def _zone_transfer(self):
        Out.subsection("Zone Transfer Attempt (AXFR)")
        # Try with dig if available
        for tool in ["dig", "nmap"]:
            if shutil.which("dig"):
                out = _run_cmd(["dig", f"@{self.host}", "axfr"])
                out_file = os.path.join(self.outdir, "dns_axfr.txt")
                Path(out_file).write_text(out)
                if "Transfer failed" not in out and len(out) > 50:
                    Out.ok(f"Zone transfer MAY have succeeded → {out_file}")
                    for line in out.splitlines()[:30]:
                        Out.data(line)
                else:
                    Out.warn("Zone transfer failed or empty")
                break
        else:
            out_file = os.path.join(self.outdir, "dns_scripts.txt")
            _run_cmd(["nmap", "-Pn", "-n", "-p", str(self.port),
                      "--script", "dns-zone-transfer", self.host,
                      "-oN", out_file])
            Out.ok(f"Saved → {out_file}")

    def _nmap_scripts(self):
        Out.subsection("Nmap DNS scripts")
        out_file = os.path.join(self.outdir, "dns_nmap.txt")
        _run_cmd(["nmap", "-Pn", "-n", "-p", str(self.port),
                  "--script",
                  "dns-brute,dns-cache-snoop,dns-recursion,dns-srv-enum,dns-zone-transfer",
                  self.host, "-oN", out_file])
        Out.ok(f"Saved → {out_file}")


class HttpScanner:
    NAME = "HTTP"
    PORTS = {80, 81, 3000, 5000, 8000, 8080, 8081, 8888, 8180}

    def __init__(self, host, port, outdir, timeout, aggressive=False,
                 no_dirsearch=False, protocol="http"):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout
        self.aggressive = aggressive
        self.no_dirsearch = no_dirsearch
        self.protocol = protocol
        self.base_url = f"{protocol}://{host}:{port}"

    def run(self):
        Out.section(f"{self.protocol.upper()} ENUMERATION  (port {self.port})")
        self._headers()
        self._robots()
        self._sitemap()
        self._save_page()
        self._nmap_http_scripts()
        if not self.no_dirsearch:
            self._dirsearch()

    def _get(self, path: str, verify_ssl: bool = False):
        url = f"{self.base_url}{path}"
        try:
            r = requests.get(url, timeout=self.timeout, verify=verify_ssl,
                             allow_redirects=True,
                             headers={"User-Agent": "Mozilla/5.0 ReconX/1.0"})
            return r
        except Exception as e:
            Out.err(f"GET {url}: {e}")
            return None

    def _headers(self):
        Out.subsection("HTTP Headers / Tech Detection")
        r = self._get("/")
        if not r:
            return
        Out.kv("Status", str(r.status_code))
        Out.kv("URL (final)", r.url)
        sec_headers = {
            "Server", "X-Powered-By", "X-Generator", "X-Frame-Options",
            "Content-Security-Policy", "Strict-Transport-Security",
            "X-Content-Type-Options", "X-XSS-Protection",
            "Access-Control-Allow-Origin", "WWW-Authenticate",
            "Set-Cookie",
        }
        found, missing = [], []
        for h, v in r.headers.items():
            Out.data(f"{h}: {v}")
        for sh in sec_headers:
            if sh.lower() in {k.lower() for k in r.headers}:
                found.append(sh)
            else:
                missing.append(sh)
        if missing:
            Out.warn(f"Missing security headers: {', '.join(missing)}")
        hdr_file = os.path.join(self.outdir, f"http_{self.port}_headers.json")
        Path(hdr_file).write_text(json.dumps(dict(r.headers), indent=2))
        Out.ok(f"Saved → {hdr_file}")

    def _robots(self):
        Out.subsection("robots.txt")
        r = self._get("/robots.txt")
        if r and r.status_code == 200:
            Out.ok("robots.txt found:")
            for line in r.text.splitlines():
                Out.data(line)
            Path(os.path.join(self.outdir, f"http_{self.port}_robots.txt")).write_text(r.text)
        else:
            Out.warn("robots.txt not found")

    def _sitemap(self):
        Out.subsection("sitemap.xml")
        for path in ["/sitemap.xml", "/sitemap_index.xml"]:
            r = self._get(path)
            if r and r.status_code == 200 and "xml" in r.headers.get("content-type",""):
                Out.ok(f"Sitemap found at {path}")
                Path(os.path.join(self.outdir, f"http_{self.port}_sitemap.xml")).write_text(r.text)
                break
        else:
            Out.warn("No sitemap found")

    def _save_page(self):
        Out.subsection("Main Page Source")
        r = self._get("/")
        if r:
            outfile = os.path.join(self.outdir, f"http_{self.port}_index.html")
            Path(outfile).write_bytes(r.content)
            title_m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
            if title_m:
                Out.kv("Page Title", title_m.group(1).strip())
            Out.ok(f"Saved → {outfile}")

    def _nmap_http_scripts(self):
        Out.subsection("Nmap HTTP scripts")
        out_file = os.path.join(self.outdir, f"http_{self.port}_nmap.txt")
        scripts = (
            "http-title,http-headers,http-methods,http-auth-finder,"
            "http-server-header,http-generator,http-robots.txt,"
            "http-shellshock,http-phpmyadmin-dir-traversal,"
            "http-vuln-cve2017-5638,http-vuln-cve2014-2126,"
            "http-vuln-cve2015-1635,http-default-accounts"
        )
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", scripts,
            self.host, "-oN", out_file
        ])
        Out.ok(f"Saved → {out_file}")

    def _dirsearch(self):
        Out.subsection("Directory Brute-Force (dirsearch)")
        if not shutil.which("dirsearch"):
            Out.warn("dirsearch not installed — skipping")
            return
        prompt = "y" if self.aggressive else input("  Run dirsearch? [y/N] ").strip().lower()
        if prompt != "y":
            Out.info("Skipped dirsearch")
            return
        out_file = os.path.join(self.outdir, f"http_{self.port}_dirsearch.txt")
        tmpdir = tempfile.mkdtemp()
        cwd = os.getcwd()
        try:
            os.chdir(tmpdir)
            Out.info("Running dirsearch — this may take a while...")
            _run_cmd(["dirsearch", "-u", self.base_url, "-o", out_file,
                      "-e", "php,html,txt,js,asp,aspx,json,xml,bak,old,zip",
                      "--format", "plain"], timeout=300)
        finally:
            os.chdir(cwd)
            import shutil as _sh; _sh.rmtree(tmpdir, ignore_errors=True)
        Out.ok(f"Saved → {out_file}")


class HttpsScanner(HttpScanner):
    NAME = "HTTPS"
    PORTS = {443, 8443, 4443, 8080}

    def __init__(self, host, port, outdir, timeout, aggressive=False, no_dirsearch=False):
        super().__init__(host, port, outdir, timeout, aggressive, no_dirsearch,
                         protocol="https")

    def run(self):
        Out.section(f"HTTPS ENUMERATION  (port {self.port})")
        self._tls_info()
        super().run()

    def _tls_info(self):
        Out.subsection("TLS Certificate & Cipher Info")
        if not CRYPTO:
            Out.warn("cryptography library not available — skipping TLS detail")
            self._nmap_tls()
            return

        hostname = self.host
        ctx_verify = ssl.create_default_context()
        ctx_verify.check_hostname = True
        ctx_verify.verify_mode = ssl.CERT_REQUIRED
        der_cert = None
        cipher_info = None
        verified = True
        verification_error = None

        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                with ctx_verify.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher_info = ssock.cipher()
                    der_cert = ssock.getpeercert(binary_form=True)
        except ssl.SSLCertVerificationError as e:
            verified = False
            verification_error = e.reason
            ctx_nv = ssl.create_default_context()
            ctx_nv.check_hostname = False
            ctx_nv.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                    with ctx_nv.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cipher_info = ssock.cipher()
                        der_cert = ssock.getpeercert(binary_form=True)
            except Exception as e:
                Out.err(f"TLS connection failed: {e}")
                return
        except Exception as e:
            Out.err(f"TLS connection failed: {e}")
            return

        if not der_cert:
            Out.err("No certificate retrieved")
            return

        cert = x509.load_der_x509_certificate(der_cert)

        def rfc(name):
            try: return name.rfc4514_string()
            except: return str(name)

        san_list = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            san_list = san.get_values_for_type(x509.DNSName)
        except Exception:
            pass

        result = {
            "host": self.host, "port": self.port,
            "verified": verified,
            "verification_error": verification_error,
            "cipher": {
                "name": cipher_info[0] if cipher_info else None,
                "protocol": cipher_info[1] if cipher_info else None,
                "bits": cipher_info[2] if cipher_info else None,
            },
            "certificate": {
                "subject": rfc(cert.subject),
                "issuer": rfc(cert.issuer),
                "serial": hex(cert.serial_number),
                "not_before": cert.not_valid_before.isoformat(),
                "not_after": cert.not_valid_after.isoformat(),
                "san": san_list,
                "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            },
        }

        Out.kv("Verified", str(verified))
        if verification_error:
            Out.warn(f"Verification error: {verification_error}")
        if cipher_info:
            Out.kv("Cipher", f"{cipher_info[0]} / {cipher_info[1]} / {cipher_info[2]} bits")
        Out.kv("Subject", result["certificate"]["subject"])
        Out.kv("Issuer", result["certificate"]["issuer"])
        Out.kv("Valid Until", result["certificate"]["not_after"])
        if san_list:
            Out.kv("SANs", ", ".join(san_list))
        Out.kv("SHA256", result["certificate"]["fingerprint_sha256"])

        cert_file = os.path.join(self.outdir, f"https_{self.port}_cert.json")
        Path(cert_file).write_text(json.dumps(result, indent=2))
        Out.ok(f"Saved → {cert_file}")
        self._nmap_tls()

    def _nmap_tls(self):
        Out.subsection("Nmap TLS/SSL scripts")
        out_file = os.path.join(self.outdir, f"https_{self.port}_tls.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script",
            "ssl-cert,ssl-enum-ciphers,ssl-heartbleed,ssl-poodle,"
            "ssl-ccs-injection,ssl-dh-params,tls-alpn,tls-nextprotoneg",
            self.host, "-oN", out_file
        ])
        Out.ok(f"Saved → {out_file}")


class SmbScanner:
    NAME = "SMB"
    PORTS = {139, 445}

    def __init__(self, host, port, outdir, timeout, tools):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout, self.tools = outdir, timeout, tools

    def run(self):
        Out.section(f"SMB ENUMERATION  (port {self.port})")
        self._nmap_scripts()
        self._enum4linux()
        self._smbclient()

    def _nmap_scripts(self):
        Out.subsection("Nmap SMB scripts")
        out_file = os.path.join(self.outdir, "smb_nmap.txt")
        scripts = (
            "smb-vuln-ms17-010,smb-vuln-cve-2020-0796,smb-vuln-ms08-067,"
            "smb-vuln-ms06-025,smb-security-mode,smb-enum-users,"
            "smb-enum-shares,smb-enum-domains,smb-enum-sessions,"
            "smb-os-discovery,smb-system-info,smb2-security-mode,"
            "smb2-capabilities"
        )
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", "139,445",
            "--script", scripts, self.host, "-oN", out_file
        ], timeout=120)
        Out.ok(f"Saved → {out_file}")
        # Show interesting findings
        content = Path(out_file).read_text() if os.path.exists(out_file) else ""
        for line in content.splitlines():
            if any(k in line.lower() for k in ["vuln", "vulnerable", "shares", "user", "guest", "error"]):
                Out.data(line.strip())

    def _enum4linux(self):
        Out.subsection("enum4linux-ng")
        tool = "enum4linux-ng" if shutil.which("enum4linux-ng") else \
               "enum4linux" if shutil.which("enum4linux") else None
        if not tool:
            Out.warn("enum4linux not available — skipping")
            return
        out_file = os.path.join(self.outdir, "smb_enum4linux.txt")
        result = _run_cmd([tool, "-A", self.host], timeout=180)
        Path(out_file).write_text(result)
        Out.ok(f"Saved → {out_file}")
        for line in result.splitlines():
            if any(k in line.lower() for k in ["user", "share", "password", "session", "group"]):
                Out.data(line.strip())

    def _smbclient(self):
        Out.subsection("smbclient — Share Listing (null session)")
        if not shutil.which("smbclient"):
            Out.warn("smbclient not available")
            return
        out = _run_cmd(["smbclient", "-L", f"//{self.host}", "-N"], timeout=30)
        for line in out.splitlines():
            Out.data(line)
        out_file = os.path.join(self.outdir, "smb_shares.txt")
        Path(out_file).write_text(out)
        Out.ok(f"Saved → {out_file}")


class LdapScanner:
    NAME = "LDAP"
    PORTS = {389, 636}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"LDAP ENUMERATION  (port {self.port})")
        self._nmap_scripts()
        self._anonymous_bind()

    def _nmap_scripts(self):
        Out.subsection("Nmap LDAP scripts")
        out_file = os.path.join(self.outdir, f"ldap_{self.port}_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "ldap-rootdse,ldap-search,ldap-brute",
            "--script-args", "ldap.base=''",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")

    def _anonymous_bind(self):
        Out.subsection("Anonymous Bind (ldapsearch)")
        if not shutil.which("ldapsearch"):
            Out.warn("ldapsearch not available")
            return
        out_file = os.path.join(self.outdir, f"ldap_{self.port}_anonymous.txt")
        out = _run_cmd([
            "ldapsearch", "-x", "-H", f"ldap://{self.host}:{self.port}",
            "-b", "", "-s", "base"
        ], timeout=30)
        Path(out_file).write_text(out)
        if "namingContexts" in out or "defaultNamingContext" in out:
            Out.ok("Anonymous bind SUCCESSFUL — naming contexts found")
            for line in out.splitlines():
                if any(k in line for k in ["namingContext", "ldapServiceName", "domainFunctionality"]):
                    Out.data(line.strip())
        else:
            Out.warn("Anonymous bind failed or no useful data")
        Out.ok(f"Saved → {out_file}")


class NfsScanner:
    NAME = "NFS"
    PORTS = {2049, 111}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"NFS ENUMERATION  (port {self.port})")
        self._showmount()
        self._nmap_scripts()

    def _showmount(self):
        Out.subsection("showmount -e (Export List)")
        if not shutil.which("showmount"):
            Out.warn("showmount not available")
        else:
            out = _run_cmd(["showmount", "-e", self.host], timeout=30)
            for line in out.splitlines():
                Out.data(line)
            out_file = os.path.join(self.outdir, "nfs_exports.txt")
            Path(out_file).write_text(out)
            if "Export list" in out:
                Out.ok(f"Saved → {out_file}")
            else:
                Out.warn("No exports or connection refused")

    def _nmap_scripts(self):
        Out.subsection("Nmap NFS scripts")
        out_file = os.path.join(self.outdir, "nfs_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", "111,2049",
            "--script", "nfs-ls,nfs-showmount,nfs-statfs,rpcinfo",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")


class SnmpScanner:
    NAME = "SNMP"
    PORTS = {161}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"SNMP ENUMERATION  (port {self.port}/udp)")
        community_strings = ["public", "private", "community", "manager",
                             "admin", "snmp", "cisco", "router", "secret"]
        working = []
        for cs in community_strings:
            self._test_community(cs, working)

        if working:
            Out.ok(f"Valid community strings: {', '.join(working)}")
            self._snmpwalk(working[0])
        else:
            Out.warn("No valid SNMP community strings found")
        self._nmap_scripts()

    def _test_community(self, community: str, working: list):
        out = _run_cmd([
            "nmap", "-Pn", "-sU", "-p", str(self.port),
            "--script", "snmp-info",
            "--script-args", f"snmp.community={community}",
            self.host
        ], timeout=20)
        if "sysDescr" in out or "System Information" in out:
            Out.ok(f"Community string '{community}' WORKS")
            working.append(community)

    def _snmpwalk(self, community: str):
        Out.subsection(f"snmpwalk (community: {community})")
        if not shutil.which("snmpwalk"):
            Out.warn("snmpwalk not available")
            return
        out_file = os.path.join(self.outdir, "snmp_walk.txt")
        out = _run_cmd(["snmpwalk", "-v2c", "-c", community, self.host], timeout=60)
        Path(out_file).write_text(out)
        Out.ok(f"Saved → {out_file}")
        for line in out.splitlines()[:20]:
            Out.data(line)

    def _nmap_scripts(self):
        Out.subsection("Nmap SNMP scripts")
        out_file = os.path.join(self.outdir, "snmp_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-sU", "-p", str(self.port),
            "--script",
            "snmp-brute,snmp-hh3c-logins,snmp-info,snmp-interfaces,"
            "snmp-ios-config,snmp-netstat,snmp-processes,snmp-sysdescr,snmp-win32-services",
            self.host, "-oN", out_file
        ], timeout=120)
        Out.ok(f"Saved → {out_file}")


class MysqlScanner:
    NAME = "MySQL"
    PORTS = {3306}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"MySQL ENUMERATION  (port {self.port})")
        self._banner()
        self._nmap_scripts()

    def _banner(self):
        Out.subsection("Banner Grab")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            data = s.recv(256)
            s.close()
            # MySQL greeting packet starts after 4 bytes header
            try:
                proto_ver = data[4]
                server_version_end = data.index(b'\x00', 5)
                server_version = data[5:server_version_end].decode(errors="replace")
                Out.kv("Protocol Version", str(proto_ver))
                Out.kv("Server Version", server_version)
            except Exception:
                Out.data(repr(data[:64]))
        except Exception as e:
            Out.err(str(e))

    def _nmap_scripts(self):
        Out.subsection("Nmap MySQL scripts")
        out_file = os.path.join(self.outdir, "mysql_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script",
            "mysql-empty-password,mysql-info,mysql-databases,mysql-users,"
            "mysql-vuln-cve2012-2122,mysql-audit",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")
        content = Path(out_file).read_text() if os.path.exists(out_file) else ""
        for line in content.splitlines():
            if any(k in line.lower() for k in ["empty password", "databases", "users", "vuln", "anonymous"]):
                Out.data(line.strip())


class MssqlScanner:
    NAME = "MSSQL"
    PORTS = {1433}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"MSSQL ENUMERATION  (port {self.port})")
        out_file = os.path.join(self.outdir, "mssql_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script",
            "ms-sql-info,ms-sql-empty-password,ms-sql-config,ms-sql-dump-hashes,"
            "ms-sql-tables,ms-sql-xp-cmdshell,ms-sql-ntlm-info",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")


class PostgresScanner:
    NAME = "PostgreSQL"
    PORTS = {5432}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"PostgreSQL ENUMERATION  (port {self.port})")
        out_file = os.path.join(self.outdir, "postgres_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "pgsql-brute",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")


class RedisScanner:
    NAME = "Redis"
    PORTS = {6379}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"Redis ENUMERATION  (port {self.port})")
        self._unauthenticated_check()
        self._nmap_scripts()

    def _unauthenticated_check(self):
        Out.subsection("Unauthenticated Access Check")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            s.sendall(b"PING\r\n")
            resp = s.recv(256).decode(errors="replace")
            s.sendall(b"INFO server\r\n")
            info = s.recv(4096).decode(errors="replace")
            s.sendall(b"QUIT\r\n")
            s.close()
            if "+PONG" in resp:
                Out.ok("UNAUTHENTICATED Redis access confirmed!")
                Out.kv("PING response", resp.strip())
                for line in info.splitlines()[:15]:
                    if ":" in line:
                        Out.data(line.strip())
                out_file = os.path.join(self.outdir, "redis_info.txt")
                Path(out_file).write_text(info)
                Out.ok(f"Saved → {out_file}")
            else:
                Out.warn(f"Auth required or unexpected response: {resp.strip()[:80]}")
        except Exception as e:
            Out.err(str(e))

    def _nmap_scripts(self):
        Out.subsection("Nmap Redis scripts")
        out_file = os.path.join(self.outdir, "redis_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "redis-info,redis-brute",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")


class MongoScanner:
    NAME = "MongoDB"
    PORTS = {27017, 27018, 27019}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"MongoDB ENUMERATION  (port {self.port})")
        self._nmap_scripts()

    def _nmap_scripts(self):
        Out.subsection("Nmap MongoDB scripts")
        out_file = os.path.join(self.outdir, "mongodb_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "mongodb-info,mongodb-databases",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")
        content = Path(out_file).read_text() if os.path.exists(out_file) else ""
        for line in content.splitlines():
            if any(k in line.lower() for k in ["database", "version", "ok", "listed"]):
                Out.data(line.strip())


class ElasticScanner:
    NAME = "Elasticsearch"
    PORTS = {9200, 9300}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"Elasticsearch ENUMERATION  (port {self.port})")
        base = f"http://{self.host}:{self.port}"
        endpoints = ["/", "/_cat/indices?v", "/_cat/nodes?v",
                     "/_cluster/health", "/_nodes"]
        for ep in endpoints:
            try:
                r = requests.get(base + ep, timeout=self.timeout)
                out_file = os.path.join(self.outdir,
                                        f"elastic_{self.port}_{ep.strip('/').replace('/','_') or 'root'}.json")
                Path(out_file).write_bytes(r.content)
                if r.status_code == 200:
                    Out.ok(f"GET {ep} → {r.status_code} — Saved → {out_file}")
                    if ep == "/":
                        try:
                            j = r.json()
                            Out.kv("Cluster", j.get("cluster_name", "?"))
                            Out.kv("Version", j.get("version", {}).get("number", "?"))
                        except Exception:
                            pass
                else:
                    Out.warn(f"GET {ep} → {r.status_code}")
            except Exception as e:
                Out.err(f"GET {ep}: {e}")


class WinRmScanner:
    NAME = "WinRM"
    PORTS = {5985, 5986}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"WinRM ENUMERATION  (port {self.port})")
        proto = "https" if self.port == 5986 else "http"
        try:
            r = requests.get(f"{proto}://{self.host}:{self.port}/wsman",
                             timeout=self.timeout, verify=False)
            Out.kv("Status", str(r.status_code))
            if r.status_code in (200, 401, 403):
                Out.ok("WinRM endpoint REACHABLE")
                if r.status_code == 401:
                    auth_hdr = r.headers.get("WWW-Authenticate", "")
                    Out.kv("Auth Methods", auth_hdr)
            out_file = os.path.join(self.outdir, f"winrm_{self.port}.txt")
            Path(out_file).write_text(f"Status: {r.status_code}\nHeaders: {dict(r.headers)}")
            Out.ok(f"Saved → {out_file}")
        except Exception as e:
            Out.err(str(e))


class RdpScanner:
    NAME = "RDP"
    PORTS = {3389}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"RDP ENUMERATION  (port {self.port})")
        out_file = os.path.join(self.outdir, "rdp_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script",
            "rdp-enum-encryption,rdp-vuln-ms12-020,rdp-ntlm-info,ssl-cert",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")
        content = Path(out_file).read_text() if os.path.exists(out_file) else ""
        for line in content.splitlines():
            if any(k in line.lower() for k in ["nla", "encryption", "ntlm", "domain", "computer"]):
                Out.data(line.strip())


class DockerScanner:
    NAME = "Docker API"
    PORTS = {2375, 2376}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"Docker API ENUMERATION  (port {self.port})")
        proto = "https" if self.port == 2376 else "http"
        endpoints = ["/version", "/info", "/containers/json", "/images/json"]
        for ep in endpoints:
            try:
                r = requests.get(f"{proto}://{self.host}:{self.port}{ep}",
                                 timeout=self.timeout, verify=False)
                if r.status_code == 200:
                    Out.ok(f"UNAUTHENTICATED Docker API: GET {ep} → 200")
                    out_file = os.path.join(self.outdir,
                                            f"docker_{self.port}_{ep.strip('/').replace('/','_')}.json")
                    Path(out_file).write_text(json.dumps(r.json(), indent=2))
                    Out.ok(f"Saved → {out_file}")
                    if ep == "/version":
                        j = r.json()
                        Out.kv("Docker Version", j.get("Version", "?"))
                        Out.kv("OS/Arch", f"{j.get('Os','?')}/{j.get('Arch','?')}")
                else:
                    Out.warn(f"GET {ep} → {r.status_code}")
            except Exception as e:
                Out.err(f"GET {ep}: {e}")


class RsyncScanner:
    NAME = "rsync"
    PORTS = {873}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"rsync ENUMERATION  (port {self.port})")
        self._list_modules()
        self._nmap_scripts()

    def _list_modules(self):
        Out.subsection("Module Listing (anonymous)")
        if shutil.which("rsync"):
            out = _run_cmd(
                ["rsync", "--list-only", "--no-motd",
                 f"rsync://{self.host}:{self.port}/"],
                timeout=15
            )
            for line in out.splitlines():
                Out.data(line)
            out_file = os.path.join(self.outdir, "rsync_modules.txt")
            Path(out_file).write_text(out)
            Out.ok(f"Saved → {out_file}")
        else:
            try:
                s = socket.create_connection((self.host, self.port), timeout=self.timeout)
                banner = s.recv(1024).decode(errors="replace")
                s.sendall(b"\n")
                modules = s.recv(4096).decode(errors="replace")
                s.close()
                Out.kv("Banner", banner.strip())
                for line in modules.splitlines():
                    Out.data(line)
            except Exception as e:
                Out.err(str(e))

    def _nmap_scripts(self):
        Out.subsection("Nmap rsync scripts")
        out_file = os.path.join(self.outdir, "rsync_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "rsync-list-modules",
            self.host, "-oN", out_file
        ], timeout=30)
        Out.ok(f"Saved → {out_file}")


class VncScanner:
    NAME = "VNC"
    PORTS = {5900, 5901, 5902}

    def __init__(self, host, port, outdir, timeout):
        self.host, self.port = host, int(port)
        self.outdir, self.timeout = outdir, timeout

    def run(self):
        Out.section(f"VNC ENUMERATION  (port {self.port})")
        self._banner()
        self._nmap_scripts()

    def _banner(self):
        Out.subsection("Protocol Version / Auth Types")
        try:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            banner = s.recv(12).decode(errors="replace").strip()
            Out.kv("RFB Version", banner)
            s.close()
        except Exception as e:
            Out.err(str(e))

    def _nmap_scripts(self):
        Out.subsection("Nmap VNC scripts")
        out_file = os.path.join(self.outdir, f"vnc_{self.port}_nmap.txt")
        _run_cmd([
            "nmap", "-Pn", "-n", "-p", str(self.port),
            "--script", "vnc-info,vnc-brute,realvnc-auth-bypass",
            self.host, "-oN", out_file
        ], timeout=60)
        Out.ok(f"Saved → {out_file}")


# ══════════════════════════════════════════════════════════════════════════════
#  PORT → SCANNER MAPPING
# ══════════════════════════════════════════════════════════════════════════════

def get_scanner_for_port(port: int, host: str, outdir: str, timeout: int,
                          aggressive: bool, no_dirsearch: bool,
                          tools: dict[str, bool]):
    """Return appropriate scanner instance(s) for a given port."""
    scanners = []
    p = int(port)

    if p == 21:
        scanners.append(FtpScanner(host, p, outdir, timeout))
    if p == 22:
        scanners.append(SshScanner(host, p, outdir, timeout))
    if p in (25, 465, 587, 2525):
        scanners.append(SmtpScanner(host, p, outdir, timeout))
    if p == 53:
        scanners.append(DnsScanner(host, p, outdir, timeout))
    if p in (80, 81, 3000, 5000, 8000, 8080, 8081, 8888, 8180):
        scanners.append(HttpScanner(host, p, outdir, timeout, aggressive, no_dirsearch))
    if p in (443, 8443, 4443):
        scanners.append(HttpsScanner(host, p, outdir, timeout, aggressive, no_dirsearch))
    if p in (139, 445):
        scanners.append(SmbScanner(host, p, outdir, timeout, tools))
    if p in (389, 636):
        scanners.append(LdapScanner(host, p, outdir, timeout))
    if p in (111, 2049):
        scanners.append(NfsScanner(host, p, outdir, timeout))
    if p == 161:
        scanners.append(SnmpScanner(host, p, outdir, timeout))
    if p == 3306:
        scanners.append(MysqlScanner(host, p, outdir, timeout))
    if p == 1433:
        scanners.append(MssqlScanner(host, p, outdir, timeout))
    if p == 5432:
        scanners.append(PostgresScanner(host, p, outdir, timeout))
    if p == 6379:
        scanners.append(RedisScanner(host, p, outdir, timeout))
    if p in (27017, 27018, 27019):
        scanners.append(MongoScanner(host, p, outdir, timeout))
    if p in (9200, 9300):
        scanners.append(ElasticScanner(host, p, outdir, timeout))
    if p in (5985, 5986):
        scanners.append(WinRmScanner(host, p, outdir, timeout))
    if p == 3389:
        scanners.append(RdpScanner(host, p, outdir, timeout))
    if p in (2375, 2376):
        scanners.append(DockerScanner(host, p, outdir, timeout))
    if p == 873:
        scanners.append(RsyncScanner(host, p, outdir, timeout))
    if p in (5900, 5901, 5902):
        scanners.append(VncScanner(host, p, outdir, timeout))

    return scanners


# ══════════════════════════════════════════════════════════════════════════════
#  PORT INFO / ADVICE
# ══════════════════════════════════════════════════════════════════════════════

PORT_ADVICE: dict[int, str] = {
    21:    "FTP — check anonymous login, writable dirs, cleartext credentials",
    22:    "SSH — enumerate users, check weak keys, try credential stuffing",
    23:    "Telnet — cleartext! Capture creds, check default passwords",
    25:    "SMTP — VRFY/EXPN user enum, open relay, credential disclosure",
    53:    "DNS — zone transfer, subdomain enum, cache poisoning",
    80:    "HTTP — dir brute-force, tech detection, login panel, LFI/RFI, SQLi",
    110:   "POP3 — clear-text auth, credential reuse",
    111:   "RPCBind — pivot to NFS, enum RPC services",
    135:   "MSRPC — Windows host; pivot to SMB, WMI, DCOM",
    139:   "NetBIOS/SMB — share enum, null session, relay attacks",
    161:   "SNMP — community strings, config dump, credential harvest",
    389:   "LDAP — anonymous bind, domain data, AS-REP roasting",
    443:   "HTTPS — TLS version, cert SANs (new domains!), same as HTTP enum",
    445:   "SMB — EternalBlue, share enum, pass-the-hash, relay",
    873:   "rsync — anonymous module listing, read/write file access",
    993:   "IMAPS — mail access surface, cert info",
    1433:  "MSSQL — sa account, xp_cmdshell, linked servers",
    1521:  "Oracle — SID/service enum, default creds, TNS poison",
    2049:  "NFS — showmount, no_root_squash, sensitive file read",
    2375:  "Docker API — unauthenticated = full host compromise",
    3306:  "MySQL — empty password, file read/write via LOAD DATA",
    3389:  "RDP — BlueKeep, DejaBlue, NLA bypass, credential spray",
    5432:  "PostgreSQL — role enum, COPY TO/FROM for file access",
    5900:  "VNC — no-auth bypass, weak password brute-force",
    5985:  "WinRM — evil-winrm shell with valid credentials",
    5986:  "WinRM (HTTPS) — same as 5985 over TLS",
    6379:  "Redis — unauth RCE via config write, SSH key injection",
    8080:  "HTTP-alt — same as port 80; check for admin panels, Tomcat",
    8443:  "HTTPS-alt — admin panel or appliance; same as 443",
    9200:  "Elasticsearch — unauth index dump, sensitive data exposure",
    27017: "MongoDB — unauth access, no-password dump, RCE via MapReduce",
}


def print_port_advice(ports: list[int]):
    Out.section("PORT ADVICE & NEXT STEPS")
    rows = []
    for p in ports:
        advice = PORT_ADVICE.get(p)
        if advice:
            rows.append([str(p), advice])
        else:
            rows.append([str(p), "App-specific port — banner grab, version check, searchsploit"])
    Out.table("Detected Ports — Reconnaissance Guidance",
              ["Port", "Notes / Attack Surface"], rows)


# ══════════════════════════════════════════════════════════════════════════════
#  REPORT GENERATION
# ══════════════════════════════════════════════════════════════════════════════

def write_report(host: str, outdir: str, tcp_ports: list[int],
                 udp_ports: list[int], start_time: datetime):
    elapsed = datetime.now() - start_time
    report = f"""
╔══════════════════════════════════════════════════════════════╗
║              ReconX — FINAL REPORT                         ║
╚══════════════════════════════════════════════════════════════╝

Target  : {host}
Date    : {start_time.strftime('%Y-%m-%d %H:%M:%S')}
Elapsed : {str(elapsed).split('.')[0]}
Output  : {outdir}

TCP Ports ({len(tcp_ports)}): {', '.join(str(p) for p in tcp_ports) or 'None'}
UDP Ports ({len(udp_ports)}): {', '.join(str(p) for p in udp_ports) or 'None'}

Output Files:
"""
    for f in sorted(Path(outdir).rglob("*")):
        if f.is_file():
            size = f.stat().st_size
            report += f"  {f.relative_to(outdir)}  ({size} bytes)\n"

    report += "\n" + Out.get_log()

    report_path = os.path.join(outdir, "REPORT.txt")
    Path(report_path).write_text(report)
    return report_path


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    start_time = datetime.now()

    if not RICH:
        print(BANNER)
        print("[!] Tip: pip3 install rich  for better output\n")
    else:
        Out.banner()

    args = parse_args()

    # Setup output directory
    outdir = args.output
    os.makedirs(outdir, exist_ok=True)
    Out.info(f"Target  : {args.host}")
    Out.info(f"Output  : {outdir}")
    Out.info(f"Speed   : T{args.speed}")
    Out.info(f"Time    : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")

    # Dependency check
    tools = check_dependencies()

    # Port discovery
    discovery = PortDiscovery(args.host, outdir, args.speed, tools, args.timeout)

    if args.skip_discovery:
        tcp_ports = [int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()]
        Out.info(f"Using provided ports: {tcp_ports}")
    else:
        tcp_ports = discovery.discover_tcp()

    udp_ports: list[int] = []
    if args.udp:
        udp_ports = discovery.discover_udp()

    if not tcp_ports and not udp_ports:
        Out.err("No open ports found. Exiting.")
        sys.exit(0)

    # Deep nmap scans
    if tcp_ports and not args.no_aggressive_scan:
        discovery.deep_tcp_scan(tcp_ports)

    # Service-specific enumeration
    Out.section("SERVICE ENUMERATION")
    all_ports = tcp_ports + udp_ports

    scanner_instances = []
    for port in all_ports:
        scanners = get_scanner_for_port(
            port, args.host, outdir, args.timeout,
            args.aggressive, args.no_dirsearch, tools
        )
        scanner_instances.extend(scanners)

    if scanner_instances:
        Out.info(f"Running {len(scanner_instances)} service module(s)...")
        for scanner in scanner_instances:
            try:
                scanner.run()
            except KeyboardInterrupt:
                Out.warn("Interrupted — moving to next module...")
            except Exception as e:
                Out.err(f"{scanner.NAME} scanner error: {e}")
    else:
        Out.warn("No specific service modules matched the open ports")
        Out.info("Manual enumeration recommended for detected ports")

    # Port advice
    print_port_advice(all_ports)

    # Final report
    Out.section("REPORT")
    report_path = write_report(args.host, outdir, tcp_ports, udp_ports, start_time)
    Out.ok(f"Full report saved → {report_path}")

    elapsed = datetime.now() - start_time
    Out.ok(f"Scan complete in {str(elapsed).split('.')[0]}")
    if RICH:
        _console.print(
            Panel(f"[bold green]ReconX finished![/bold green]\n"
                  f"Results in: [cyan]{outdir}[/cyan]",
                  border_style="green")
        )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user. Exiting.\n")
        sys.exit(130)
