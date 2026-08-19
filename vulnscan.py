#!/usr/bin/env python3
"""
VulnScan Automator
==================

A beginner-friendly, defensive security tool.

It scans a single IP address, a hostname, or a CIDR range using the
installed Nmap command-line tool (service/version detection with -sV),
scores every discovered open port with a transparent risk weight, and
writes a Markdown report (scan_report.md).

Authorized use only: scan systems you own or have explicit permission
to test (your own machines, lab VMs, CTF / training environments).

Examples:
    python vulnscan.py 192.168.1.10
    python vulnscan.py example.local
    python vulnscan.py 192.168.1.0/24

This tool never exploits anything. It only performs a standard service
discovery scan and produces a report.
"""

import argparse
import datetime
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# 1. CONFIGURATION - easy to adjust
# ---------------------------------------------------------------------------

# Transparent risk weighting table: {port_number: (risk score, risk level)}.
# Customise the numbers and levels below to match your own security policy.
# Higher score = higher risk if the service is exposed on a system.
RISK_WEIGHTS = {
    23:  (10, "Critical"),   # Telnet - unencrypted remote access
    21:  (8,  "High"),       # FTP     - unencrypted file transfer
    445: (7,  "High"),       # SMB     - file sharing, many known exploits
    80:  (5,  "Medium"),     # HTTP    - unencrypted web traffic
    443: (3,  "Low"),        # HTTPS   - encrypted web traffic
    22:  (2,  "Low"),        # SSH     - encrypted remote access
}

# Fallback weight used for any port that is not listed above.
DEFAULT_RISK = (4, "Medium")

# Name of the Markdown report that is generated after every scan.
REPORT_FILE = "scan_report.md"

# ANSI colours for nicer terminal output.
COLOR_CRITICAL = "\033[91m"
COLOR_HIGH     = "\033[93m"
COLOR_MEDIUM   = "\033[96m"
COLOR_LOW      = "\033[92m"
COLOR_RESET    = "\033[0m"

SEVERITY_TO_COLOR = {
    "Critical": COLOR_CRITICAL,
    "High":     COLOR_HIGH,
    "Medium":   COLOR_MEDIUM,
    "Low":      COLOR_LOW,
}

# ---------------------------------------------------------------------------
# 2. SMALL HELPERS
# ---------------------------------------------------------------------------


def setup_colors():
    """Enable ANSI colour codes on Windows 10+ terminals if needed."""
    if sys.platform == "win32":
        os.system("")


def error_exit(message):
    """Print an error message to stderr and stop the program."""
    print(f"\n[!] ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def print_banner():
    """Print a small banner at the start of the scan."""
    print("=" * 62)
    print("  VulnScan Automator  |  defensive service scan + risk report")
    print("=" * 62)


def color(level, text):
    """Wrap text in the ANSI colour belonging to a risk level."""
    colour_code = SEVERITY_TO_COLOR.get(level, "")
    return f"{colour_code}{text}{COLOR_RESET}"


# ---------------------------------------------------------------------------
# 3. COMMAND-LINE INTERFACE
# ---------------------------------------------------------------------------


def parse_args():
    """Parse the command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Run a defensive Nmap service scan and produce a "
                    "risk-scored Markdown report. Authorized use only."
    )
    parser.add_argument(
        "target",
        help="IP address (192.168.1.10), hostname (example.local) "
             "or CIDR range (192.168.1.0/24)",
    )
    parser.add_argument(
        "-p", "--ports",
        help="restrict the scan to specific ports, e.g. 22,80,443 or 1-1000 "
             "(optional; by default Nmap scans its standard 1000 ports)",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# 4. TARGET VALIDATION
# ---------------------------------------------------------------------------


def is_valid_target(target):
    """Return True if the target is a valid IP, CIDR range, or hostname."""
    # An IP address or CIDR range can be validated with the standard
    # library ipaddress module.
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        pass  # Not an IP / CIDR - try hostname below.

    # Simple hostname check: dot-separated labels of letters, digits
    # and hyphens (e.g. example.local, myhost, mail.server.com).
    hostname_regex = (
        r"^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?"
        r"(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$"
    )
    return bool(re.match(hostname_regex, target))


# ---------------------------------------------------------------------------
# 5. NMAP HANDLING
# ---------------------------------------------------------------------------


def find_nmap():
    """Locate the nmap executable, or raise RuntimeError with install hints."""
    nmap_path = shutil.which("nmap")

    # If PATH lookup failed, check well-known install locations directly.
    # This matters for web servers / services started from a terminal whose
    # PATH was set before Nmap was installed (common on Windows: winget adds
    # the Nmap folder to the user PATH, but running processes do not see it).
    if nmap_path is None:
        known_locations = [
            os.path.join(
                os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                "Nmap", "nmap.exe",
            ),
            os.path.join(
                os.environ.get("ProgramFiles", r"C:\Program Files"),
                "Nmap", "nmap.exe",
            ),
            "/usr/bin/nmap",
            "/usr/local/bin/nmap",
            "/opt/nmap/bin/nmap",
        ]
        for location in known_locations:
            if os.path.isfile(location):
                nmap_path = location
                break

    if nmap_path is None:
        raise RuntimeError(
            "Nmap was not found on this system.\n"
            "        Please install Nmap first (it is a system tool, not a "
            "Python package):\n"
            "          Windows   : download from https://nmap.org/download.html "
            "(or: choco install nmap)\n"
            "          Linux/Kali: sudo apt update && sudo apt install nmap"
        )
    return nmap_path


def build_nmap_command(nmap_path, target, ports):
    """Build the list of arguments for the nmap subprocess call."""
    cmd = [nmap_path, "-sV"]          # service/version detection
    if ports:
        cmd += ["-p", ports]          # optional port restriction
    cmd += ["-oX", "-"]               # XML output to stdout (easy to parse)
    cmd.append(target)
    return cmd


def run_nmap_scan(cmd):
    """Run nmap as a subprocess and return its XML output (stdout)."""
    print(f"[*] Running: {' '.join(cmd)}")
    print("[*] Scanning... this can take a few minutes.\n")

    try:
        process = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as err:
        raise RuntimeError(f"could not execute nmap: {err}") from err

    if process.returncode != 0:
        # nmap uses a non-zero exit code for failures such as an
        # unresolvable hostname or a syntax problem.
        detail = process.stderr.strip() or "(no error details)"
        raise RuntimeError(f"nmap exited with code {process.returncode}:\n{detail}")

    return process.stdout


# ---------------------------------------------------------------------------
# 6. RESULT PARSING (Nmap XML)
# ---------------------------------------------------------------------------


def parse_nmap_results(xml_text):
    """
    Turn nmap's XML output (from -oX -) into a simple list of host dicts.

    Each host dict looks like:
        {
            "ip": "192.168.1.10",
            "hostname": "myhost.local" or None,
            "ports": [
                {
                    "port": 22, "protocol": "tcp",
                    "service": "ssh", "version": "OpenSSH 8.2p1",
                    "score": 2, "level": "Low"
                },
                ...
            ]
        }
    """
    root = ET.fromstring(xml_text)
    hosts = []

    for host_element in root.findall("host"):
        # Skip hosts that did not answer (nmap reports them as "down").
        status = host_element.find("status")
        if status is not None and status.get("state") != "up":
            continue

        host = {
            "ip": _get_host_ip(host_element),
            "hostname": _get_host_hostname(host_element),
            "ports": [],
        }

        for port_element in host_element.findall("./ports/port"):
            # Only open ports are relevant for the report.
            state = port_element.find("state")
            if state is None or state.get("state") != "open":
                continue

            port_number = int(port_element.get("portid"))
            service_element = port_element.find("service")
            service = "unknown"
            version = "unknown"
            if service_element is not None:
                service = service_element.get("name", "unknown")
                version = _build_version_string(service_element)

            score, level = get_risk(port_number)

            host["ports"].append({
                "port": port_number,
                "protocol": port_element.get("protocol", "tcp"),
                "service": service,
                "version": version,
                "score": score,
                "level": level,
            })

        hosts.append(host)

    return hosts


def _get_host_ip(host_element):
    """Extract the IPv4 address from the host XML element."""
    for address in host_element.findall("address"):
        if address.get("addrtype") == "ipv4":
            return address.get("addr", "unknown")
    return "unknown"


def _get_host_hostname(host_element):
    """Extract the first hostname from the host XML element."""
    hostname_element = host_element.find("./hostnames/hostname")
    if hostname_element is not None:
        return hostname_element.get("name")
    return None


def _build_version_string(service_element):
    """Combine product + version + extra info into one readable string."""
    parts = []
    for key in ("product", "version", "extrainfo"):
        value = service_element.get(key)
        if value:
            parts.append(value)
    return " ".join(parts) if parts else "unknown"


# ---------------------------------------------------------------------------
# 7. RISK SCORING
# ---------------------------------------------------------------------------


def get_risk(port_number):
    """Return the (score, level) pair for a given port number."""
    return RISK_WEIGHTS.get(port_number, DEFAULT_RISK)


# ---------------------------------------------------------------------------
# 8. TERMINAL OUTPUT
# ---------------------------------------------------------------------------


def print_summary(hosts, duration):
    """Print a clean, readable summary of the scan results."""
    total_ports = sum(len(h["ports"]) for h in hosts)

    print("\n" + "=" * 62)
    print("  SCAN RESULTS")
    print("=" * 62)

    if total_ports == 0:
        print("No open TCP ports were found on the target(s).")
        print("The target may be offline, or all ports are closed/filtered.")
        return

    for host in hosts:
        if not host["ports"]:
            continue
        hostname = host["hostname"] or host["ip"]
        print(f"\nHost: {host['ip']} ({hostname})")
        print("-" * 62)
        print(f"{'PORT':<7}{'PROTOCOL':<10}{'SERVICE':<14}{'VERSION':<30}"
              f"{'SCORE':<7}{'LEVEL'}")
        print("-" * 62)
        for port in host["ports"]:
            print(f"{port['port']:<7}"
                  f"{port['protocol']:<10}"
                  f"{port['service']:<14}"
                  f"{port['version'][:29]:<30}"
                  f"{port['score']:<7}"
                  f"{color(port['level'], port['level'])}")

    # Overall risk summary.
    print("\n" + "=" * 62)
    print("  OVERALL RISK SUMMARY")
    print("=" * 62)

    level_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    scores = []
    highest_risk_port = None
    for host in hosts:
        for port in host["ports"]:
            level_counts[port["level"]] += 1
            scores.append(port["score"])
            if (highest_risk_port is None
                    or port["score"] > highest_risk_port["score"]):
                highest_risk_port = port

    average_score = sum(scores) / len(scores)

    print(f"Hosts that responded : {len(hosts)}")
    print(f"Total open ports     : {total_ports}")
    print(f"Critical services    : {level_counts['Critical']}")
    print(f"High risk services   : {level_counts['High']}")
    print(f"Medium risk services : {level_counts['Medium']}")
    print(f"Low risk services    : {level_counts['Low']}")
    print(f"Highest risk port    : {highest_risk_port['port']} "
          f"({highest_risk_port['score']} - "
          f"{color(highest_risk_port['level'], highest_risk_port['level'])})")
    print(f"Average risk score   : {average_score:.1f} / 10")

    print(f"\nScan finished in {duration:.1f} seconds.")


# ---------------------------------------------------------------------------
# 9. MARKDOWN REPORT
# ---------------------------------------------------------------------------


def write_report(target, command, hosts, duration):
    """Generate the Markdown report and save it as scan_report.md."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_ports = sum(len(h["ports"]) for h in hosts)

    lines = [
        "# VulnScan Report",
        "",
        f"- **Scan timestamp:** {timestamp}",
        f"- **Target:** `{target}`",
        f"- **Command used:** `{' '.join(command)}`",
        f"- **Scan duration:** {duration:.1f} seconds",
        "",
        "## Scan Methodology",
        "",
        "This report was generated by **VulnScan Automator**.",
        "",
        "- Nmap service/version detection (`-sV`) was used to identify open "
        "TCP ports, the services listening on them, and detected service "
        "versions.",
        "- Risk is scored with a transparent, port-based weighting table "
        "(see `RISK_WEIGHTS` in `vulnscan.py`).",
        "- The tool performs a standard defensive scan only: no stealth, "
        "evasion, exploitation, or credential attacks.",
        "",
    ]

    if total_ports == 0:
        lines += [
            "## Discovered Ports",
            "",
            "No open TCP ports were discovered on the target(s).",
            "",
        ]
    else:
        for host in hosts:
            if not host["ports"]:
                continue
            hostname = host["hostname"] or host["ip"]
            lines += [
                f"## Host: {host['ip']} ({hostname})",
                "",
                "| Port | Protocol | Service | Detected Version "
                "| Risk Score | Risk Level |",
                "|------|----------|---------|------------------"
                "|-----------:|------------|",
            ]
            for port in host["ports"]:
                version = port["version"].replace("|", "\\|")
                lines.append(
                    f"| {port['port']} | {port['protocol']} | {port['service']} "
                    f"| {version} | {port['score']} | {port['level']} |"
                )
            lines.append("")

    # Overall risk summary section.
    lines += ["## Overall Risk Summary", ""]

    if total_ports == 0:
        lines += [
            "- No open ports were found, so no risk score applies.",
            "",
        ]
    else:
        level_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        scores = []
        highest_risk_port = None
        for host in hosts:
            for port in host["ports"]:
                level_counts[port["level"]] += 1
                scores.append(port["score"])
                if (highest_risk_port is None
                        or port["score"] > highest_risk_port["score"]):
                    highest_risk_port = port

        average_score = sum(scores) / len(scores)

        lines += [
            "| Metric | Value |",
            "|--------|-------|",
            f"| Hosts that responded | {len(hosts)} |",
            f"| Total open ports | {total_ports} |",
            f"| Highest individual risk score | {highest_risk_port['score']} "
            f"({highest_risk_port['level']}) on port "
            f"{highest_risk_port['port']} |",
            f"| Average risk score per open port | {average_score:.1f} / 10 |",
            "",
            "### Severity distribution",
            "",
            "| Severity Level | Count |",
            "|----------------|------:|",
            f"| Critical | {level_counts['Critical']} |",
            f"| High | {level_counts['High']} |",
            f"| Medium | {level_counts['Medium']} |",
            f"| Low | {level_counts['Low']} |",
            "",
        ]

    # Risk weighting legend (keeps the scoring transparent in the report).
    lines += [
        "## Risk Weighting Table (as configured in vulnscan.py)",
        "",
        "| Port | Risk Score | Risk Level |",
        "|------|-----------:|------------|",
    ]
    for port_number in sorted(RISK_WEIGHTS):
        score, level = RISK_WEIGHTS[port_number]
        lines.append(f"| {port_number} | {score} | {level} |")
    lines += [
        "| *(any other port)* | 4 | Medium |",
        "",
        "---",
        "",
        "_Report generated automatically by VulnScan Automator._",
        "",
    ]

    with open(REPORT_FILE, "w", encoding="utf-8") as report:
        report.write("\n".join(lines))


# ---------------------------------------------------------------------------
# 10. MAIN FLOW
# ---------------------------------------------------------------------------


def run_scan_api(target, ports=None):
    """Programmatic API to run the scan and return results."""
    if not is_valid_target(target):
        raise ValueError(f"Invalid target: '{target}'")
    nmap_path = find_nmap()
    command = build_nmap_command(nmap_path, target, ports)
    start = time.perf_counter()
    try:
        xml_output = run_nmap_scan(command)
        hosts = parse_nmap_results(xml_output)
    except Exception as e:
        raise RuntimeError(f"Scan failed: {e}")
    duration = time.perf_counter() - start
    write_report(target, command, hosts, duration)
    return hosts, duration


def main():
    args = parse_args()
    setup_colors()
    print_banner()

    # Validate the target before doing anything else.
    if not is_valid_target(args.target):
        error_exit(
            f"Invalid target: '{args.target}'. "
            "Use an IP address (192.168.1.10), a hostname (example.local) "
            "or a CIDR range (192.168.1.0/24)."
        )

    # Locate nmap, then build and run the scan command.
    try:
        nmap_path = find_nmap()
    except RuntimeError as e:
        error_exit(str(e))
    command = build_nmap_command(nmap_path, args.target, args.ports)

    start = time.perf_counter()
    try:
        xml_output = run_nmap_scan(command)
        hosts = parse_nmap_results(xml_output)
    except RuntimeError as err:
        error_exit(f"Nmap scan failed: {err}")
    except ET.ParseError as err:
        error_exit(f"Could not read Nmap's output: {err}")
    duration = time.perf_counter() - start

    # Show results on the terminal and write the report file.
    print_summary(hosts, duration)
    write_report(args.target, command, hosts, duration)
    print(f"[+] Markdown report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
