# VulnScan Automator

A beginner-friendly, defensive security tool that scans a target with Nmap
service/version detection, scores every discovered open port with a
transparent risk weight, and writes a Markdown report (`scan_report.md`).

> **Authorized use only.** Scan only systems you own or have explicit
> permission to test (your local machine, lab VMs, TryHackMe/CTF targets).
> This tool performs a standard service scan and never exploits anything.

## Features

- Accepts a **single IP address**, a **hostname**, or a **CIDR range**.
- Runs `nmap -sV` (service/version discovery) via `subprocess` - no Python
  packages required.
- Identifies open TCP ports, service names, and versions where Nmap can.
- Scores every open port with a transparent, easy-to-edit risk weight table.
- Generates a readable **Markdown report** (`scan_report.md`) automatically.
- Clean terminal output while scanning and after finishing.
- Friendly error handling for missing Nmap, invalid targets, scan failures,
  and empty results.

## Requirements

| Tool     | Why                                     |
|----------|-----------------------------------------|
| Python 3 | Runs the script (standard library only) |
| Nmap CLI | Performs the actual scan                |

**Nmap is a system tool, not a Python package** - it must be installed
separately and is intentionally **not** listed in `requirements.txt`.

## Installation

### Windows

1. **Install Python 3** from <https://python.org> (tick *"Add Python to PATH"*).
2. **Install Nmap** from <https://nmap.org/download.html>
   (or in an admin terminal: `choco install nmap`).
3. Verify both are on your PATH:

   ```powershell
   python --version
   nmap --version
   ```

### Linux / Kali Linux

```bash
sudo apt update
sudo apt install python3 nmap

python3 --version
nmap --version
```

On other distros: `sudo dnf install python3 nmap` (Fedora),
`sudo pacman -S python nmap` (Arch).

### Optional Python setup (no dependencies needed)

`requirements.txt` contains no Python packages, but if you like isolated
environments:

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/Kali:
source .venv/bin/activate

pip install -r requirements.txt   # installs nothing - just informational
```

## Usage

```bash
python vulnscan.py <target> [-p <ports>]
```

| Target type | Example                          |
|-------------|----------------------------------|
| Single IP   | `python vulnscan.py 192.168.1.10`|
| Hostname    | `python vulnscan.py example.local`|
| CIDR range  | `python vulnscan.py 192.168.1.0/24`|

Optional: restrict the scan to specific ports (otherwise Nmap scans its
default 1000 ports).

```bash
python vulnscan.py 192.168.1.10 -p 22,80,443
python vulnscan.py 10.10.10.0/24 -p 1-1000
```

After the scan finishes, open the report:

```bash
# Windows:
notepad scan_report.md
# Linux/Kali:
cat scan_report.md
```

## What the scan does

1. Validates the target (IP / CIDR / hostname).
2. Checks that Nmap is installed.
3. Runs `nmap -sV -oX - <target>` and parses the XML output.
4. Scores each open port using the risk table below.
5. Prints a summary and writes `scan_report.md`.

## Risk scoring

Every open port is scored by its port number using a transparent table
(defined in `RISK_WEIGHTS` in `vulnscan.py` - feel free to edit it):

| Port   | Service | Risk score | Risk level |
|--------|---------|-----------:|------------|
| 23     | Telnet  | 10         | Critical   |
| 21     | FTP     | 8          | High       |
| 445    | SMB     | 7          | High       |
| 80     | HTTP    | 5          | Medium     |
| 443    | HTTPS   | 3          | Low        |
| 22     | SSH     | 2          | Low        |
| (other)| unknown | 4          | Medium     |

To change the policy, edit the dictionary in `vulnscan.py`:

```python
RISK_WEIGHTS = {
    23:  (10, "Critical"),
    21:  (8,  "High"),
    # ... add your own ports, e.g. 3306: (8, "High") for MySQL
}
DEFAULT_RISK = (4, "Medium")   # used for unlisted ports
```

## Report

`scan_report.md` is regenerated on every scan and contains:

- Scan timestamp, target, and command used
- Scan methodology
- Discovered ports per host: port, protocol, service, version, risk score,
  risk level
- Overall risk summary (severity distribution, highest and average score)
- The risk weighting table for transparency

## Troubleshooting

| Symptom                    | Cause / fix                                                      |
|----------------------------|------------------------------------------------------------------|
| `ERROR: Nmap was not found` | Install Nmap (see above) and make sure it is on your PATH.       |
| `ERROR: Invalid target`     | Use an IP, hostname, or CIDR - no URLs or ports in the target.   |
| `ERROR: Nmap scan failed`   | Check the error message (e.g. DNS did not resolve the hostname). |
| `No open TCP ports found`   | Target may be offline or all ports closed/filtered - the report still records the scan. |

## Project structure

```
vulnscan-automator/
├── vulnscan.py        # the tool itself
├── requirements.txt   # notes on dependencies (none; Nmap is external)
├── README.md          # this file
└── scan_report.md     # auto-generated Markdown report (example included)
```

## Legal note

Use this tool responsibly and legally. Scanning networks or systems without
authorization may be a crime in your jurisdiction. The author provides this
tool for education and authorized defensive assessment only.
