<p align="center">
  <img src="banner.svg" alt="APEXRECON — External Attack Surface Intelligence" width="860">
</p>

<p align="center">
  <strong>Map the edge. Understand the exposure.</strong><br>
  Modular external-asset reconnaissance for authorized security work.
</p>

<p align="center"><code>Python 3.9+</code> · <code>MIT</code></p>

---

## Overview

**APEXRECON** is a command-line toolkit for gathering and organizing information about an external web footprint. It combines passive lookups with explicitly selected network checks and presents findings in the terminal.

Use it only on assets you own or are expressly authorized to assess. Some modules make direct network connections, send HTTP requests, enumerate paths, or probe TCP ports. Choose modules and scan scope with care.

## Capabilities

- Domain/IP context: WHOIS, IP/ASN context, DNS records, reverse DNS, and shared DNS neighbors.
- Web posture: TLS certificate inspection, HTTP security-header review, technology hints, and robots/sitemap checks.
- Exposure discovery: passive subdomain sources, optional live checks, URL history, and urlscan lookups.
- Content review: bounded crawling, social/email extraction, directory discovery, and admin-path checks.
- Network checks: asynchronous TCP port checks with optional banner collection.
- Results are summarized in the terminal after each scan.

Coverage and data quality depend on target configuration and third-party services. Findings are indicators for human review, not proof of exploitability or a substitute for a professional assessment.

## Requirements

- Python 3.9 or newer
- Network access for the selected online modules
- Permission to assess every specified target

## Install

### Kali Linux (recommended)

Kali marks its system Python as externally managed. Install APEXRECON in a virtual environment rather than trying to install packages into system Python. First, open a terminal in the extracted `APEXRECON` project directory—the folder containing `pyproject.toml`—then run:

```bash
sudo apt update
sudo apt install -y python3-venv
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

The final `.` means “install the project in the current directory.” Run it from the project root; do not run `python -m pip install` with no package or path after it. If creating the virtual environment fails because Python’s venv support is missing, install `python3-full` with `sudo apt install -y python3-full`, then retry. Do not use `--break-system-packages`.

### Other platforms

From the project root, create and activate a virtual environment, then install the project:

```bash
python3 -m venv .venv
source .venv/bin/activate       # Linux/macOS
python -m pip install .
```

On Windows PowerShell, use `py -m venv .venv`, activate with `.\.venv\Scripts\Activate.ps1`, and install with `python -m pip install .`. If PowerShell cannot find `apexrecon` after installation, confirm that the virtual environment is active.

### Verify installation

```bash
apexrecon --help
```

Installation provides the `apexrecon` command and the short `ar` alias. Alternatively, from the project root, run `python -m apexrecon --help`. For development, install in editable mode using `python -m pip install -e .` from the project root.

## Quick start

```bash
# Small, mixed-signal overview
apexrecon example.com --profile quick

# Passive-oriented collection
apexrecon example.com --profile passive

# Pick individual modules
apexrecon example.com --dns --ssl --headers

# Assess a list of authorized targets
apexrecon --file targets.txt --profile quick

# Guided mode
apexrecon --interactive
```

Replace `example.com` with an asset you are authorized to test. Batch input accepts one target per line; blank lines and lines beginning with `#` are ignored. In Kali, activate the virtual environment with `source .venv/bin/activate` before running `apexrecon` in each new terminal.

## Profiles

| Profile | Intended scope |
|---|---|
| `passive` | DNS/IP/WHOIS and passive intelligence; no live subdomain probing |
| `quick` | Core DNS, TLS, headers, email posture, web technology and robots checks |
| `standard` | Quick profile plus broader discovery, crawling, passive sources, social extraction and port checks |
| `deep` | Standard profile plus directory/admin discovery and lightweight misconfiguration checks |

Profiles are presets, not guarantees of a completely passive or comprehensive assessment. Review the selected modules before running; `standard` and `deep` include active requests.

## Useful options

```text
--profile {passive,quick,standard,deep}  Choose a preset
--dns --ssl --headers ...                Select modules explicitly
--all                                    Alias for the deep profile
--ports 80,443,8000-8010                 Port list/range (default: top100)
--help                                   Show available commands and options
```

Run `apexrecon --help` to see the supported commands. Runtime tuning and report-export switches are not part of this CLI.

## Optional API keys

Some passive integrations support API keys. Configure them in `~/.apexrecon/config.ini` (created as needed) or through environment variables:

```bash
export APEXRECON_VT_API_KEY="..."
export APEXRECON_ST_API_KEY="..."
export APEXRECON_URLSCAN_API_KEY="..."
```

Do not commit credentials. Keys are optional and only affect their associated integrations.

## Scan output

The command-line application prints module findings and a scan summary in the terminal. Report-export and runtime-tuning switches have been removed from the CLI; settings such as concurrency and request timeouts use the toolkit's built-in defaults.
## Tests

Run offline unit tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

The tests use stubs for network-facing behavior and should not require scanning a live target.

## Responsible use

You are responsible for authorization, scope, applicable laws, and the impact of your assessment. Obtain written permission, use the least intrusive modules that satisfy the objective, respect rate limits and third-party terms, and stop if a system owner asks you to. APEXRECON is provided as-is; its checks can produce incomplete or incorrect results.

## Project files

- `apexrecon/` — CLI, shared core, and reconnaissance modules
- `apexrecon/wordlists/` — bundled path candidates
- `tests/` — offline unit tests
- `banner.svg` — original APEXRECON project banner
- `SECURITY.md` — responsible-use and vulnerability reporting guidance
- `CONTRIBUTING.md` — local development and contribution notes
- `CHANGELOG.md` — release notes

## License

Released under the MIT License. See [LICENSE](LICENSE).
