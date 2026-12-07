# Changelog

## 3.0.0 — Project refresh

- Introduced original APEXRECON banner artwork and a more complete project guide.
- Added security/responsible-use and contribution documentation.
- Cleaned the source archive of generated caches, package build metadata, and legacy screenshot assets.
- Preserved the existing tested command-line and reconnaissance functionality.

## CLI cleanup

- Removed runtime tuning, report-export, color, quiet, version, and WAF/cloud-scan options from the command-line interface.
- Simplified interactive mode to target and profile selection; scans use built-in runtime defaults and print results in the terminal.
- Updated the README and CLI tests to reflect the reduced option set.
