# VEGA Replit Export Tool

## Overview
This project contains the VEGA ecosystem export tool that creates a complete, verifiable, and security-safe export of the current Replit workspace.

## How to Use
Run the export script:
```bash
python export_replit_account.py
```

## Export Output Structure
The export creates a `vega_replit_export/` folder containing:
- `manifest.json` - Index of all exported items
- `inventory.csv` - Flat inventory with checksums
- `exports/repls/<slug>/` - Repl filesystems and metadata
- `checksums/SHA256SUMS.txt` - SHA256 hashes for all files
- `evidence/export_report.md` - Export report
- `export_signature.json` - Timestamp and manifest checksum

## Security Features
- Scans for and removes secret patterns (API keys, tokens, private keys)
- Never exports raw secret values
- Excludes sensitive directories (.git, node_modules, etc.)
- Final leak scan before completing export

## Recent Changes
- 2025-12-24: Initial setup and first successful export
