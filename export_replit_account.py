#!/usr/bin/env python3
import os, re, json, csv, hashlib, shutil, subprocess, time
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path("vega_replit_export")
EXPORTS = ROOT / "exports"
CHECKS = ROOT / "checksums"
EVID = ROOT / "evidence"

SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{30,}",
    r"AIza[0-9A-Za-z\-_]{35}",
    r"BEGIN PRIVATE KEY",
    r"BEGIN OPENSSH PRIVATE KEY",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
]

EXCLUDE_GLOBS = [
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".cache",
]

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def ensure_dirs():
    for d in [ROOT, EXPORTS, CHECKS, EVID]:
        d.mkdir(parents=True, exist_ok=True)

def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)

def list_files(base: Path):
    files = []
    for p in base.rglob("*"):
        if p.is_dir():
            continue
        rel = p.relative_to(base).as_posix()
        files.append((p, rel))
    return files

def is_excluded(rel: str) -> bool:
    parts = rel.split("/")
    return any(x in parts for x in EXCLUDE_GLOBS)

def leak_scan(base: Path):
    hits = []
    regexes = [re.compile(p) for p in SECRET_PATTERNS]
    for p, rel in list_files(base):
        if is_excluded(rel):
            continue
        try:
            data = p.read_text(errors="ignore")
        except Exception:
            continue
        for rx in regexes:
            if rx.search(data):
                hits.append(rel)
                break
    return hits

def zip_dir(src: Path, dest_zip: Path):
    if dest_zip.exists():
        dest_zip.unlink()
    base_name = dest_zip.with_suffix("")
    shutil.make_archive(str(base_name), "zip", str(src))

def write_inventory(rows):
    inv_path = ROOT / "inventory.csv"
    with inv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type","id","path","bytes","sha256","mtime_utc"])
        for r in rows:
            w.writerow(r)
    return inv_path

def write_manifest(manifest):
    mpath = ROOT / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False))
    return mpath

def write_report(lines):
    rpath = EVID / "export_report.md"
    rpath.write_text("\n".join(lines), encoding="utf-8")
    return rpath

def checksums_all():
    sums = []
    for p in ROOT.rglob("*"):
        if p.is_file():
            sums.append((p.relative_to(ROOT).as_posix(), sha256_file(p)))
    sums.sort()
    out = CHECKS / "SHA256SUMS.txt"
    out.write_text("\n".join([f"{h}  {path}" for path, h in sums]) + "\n")
    return out

def manual_capture_instructions():
    p = EVID / "manual_capture_instructions.md"
    p.write_text(
        "# Manual captures (only if API/UI export is blocked)\n\n"
        "1) Open Replit → Account/Org → Billing & Usage pages.\n"
        "2) Export/download invoices/receipts as PDFs.\n"
        "3) Capture Activity/Audit pages (download if available, otherwise screenshots).\n"
        "4) For each Repl not accessible by programmatic listing: open repl → download/export.\n",
        encoding="utf-8"
    )
    return p

def export_current_repl():
    repl_id = os.environ.get("REPL_ID") or "current_repl"
    repl_slug = os.environ.get("REPL_SLUG") or "current"
    repl_dir = Path(".").resolve()

    out_dir = EXPORTS / "repls" / f"{repl_slug}_{repl_id}"
    out_dir.mkdir(parents=True, exist_ok=True)

    staging = out_dir / "staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)

    for p, rel in list_files(repl_dir):
        if rel.startswith("vega_replit_export/"):
            continue
        if is_excluded(rel):
            continue
        dest = staging / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(p, dest)
        except Exception:
            pass

    hits = leak_scan(staging)
    if hits:
        for rel in hits:
            try:
                (staging / rel).unlink()
            except Exception:
                pass

    meta = {
        "repl_slug": repl_slug,
        "repl_id": repl_id,
        "exported_at_utc": utc_now(),
        "env_names": sorted([k for k in os.environ.keys()]),
        "secrets_policy": "values_redacted",
        "leak_scan_removed_files": hits,
    }
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    zip_path = out_dir / "files.zip"
    zip_dir(staging, zip_path)

    shutil.rmtree(staging, ignore_errors=True)

    return out_dir

def main():
    ensure_dirs()
    report = []
    inventory = []
    manifest = {
        "exported_at_utc": utc_now(),
        "scope": "best-effort full account export; guaranteed current repl; other assets if accessible",
        "repls": [],
        "account": {},
        "data_services": [],
        "blocked": [],
    }

    report.append(f"# VEGA Replit Export Report\n\n- Export time (UTC): {manifest['exported_at_utc']}\n")

    report.append("## Exporting current repl filesystem (guaranteed)\n")
    out_dir = export_current_repl()
    manifest["repls"].append({"path": out_dir.relative_to(ROOT).as_posix()})
    report.append(f"- Exported: `{out_dir}`\n")

    report.append("\n## Account/org discovery\n")
    report.append("- Programmatic account-wide discovery may be restricted. If blocked, use manual capture instructions.\n")
    manual_capture_instructions()
    manifest["blocked"].append("Account-wide listing/API may be unavailable; manual capture instructions generated.")

    for p in ROOT.rglob("*"):
        if p.is_file():
            rel = p.relative_to(ROOT).as_posix()
            size = p.stat().st_size
            mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat()
            h = sha256_file(p)
            inventory.append(["file", "", rel, size, h, mtime])

    inv_path = write_inventory(inventory)
    man_path = write_manifest(manifest)

    report.append("\n## Integrity\n")
    sums = checksums_all()
    report.append(f"- Inventory: `{inv_path}`\n- Manifest: `{man_path}`\n- Checksums: `{sums}`\n")

    sig = {
        "export_signature": "vega_replit_export",
        "exported_at_utc": manifest["exported_at_utc"],
        "manifest_sha256": sha256_file(man_path),
        "tool": "export_replit_account.py",
        "notes": "Secrets redacted; leak scan applied; current repl guaranteed.",
    }
    sig_path = ROOT / "export_signature.json"
    sig_path.write_text(json.dumps(sig, indent=2), encoding="utf-8")

    report.append("\n## Final leak scan\n")
    hits = leak_scan(ROOT)
    if hits:
        report.append(f"- WARNING: potential secret patterns still found in: {hits}\n")
        report.append("- Remove/inspect those files before distributing this export.\n")
    else:
        report.append("- OK: no secret patterns detected in export.\n")

    write_report(report)
    print("EXPORT COMPLETE")
    print(f"Export folder: {ROOT.resolve()}")

if __name__ == "__main__":
    main()
