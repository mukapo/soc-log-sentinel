#!/usr/bin/env python3
"""Download public security log datasets into datasets/raw/ (git-ignored).

Zero third-party dependencies (Python 3 standard library only).

Usage:
    python3 scripts/fetch_datasets.py --list
    python3 scripts/fetch_datasets.py --dataset loghub-openssh
    python3 scripts/fetch_datasets.py --dataset all
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"

DATASETS: dict[str, dict[str, str]] = {
    "loghub-openssh": {
        "filename": "OpenSSH_2k.log",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
        "source": "Loghub (logpai/loghub) — OpenSSH_2k.log",
        "license": "MIT",
        "description": "2,000 lines of real production OpenSSH server authentication logs (LabSZ).",
    },
    "loghub-linux": {
        "filename": "Linux_2k.log",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log",
        "source": "Loghub (logpai/loghub) — Linux_2k.log",
        "license": "MIT",
        "description": "2,000 lines of real Linux syslog/PAM authentication logs (sshd/ftpd/su).",
    },
    "loghub-windows": {
        "filename": "Windows_2k.log",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Windows/Windows_2k.log",
        "source": "Loghub (logpai/loghub) — Windows_2k.log",
        "license": "MIT",
        "description": "2,000 lines of real Windows Component-Based Servicing (CBS) logs.",
    },
    "loghub-apache": {
        "filename": "Apache_2k.log",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
        "source": "Loghub (logpai/loghub) — Apache_2k.log",
        "license": "MIT",
        "description": "2,000 lines of real Apache HTTP server error/status logs.",
    },
    "mordor-security": {
        "filename": "mordor_security.json",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/persistence/host/empire_schtasks_creation_execution_elevated_user.zip",
        "extra_urls": [
            "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip",
        ],
        "format": "otrf_mordor_zip",
        "source": "OTRF Security-Datasets (Mordor) — Empire Schtasks (T1059.001/T1053) + BITSAdmin/EventLog Clear (T1070.001)",
        "license": "GPL-3.0",
        "description": "Real Windows Security (4624, 4688, 1102) and PowerShell (4104) JSON telemetry from OTRF Mordor attack runs.",
    },
    "csic-2010-web": {
        "filename": "csic_2010_web_2k.log",
        "url": "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/anomalousTrafficTest.txt",
        "format": "csic_2010_http",
        "source": "CSIC 2010 HTTP Dataset (anomalousTrafficTest.txt — first 2,000 requests)",
        "license": "Academic / Research (CSIC)",
        "description": "First 2,000 labelled anomalous HTTP requests (SQLi, XSS, path traversal) formatted as Apache Combined Access Logs.",
    },
}


def _normalize_mordor_event(raw: dict) -> dict:
    """Map OTRF Security-Datasets (Mordor) Windows JSON fields to detector schema."""
    try:
        event_id = int(raw.get("EventID", 0))
    except (TypeError, ValueError):
        event_id = 0

    user = str(
        raw.get("TargetUserName")
        or raw.get("SubjectUserName")
        or raw.get("User")
        or raw.get("AccountName")
        or ""
    ).strip()
    if "\\" in user:
        user = user.split("\\")[-1]

    actor = str(raw.get("SubjectUserName") or "").strip()
    cmd = str(raw.get("CommandLine") or raw.get("ScriptBlockText") or "").strip()
    source_ip = str(raw.get("IpAddress") or raw.get("SourceAddress") or "127.0.0.1").strip()
    if source_ip in {"-", ""}:
        source_ip = "127.0.0.1"

    return {
        "timestamp": str(raw.get("@timestamp") or raw.get("EventTime") or ""),
        "host": str(raw.get("Hostname") or raw.get("Computer") or "WIN-MORDOR"),
        "event_id": event_id,
        "user": user or "unknown",
        "actor": actor,
        "group": str(raw.get("TargetSid") or raw.get("GroupName") or ""),
        "source_ip": source_ip,
        "command_line": cmd,
        "status": "Failure" if event_id == 4625 else "Success",
        "platform": "windows_mordor",
        "details": str(raw.get("Message") or cmd or f"EventID {event_id}")[:300],
    }


def _download_otrf_mordor_zip(meta: dict, dest: Path) -> int:
    """Download one or more OTRF Mordor .zip archives and write normalized JSON array."""
    urls = [meta["url"], *meta.get("extra_urls", [])]
    normalized: list[dict] = []
    for url in urls:
        req = urllib.request.Request(url, headers={"User-Agent": "soc-log-sentinel-dataset-fetcher/1.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            payload = resp.read()
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for member in zf.namelist():
                if not member.endswith(".json"):
                    continue
                with zf.open(member) as fh:
                    for raw_line in fh:
                        raw_line = raw_line.strip()
                        if not raw_line:
                            continue
                        try:
                            obj = json.loads(raw_line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            normalized.append(_normalize_mordor_event(obj))

    dest.write_text(json.dumps(normalized, indent=2), encoding="utf-8")
    return len(normalized)


def _download_csic_2010_http(meta: dict, dest: Path, max_requests: int = 2000) -> int:
    """Download CSIC 2010 raw HTTP requests and format the first N as Apache Combined logs."""
    req = urllib.request.Request(meta["url"], headers={"User-Agent": "soc-log-sentinel-dataset-fetcher/1.0"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw_text = resp.read().decode("utf-8", errors="replace")

    access_lines: list[str] = []
    cur_method = ""
    cur_path = ""
    cur_ua = "Mozilla/5.0"

    def flush() -> None:
        nonlocal cur_method, cur_path, cur_ua
        if cur_method and cur_path and len(access_lines) < max_requests:
            # Strip scheme/host from CSIC absolute URLs ("http://localhost:8080/...")
            path = cur_path
            if "://" in path:
                idx = path.find("/", path.find("://") + 3)
                path = path[idx:] if idx != -1 else "/"
            safe_ua = cur_ua.replace('"', "")
            access_lines.append(
                f'203.0.113.10 - - [01/Jan/2010:00:00:00 +0000] "{cur_method} {path} HTTP/1.1" 200 512 "-" "{safe_ua}"'
            )
        cur_method = ""
        cur_path = ""
        cur_ua = "Mozilla/5.0"

    for line in raw_text.splitlines():
        if line.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
            flush()
            if len(access_lines) >= max_requests:
                break
            parts = line.split(" ")
            if len(parts) >= 2:
                cur_method = parts[0]
                cur_path = parts[1]
        elif line.lower().startswith("user-agent:"):
            cur_ua = line.split(":", 1)[1].strip()
    flush()

    dest.write_text("\n".join(access_lines) + "\n", encoding="utf-8")
    return len(access_lines)


def download_dataset(name: str, force: bool = False) -> Path:
    if name not in DATASETS:
        raise ValueError(f"Unknown dataset '{name}'. Available: {', '.join(DATASETS)}")

    meta = DATASETS[name]
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    dest = RAW_DIR / meta["filename"]

    if dest.exists() and not force:
        print(f"[skip] {name} already exists at {dest.relative_to(BASE_DIR)} ({dest.stat().st_size:,} bytes)")
        return dest

    print(f"[fetch] {name} -> {dest.relative_to(BASE_DIR)}")
    if meta.get("format") == "otrf_mordor_zip":
        count = _download_otrf_mordor_zip(meta, dest)
        print(f"[ok]    saved {count:,} events ({dest.stat().st_size:,} bytes) — license: {meta['license']}")
        return dest

    if meta.get("format") == "csic_2010_http":
        count = _download_csic_2010_http(meta, dest)
        print(f"[ok]    saved {count:,} lines ({dest.stat().st_size:,} bytes) — license: {meta['license']}")
        return dest

    req = urllib.request.Request(
        meta["url"],
        headers={"User-Agent": "soc-log-sentinel-dataset-fetcher/1.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()

    dest.write_bytes(data)
    lines = data.decode("utf-8", errors="replace").splitlines()
    print(f"[ok]    saved {len(lines):,} lines ({len(data):,} bytes) — license: {meta['license']}")
    return dest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fetch public log datasets into datasets/raw/ for evaluation."
    )
    parser.add_argument(
        "--dataset",
        default="loghub-openssh",
        help=f"Dataset name ({', '.join(DATASETS)}, or 'all').",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available public datasets and exit.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download even if the file already exists locally.",
    )
    args = parser.parse_args()

    if args.list:
        for name, meta in DATASETS.items():
            print(f"- {name:18} [{meta['license']}] {meta['description']}")
            print(f"  URL: {meta['url']}")
        return 0

    targets = list(DATASETS.keys()) if args.dataset == "all" else [args.dataset]
    exit_code = 0
    for target in targets:
        try:
            download_dataset(target, force=args.force)
        except Exception as exc:
            print(f"[error] failed to fetch {target}: {exc}", file=sys.stderr)
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
