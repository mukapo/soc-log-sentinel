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
import sys
import urllib.request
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
}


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
