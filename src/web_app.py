"""
SOC Log Sentinel - Local Triage Console Server (Python Standard Library Only).

Serves static front-end assets from src/web/ (index.html, styles.css, app.js)
and provides JSON endpoints for log analysis, entity context, IP enrichment,
persistent analyst triage state, and report export.

Usage:
    python3 src/web_app.py
    Open http://127.0.0.1:8080 in your browser.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = Path(__file__).resolve().parent / "web"
STATE_FILE = BASE_DIR / "output" / "incidents_state.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import (  # noqa: E402
    build_report,
    detect_threats,
    export_html,
    export_json,
    load_macos_live_logs,
    parse_raw_text,
)

# In-memory cache of the most recently analyzed events & metadata for entity context queries.
LAST_ANALYSIS: dict[str, Any] = {
    "dataset": "",
    "scanned_at": "",
    "raw_lines": 0,
    "events": [],
}

STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def load_triage_state() -> dict[str, dict[str, Any]]:
    """Load persisted analyst triage statuses, verdicts, owners, and notes from disk."""
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_triage_state(state: dict[str, dict[str, Any]]) -> None:
    """Persist analyst triage decisions to disk."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _dataset_entity_stats(ip_str: str, user_str: str = "") -> dict[str, Any]:
    """Compute first-seen, last-seen, and dataset occurrence counts for an IP/user."""
    events: list[dict[str, Any]] = LAST_ANALYSIS.get("events", [])
    matched_ip = [e for e in events if ip_str and str(e.get("source_ip", "")) == ip_str]
    matched_user = [e for e in events if user_str and str(e.get("user", "")) == user_str]
    timestamps = [str(e.get("timestamp", "")) for e in matched_ip if e.get("timestamp")]
    hosts = sorted({str(e.get("host", "")) for e in matched_ip if e.get("host")})
    users = sorted({str(e.get("user", "")) for e in matched_ip if e.get("user")})
    return {
        "first_seen": timestamps[0] if timestamps else "N/A",
        "last_seen": timestamps[-1] if timestamps else "N/A",
        "ip_occurrences": len(matched_ip),
        "user_occurrences": len(matched_user),
        "seen_on_hosts": hosts[:10],
        "associated_users": users[:10],
    }


def enrich_ip(ip_str: str, user_str: str = "") -> dict[str, Any]:
    """Perform local IP classification, Reverse DNS lookup, and dataset presence check."""
    result: dict[str, Any] = {
        "ip": ip_str,
        "scope": "Unknown",
        "rdns": "No PTR record",
        "geo": "Local/offline mode (no external GeoIP lookup)",
    }
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback:
            result["scope"] = "Loopback (Localhost)"
            result["geo"] = "Local host (127.0.0.0/8)"
        elif ip_obj.is_private:
            result["scope"] = "Private Internal Network (RFC1918)"
            result["geo"] = "Internal LAN / RFC1918"
        else:
            result["scope"] = "Public External Internet"
            result["geo"] = "External Internet (offline — no third-party GeoIP API)"
            try:
                socket.setdefaulttimeout(0.8)
                host, _, _ = socket.gethostbyaddr(ip_str)
                result["rdns"] = host
            except Exception:
                result["rdns"] = "Unresolved / No PTR"
    except ValueError:
        result["scope"] = "Hostname / Non-IP String"
        result["geo"] = "Non-IP identifier"

    result.update(_dataset_entity_stats(ip_str, user_str))
    return result


def get_entity_context(source_ip: str = "", host: str = "", user: str = "", limit: int = 40) -> list[dict[str, Any]]:
    """Return surrounding normalized events for the same IP (or host/user fallback) in time order."""
    events: list[dict[str, Any]] = LAST_ANALYSIS.get("events", [])
    users_set = {u.strip() for u in user.split(",") if u.strip()}
    matched: list[dict[str, Any]] = []
    for ev in events:
        ev_ip = str(ev.get("source_ip", ""))
        ev_host = str(ev.get("host", ""))
        ev_user = str(ev.get("user", ""))
        if source_ip:
            hit = ev_ip == source_ip
        elif users_set:
            hit = ev_user in users_set
        else:
            hit = bool(host and ev_host == host)
        if hit:
            matched.append(
                {
                    "timestamp": str(ev.get("timestamp", "")),
                    "host": ev_host,
                    "source_ip": ev_ip,
                    "user": ev_user,
                    "event_id": ev.get("event_id", ""),
                    "status": str(ev.get("status", "")),
                    "command_line": str(ev.get("command_line", "")),
                    "http_path": str(ev.get("http_path", "")),
                    "details": str(ev.get("details", "")),
                }
            )
    return matched[:limit]


def _resolve_sample_path(kind: str) -> tuple[Path, str]:
    openssh_path = BASE_DIR / "datasets" / "raw" / "OpenSSH_2k.log"
    if not openssh_path.exists():
        openssh_path = BASE_DIR / "data" / "real_openssh_2k.log"

    mapping: dict[str, tuple[Path, str]] = {
        "openssh_real": (openssh_path, "loghub-openssh (OpenSSH_2k.log)"),
        "linux_real": (BASE_DIR / "datasets" / "raw" / "Linux_2k.log", "loghub-linux (Linux_2k.log)"),
        "windows_real": (BASE_DIR / "datasets" / "raw" / "Windows_2k.log", "loghub-windows (Windows_2k.log)"),
        "apache_real": (BASE_DIR / "datasets" / "raw" / "Apache_2k.log", "loghub-apache (Apache_2k.log)"),
        "windows": (BASE_DIR / "data" / "sample_security_events.json", "sample_security_events.json"),
        "linux": (BASE_DIR / "data" / "sample_linux_auth.log", "sample_linux_auth.log"),
        "web": (BASE_DIR / "data" / "sample_web_access.log", "sample_web_access.log"),
    }
    return mapping.get(kind, mapping["windows"])


class SocHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        super().log_message(format, *args)

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, filename: str, content_type: str) -> None:
        target = WEB_DIR / filename
        if not target.exists():
            self._send_json({"error": f"Static asset missing: {filename}"}, status=404)
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path in STATIC_FILES:
            fname, ctype = STATIC_FILES[parsed.path]
            self._send_static(fname, ctype)
            return

        if parsed.path == "/api/sample":
            kind = params.get("type", ["openssh_real"])[0]
            target, label = _resolve_sample_path(kind)
            if not target.exists():
                self._send_json(
                    {
                        "error": f"Dataset file not found: {target.name}",
                        "endpoint": f"/api/sample?type={kind}",
                        "reproduce": "python3 scripts/fetch_datasets.py --dataset all",
                    },
                    status=404,
                )
                return
            self._send_json({"raw": target.read_text(encoding="utf-8", errors="replace"), "dataset": label})
            return

        if parsed.path == "/api/live-macos":
            try:
                events = load_macos_live_logs(hours=24)
                alerts = detect_threats(events)
                scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                LAST_ANALYSIS.update(
                    {"dataset": "macOS Unified Logs (24h)", "scanned_at": scanned_at, "raw_lines": len(events), "events": events}
                )
                report = build_report(events, alerts, "macOS Unified Logs (24h)")
                export_json(report, BASE_DIR / "output" / "report.json")
                export_html(report, BASE_DIR / "output" / "report.html")
                self._send_json(
                    {
                        "report": asdict(report),
                        "triage_state": load_triage_state(),
                        "meta": {"dataset": "macOS Unified Logs (24h)", "scanned_at": scanned_at, "raw_lines": len(events)},
                    }
                )
            except Exception as exc:
                self._send_json(
                    {
                        "error": str(exc),
                        "endpoint": "/api/live-macos",
                        "reproduce": "python3 src/detector.py --live-macos --hours 24 --out-dir output",
                    },
                    status=500,
                )
            return

        if parsed.path == "/api/enrich":
            ip = params.get("ip", [""])[0]
            user = params.get("user", [""])[0]
            self._send_json(enrich_ip(ip, user))
            return

        if parsed.path == "/api/context":
            ip = params.get("ip", [""])[0]
            host = params.get("host", [""])[0]
            user = params.get("user", [""])[0]
            limit = int(params.get("limit", ["40"])[0])
            self._send_json({"events": get_entity_context(source_ip=ip, host=host, user=user, limit=limit)})
            return

        if parsed.path == "/api/export":
            fmt = params.get("fmt", ["html"])[0]
            target = BASE_DIR / "output" / ("report.json" if fmt == "json" else "report.html")
            if not target.exists():
                self._send_json({"error": "No report exported yet.", "endpoint": "/api/export"}, status=404)
                return
            body = target.read_bytes()
            ctype = "application/json; charset=utf-8" if fmt == "json" else "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self._send_json({"error": "Not found", "endpoint": parsed.path}, status=404)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")

        if self.path == "/api/analyze":
            try:
                data = json.loads(body)
                raw = data.get("raw", "")
                dataset_name = data.get("dataset", "custom-log-input")
                threshold = int(data.get("threshold", 4))
                raw_lines = len(raw.splitlines())
                events = parse_raw_text(raw)
                alerts = detect_threats(events, brute_force_threshold=threshold)
                scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                LAST_ANALYSIS.update(
                    {"dataset": dataset_name, "scanned_at": scanned_at, "raw_lines": raw_lines, "events": events}
                )
                report = build_report(events, alerts, dataset_name)
                export_json(report, BASE_DIR / "output" / "report.json")
                export_html(report, BASE_DIR / "output" / "report.html")
                self._send_json(
                    {
                        "report": asdict(report),
                        "triage_state": load_triage_state(),
                        "meta": {"dataset": dataset_name, "scanned_at": scanned_at, "raw_lines": raw_lines},
                    }
                )
            except Exception as exc:
                self._send_json(
                    {
                        "error": str(exc),
                        "endpoint": "/api/analyze",
                        "reproduce": "python3 src/detector.py --input datasets/raw/OpenSSH_2k.log --out-dir output",
                    },
                    status=400,
                )
            return

        if self.path == "/api/triage":
            try:
                data = json.loads(body)
                state = load_triage_state()
                state[data["key"]] = {
                    "status": data.get("status", "NEW"),
                    "verdict": data.get("verdict", ""),
                    "owner": data.get("owner", ""),
                    "notes": data.get("notes", ""),
                    "next_action": data.get("next_action", ""),
                    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
                save_triage_state(state)
                self._send_json({"triage_state": state})
            except Exception as exc:
                self._send_json({"error": str(exc), "endpoint": "/api/triage"}, status=400)
            return

        self._send_json({"error": "Not found", "endpoint": self.path}, status=404)


def run_server(host: str = "127.0.0.1", port: int = 8080) -> None:
    server = HTTPServer((host, port), SocHandler)
    print(f"SOC Log Sentinel Triage Console running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    server.serve_forever()


if __name__ == "__main__":
    run_server()
