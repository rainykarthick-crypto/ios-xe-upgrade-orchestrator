"""IOS-XE Upgrade Orchestrator.

A local web dashboard for orchestrator.py.  Everything runs on this machine:
the HTTP server binds to 127.0.0.1, the TFTP server serves files from the
local firmware directory, and credentials are held in memory only.

    python dashboard.py                 # http://127.0.0.1:8080
    python dashboard.py --port 9000
    python dashboard.py --host 0.0.0.0  # expose on the LAN (see --yes)
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import hashlib
import hmac
import io
import ipaddress
import json
import mimetypes
import os
import socket
import re
import secrets
import shutil
import ssl
import sys
import threading
import time
import traceback
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

def _resource_root() -> Path:
    """Static assets and bundled tools (temp extraction dir when frozen)."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent


APP_DIR = _resource_root()
PARENT = APP_DIR.parent
STATIC_DIR = APP_DIR / "static"

if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

import orchestrator as orch  # noqa: E402

# pscp.exe ships in this app's tools folder; make it visible to the orchestrator
orch.EXTRA_TOOL_DIRS = [APP_DIR / "tools"]
orch.PSCP_EXE = orch._resolve_tool("pscp.exe")

try:
    import scp_server  # noqa: E402
except Exception:  # pragma: no cover
    scp_server = None  # type: ignore

try:
    import ftp_server  # noqa: E402
except Exception:  # pragma: no cover
    ftp_server = None  # type: ignore


def _default_base() -> Path:
    env = os.environ.get("CISCO_UPGRADE_BASE")
    if env:
        return Path(env).expanduser()
    if getattr(sys, "frozen", False):
        # portable build: keep everything next to the executable
        return Path(sys.executable).resolve().parent / "workspace"
    candidate = PARENT / "Cisco_Upgrade"
    if candidate.exists():
        return candidate
    return PARENT


STATE_LOCK = threading.RLock()
EVENTS: "deque[Dict[str, Any]]" = deque(maxlen=800)
EVENT_SEQ = 0
RUN = {
    "id": "",
    "active": False,
    "started": 0.0,
    "finished": 0.0,
    "locations": [],
    "mode": "",
    "error": "",
    "phase": "idle",
    "ticket": "",
    "awake": False,
    "stop_at": 0.0,
}
SETTINGS = {
    "base": str(_default_base()),
    "method": "auto",
    "tftp_port": 69,
    "verify_hash": True,
    "require_ticket": False,
    "change_ticket": "",
    "webhook_url": "",
    "webhook_redact": True,
    "scp_port": 2022,
    "scp_user": "collector",
    "ftp_port": 21,
    "ftp_user": "collector",
    "transfer_slots": 8,
    "install_workers": 10,
    "large_slots": 3,
    "reboot_slots": 0,
    "staged_rollout": True,
    "one_shot": True,
    "require_approval": False,
    "window_enabled": False,
    "window_stop": "05:00",
    "auth_token": "",
}
CREDS = {"user": "", "password": "", "enable": "",
         "scp_password": "", "ftp_password": "", "approval_password": ""}

SCP: Dict[str, Any] = {"instance": None}
FTP: Dict[str, Any] = {"instance": None}
SCAN_CACHE: Dict[str, Dict[str, Any]] = {}

EOL_PREFIXES: Dict[str, str] = {
    "WS-C2960X": "End of sale - final 15.2(7)E train",
    "WS-C3650": "End of sale - final IOS-XE train",
    "WS-C2960": "End of sale",
    "SG350": "End of sale - replace with CBS350",
    "N9K-C93108TC-EX": "End of support - no NX-OS 10.x",
}


class ApiError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
#  Events
# ---------------------------------------------------------------------------
def add_event(level: str, message: str) -> int:
    global EVENT_SEQ
    with STATE_LOCK:
        EVENT_SEQ += 1
        EVENTS.append({
            "seq": EVENT_SEQ,
            "ts": time.strftime("%H:%M:%S"),
            "level": (level or "INFO").upper()[:5],
            "message": str(message),
        })
        return EVENT_SEQ


_original_log_console = orch.log_console


def _log_console(level: str, msg: str) -> None:
    add_event(level, msg)
    _original_log_console(level, msg)


orch.log_console = _log_console


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------
def base_path() -> Path:
    with STATE_LOCK:
        return Path(SETTINGS["base"])


def apply_base() -> None:
    orch.update_paths(base_path())
    orch._ensure_dirs()
    normalise_firmware_dir()


def devices_from_payload(payload: Dict[str, Any]) -> List[Any]:
    """Devices for a run.

    An explicit ``devices`` list wins: that is how a single switch, or a
    handful picked out of a location, is upgraded without touching the rest
    of the site.  Otherwise whole locations and ad-hoc hosts apply.
    """
    devices: List[Any] = []
    for item in payload.get("devices") or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("hostname") or "").strip()
        ip = str(item.get("ip") or "").strip()
        location = str(item.get("location") or "adhoc").strip() or "adhoc"
        if host and ip:
            devices.append(orch.Device(hostname=host, ip=ip, location=location))
    if devices:
        return devices

    for loc in payload.get("locations") or []:
        devices.extend(orch.load_location_devices(loc))
    for item in payload.get("hosts") or []:
        parsed = orch.parse_inventory_line(item)
        if parsed:
            devices.append(orch.Device(hostname=parsed[0], ip=parsed[1], location="adhoc"))
    return devices


def credentials_from(payload: Dict[str, Any]) -> Tuple[str, str, str]:
    user = str(payload.get("user") or CREDS["user"] or os.environ.get("CISCO_USER", ""))
    pw = str(payload.get("password") or CREDS["password"] or os.environ.get("CISCO_PASS", ""))
    enable = str(payload.get("enable") or CREDS["enable"] or pw)
    return user, pw, enable


def merged_models() -> List[Dict[str, Any]]:
    custom = {row["prefix"]: row for row in orch.read_model_catalogue()}
    rows: List[Dict[str, Any]] = []
    for prefix, image, version in orch._BUILTIN_FIRMWARE_MAP:
        family, marker = orch._BUILTIN_FAMILY_MAP.get(prefix, ("unknown", None))
        rows.append({"prefix": prefix, "image": image, "version": version,
                     "family": family, "marker": marker or "",
                     "source": "built-in", "custom": False})
    for prefix, row in custom.items():
        family, marker = orch.MODEL_FAMILY_MAP.get(prefix, (row["family"], None))
        if any(r["prefix"] == prefix for r in rows):
            rows = [r for r in rows if r["prefix"] != prefix]
        rows.append({"prefix": prefix, "image": row["image"], "version": row["version"],
                     "family": family or row["family"], "marker": marker or "",
                     "source": "custom", "custom": True})
    rows.sort(key=lambda r: (-len(r["prefix"]), r["prefix"]))
    firmware = firmware_files()
    for row in rows:
        row["image_present"] = row["image"] in firmware
    return rows


def firmware_files() -> Dict[str, int]:
    out: Dict[str, int] = {}
    root = base_path() / "firmware"
    try:
        for path in sorted(root.glob("*")):
            if path.is_file():
                out[path.name] = path.stat().st_size
    except Exception:
        pass
    return out


MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024


def human_bytes(n: int) -> str:
    n = int(n or 0)
    if n >= 1073741824:
        return "%.2f GB" % (n / 1073741824.0)
    if n >= 1048576:
        return "%.1f MB" % (n / 1048576.0)
    if n >= 1024:
        return "%.0f KB" % (n / 1024.0)
    return "%d B" % n


def normalise_image_name(name: str) -> str:
    """'c2960x-...E14 .bin' -> 'c2960x-...E14.bin'.

    Windows lets a filename carry a space before the extension, which then
    never matches the catalogue.  Trim it on upload and on existing files.
    """
    cleaned = os.path.basename(str(name or "").replace("\\", "/")).strip()
    cleaned = re.sub(r"\s+(?=\.bin$)", "", cleaned, flags=re.I)
    cleaned = re.sub(r"\s{2,}", " ", cleaned)
    return cleaned.strip()


def normalise_firmware_dir() -> List[str]:
    root = base_path() / "firmware"
    renamed: List[str] = []
    if not root.exists():
        return renamed
    for path in list(root.glob("*")):
        if not path.is_file():
            continue
        fixed = normalise_image_name(path.name)
        if not fixed or fixed == path.name:
            continue
        target = root / fixed
        if target.exists():
            continue
        try:
            path.rename(target)
            renamed.append(fixed)
        except OSError:
            continue
    if renamed:
        add_event("WARN", "renamed firmware file(s): " + ", ".join(renamed))
        orch.refresh_firmware_sizes()
    return renamed


def firmware_rows() -> List[Dict[str, Any]]:
    root = base_path() / "firmware"
    rows: List[Dict[str, Any]] = []
    if not root.exists():
        return rows
    for path in sorted(root.glob("*")):
        if not path.is_file() or path.name.endswith(".part"):
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        rows.append({"name": path.name, "size": stat.st_size,
                     "size_text": human_bytes(stat.st_size),
                     "modified": time.strftime("%Y-%m-%d %H:%M",
                                               time.localtime(stat.st_mtime))})
    return rows


def save_upload(name: str, stream: Any, length: int) -> Dict[str, Any]:
    """Stream one firmware image from the browser into <base>/firmware."""
    safe = normalise_image_name(name)
    if not safe.lower().endswith(".bin"):
        raise ApiError(400, "the image must be a .bin file")
    if length <= 0:
        raise ApiError(400, "empty upload")
    if length > MAX_UPLOAD_BYTES:
        raise ApiError(413, "image larger than 2 GB")

    apply_base()
    root = base_path() / "firmware"
    root.mkdir(parents=True, exist_ok=True)
    target = root / safe
    part = root / (safe + ".part")
    digest = hashlib.md5()
    written = 0
    try:
        with open(part, "wb") as fh:
            while written < length:
                chunk = stream.read(min(1024 * 1024, length - written))
                if not chunk:
                    break
                fh.write(chunk)
                digest.update(chunk)
                written += len(chunk)
        if written != length:
            raise ApiError(400, "upload truncated (%d of %d bytes)" % (written, length))
        os.replace(part, target)
    finally:
        try:
            if part.exists():
                part.unlink()
        except OSError:
            pass
    orch.refresh_firmware_sizes()
    add_event("INFO", "firmware uploaded: %s (%s)" % (safe, human_bytes(written)))
    return {"name": safe, "size": written, "size_text": human_bytes(written),
            "md5": digest.hexdigest(), "files": firmware_rows()}


def delete_firmware(name: str) -> Dict[str, Any]:
    safe = os.path.basename(str(name or "").replace("\\", "/")).strip()
    path = base_path() / "firmware" / safe
    if not safe or not path.is_file():
        raise ApiError(404, "%s is not in the firmware directory" % (safe or "file"))
    path.unlink()
    orch.refresh_firmware_sizes()
    add_event("WARN", "firmware removed: %s" % safe)
    return {"deleted": safe, "files": firmware_rows()}


def location_rows() -> List[Dict[str, Any]]:
    root = base_path() / "locations"
    rows: List[Dict[str, Any]] = []
    if not root.exists():
        return rows
    for path in sorted(root.glob("*.txt")):
        try:
            count = sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                        if orch.parse_inventory_line(line))
        except Exception:
            count = 0
        rows.append({"name": path.stem, "file": path.name, "count": count})
    return rows


def run_summary() -> Dict[str, Any]:
    with STATE_LOCK:
        run = dict(RUN)
    devices = orch.DEV_STATE
    done = sum(1 for s in devices.values() if s.get("phase") == "DONE")
    failed = sum(1 for s in devices.values() if s.get("phase") == "FAILED")
    active = sum(1 for s in devices.values()
                 if s.get("phase") not in ("DONE", "FAILED", "SKIPPED", "QUEUE"))
    return {
        "run": run,
        "devices": len(devices),
        "done": done,
        "failed": failed,
        "active": active,
        "queued": sum(1 for s in devices.values() if s.get("phase") == "QUEUE"),
        "records_done": sum(1 for r in orch.RUN_RECORDS.values() if r.get("status") == "DONE"),
        "records_failed": sum(1 for r in orch.RUN_RECORDS.values() if r.get("status") == "FAILED"),
        "agents": agent_counts(),
    }


AUDIT: Dict[str, Any] = {"at": 0.0, "data": None}


def _audit_one(dev: Any, user: str, pw: str, enable: str) -> Dict[str, Any]:
    """One read-only device check for the site audit (no config changes)."""
    row: Dict[str, Any] = {"hostname": dev.hostname, "ip": dev.ip,
                           "location": dev.location or "adhoc", "model": "",
                           "version": "", "target": "", "image": "",
                           "image_present": False, "on_target": None,
                           "members": 1, "free_bytes": None, "needed_bytes": None,
                           "space_ok": None, "error": "", "duplicate": ""}
    if not orch.ssh_reachable(dev.ip):
        row["error"] = "unreachable on tcp/22"
        return row
    conn = None
    try:
        conn = orch.do_connect(dev.ip, dev.hostname, user, pw, enable)
        info = orch.precheck_device(conn, dev.hostname, dev.ip)
        row.update({
            "model": info.get("model", ""), "version": info.get("version", ""),
            "target": info.get("target", ""), "image": info.get("fw_file", ""),
            "image_present": bool(info.get("fw_file")
                                  and (base_path() / "firmware" / info["fw_file"]).exists()),
            "on_target": bool(info.get("on_target")),
            "members": info.get("members", 1),
            "free_bytes": info.get("free_bytes"),
            "needed_bytes": info.get("needed_bytes"),
            "space_ok": (None if info.get("free_bytes") is None
                         else info["free_bytes"] >= (info.get("needed_bytes") or 0)),
        })
        if not info.get("ok"):
            row["error"] = info.get("error") or "pre-check failed"
    except Exception as exc:
        row["error"] = orch.classify_connect_error(exc) or \
            "%s: %s" % (type(exc).__name__, exc)
    finally:
        orch._disconnect(conn)
    return row


def site_audit(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only health pass over a location; nothing on the switches changes."""
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    with STATE_LOCK:
        if RUN.get("active"):
            raise ApiError(409, "a run is in progress; run the audit after it finishes")
    apply_base()
    saved_purge = orch.AUTO_PURGE_STALE
    orch.AUTO_PURGE_STALE = False          # an audit must not purge anything
    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=5) as pool:
            rows = list(pool.map(lambda dev: _audit_one(dev, user, pw, enable),
                                 devices))
    finally:
        orch.AUTO_PURGE_STALE = saved_purge

    name_counts: Dict[str, int] = {}
    ip_counts: Dict[str, int] = {}
    for row in rows:
        name_counts[row["hostname"]] = name_counts.get(row["hostname"], 0) + 1
        ip_counts[row["ip"]] = ip_counts.get(row["ip"], 0) + 1
    for row in rows:
        if name_counts[row["hostname"]] > 1:
            row["duplicate"] = "name"
        elif ip_counts[row["ip"]] > 1:
            row["duplicate"] = "ip"
        row["diagnosis"] = orch.diagnose_error(row["error"])
    rows.sort(key=lambda r: (bool(r["error"]), str(r["hostname"])))

    summary = {
        "total": len(rows),
        "reachable": sum(1 for r in rows if not r["error"]
                         or r["diagnosis"].get("code") not in ("unreachable", "auth")),
        "on_target": sum(1 for r in rows if r["on_target"]),
        "needs_upgrade": sum(1 for r in rows if r["on_target"] is False),
        "errors": sum(1 for r in rows if r["error"]),
        "missing_image": sum(1 for r in rows if not r["image_present"]),
        "low_space": sum(1 for r in rows if r["space_ok"] is False),
        "duplicates": sum(1 for r in rows if r["duplicate"]),
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    data = {"rows": rows, "summary": summary}
    AUDIT.update({"at": time.time(), "data": data})
    add_event("INFO", "site audit: %d device(s), %d error(s), %d need an upgrade"
              % (summary["total"], summary["errors"], summary["needs_upgrade"]))
    return data


def audit_excel() -> Dict[str, Any]:
    """Workbook of the last site audit."""
    data = AUDIT.get("data")
    if not data:
        raise ApiError(400, "run a site audit first")
    try:
        import openpyxl
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except Exception:
        raise ApiError(400, "openpyxl is required to write .xlsx files")
    apply_base()
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Audit"
    head_font = Font(name="Roboto", size=10, bold=True, color="FFFFFF")
    body_font = Font(name="Roboto", size=10)
    head_fill = PatternFill("solid", fgColor="1F3864")
    columns = ["Host", "IP", "Location", "Model", "Version", "Target",
               "On target", "Image on disk", "Free MB", "Needed MB", "Space",
               "Duplicate", "Result", "Cause", "What to do"]
    ws.append(columns)
    for cell in ws[1]:
        cell.font = head_font
        cell.fill = head_fill
        cell.alignment = Alignment(horizontal="left")
    for row in data["rows"]:
        diag = row.get("diagnosis") or {}
        ws.append([_xlsx_safe(value) for value in [
            row["hostname"], row["ip"], row["location"], row["model"],
            row["version"], row["target"],
            "" if row["on_target"] is None else ("yes" if row["on_target"] else "no"),
            "yes" if row["image_present"] else "no",
            (round(row["free_bytes"] / 1048576) if row["free_bytes"] else ""),
            (round(row["needed_bytes"] / 1048576) if row["needed_bytes"] else ""),
            "" if row["space_ok"] is None else ("ok" if row["space_ok"] else "low"),
            row["duplicate"], row["error"] or "ready",
            diag.get("cause", ""), diag.get("action", ""),
        ]])
        for cell in ws[ws.max_row]:
            cell.font = body_font
    widths = [26, 15, 14, 22, 14, 12, 9, 12, 10, 11, 8, 10, 40, 30, 60]
    for index, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(index)].width = width
    ws.freeze_panes = "A2"
    ws.oddFooter.left.text = "IOS-XE Upgrade Orchestrator %s" % orch.VERSION
    ws.oddFooter.center.text = "site audit %s" % data["summary"]["at"]
    ws.oddFooter.right.text = "Page &P of &N"
    path = base_path() / "reports" / ("audit_%s.xlsx"
                                      % time.strftime("%Y%m%d_%H%M%S"))
    wb.save(str(path))
    add_event("INFO", "audit workbook written: %s" % path.name)
    return {"name": path.name, "path": str(path), "devices": len(data["rows"])}


def _diagnose_records(records: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]],
                                                              Dict[str, int]]:
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {}
    for rec in records:
        status = str(rec.get("status") or "")
        if status not in ("FAILED", "SKIPPED"):
            continue
        error = str(rec.get("error") or "")
        diag = orch.diagnose_error(error) or {"code": "skipped", "cause": "Skipped",
                                              "action": ""}
        rows.append({"hostname": rec.get("device_name") or rec.get("hostname"),
                     "key": rec.get("hostname"), "ip": rec.get("ip"),
                     "status": status, "error": error,
                     "code": diag.get("code"), "cause": diag.get("cause"),
                     "action": diag.get("action")})
        counts[diag.get("code") or "other"] = counts.get(diag.get("code") or "other", 0) + 1
    rows.sort(key=lambda r: (r["status"] != "FAILED", str(r["hostname"])))
    return rows, counts


def cancel_device(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Stop one device at its next command boundary."""
    key = str(payload.get("key") or "").strip()
    if not key:
        raise ApiError(400, "device key is required")
    with STATE_LOCK:
        if not RUN.get("active"):
            raise ApiError(409, "no run is active")
    orch.request_cancel(key)
    orch.update_record(key, status="FAILED", error="cancelled by operator")
    with STATE_LOCK:
        state = orch.DEV_STATE.get(key)
        if isinstance(state, dict):
            state["detail"] = "cancel requested"
    add_event("WARN", "cancel requested for %s" % key)
    return {"ok": True, "key": key}


def retry_device(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Run the full upgrade again for one device after a failure."""
    with STATE_LOCK:
        if RUN.get("active"):
            raise ApiError(409, "a run is in progress; stop it before retrying one device")
    device = payload.get("device") or {}
    hostname = str(device.get("hostname") or "").strip()
    ip = str(device.get("ip") or "").strip()
    if not hostname or not ip:
        raise ApiError(400, "hostname and ip are required")
    body: Dict[str, Any] = {
        "devices": [{"hostname": hostname, "ip": ip,
                     "location": str(device.get("location") or "adhoc").strip() or "adhoc"}],
        "locations": [],
    }
    if payload.get("approval"):
        body["approval"] = str(payload["approval"])
    if payload.get("method"):
        body["method"] = str(payload["method"])
    add_event("INFO", "retry queued for %s" % hostname)
    return start_run(body)


def available_releases() -> Dict[str, Any]:
    """Releases found in the firmware folder, plus the catalogue targets."""
    apply_base()
    seen: Dict[str, Dict[str, Any]] = {}
    folder = base_path() / "firmware"
    try:
        names = sorted(folder.iterdir())
    except OSError:
        names = []
    for item in names:
        name = item.name
        if not name.lower().endswith(".bin"):
            continue
        version = orch.version_from_image(name)
        if not version:
            continue
        low = name.lower()
        if "_lite_" in low:
            family = "lite"
        elif "cat3k" in low:
            family = "cat3k"
        elif "c2960x" in low or "c1000" in low:
            family = "classic"
        else:
            family = "full"
        entry = seen.setdefault(version, {"version": version, "images": {},
                                          "present": True})
        entry["images"][family] = name
    for _prefix, image, target in orch.MODEL_FIRMWARE_MAP:
        entry = seen.setdefault(target, {"version": target, "images": {},
                                         "present": False})
        entry.setdefault("catalogue_image", image)
        entry["present"] = bool(entry.get("present")) or \
            (base_path() / "firmware" / image).exists()
    releases = sorted(seen.values(),
                      key=lambda item: [int(part) if part.isdigit() else 0
                                        for part in re.findall(r"\d+", item["version"])],
                      reverse=True)
    return {"releases": releases,
            "folder": str(base_path() / "firmware")}


def add_inventory_device(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Append one switch to a location file (used by the map)."""
    location = safe_location_name(str(payload.get("location") or ""))
    hostname = str(payload.get("hostname") or "").strip()
    ip = str(payload.get("ip") or "").strip()
    if not hostname or not ip:
        raise ApiError(400, "hostname and ip are required")
    if any(ch in hostname for ch in "=\r\n\t") or any(ch in ip for ch in "=\r\n\t"):
        raise ApiError(400, "hostname or ip contains an illegal character")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        raise ApiError(400, "ip must be an IPv4 address")
    path = base_path() / "locations" / ("%s.txt" % location)
    existing = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parsed = orch.parse_inventory_line(line)
            if parsed:
                existing.add((parsed[0].strip().lower(), parsed[1].strip()))
    if (hostname.lower(), ip) in existing:
        raise ApiError(409, "this switch is already in %s" % location)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("%s=%s\n" % (hostname, ip))
    add_event("INFO", "inventory: added %s (%s) to %s" % (hostname, ip, location))
    return {"ok": True, "location": location, "hostname": hostname, "ip": ip}


def diagnostics_rows() -> Dict[str, Any]:
    """Every failed or skipped device with a cause and a next step."""
    with orch.RUN_RECORDS_LOCK:
        records = [dict(rec) for rec in orch.RUN_RECORDS.values()]
    rows, counts = _diagnose_records(records)
    if not rows:
        _, report_records = last_run_records()
        rows, counts = _diagnose_records(report_records)
    return {"devices": rows, "counts": counts}


def state_rows() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    now = time.time()
    with STATE_LOCK:
        items = list(orch.DEV_STATE.items())
    for host, st in items:
        info = orch.DEV_INFO.get(host, {})
        rec = orch.RUN_RECORDS.get(host) or {}
        rows.append({
            "key": host,
            "hostname": info.get("hostname") or host,
            "label": info.get("label") or info.get("hostname") or host,
            "ip": info.get("ip", ""),
            "start_version": rec.get("start_version", ""),
            "target_version": rec.get("target_version", ""),
            "location": rec.get("location", ""),
            "phase": st.get("phase", "QUEUE"),
            "detail": st.get("detail", "") or "",
            "error": rec.get("error", "") or "",
            "diagnosis": orch.diagnose_error(rec.get("error", "")),
            "pct": st.get("pct"),
            "elapsed": int(now - st.get("start", now)),
            "log": list(st.get("log") or [])[-20:],
        })
    rows.sort(key=lambda r: r["label"])
    return rows


def record_rows() -> List[Dict[str, Any]]:
    rows = sorted(orch.snapshot_records(), key=lambda r: r.get("hostname", ""))
    for row in rows:
        row["diagnosis"] = orch.diagnose_error(row.get("error", ""))
    return rows


# ---------------------------------------------------------------------------
#  Run control
# ---------------------------------------------------------------------------
def start_run(payload: Dict[str, Any]) -> Dict[str, Any]:
    with STATE_LOCK:
        if RUN["active"]:
            raise ApiError(409, "a run is already in progress")
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")

    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")

    ticket = str(payload.get("ticket") or SETTINGS.get("change_ticket") or "").strip()
    if SETTINGS.get("require_ticket") and not ticket:
        raise ApiError(400, "a change ticket is required before starting a run")
    orch.RUN_TICKET = ticket

    if SETTINGS.get("require_approval"):
        approver = str(CREDS.get("approval_password") or "")
        if not approver:
            raise ApiError(400, "approval is switched on but no approval password is set")
        if not hmac.compare_digest(str(payload.get("approval") or ""), approver):
            raise ApiError(403, "approval password required to start this run")

    method = str(payload.get("method") or SETTINGS["method"] or "scp").lower()
    if method not in ("scp", "tftp", "ftp", "auto"):
        raise ApiError(400, "method must be scp, tftp, ftp or auto")

    orch.RUN_RELEASE = str(payload.get("release") or "").strip()
    override: Dict[str, int] = {}
    plan = payload.get("plan") or []
    if isinstance(plan, list):
        for index, wave in enumerate(plan):
            if not isinstance(wave, list):
                continue
            for host in wave:
                override[str(host)] = index
    orch.PLAN_OVERRIDE = override

    apply_base()
    orch.load_model_catalogue()
    orch.refresh_firmware_sizes()
    run_locations = sorted({dev.location for dev in devices if dev.location})
    apply_run_settings(run_locations)
    orch.SHUTDOWN_REQ.clear()
    orch.RUN_ID = time.strftime("%Y%m%d_%H%M%S")
    orch.DRY_RUN = bool(payload.get("dry_run"))
    orch.CHECK_ONLY = False
    orch.TRANSFER_METHOD = method
    orch.VERIFY_TRANSFER_HASH = bool(payload.get("verify_hash", SETTINGS["verify_hash"]))

    if method == "tftp":
        server, error = orch.ensure_tftp_server()
        if server is None:
            raise ApiError(400, "TFTP server could not start: %s" % error)
    elif method in ("ftp", "auto"):
        orch.FTP_USER = str(payload.get("ftp_user") or SETTINGS.get("ftp_user") or "collector")
        orch.FTP_PASSWORD = str(payload.get("ftp_password")
                               or CREDS.get("ftp_password") or "")
        if method == "auto" and not orch.FTP_PASSWORD:
            # the switch receives the password inside the copy URL
            orch.FTP_PASSWORD = secrets.token_urlsafe(9)
        orch.FTP_PORT = int(SETTINGS.get("ftp_port") or 21)
        server, error = orch.ensure_ftp_server()
        if server is None:
            if method == "ftp":
                raise ApiError(400, "FTP server could not start: %s" % error)
            add_event("WARN", "auto mode: FTP unavailable (%s); classic switches "
                              "will use SCP" % error)

    stop_at = 0.0
    if SETTINGS.get("window_enabled"):
        stop_at = orch.window_deadline(
            time.time(), str(SETTINGS.get("window_stop") or "")) or 0.0
    with STATE_LOCK:
        RUN.update({"id": orch.RUN_ID, "active": True, "started": time.time(),
                    "finished": 0.0, "locations": run_locations,
                    "mode": ("dry-run " if orch.DRY_RUN else "") + method.upper(),
                    "error": "", "phase": "starting", "ticket": ticket,
                    "awake": os.name == "nt", "stop_at": stop_at})
    add_event("INFO", "run %s started: %d device(s), %s%s"
              % (orch.RUN_ID, len(devices),
                 "dry-run" if orch.DRY_RUN else method.upper(),
                 (" ticket " + ticket) if ticket else ""))
    if stop_at:
        add_event("INFO", "change window: the run stops at %s"
                  % time.strftime("%H:%M", time.localtime(stop_at)))
    notify("run_started", {"status": "started", "devices": len(devices),
                           "method": method, "dry_run": orch.DRY_RUN,
                           "ticket": ticket, "locations": run_locations})

    with orch.RUN_RECORDS_LOCK:
        orch.RUN_RECORDS.clear()
    orch.register_devices(devices)

    ctx = orch.RunCtx(user=user, pw=pw, enable_pw=enable, location="")
    thread = threading.Thread(target=_run_thread, args=(devices, ctx), daemon=True)
    thread.start()
    return {"started": True, "run_id": orch.RUN_ID, "devices": len(devices)}


def _window_watchdog(stop_at: float) -> None:
    while not orch.SHUTDOWN_REQ.is_set():
        if time.time() >= stop_at:
            orch.SHUTDOWN_REQ.set()
            add_event("WARN", "change window closed — stopping the run")
            return
        time.sleep(5)


def _run_thread(devices: List[Any], ctx: Any) -> None:
    orch.set_system_awake(True)
    with STATE_LOCK:
        stop_at = float(RUN.get("stop_at") or 0)
    if stop_at:
        threading.Thread(target=_window_watchdog, args=(stop_at,),
                         name="window-watchdog", daemon=True).start()
    try:
        orch.prescan_models(devices, ctx)
        by_location: Dict[str, List[Any]] = {}
        for dev in devices:
            by_location.setdefault(dev.location or "adhoc", []).append(dev)
        for location, devs in by_location.items():
            if orch.SHUTDOWN_REQ.is_set():
                break
            with STATE_LOCK:
                RUN["phase"] = "upgrading %s" % location
            orch.run_location(location, devs, ctx)
        with STATE_LOCK:
            RUN["phase"] = "complete"
    except Exception as exc:
        with STATE_LOCK:
            RUN["error"] = "%s: %s" % (type(exc).__name__, exc)
            RUN["phase"] = "failed"
        add_event("ERROR", "run failed: %s" % RUN["error"])
        traceback.print_exc()
    finally:
        orch.set_system_awake(False)
        with STATE_LOCK:
            RUN["active"] = False
            RUN["awake"] = False
            RUN["finished"] = time.time()
        summary = run_summary()
        add_event("INFO", "run %s finished: %d done, %d failed"
                  % (RUN["id"], summary.get("records_done", 0),
                     summary.get("records_failed", 0)))
        notify("run_finished", {"status": RUN.get("error") or "complete",
                                "done": summary.get("records_done", 0),
                                "failed": summary.get("records_failed", 0),
                                "devices": summary.get("devices", 0),
                                "ticket": RUN.get("ticket", "")})


def stop_run() -> Dict[str, Any]:
    orch.SHUTDOWN_REQ.set()
    add_event("WARN", "stop requested by operator")
    with STATE_LOCK:
        RUN["phase"] = "stopping"
    return {"stopping": True}


def scan_devices(payload: Dict[str, Any]) -> Dict[str, Any]:
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices to scan")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required for a scan")
    apply_base()
    orch.load_model_catalogue()
    orch.refresh_firmware_sizes()
    ctx = orch.RunCtx(user=user, pw=pw, enable_pw=enable, location="")
    info = orch.prescan_models(devices, ctx)
    rows = []
    for dev in devices:
        row = info.get(dev.hostname, {})
        fw, target = orch.pick_firmware(row.get("model", ""))
        entry = {
            "hostname": dev.hostname, "ip": dev.ip,
            "model": row.get("model", ""), "version": row.get("version", ""),
            "target": target, "image": fw,
            "on_target": orch.versions_match(row.get("version", ""), target),
            "error": row.get("error", ""),
        }
        rows.append(entry)
        if not entry["error"]:
            SCAN_CACHE[dev.hostname] = entry
    return {"devices": rows}


def run_self_test() -> Dict[str, Any]:
    buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(buffer):
            code = orch.run_validation(verbose=True)
    except Exception as exc:
        return {"ok": False, "passed": 0, "total": 0, "output": str(exc)}
    text = buffer.getvalue()
    passed = text.count("✓")
    failed = text.count("✗")
    skipped = text.count("(skipped:")
    total = passed + failed
    lines = text.strip().splitlines()
    failures = [line for line in lines if "✗" in line]
    summary = [line for line in lines if line.startswith(("Passed:", "failed:"))]
    return {"ok": code == 0, "passed": passed, "total": total,
            "skipped": skipped,
            "output": (failures + summary)[:12]}


# ---------------------------------------------------------------------------
#  Config backups, diff and guarded restore
# ---------------------------------------------------------------------------
_BACKUP_RE = re.compile(r"^(.*)_(\d{8})_(\d{6})_(pre|post)\.cfg$")


def backup_rows() -> List[Dict[str, Any]]:
    """Every snapshot under backups\\<location>\\<ip>\\ (and legacy flat files)."""
    root = base_path() / "backups"
    rows: List[Dict[str, Any]] = []
    if not root.exists():
        return rows
    for path in root.rglob("*.cfg"):
        try:
            stat = path.stat()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        parts = rel.split("/")
        location = parts[0] if len(parts) == 3 else ""
        ip = parts[1] if len(parts) == 3 else ""
        match = _BACKUP_RE.match(path.name)
        rows.append({
            "path": rel,
            "name": path.name,
            "host": match.group(1) if match else path.stem,
            "phase": match.group(4) if match else "",
            "location": location,
            "ip": ip,
            "size_text": human_bytes(stat.st_size),
            "modified": time.strftime("%Y-%m-%d %H:%M",
                                      time.localtime(stat.st_mtime)),
        })
    rows.sort(key=lambda r: r["modified"], reverse=True)
    return rows[:800]


def backup_text(name: str) -> str:
    root = (base_path() / "backups").resolve()
    rel = str(name or "").replace("\\", "/").lstrip("/")
    if not rel:
        raise ApiError(404, "backup not found")
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise ApiError(404, "backup not found")
    if not target.is_file():
        raise ApiError(404, "backup not found")
    return target.read_text(encoding="utf-8", errors="replace")


def config_diff_lines(snapshot: str, current: str) -> List[str]:
    a = [line.rstrip() for line in snapshot.splitlines()
         if line.strip() and line.strip() != "end"]
    b = [line.rstrip() for line in current.splitlines()
         if line.strip() and line.strip() != "end"]
    return list(difflib.unified_diff(a, b, fromfile="backup", tofile="running",
                                     lineterm="", n=1))


def _connect_for(host: str, ip: str, payload: Dict[str, Any]) -> Any:
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    if not ip:
        raise ApiError(400, "device IP is required")
    return orch.do_connect(ip, host, user, pw, enable)


def config_diff(payload: Dict[str, Any]) -> Dict[str, Any]:
    host = str(payload.get("hostname") or "").strip()
    ip = str(payload.get("ip") or "").strip()
    name = str(payload.get("backup") or "").strip()
    if not host or not name:
        raise ApiError(400, "hostname and backup are required")
    snapshot = backup_text(name)
    conn = _connect_for(host, ip, payload)
    try:
        current = orch._sh(conn, "show running-config", 180, host)
    finally:
        orch._disconnect(conn)
    lines = config_diff_lines(snapshot, current)
    return {"hostname": host, "backup": name, "lines": lines,
            "changed": sum(1 for line in lines
                           if line[:1] in "+-" and not line.startswith(("+++", "---")))}


def config_restore(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Additive restore of a saved snapshot.

    Lines present in the backup but absent from the running config are applied;
    nothing is removed and nothing is overwritten.  ``confirm`` must be true to
    write anything, so the default call is a dry run.
    """
    host = str(payload.get("hostname") or "").strip()
    ip = str(payload.get("ip") or "").strip()
    name = str(payload.get("backup") or "").strip()
    if not host or not name:
        raise ApiError(400, "hostname and backup are required")
    snapshot = backup_text(name)
    conn = _connect_for(host, ip, payload)
    try:
        current = orch._sh(conn, "show running-config", 180, host)
        current_set = {line.strip() for line in current.splitlines() if line.strip()}
        missing = [line.strip() for line in snapshot.splitlines()
                   if line.strip() and line.strip() != "end"
                   and line.strip() not in current_set]
        if not payload.get("confirm"):
            return {"dry_run": True, "missing": missing[:500], "count": len(missing)}
        if not missing:
            return {"applied": 0, "message": "running config already contains the backup"}
        orch._send_long(conn, "configure terminal", 60, host, answer_confirm=False)
        for line in missing[:500]:
            orch._send_long(conn, line, 45, host, answer_confirm=False)
        orch._send_long(conn, "end", 60, host, answer_confirm=False)
        orch._send_long(conn, "write memory", 180, host)
    finally:
        orch._disconnect(conn)
    add_event("WARN", "config restore on %s: %d line(s) re-applied" % (host, len(missing)))
    return {"applied": len(missing)}


# ---------------------------------------------------------------------------
#  Pre-flight, compliance, device log
# ---------------------------------------------------------------------------
def preflight_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    models: List[Dict[str, Any]] = []
    for row in merged_models():
        present = (base_path() / "firmware" / row["image"]).is_file()
        problems = orch.image_compatibility_problems(row["prefix"], row["image"], row["version"])
        if not present:
            problems = problems + ["image not in the firmware folder"]
        models.append({"prefix": row["prefix"], "target": row["version"],
                       "image": row["image"], "present": present,
                       "problems": problems})
    devices: List[Dict[str, Any]] = []
    for dev in devices_from_payload(payload):
        entry = SCAN_CACHE.get(dev.hostname)
        if not entry:
            devices.append({"hostname": dev.hostname, "ip": dev.ip, "model": "",
                            "problems": ["not scanned yet"]})
            continue
        model = entry.get("model", "")
        fw, target = orch.pick_firmware(model)
        problems = orch.image_compatibility_problems(model, fw, target) if fw else \
            ["no image mapped for this model"]
        devices.append({"hostname": dev.hostname, "ip": dev.ip, "model": model,
                        "image": fw, "target": target, "problems": problems})
    return {"models": models, "devices": devices}


def compliance_rows() -> Dict[str, Any]:
    models: Dict[str, Dict[str, Any]] = {}
    for entry in SCAN_CACHE.values():
        model = entry.get("model") or "unknown"
        row = models.setdefault(model, {"model": model, "devices": 0, "on_target": 0,
                                        "target": entry.get("target", "")})
        row["devices"] += 1
        if entry.get("on_target"):
            row["on_target"] += 1
    out: List[Dict[str, Any]] = []
    for model, row in sorted(models.items()):
        eol = next((text for prefix, text in EOL_PREFIXES.items()
                    if model.upper().startswith(prefix)), "")
        row["eol"] = eol
        row["pct"] = round(100.0 * row["on_target"] / row["devices"], 0) if row["devices"] else 0
        out.append(row)
    catalogue = []
    for item in merged_models():
        eol = next((text for prefix, text in EOL_PREFIXES.items()
                    if item["prefix"].upper().startswith(prefix)), "")
        catalogue.append({"prefix": item["prefix"], "target": item["version"],
                          "eol": eol, "family": item["family"]})
    devices = [{"hostname": host, "ip": entry.get("ip", ""),
                "model": entry.get("model", ""), "version": entry.get("version", ""),
                "target": entry.get("target", ""),
                "on_target": bool(entry.get("on_target"))}
               for host, entry in sorted(SCAN_CACHE.items())]
    return {"models": out, "catalogue": catalogue, "devices": devices,
            "scanned": len(SCAN_CACHE)}


def device_log(host: str, lines: int = 200) -> Dict[str, Any]:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "", host or "")
    if not safe:
        raise ApiError(400, "bad hostname")
    path = base_path() / "logs" / (safe + ".log")
    if not path.is_file():
        raise ApiError(404, "no log for %s" % safe)
    data = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return {"hostname": safe, "lines": data[-max(10, min(2000, lines)):]}


# ---------------------------------------------------------------------------
#  Inventory import (xlsx)
# ---------------------------------------------------------------------------
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOST_WORDS = re.compile(r"\b(host|hostname|device|node|switch)\b")
_LOC_WORDS = re.compile(r"\b(location|site|branch|building|campus)\b")
_IP_WORDS = re.compile(r"\bip\b")


def _classify_header(text: str) -> str:
    """Map a spreadsheet heading onto location / hostname / ip."""
    value = (text or "").strip().lower()
    if not value:
        return ""
    if _LOC_WORDS.search(value):
        return "location"
    if _IP_WORDS.search(value) or "ip addr" in value:
        return "ip"
    if _HOST_WORDS.search(value) or "device name" in value or "host name" in value:
        return "hostname"
    return ""


def _header_columns(texts: List[str]) -> Dict[str, int]:
    cols: Dict[str, int] = {}
    for position, text in enumerate(texts):
        kind = _classify_header(text)
        if kind and kind not in cols:
            cols[kind] = position
    return cols


def _tables_in(rows: List[Tuple[Any, ...]]) -> List[Tuple[Dict[str, int], List[Tuple[Any, ...]]]]:
    """Find every header row and the body under it.

    A header needs a device-name style column and an IP style column.  Real
    workbooks use "Device Name", "Host", "Switch Name" and similar, not only
    the word "Hostname".
    """
    tables = []
    index = 0
    while index < len(rows):
        texts = [str(c).strip().lower() if c is not None else "" for c in rows[index]]
        cols = _header_columns(texts)
        if "hostname" not in cols or "ip" not in cols:
            index += 1
            continue
        body_start = index + 1
        cursor = body_start
        while cursor < len(rows):
            nxt = [str(c).strip().lower() if c is not None else "" for c in rows[cursor]]
            nxt_cols = _header_columns(nxt)
            if "hostname" in nxt_cols and "ip" in nxt_cols:
                break
            cursor += 1
        tables.append((cols, rows[body_start:cursor]))
        index = cursor
    return tables


def parse_inventory(path: Path) -> Tuple[Dict[str, List[Tuple[str, str]]], int]:
    try:
        import openpyxl  # type: ignore
    except Exception:
        raise ApiError(400, "openpyxl is required to read .xlsx files")
    wb = openpyxl.load_workbook(str(path), data_only=True, read_only=True)
    found: Dict[str, List[Tuple[str, str]]] = {}
    skipped = 0
    try:
        for ws in wb.worksheets:
            rows = [tuple(row) for row in ws.iter_rows(values_only=True)]
            for cols, body in _tables_in(rows):
                for row in body:
                    try:
                        host = row[cols["hostname"]]
                        ip = row[cols["ip"]]
                    except Exception:
                        skipped += 1
                        continue
                    host = str(host or "").strip()
                    ip = str(ip or "").strip()
                    if not _IPV4_RE.match(ip) and _IPV4_RE.match(host):
                        # some sheets put the address in the "Host" column
                        ip = host
                    if not _IPV4_RE.match(ip):
                        skipped += 1
                        continue
                    if not host or _IPV4_RE.match(host):
                        host = ip
                    loc = row[cols["location"]] if "location" in cols else ws.title
                    loc = str(loc or ws.title).strip() or ws.title
                    found.setdefault(loc, []).append((host, ip))
    finally:
        try:
            wb.close()
        except Exception:
            pass
    return found, skipped


def read_inventory_upload(name: str, stream: Any, length: int) -> Dict[str, Any]:
    safe = os.path.basename(str(name or "").replace("\\", "/")).strip()
    if not safe.lower().endswith((".xlsx", ".xlsm")):
        raise ApiError(400, "upload an .xlsx workbook")
    if length <= 0 or length > 50 * 1024 * 1024:
        raise ApiError(400, "workbook missing or larger than 50 MB")
    tmp_dir = base_path() / "state"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp = tmp_dir / ("import_" + str(int(time.time())) + ".xlsx")
    written = 0
    try:
        with open(tmp, "wb") as fh:
            while written < length:
                chunk = stream.read(min(1024 * 1024, length - written))
                if not chunk:
                    break
                fh.write(chunk)
                written += len(chunk)
        found, skipped = parse_inventory(tmp)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    locations = [{"name": loc, "devices": [{"hostname": h, "ip": i} for h, i in devs]}
                 for loc, devs in sorted(found.items())]
    total = sum(len(item["devices"]) for item in locations)
    add_event("INFO", "inventory read: %d location(s), %d device(s), %d row(s) skipped"
              % (len(locations), total, skipped))
    return {"locations": locations, "skipped": skipped, "total": total}


def apply_inventory(payload: Dict[str, Any]) -> Dict[str, Any]:
    items = payload.get("locations") or []
    if not items:
        raise ApiError(400, "nothing to write")
    root = base_path() / "locations"
    root.mkdir(parents=True, exist_ok=True)
    written = []
    for item in items:
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(item.get("name") or "Imported"))[:60]
        devices = item.get("devices") or []
        if not name or not devices:
            continue
        path = root / (name + ".txt")
        if path.exists():
            path.replace(path.with_suffix(".txt.bak"))
        with open(path, "w", encoding="utf-8") as fh:
            for dev in devices:
                host = str(dev.get("hostname") or "").strip()
                ip = str(dev.get("ip") or "").strip()
                if (not host or any(ch in host for ch in "=\r\n\t")
                        or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip)):
                    continue
                fh.write("%s=%s\n" % (host, ip))
        written.append(path.name)
    add_event("INFO", "inventory imported: %s" % (", ".join(written) or "nothing"))
    return {"written": written}


# ---------------------------------------------------------------------------
#  SCP collector
# ---------------------------------------------------------------------------
def scp_status() -> Dict[str, Any]:
    instance = SCP.get("instance")
    if instance is None:
        return {"running": False, "host": "0.0.0.0", "port": SETTINGS["scp_port"],
                "root": str(base_path() / "collected"), "user": SETTINGS["scp_user"],
                "active": [], "completed": 0, "failed": 0, "bytes_received": 0,
                "uptime": 0, "error": ""}
    return instance.status()


def scp_start(payload: Dict[str, Any]) -> Dict[str, Any]:
    global SCP
    if scp_server is None or getattr(scp_server, "ScpCollectServer", None) is None:
        raise ApiError(400, "paramiko is required for the SCP collector")
    if SCP.get("instance") is not None and SCP["instance"].running:
        return SCP["instance"].status()
    apply_base()
    user = str(payload.get("user") or SETTINGS["scp_user"] or "collector")
    password = str(payload.get("password") or CREDS.get("scp_password") or "")
    if not password:
        raise ApiError(400, "set a collector password first")
    root = base_path() / "collected"
    root.mkdir(parents=True, exist_ok=True)
    instance = scp_server.ScpCollectServer(
        str(root), user, password,
        host=str(payload.get("host") or "0.0.0.0"),
        port=int(payload.get("port") or SETTINGS["scp_port"] or 2022),
        key_path=str(base_path() / "state" / "scp_host_key"))
    try:
        instance.start()
    except Exception as exc:
        raise ApiError(400, "SCP collector could not start: %s" % exc)
    SCP["instance"] = instance
    add_event("INFO", "SCP collector listening on %s:%d" % (instance.host, instance.port))
    return instance.status()


def scp_stop() -> Dict[str, Any]:
    instance = SCP.get("instance")
    if instance is not None:
        try:
            instance.stop()
        except Exception:
            pass
    SCP["instance"] = None
    add_event("INFO", "SCP collector stopped")
    return scp_status()


def ftp_status() -> Dict[str, Any]:
    instance = FTP.get("instance")
    if instance is None:
        return {"running": False, "host": "0.0.0.0", "port": SETTINGS["ftp_port"],
                "root": str(base_path() / "firmware"), "user": SETTINGS["ftp_user"],
                "active": [], "completed": 0, "failed": 0, "bytes_sent": 0,
                "uptime": 0, "error": ""}
    return instance.status()


def ftp_start(payload: Dict[str, Any]) -> Dict[str, Any]:
    if ftp_server is None or getattr(ftp_server, "FtpServeServer", None) is None:
        raise ApiError(400, "ftp_server.py is not available")
    if FTP.get("instance") is not None and FTP["instance"].running:
        return FTP["instance"].status()
    apply_base()
    user = str(payload.get("user") or SETTINGS["ftp_user"] or "collector")
    password = str(payload.get("password") or CREDS.get("ftp_password") or "")
    if not password:
        raise ApiError(400, "set an FTP collector password first")
    upload_dir = base_path() / "backups" / "incoming"
    upload_dir.mkdir(parents=True, exist_ok=True)
    instance = ftp_server.FtpServeServer(
        str(base_path() / "firmware"), user, password,
        host=str(payload.get("host") or "0.0.0.0"),
        port=int(payload.get("port") or SETTINGS["ftp_port"] or 21),
        upload_dir=str(upload_dir))
    try:
        instance.start()
    except Exception as exc:
        raise ApiError(400, "FTP server could not start: %s" % exc)
    FTP["instance"] = instance
    orch._FTP_INSTANCE = instance
    orch.FTP_USER = user
    orch.FTP_PASSWORD = password
    orch.FTP_PORT = instance.port
    add_event("INFO", "FTP server listening on %s:%d" % (instance.host, instance.port))
    return instance.status()


def ftp_stop() -> Dict[str, Any]:
    instance = FTP.get("instance")
    if instance is not None:
        try:
            instance.stop()
        except Exception:
            pass
    FTP["instance"] = None
    orch._FTP_INSTANCE = None
    add_event("INFO", "FTP server stopped")
    return ftp_status()


def agent_counts() -> Dict[str, Any]:
    """How many transfer agents exist and how many are busy right now."""
    active = sum(1 for state in orch.DEV_STATE.values()
                 if state.get("phase") == "TRANSFER")
    install_phases = ("MD5", "INSTALL", "REBOOT", "VERIFY")
    active_installs = sum(1 for state in orch.DEV_STATE.values()
                          if state.get("phase") in install_phases)
    return {
        "transfer_slots": int(SETTINGS.get("transfer_slots", orch.TRANSFER_SLOTS)),
        "install_workers": int(SETTINGS.get("install_workers", orch.INSTALL_WORKERS)),
        "large_slots": int(SETTINGS.get("large_slots", orch.LARGE_MODEL_PARALLEL)),
        "reboot_slots": int(SETTINGS.get("reboot_slots", 0)),
        "active_transfers": active,
        "active_installs": active_installs,
        "tftp_active": len(orch.tftp_server_status().get("active") or []),
        "ftp_active": len(orch.ftp_server_status().get("active") or []),
        "scp_active": len(scp_status().get("active") or []),
        "method": SETTINGS.get("method", "scp"),
        "staged_rollout": bool(SETTINGS.get("staged_rollout", True)),
    }


# ---------------------------------------------------------------------------
#  Rollout plan (access -> distribution -> core)
# ---------------------------------------------------------------------------
ROLLOUT_FILE = "rollout.json"


def rollout_path() -> Path:
    return base_path() / ROLLOUT_FILE


def read_rollout() -> Dict[str, Dict[str, int]]:
    path = rollout_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    locations = data.get("locations") if isinstance(data, dict) else None
    return locations if isinstance(locations, dict) else {}


def save_rollout(locations: Dict[str, Dict[str, int]]) -> None:
    path = rollout_path()
    tmp = Path(str(path) + ".tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps({"locations": locations}, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(path))


def _resolve_target(name: str, ip: str, name_index: Dict[str, str],
                    short_index: Dict[str, str], ip_index: Dict[str, str],
                    ambiguous: set = frozenset(), mac_index: Optional[Dict[str, str]] = None,
                    chassis: str = ""):
    """Map a neighbour's advertised name to an inventory switch when possible."""
    if ip and ip in ip_index:
        return ip_index[ip], True
    cleaned = re.sub(r"[^0-9a-f]", "", (chassis or name or "").lower())
    if mac_index and len(cleaned) == 12 and cleaned in mac_index:
        return mac_index[cleaned], True
    key = (name or "").upper()
    short = key.split(".")[0]
    if key in ambiguous or short in ambiguous:
        return name, False
    hit = name_index.get(key) or short_index.get(short)
    if hit:
        return hit, True
    return name, False


def _find_link(links: Dict[tuple, Dict[str, Any]], a: str, b: str,
               ports: set) -> Optional[tuple]:
    for key, link in links.items():
        if key[0] != a or key[1] != b:
            continue
        known = {orch.norm_port(link.get("a_port")), orch.norm_port(link.get("b_port"))}
        known.discard("")
        if not ports or not known or known & ports:
            return key
    return None


def annotate_topology(nodes: List[Dict[str, Any]],
                      links: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Depth from the core, single points of failure, and the upgrade order."""
    alias = {node["id"].upper(): node["id"] for node in nodes}
    graph: Dict[str, List[str]] = {node["id"].upper(): [] for node in nodes}
    for link in links:
        a, b = link["a"].upper(), link["b"].upper()
        if a in graph and b in graph and b not in graph[a]:
            graph[a].append(b)
            graph[b].append(a)

    declared = [node["id"].upper() for node in nodes if node.get("tier") == 2]
    if not declared and graph:
        declared = [max(graph, key=lambda key: len(graph[key]))]
    roots = [key for key in declared if key in graph]

    INF = 10 ** 6
    depth = {key: INF for key in graph}
    parent = {key: "" for key in graph}
    queue: List[str] = []
    for root in roots:
        depth[root] = 0
        queue.append(root)
    head = 0
    while head < len(queue):
        current = queue[head]
        head += 1
        for neighbour in sorted(graph[current]):
            if depth[neighbour] > depth[current] + 1:
                depth[neighbour] = depth[current] + 1
                parent[neighbour] = current
                queue.append(neighbour)

    children: Dict[str, List[str]] = {key: [] for key in graph}
    for key, up in parent.items():
        if up:
            children[up].append(key)
    downstream: Dict[str, int] = {}
    for key in sorted(graph, key=lambda item: -depth[item]):
        downstream[key] = sum(1 + downstream.get(child, 0) for child in children[key])

    for node in nodes:
        key = node["id"].upper()
        hops = depth.get(key, INF)
        node["hop"] = None if hops >= INF else hops
        node["downstream"] = downstream.get(key, 0)
        node["link_count"] = len(graph.get(key, []))
        node["uplinks"] = (sum(1 for other in graph.get(key, [])
                               if depth.get(other, INF) == hops - 1)
                           if hops not in (0, INF) else 0)
        node["redundant_uplink"] = node["uplinks"] >= 2

    reachable = [node for node in nodes if node.get("hop") is not None]
    waves = []
    for index, hop in enumerate(sorted({node["hop"] for node in reachable}, reverse=True), 1):
        members = sorted((node for node in reachable if node["hop"] == hop),
                         key=lambda node: (node["downstream"], node["id"]))
        rows = []
        for node in members:
            if not node["downstream"]:
                note = "Leaf — nothing sits behind it"
            elif node["redundant_uplink"]:
                note = ("Feeds %d switch(es) over %d uplinks; traffic stays up"
                        % (node["downstream"], node["uplinks"]))
            else:
                note = ("Single path for %d switch(es) — they drop until it is back"
                        % node["downstream"])
            if node.get("poe") and node["poe"].get("used"):
                note += " · %d W PoE drops" % int(node["poe"]["used"])
            rows.append({"hostname": node.get("hostname") or node["id"],
                         "label": node.get("label") or node["id"],
                         "ip": node["ip"],
                         "model": node.get("model", ""),
                         "version": node.get("version", ""),
                         "downstream": node["downstream"],
                         "uplinks": node["uplinks"],
                         "redundant": node["redundant_uplink"],
                         "poe_used": int((node.get("poe") or {}).get("used", 0)),
                         "note": note})
        if hop == 0:
            label = "Core — last; the site reloads with it"
        elif hop == 1:
            label = "Distribution — after every leaf below it"
        else:
            label = "Access leaves — first; nothing behind them"
        waves.append({"wave": index, "hop": hop, "label": label,
                      "devices": rows,
                      "isolates": sum(1 for row in members
                                      if row["downstream"] and not row["redundant_uplink"])})

    groups: Dict[Tuple[str, ...], List[str]] = {}
    for node in reachable:
        if not node["hop"]:
            continue
        parents = sorted({alias[other] for other in graph.get(node["id"].upper(), [])
                          if depth.get(other) == node["hop"] - 1})
        if len(parents) > 1:
            groups.setdefault(tuple(parents), []).append(node.get("label") or node["id"])
    redundant = [{"switches": list(key), "protects": names}
                 for key, names in groups.items()]

    warnings = [
        "Upgrading %s cuts %d switch(es) off until it finishes (no alternate path)"
        % (node.get("label") or node["id"], node["downstream"])
        for node in reachable
        if node["downstream"] and not node["redundant_uplink"]
    ]
    for group in redundant:
        protected = ", ".join(group["protects"][:3])
        if len(group["protects"]) > 3:
            protected += " and %d more" % (len(group["protects"]) - 3)
        warnings.append("%s all feed %s — upgrade them one at a time, never together"
                        % (" and ".join(group["switches"]), protected))
    unreachable = [{"hostname": node.get("hostname") or node["id"],
                    "label": node.get("label") or node["id"], "ip": node["ip"]}
                   for node in nodes
                   if node.get("hop") is None and not node.get("endpoint")]

    order = [row["hostname"] for wave in waves for row in wave["devices"]]
    return {"waves": waves, "order": order, "warnings": warnings,
            "redundant": redundant, "unreachable": unreachable,
            "roots": [alias[key] for key in roots],
            "max_hop": max((node["hop"] for node in reachable), default=0)}


def collect_map(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only topology collection: CDP + LLDP links, PoE and MAC counts."""
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    apply_base()

    nodes: List[Dict[str, Any]] = []
    sources = {"lldp": 0, "cdp": 0, "both": 0}
    for dev in devices:
        entry = {"id": dev.hostname, "hostname": dev.hostname, "label": dev.hostname,
                 "ip": dev.ip, "model": dev.model_hint or "",
                 "version": "", "tier": orch.device_tier_auto(dev),
                 "managed": True, "poe": None, "macs": None,
                 "neighbors": [], "error": ""}
        conn = None
        try:
            conn = orch.do_connect(dev.ip, dev.hostname, user, pw, enable)
            version_out = orch._sh(conn, "show version", 120, dev.hostname)
            model = orch.parse_model(version_out) or dev.model_hint or ""
            entry["model"] = model
            entry["version"] = orch.parse_running_version(version_out)
            mac_out = orch._sh(conn, "show version | include Base", 60, dev.hostname)
            mac = re.search(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", mac_out or "", re.I)
            entry["mac"] = re.sub(r"[^0-9a-f]", "", mac.group(1).lower()) if mac else ""
            stack_out = orch._sh(conn, "show switch", 60, dev.hostname)
            members = [line for line in (stack_out or "").splitlines()
                       if re.match(r"^\*?\s*\d+\s+", line)]
            entry["members"] = max(1, len(members))

            class _Probe:
                hostname = dev.hostname
                model_hint = model
            _Probe.model = model
            entry["tier"] = orch.device_tier_auto(_Probe())

            lldp = orch._sh(conn, "show lldp neighbors detail", 120, dev.hostname)
            cdp = orch._sh(conn, "show cdp neighbors detail", 120, dev.hostname)
            neighbours = [item for item in orch.merge_neighbours(
                ("lldp", orch.parse_lldp_detail(lldp)),
                ("cdp", orch.parse_cdp_detail(cdp)))
                if not (item["remote"].upper() == dev.hostname.upper()
                        and (not item.get("ip") or item.get("ip") == dev.ip))]
            entry["neighbors"] = neighbours
            for item in neighbours:
                sources[item.get("via", "lldp")] = sources.get(item.get("via", "lldp"), 0) + 1
            entry["poe"] = orch.parse_power_inline(
                orch._sh(conn, "show power inline", 90, dev.hostname))
            entry["macs"] = orch.parse_mac_count(
                orch._sh(conn, "show mac address-table count", 60, dev.hostname))
        except Exception as exc:
            entry["error"] = "%s: %s" % (type(exc).__name__, exc)
            add_event("WARN", "map: %s unreadable (%s)" % (dev.hostname, exc))
        finally:
            orch._disconnect(conn)
        nodes.append(entry)

    counts: Dict[str, int] = {}
    for node in nodes:
        counts[node["hostname"]] = counts.get(node["hostname"], 0) + 1
    for node in nodes:
        if counts[node["hostname"]] > 1:
            tail = node["ip"].rsplit(".", 1)[-1] if node["ip"] else "dup"
            node["label"] = "%s · %s" % (node["hostname"], tail)
            node["id"] = "%s_%s" % (node["hostname"], node["ip"] or tail)

    mac_index = {node["mac"]: node["id"] for node in nodes if node.get("mac")}
    id_index = {node["id"].upper(): node["id"] for node in nodes}
    name_index = {node["hostname"].upper(): node["id"] for node in nodes}
    short_index: Dict[str, str] = {}
    for node in nodes:
        short_index.setdefault(node["hostname"].split(".")[0].upper(), node["id"])
    ip_index = {node["ip"]: node["id"] for node in nodes if node["ip"]}
    ambiguous = {name.upper() for name, count in counts.items() if count > 1}

    edge_list: List[Dict[str, Any]] = []
    links: Dict[tuple, Dict[str, Any]] = {}
    seen_edges = set()
    for node in nodes:
        for neighbour in node["neighbors"]:
            target, managed = _resolve_target(neighbour.get("remote", ""), neighbour.get("ip", ""),
                                              name_index, short_index, ip_index, ambiguous,
                                              mac_index, neighbour.get("chassis", ""))
            edge_key = (node["id"].upper(), target.upper(),
                        orch.norm_port(neighbour.get("local_port", "")),
                        orch.norm_port(neighbour.get("remote_port", "")))
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)
            edge_list.append({
                "source": node["id"], "target": target,
                "local_port": neighbour.get("local_port", ""),
                "remote_port": neighbour.get("remote_port", ""),
                "ip": neighbour.get("ip", ""), "via": neighbour.get("via", "lldp"),
                "target_managed": managed,
            })
            if not managed:
                continue
            a, b = sorted([node["id"].upper(), target.upper()])
            ports = {orch.norm_port(neighbour.get("local_port", "")),
                     orch.norm_port(neighbour.get("remote_port", ""))}
            ports.discard("")
            key = _find_link(links, a, b, ports)
            if key is None:
                key = (a, b, tuple(sorted(ports)))
                links[key] = {"a": a, "b": b, "a_port": "", "b_port": "",
                              "via": neighbour.get("via", "lldp"), "sources": set()}
            link = links[key]
            link["sources"].add(neighbour.get("via", "lldp"))
            local_port = neighbour.get("local_port", "")
            remote_port = neighbour.get("remote_port", "")
            if node["id"].upper() == a:
                link["a_port"] = link["a_port"] or local_port
                link["b_port"] = link["b_port"] or remote_port
            else:
                link["b_port"] = link["b_port"] or local_port
                link["a_port"] = link["a_port"] or remote_port

    link_list = []
    for link in links.values():
        link_list.append({"a": id_index[link["a"]], "b": id_index[link["b"]],
                          "a_port": link["a_port"], "b_port": link["b_port"],
                          "via": "both" if len(link["sources"]) > 1
                          else next(iter(link["sources"]), "lldp")})

    linked = {endpoint for link in link_list for endpoint in (link["a"], link["b"])}
    for node in nodes:
        if (node["id"] not in linked
                and re.match(r"^(AP|WLC|PHONE|CAMERA|PRINTER|TV)(?:[-_ .]|$)",
                             node["hostname"], re.I)):
            node["endpoint"] = True
    plan = annotate_topology(nodes, link_list)

    unknown_nodes: Dict[str, Dict[str, Any]] = {}
    unknown_links: List[Dict[str, Any]] = []
    for edge in edge_list:
        if edge["target_managed"]:
            continue
        ip = (edge.get("ip") or "").strip()
        port = (edge.get("remote_port") or "").strip()
        if not ip or not re.match(r"^[A-Za-z][A-Za-z-]*\d", port):
            continue
        uid = "unknown:%s" % ip
        parent = next((node for node in nodes if node["id"] == edge["source"]), None)
        if uid not in unknown_nodes:
            unknown_nodes[uid] = {
                "id": uid, "hostname": edge.get("target") or ip,
                "label": edge.get("target") or ip, "ip": ip, "model": "",
                "version": "", "tier": 0, "hop": (parent or {}).get("hop", 0) + 1,
                "managed": False, "unknown": True, "poe": None, "macs": None,
                "neighbors": [], "error": "", "members": 1, "mac": "",
            }
        unknown_links.append({"a": edge["source"], "b": uid,
                              "a_port": edge.get("local_port", ""),
                              "b_port": edge.get("remote_port", ""),
                              "via": edge.get("via", "lldp"), "unknown": True})
    nodes.extend(unknown_nodes.values())
    link_list.extend(unknown_links)

    add_event("INFO", "map collected: %d node(s), %d managed link(s), %d unknown, %d unmanaged"
              % (len(nodes), len(link_list), len(unknown_nodes),
                 sum(1 for edge in edge_list if not edge["target_managed"])))
    return {"nodes": nodes, "edges": edge_list, "links": link_list, "plan": plan,
            "sources": sources, "unknown": len(unknown_nodes),
            "collected": time.strftime("%Y-%m-%d %H:%M:%S")}


# ---------------------------------------------------------------------------
#  Device tools: live pre-flight, command preview, rollback, flash cleanup
# ---------------------------------------------------------------------------
_MONTH_RE = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"


def list_flash_images(conn: Any, host: str) -> List[Dict[str, Any]]:
    output = orch._sh(conn, "dir flash:", 120, host)
    images: List[Dict[str, Any]] = []
    for line in (output or "").splitlines():
        name = re.search(r"(\S+\.bin)\s*$", line, re.I)
        size = re.search(r"(\d[\d,]*)\s+" + _MONTH_RE + r"\s+\d{1,2}\s+\d{4}", line, re.I)
        if name and size:
            images.append({"name": name.group(1),
                           "size": int(size.group(1).replace(",", ""))})
    return images


def running_image(conn: Any, host: str) -> str:
    output = orch._sh(conn, "show version", 120, host)
    match = re.search(r'System image file is\s+"?flash:/([^"\s]+)"?', output or "", re.I)
    return match.group(1) if match else ""


def planned_commands(model: str, version: str, fw_file: str,
                     members: int = 1, method: str = "scp") -> List[str]:
    """Exactly what a run would send to this device."""
    if not fw_file:
        return []
    commands: List[str] = []
    if method == "tftp":
        commands.append("copy tftp://<console-ip>/%s flash:%s" % (fw_file, fw_file))
    elif method == "ftp":
        commands.append("copy ftp://<user>:<pass>@<console-ip>/%s flash:%s" % (fw_file, fw_file))
    if orch.is_classic_ios(model):
        if members > 1:
            return commands + ["archive download-sw /overwrite /reload <url>"]
        return commands + [
            "verify /md5 flash:%s" % fw_file,
            "no boot system",
            "boot system flash:%s" % fw_file,
            "write memory",
            "reload",
        ]
    syntax = orch.classify_install_syntax(orch._ver_tuple(version))
    commands.append("install add file flash:%s" % fw_file)
    commands.extend(orch.build_activate_cmds(fw_file, syntax))
    commands.extend(["install commit", "reload"])
    return commands


def _one_device(payload: Dict[str, Any]) -> Any:
    devices = devices_from_payload(payload)
    if len(devices) != 1:
        raise ApiError(400, "exactly one device is required")
    return devices[0]


def _open_device(dev: Any, payload: Dict[str, Any]) -> Any:
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    return orch.do_connect(dev.ip, dev.hostname, user, pw, enable)


def live_preflight(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only per-device check: model, image, space and planned commands."""
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    apply_base()
    orch.load_model_catalogue()
    orch.refresh_firmware_sizes()
    method = str(payload.get("method") or SETTINGS.get("method") or "scp").lower()

    rows: List[Dict[str, Any]] = []
    for dev in devices:
        row = {"hostname": dev.hostname, "ip": dev.ip, "model": "", "version": "",
               "target": "", "image": "", "image_present": False,
               "free_bytes": None, "needed_bytes": None, "space_ok": None,
               "platform": "", "members": 1, "commands": [], "problems": []}
        conn = None
        try:
            conn = orch.do_connect(dev.ip, dev.hostname, user, pw, enable)
            version_out = orch._sh(conn, "show version", 120, dev.hostname)
            row["model"] = orch.parse_model(version_out) or dev.model_hint
            row["version"] = orch.parse_running_version(version_out)
            fw, target = orch.pick_firmware(row["model"])
            row["image"], row["target"] = fw, target
            if not fw:
                row["problems"].append("no image mapped for this model")
            else:
                row["image_present"] = (base_path() / "firmware" / fw).is_file()
                if not row["image_present"]:
                    row["problems"].append("image not in the firmware folder")
                row["problems"].extend(
                    orch.image_compatibility_problems(row["model"], fw, target))
            classic = orch.is_classic_ios(row["model"])
            row["platform"] = "classic" if classic else "iosxe"
            members = orch.parse_stack_members(
                orch._sh(conn, "show switch", 60, dev.hostname))
            row["members"] = max(1, members)

            free = orch.parse_free_bytes(orch._sh(conn, "dir flash:", 120, dev.hostname))
            row["free_bytes"] = free
            size = orch.FIRMWARE_SIZES.get(fw, 0)
            if classic:
                need = max(orch.CLASSIC_MIN_FREE_BYTES,
                           (size + orch.CLASSIC_HEADROOM_BYTES) if size
                           else orch.CLASSIC_ASSUMED_IMAGE_BYTES)
            else:
                base_need = max(orch.MIN_FREE_BYTES,
                                (size + orch.EXTRA_HEADROOM_BYTES) if size
                                else orch.MIN_FREE_BYTES + orch.EXTRA_HEADROOM_BYTES)
                need = base_need + orch.STACK_MEMBER_HEADROOM * (row["members"] - 1)
            row["needed_bytes"] = need
            if free is not None:
                row["space_ok"] = free >= need
                if not row["space_ok"]:
                    row["problems"].append("insufficient flash space")
            row_method = method
            if row_method == "auto":
                row_method = ("ftp" if row.get("platform") == "classic" else "scp")
            row["commands"] = planned_commands(row["model"], row["version"], fw,
                                               row["members"], row_method)
        except Exception as exc:
            row["problems"].append("%s: %s" % (type(exc).__name__, exc))
        finally:
            orch._disconnect(conn)
        rows.append(row)
    add_event("INFO", "pre-flight read %d device(s)" % len(rows))
    return {"devices": rows}


def rollback_preview(payload: Dict[str, Any]) -> Dict[str, Any]:
    dev = _one_device(payload)
    apply_base()
    conn = _open_device(dev, payload)
    try:
        version = orch.parse_running_version(
            orch._sh(conn, "show version", 120, dev.hostname))
        current = running_image(conn, dev.hostname)
        images = list_flash_images(conn, dev.hostname)
        for image in images:
            image["running"] = image["name"] == current
        classic = orch.is_classic_version(version)
        others = [item for item in images if not item["running"]]
        suggested = others[-1]["name"] if others else ""
    finally:
        orch._disconnect(conn)
    return {"hostname": dev.hostname, "ip": dev.ip, "version": version,
            "platform": "classic" if classic else "iosxe",
            "running_image": current, "images": images, "suggested": suggested,
            "can_rollback": bool(others) if classic else True}


def rollback_device(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Put a device back on its previous image.

    Classic IOS: point the BOOT variable at the chosen image and reload.
    IOS-XE: install rollback to committed, then reload.
    Always a dry run unless ``confirm`` is true.
    """
    dev = _one_device(payload)
    confirm = bool(payload.get("confirm"))
    image = str(payload.get("image") or "").strip()
    apply_base()
    conn = _open_device(dev, payload)
    try:
        version = orch.parse_running_version(
            orch._sh(conn, "show version", 120, dev.hostname))
        classic = orch.is_classic_version(version)
        if classic:
            if not image:
                raise ApiError(400, "choose the image to roll back to")
            available = {item["name"] for item in list_flash_images(conn, dev.hostname)}
            if image not in available:
                raise ApiError(400, "%s is not on flash" % image)
            plan = ["no boot system", "boot system flash:%s" % image,
                    "write memory", "reload"]
        else:
            plan = ["install rollback to committed", "reload"]
        if not confirm:
            return {"dry_run": True, "hostname": dev.hostname,
                    "platform": "classic" if classic else "iosxe", "plan": plan}
        outputs = []
        for command in plan:
            out, why = orch._send_long(conn, command, 900 if command == "reload" else 300,
                                       dev.hostname)
            outputs.append({"command": command, "why": why, "output": (out or "")[-300:]})
            if why in ("dead", "shutdown"):
                break
    finally:
        orch._disconnect(conn)
    add_event("WARN", "rollback issued on %s (%s)" % (dev.hostname,
                                                     "classic" if classic else "iosxe"))
    return {"ok": True, "hostname": dev.hostname,
            "platform": "classic" if classic else "iosxe", "outputs": outputs}


def flash_preview(payload: Dict[str, Any]) -> Dict[str, Any]:
    dev = _one_device(payload)
    apply_base()
    conn = _open_device(dev, payload)
    try:
        current = running_image(conn, dev.hostname)
        boot = orch.classic_boot_image(conn, dev.hostname)
        images = list_flash_images(conn, dev.hostname)
        for image in images:
            image["running"] = image["name"] == current
            image["boot"] = image["name"] == boot
            image["removable"] = not (image["running"] or image["boot"])
    finally:
        orch._disconnect(conn)
    return {"hostname": dev.hostname, "ip": dev.ip, "running_image": current,
            "boot_image": boot, "images": images}


def flash_clean(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Delete the named images from flash. The running and boot images are
    never removed, and nothing happens without ``confirm``."""
    dev = _one_device(payload)
    names = [str(name) for name in (payload.get("images") or []) if name]
    if not names:
        raise ApiError(400, "no images selected")
    confirm = bool(payload.get("confirm"))
    apply_base()
    conn = _open_device(dev, payload)
    deleted: List[str] = []
    refused: List[str] = []
    try:
        current = running_image(conn, dev.hostname)
        boot = orch.classic_boot_image(conn, dev.hostname)
        available = {item["name"] for item in list_flash_images(conn, dev.hostname)}
        for name in names:
            if name not in available or name in (current, boot):
                refused.append(name)
                continue
            if not confirm:
                continue
            out, why = orch._send_long(conn, "delete /force flash:%s" % name, 120,
                                       dev.hostname)
            if why in ("dead", "shutdown"):
                refused.append(name)
                continue
            deleted.append(name)
    finally:
        orch._disconnect(conn)
    if not confirm:
        return {"dry_run": True, "hostname": dev.hostname, "would_delete": names,
                "refused": refused}
    if deleted:
        add_event("WARN", "flash cleanup on %s: removed %s"
                  % (dev.hostname, ", ".join(deleted)))
    return {"ok": True, "hostname": dev.hostname, "deleted": deleted,
            "refused": refused}


def safe_location_name(name: Any) -> str:
    """A location file name may not escape the locations directory."""
    value = str(name or "").strip()
    if (not value or len(value) > 80 or value.startswith(".")
            or "/" in value or "\\" in value or ".." in value
            or not re.match(r"^[A-Za-z0-9][A-Za-z0-9 _.&()+_-]*$", value)):
        raise ApiError(400, "invalid location name")
    return value


def add_device_to_location(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Append one switch to an existing location file (a .bak is kept)."""
    location = safe_location_name(payload.get("location"))
    host = str(payload.get("hostname") or "").strip()
    ip = str(payload.get("ip") or "").strip()
    if not location or not host or not ip:
        raise ApiError(400, "location, hostname and ip are required")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        raise ApiError(400, "invalid IPv4 address")
    if re.search(r"\s", host):
        raise ApiError(400, "hostname must not contain spaces")
    path = base_path() / "locations" / (location + ".txt")
    if not path.is_file():
        raise ApiError(404, "location file %s does not exist" % path.name)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines:
        parsed = orch.parse_inventory_line(line)
        if parsed and (parsed[0].lower() == host.lower() or parsed[1] == ip):
            return {"added": False, "reason": "%s already in %s" % (host, location),
                    "devices": [{"hostname": p[0], "ip": p[1]}
                                for p in (orch.parse_inventory_line(item) for item in lines) if p]}
    try:
        backup = path.with_suffix(".txt.bak")
        backup.write_text(path.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    except Exception:
        pass
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("%s=%s\n" % (host, ip))
    add_event("INFO", "device %s (%s) added to %s" % (host, ip, location))
    devices = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parsed = orch.parse_inventory_line(line)
        if parsed:
            devices.append({"hostname": parsed[0], "ip": parsed[1]})
    return {"added": True, "location": location, "devices": devices}


def rollout_rows(location: str) -> Dict[str, Any]:
    devices = orch.load_location_devices(location)
    stored = read_rollout().get(location, {})
    rows = []
    for dev in devices:
        auto = orch.device_tier_auto(dev)
        tier = max(0, min(2, int(stored.get(dev.hostname, auto))))
        rows.append({
            "hostname": dev.hostname, "ip": dev.ip,
            "tier": tier, "tier_name": orch.TIER_NAMES[tier],
            "auto_tier": auto, "auto_name": orch.TIER_NAMES[auto],
            "overridden": (dev.hostname in stored and tier != auto),
        })
    rows.sort(key=lambda r: (r["tier"], r["hostname"]))
    return {"location": location, "devices": rows,
            "waves": {orch.TIER_NAMES[t]: sum(1 for r in rows if r["tier"] == t)
                      for t in sorted(orch.TIER_NAMES)}}


def save_rollout_plan(payload: Dict[str, Any]) -> Dict[str, Any]:
    location = str(payload.get("location") or "").strip()
    if not location:
        raise ApiError(400, "location is required")
    assignments = payload.get("assignments") or {}
    clean: Dict[str, int] = {}
    for host, tier in assignments.items():
        try:
            clean[str(host)] = max(0, min(2, int(tier)))
        except Exception:
            continue
    data = read_rollout()
    data[location] = clean
    save_rollout(data)
    add_event("INFO", "rollout plan saved for %s (%d device(s))" % (location, len(clean)))
    return rollout_rows(location)


def apply_run_settings(locations: List[str]) -> None:
    """Push the operator's agent counts and rollout plan into the engine."""
    orch.TRANSFER_SLOTS = max(1, int(SETTINGS.get("transfer_slots", 8)))
    orch.INSTALL_WORKERS = max(1, int(SETTINGS.get("install_workers", 10)))
    orch.LARGE_MODEL_PARALLEL = max(1, int(SETTINGS.get("large_slots", 3)))
    orch.MAX_CONCURRENT_REBOOTS = max(0, int(SETTINGS.get("reboot_slots", 0)))
    orch.LARGE_SEM = threading.BoundedSemaphore(orch.LARGE_MODEL_PARALLEL)
    orch.STAGED_ROLLOUT = bool(SETTINGS.get("staged_rollout", True))
    orch.ONE_SHOT_ENABLED = bool(SETTINGS.get("one_shot", True))
    plans = read_rollout()
    overrides: Dict[str, int] = {}
    for location in locations:
        overrides.update(plans.get(location, {}))
    orch.TIER_OVERRIDES = {host: int(tier) for host, tier in overrides.items()}


def topology_suggestions(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Read LLDP/CDP from each switch and place tiers by hop distance from core."""
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    apply_base()

    edges: Dict[str, List[str]] = {}
    for dev in devices:
        conn = None
        try:
            conn = orch.do_connect(dev.ip, dev.hostname, user, pw, enable)
            edges[dev.hostname] = orch.collect_neighbors(conn, dev.hostname)
        except Exception as exc:
            edges[dev.hostname] = []
            add_event("WARN", "topology: %s unreadable (%s)" % (dev.hostname, exc))
        finally:
            orch._disconnect(conn)

    known = {dev.hostname.upper(): dev.hostname for dev in devices}
    graph: Dict[str, List[str]] = {host: [] for host in edges}
    for host, neighbours in edges.items():
        for name in neighbours:
            other = known.get(name.upper())
            if other and other != host:
                graph[host].append(other)
                graph[other].append(host)

    cores = [d.hostname for d in devices if orch.device_tier_auto(d) == 2]
    if not cores and graph:
        cores = [max(graph, key=lambda host: len(graph[host]))]

    distance = {host: 10 ** 6 for host in graph}
    queue: List[str] = []
    for core in cores:
        if core in distance:
            distance[core] = 0
            queue.append(core)
    while queue:
        current = queue.pop(0)
        for neighbour in graph.get(current, []):
            if distance[neighbour] > distance[current] + 1:
                distance[neighbour] = distance[current] + 1
                queue.append(neighbour)

    rows = []
    for dev in devices:
        hops = distance.get(dev.hostname, 10 ** 6)
        tier = 2 if hops == 0 else 1 if hops == 1 else 0
        rows.append({
            "hostname": dev.hostname, "ip": dev.ip,
            "hops": None if hops > 999 else hops,
            "tier": tier, "tier_name": orch.TIER_NAMES[tier],
            "neighbors": edges.get(dev.hostname, []),
        })
    rows.sort(key=lambda r: (r["tier"], r["hostname"]))
    return {"devices": rows, "cores": cores}


def collected_rows() -> List[Dict[str, Any]]:
    root = base_path() / "collected"
    rows = []
    if root.exists():
        for path in sorted(root.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True):
            if path.is_file() and not path.name.endswith(".part"):
                stat = path.stat()
                rows.append({"name": path.name, "size_text": human_bytes(stat.st_size),
                             "modified": time.strftime("%Y-%m-%d %H:%M",
                                                       time.localtime(stat.st_mtime))})
    return rows[:200]


# ---------------------------------------------------------------------------
#  Outbound notification
# ---------------------------------------------------------------------------
def notify(event: str, payload: Dict[str, Any]) -> None:
    url = str(SETTINGS.get("webhook_url") or "")
    if not url.lower().startswith(("http://", "https://")):
        return
    body = dict(payload)
    body.update({"event": event, "run": RUN.get("id", ""),
                 "ts": time.strftime("%Y-%m-%dT%H:%M:%S")})
    if SETTINGS.get("webhook_redact", True):
        body.pop("devices", None)
        body.pop("hosts", None)
    add_event("INFO", "webhook %s queued" % event)

    def _send() -> None:
        try:
            request = urllib.request.Request(
                url, data=json.dumps(body).encode("utf-8"), method="POST",
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(request, timeout=6).read()
        except Exception as exc:
            add_event("WARN", "webhook failed: %s" % exc)

    threading.Thread(target=_send, name="webhook", daemon=True).start()


# ---------------------------------------------------------------------------
#  Models
# ---------------------------------------------------------------------------
_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{1,31}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z()._-]{2,40}$")


def save_model(payload: Dict[str, Any]) -> Dict[str, Any]:
    prefix = str(payload.get("prefix", "")).strip().upper()
    image = str(payload.get("image", "")).strip()
    version = str(payload.get("version", "")).strip()
    family = str(payload.get("family", "")).strip().lower()

    if not _PREFIX_RE.match(prefix):
        raise ApiError(400, "prefix must be 2-32 characters: letters, digits, hyphen")
    if not image or "/" in image or "\\" in image or not image.lower().endswith(".bin"):
        raise ApiError(400, "image must be a .bin filename, not a path")
    if not _VERSION_RE.match(version):
        raise ApiError(400, "version must look like 15.2(7)E14 or 17.18.05")
    if family not in ("classic", "lite", "full"):
        family = "classic" if orch.is_classic_version(version) else "full"

    rows = orch.read_model_catalogue()
    rows = [r for r in rows if r["prefix"] != prefix]
    rows.append({"prefix": prefix, "image": image, "version": version,
                 "family": family, "marker": ""})
    rows.sort(key=lambda r: r["prefix"])
    apply_base()
    orch.save_model_catalogue(rows)
    orch.load_model_catalogue()
    add_event("INFO", "model %s -> %s (%s) saved" % (prefix, version, image))
    return {"saved": True, "models": merged_models()}


def delete_model(prefix: str) -> Dict[str, Any]:
    prefix = (prefix or "").strip().upper()
    if any(p == prefix for p, _f, _v in orch._BUILTIN_FIRMWARE_MAP):
        raise ApiError(400, "%s is a built-in model and cannot be deleted" % prefix)
    rows = [r for r in orch.read_model_catalogue() if r["prefix"] != prefix]
    apply_base()
    orch.save_model_catalogue(rows)
    orch.load_model_catalogue()
    add_event("INFO", "model %s removed" % prefix)
    return {"deleted": prefix, "models": merged_models()}


# ---------------------------------------------------------------------------
#  Run helpers: last report, resume, rollback, probe, site kit, Excel
# ---------------------------------------------------------------------------
def last_run_records() -> Tuple[str, List[Dict[str, Any]]]:
    """Every device record of the newest run found in reports/."""
    root = base_path() / "reports"
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    if root.exists():
        for path in root.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            run_id = str(data.get("run_id") or "")
            if not run_id:
                continue
            grouped.setdefault(run_id, []).extend(data.get("devices") or [])
    if not grouped:
        return ("", [])
    newest = sorted(grouped)[-1]
    return (newest, grouped[newest])


def _record_device(record: Dict[str, Any]) -> Dict[str, str]:
    """Turn a report record back into a device the runner accepts."""
    ip = str(record.get("ip") or "")
    host = str(record.get("hostname") or "")
    if ip and host.endswith("_" + ip):
        host = host[: -(len(ip) + 1)]
    return {"hostname": host or ip or "unknown", "ip": ip,
            "location": str(record.get("location") or "adhoc")}


def resume_run(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Start a run for every device that is not DONE in the newest report."""
    run_id, records = last_run_records()
    pending = [rec for rec in records
               if str(rec.get("status")) != "DONE" and rec.get("ip")]
    if not pending:
        raise ApiError(400, "nothing to resume: run %s has no unfinished devices"
                       % (run_id or "?"))
    body = dict(payload)
    body["devices"] = [_record_device(rec) for rec in pending]
    add_event("INFO", "resuming run %s with %d unfinished device(s)"
              % (run_id, len(body["devices"])))
    started = start_run(body)
    started["resumed_run"] = run_id
    started["devices"] = len(body["devices"])
    return started


def rollback_wave(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Roll classic switches back to the image recorded before the upgrade.

    IOS-XE rollback is deliberately not automated: an install-mode change is
    committed, so returning needs the previous package re-added and activated
    by hand.  Those devices are reported with the exact command instead.
    """
    run_id, records = last_run_records()
    done = [rec for rec in records if str(rec.get("status")) == "DONE"]
    if not done:
        raise ApiError(400, "no finished device to roll back in run %s" % (run_id or "?"))
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    results = []
    for rec in done:
        device = _record_device(rec)
        host = device["hostname"]
        model = str(rec.get("model") or "")
        image = str(rec.get("rollback_image") or "")
        if not orch.is_classic_ios(model):
            results.append({"hostname": host, "ok": False, "skipped": True,
                            "message": "IOS-XE rollback is manual: install add file "
                                       "flash:<previous>.bin activate commit"})
            continue
        if not image:
            results.append({"hostname": host, "ok": False, "skipped": True,
                            "message": "no previous image was recorded"})
            continue
        conn = None
        try:
            conn = orch.do_connect(device["ip"], host, user, pw, enable)
            ok = orch.classic_rollback(conn, orch.Device(hostname=host, ip=device["ip"]),
                                       host, user, pw, enable, image)
            results.append({"hostname": host, "ok": ok, "skipped": False,
                            "message": ("booted %s" % image) if ok
                            else "rollback did not complete"})
        except Exception as exc:
            results.append({"hostname": host, "ok": False, "skipped": False,
                            "message": "%s: %s" % (type(exc).__name__, exc)})
            orch._disconnect(conn)
    add_event("WARN", "wave rollback: %d ok / %d not"
              % (sum(1 for r in results if r["ok"]), len(results)))
    return {"run_id": run_id, "results": results}


def speed_probe(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Push a 1 MB file to every device and report the real transfer rate."""
    devices = devices_from_payload(payload)
    if not devices:
        raise ApiError(400, "no devices selected")
    user, pw, enable = credentials_from(payload)
    if not user or not pw:
        raise ApiError(400, "SSH username and password are required")
    apply_base()
    probe_dir = base_path() / "state"
    probe_dir.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []

    def one(dev: Any) -> Dict[str, Any]:
        row = {"hostname": dev.hostname, "ip": dev.ip, "model": "",
               "mbps": None, "eta_sec": None, "error": ""}
        local = probe_dir / ("probe_%s.bin" % secrets.token_hex(6))
        remote = local.name
        conn = None
        try:
            local.write_bytes(os.urandom(1024 * 1024))
            conn = orch.do_connect(dev.ip, dev.hostname, user, pw, enable)
            version = orch._sh(conn, "show version", 60, dev.hostname)
            model = orch.parse_model(version) or ""
            row["model"] = model
            result = orch._scp_push(dev.ip, user, pw, str(local), remote,
                                    dev.hostname)
            if not result.get("ok"):
                row["error"] = result.get("error") or "scp failed"
                return row
            seconds = max(float(result.get("seconds") or 0), 0.1)
            mbps = 1.0 / seconds
            row["mbps"] = round(mbps, 2)
            fw, _target = orch.pick_firmware(model)
            size = os.path.getsize(str(base_path() / "firmware" / fw)) \
                if fw and (base_path() / "firmware" / fw).exists() else 0
            if size and mbps > 0:
                row["eta_sec"] = int(size / (mbps * 1048576))
            try:
                orch._sh(conn, "delete /force flash:%s" % remote, 60, dev.hostname)
            except Exception:
                pass
        except Exception as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
        finally:
            try:
                local.unlink()
            except OSError:
                pass
            orch._disconnect(conn)
        return row

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(one, devices))
    rows.sort(key=lambda item: item["hostname"])
    add_event("INFO", "speed probe finished for %d device(s)" % len(rows))
    return {"probe_bytes": 1024 * 1024, "devices": rows}


def export_site_kit(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Copy the exe, images and one location file to a site folder."""
    folder = Path(str(payload.get("folder") or "")).expanduser()
    if not str(payload.get("folder") or "").strip() or not folder.is_dir():
        raise ApiError(400, "choose an existing folder")
    apply_base()
    copied: List[Dict[str, Any]] = []

    def _copy(src: Path, name: str = "") -> None:
        target = folder / (name or src.name)
        if target.exists() and target.stat().st_size == src.stat().st_size:
            copied.append({"name": target.name, "skipped": True})
            return
        shutil.copy2(str(src), str(target))
        copied.append({"name": target.name, "skipped": False,
                       "size": target.stat().st_size})

    if getattr(sys, "frozen", False):
        _copy(Path(sys.executable))
    for image in sorted((base_path() / "firmware").glob("*.bin")):
        _copy(image)
    location = str(payload.get("location") or "").strip()
    if location:
        name = safe_location_name(location)
        src = base_path() / "locations" / (name + ".txt")
        if src.is_file():
            _copy(src)
    digest_lines = []
    for item in copied:
        if item.get("skipped"):
            continue
        path = folder / item["name"]
        digest_lines.append("%s  %s" % (file_sha256(path), item["name"]))
    if digest_lines:
        (folder / "SHA256SUMS.txt").write_text("\n".join(digest_lines) + "\n",
                                               encoding="ascii")
        copied.append({"name": "SHA256SUMS.txt", "skipped": False})
    add_event("INFO", "site kit exported to %s (%d file(s))" % (folder, len(copied)))
    return {"folder": str(folder), "files": copied}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _xlsx_safe(value: Any) -> Any:
    """Keep device text that starts with = + - @ from becoming a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def build_excel_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """One workbook for the newest run: summary plus a sheet per location."""
    run_id, records = last_run_records()
    if not records:
        raise ApiError(400, "no run report to export yet")
    try:
        import openpyxl
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except Exception:
        raise ApiError(400, "openpyxl is required to write .xlsx files")
    apply_base()
    wb = openpyxl.Workbook()
    summary = wb.active
    summary.title = "Summary"
    head_font = Font(name="Roboto", size=10, bold=True, color="FFFFFF")
    body_font = Font(name="Roboto", size=10)
    head_fill = PatternFill("solid", fgColor="1F3864")
    columns = ["Host", "IP", "Model", "From", "To", "Status", "Seconds",
               "Rollback image", "Error"]

    def _sheet(ws: Any, title: str, rows: List[Dict[str, Any]]) -> None:
        ws.title = title[:31]
        ws.append(columns)
        for cell in ws[1]:
            cell.font = head_font
            cell.fill = head_fill
            cell.alignment = Alignment(horizontal="left")
        for rec in rows:
            ws.append([_xlsx_safe(value) for value in [
                rec.get("hostname", ""), rec.get("ip", ""),
                rec.get("model", ""), rec.get("start_version", ""),
                rec.get("post_version", "") or rec.get("target_version", ""),
                rec.get("status", ""), rec.get("duration_sec", ""),
                rec.get("rollback_image", ""), rec.get("error", "")]])
            for cell in ws[ws.max_row]:
                cell.font = body_font
        widths = [26, 15, 22, 14, 14, 10, 10, 38, 60]
        for index, width in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(index)].width = width
        ws.freeze_panes = "A2"
        ws.oddFooter.left.text = "IOS-XE Upgrade Orchestrator %s" % orch.VERSION
        ws.oddFooter.center.text = "run %s" % (run_id or "?")
        ws.oddFooter.right.text = "Page &P of &N"

    by_location: Dict[str, List[Dict[str, Any]]] = {}
    for rec in records:
        by_location.setdefault(str(rec.get("location") or "adhoc"), []).append(rec)
    _sheet(summary, "Summary", sorted(records, key=lambda r: str(r.get("hostname"))))
    for location, rows in sorted(by_location.items()):
        _sheet(wb.create_sheet(), location, rows)
    path = base_path() / "reports" / ("details_%s.xlsx" % (run_id or "run"))
    wb.save(str(path))
    add_event("INFO", "excel report written: %s" % path.name)
    return {"name": path.name, "path": str(path),
            "devices": len(records), "sheets": 1 + len(by_location)}


def report_file(name: str) -> Path:
    root = (base_path() / "reports").resolve()
    rel = os.path.basename(str(name or "").replace("\\", "/"))
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise ApiError(404, "report not found")
    if not target.is_file():
        raise ApiError(404, "report not found")
    return target


# ---------------------------------------------------------------------------
#  HTTP handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "UpgradeConsole/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet access log
        return

    # -- plumbing --------------------------------------------------------
    def _harden(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._harden()
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path) -> None:
        if not path.is_file():
            self._send_json(404, {"error": "not found"})
            return
        data = path.read_bytes()
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if path.suffix in (".html", ".css", ".js"):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # the UI is edited in place; never let a browser run a stale app.js
        self.send_header("Cache-Control", "no-store, must-revalidate")
        self._harden()
        self.end_headers()
        self.wfile.write(data)

    def handle_one_request(self) -> None:
        # The handler instance is reused for every request on a keep-alive
        # connection, so the cached body must be cleared per request.
        self._raw_body = None
        super().handle_one_request()

    def _consume(self) -> bytes:
        """Read the request body exactly once per request.

        With HTTP/1.1 keep-alive, a POST whose body is never read leaves the
        bytes in the socket and the next request on that connection is parsed
        as garbage (the browser then sees a 501).  Every POST consumes here,
        even the endpoints that ignore their payload.  JSON bodies are capped
        so a forged Content-Length cannot exhaust memory.
        """
        cached = getattr(self, "_raw_body", None)
        if cached is not None:
            return cached
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_JSON_BYTES:
            self.close_connection = True
            self._raw_body = b""
            raise ApiError(413, "request body too large")
        self._raw_body = self.rfile.read(length) if length > 0 else b""
        return self._raw_body

    def _body(self) -> Dict[str, Any]:
        raw = self._consume()
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError(400, "invalid JSON body")
        if not isinstance(data, dict):
            raise ApiError(400, "JSON body must be an object")
        return data

    def _guard(self, fn: Any) -> None:
        try:
            fn()
        except ApiError as exc:
            self._send_json(exc.code, {"error": exc.message})
        except Exception as exc:
            traceback.print_exc()
            self._send_json(500, {"error": "%s: %s" % (type(exc).__name__, exc)})

    # -- routes ----------------------------------------------------------
    def _host_allowed(self) -> bool:
        """Reject a Host header that is not this machine.

        Stops DNS rebinding: a page on evil.example that rebounds to
        127.0.0.1 still carries `Host: evil.example`, which never matches
        localhost, an IP literal or the computer's own name.
        """
        raw = (self.headers.get("Host") or "").strip()
        if not raw:
            return True
        name = raw
        if name.startswith("["):
            end = name.find("]")
            name = name[1:end] if end > 0 else name
        else:
            name = name.split(":", 1)[0]
        name = name.strip().lower().rstrip(".")
        if name in ("localhost", "127.0.0.1", "::1"):
            return True
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            pass
        allowed = {socket.gethostname().lower(), socket.getfqdn().lower()}
        bind = str(getattr(self.server, "server_address", ("",))[0] or "").lower()
        if bind and bind not in ("0.0.0.0", "::", ""):
            allowed.add(bind)
        return name in {item for item in allowed if item}

    def _authorized(self) -> bool:
        token = SETTINGS.get("auth_token") or ""
        if not token:
            return True
        if not self.path.startswith("/api/"):
            return True          # static assets carry no device data
        supplied = self.headers.get("X-Auth-Token") or ""
        if not supplied:
            supplied = (parse_qs(urlparse(self.path).query).get("token") or [""])[0]
        return hmac.compare_digest(str(supplied), token)

    def _deny(self) -> bool:
        if self.path.startswith("/api/") and not self._host_allowed():
            self._send_json(403, {"error": "unexpected Host header"})
            return True
        if self._authorized():
            return False
        self._send_json(401, {"error": "auth token required"})
        return True

    def _same_origin(self) -> bool:
        """Refuse state-changing calls a browser sends from another site.

        Without this, any web page the operator visits could POST to the local
        console (CSRF).  Non-browser tools send no Origin and are unaffected.
        """
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        try:
            netloc = urlparse(origin).netloc.lower()
        except Exception:
            return False
        return bool(netloc) and netloc == host

    def _deny_cross_origin(self) -> bool:
        if self._same_origin():
            return False
        self.close_connection = True   # body is unread; do not reuse the socket
        self._send_json(403, {"error": "cross-origin request refused"})
        return True

    def do_GET(self) -> None:
        if self._deny():
            return
        self._guard(self._get)

    def do_POST(self) -> None:
        if self._deny() or self._deny_cross_origin():
            return
        self._guard(self._post)

    def do_DELETE(self) -> None:
        if self._deny() or self._deny_cross_origin():
            return
        self._guard(self._delete)

    def _get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            self._send_file(STATIC_DIR / "index.html")
            return
        if path.startswith("/static/"):
            rel = unquote(path[len("/static/"):])
            target = (STATIC_DIR / rel).resolve()
            if STATIC_DIR.resolve() not in target.parents and target != STATIC_DIR.resolve():
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_file(target)
            return
        if path == "/api/health":
            self._send_json(200, {
                "ok": True,
                "app": "IOS-XE Upgrade Orchestrator",
                "orchestrator": orch.VERSION,
                "python": sys.version.split()[0],
                "base": str(base_path()),
                "pscp": orch.PSCP_EXE.exists(),
                "pscp_path": str(orch.PSCP_EXE),
                "tftp_available": orch.TFTPServer is not None,
                "iosxe_target": orch.TARGET_VERSION,
                "classic_target": orch.CLASSIC_TARGET_VERSION,
            })
            return
        if path == "/api/summary":
            self._send_json(200, {**run_summary(), "tftp": orch.tftp_server_status()})
            return
        if path == "/api/releases":
            self._send_json(200, available_releases())
            return
        if path == "/api/state":
            summary = run_summary()
            self._send_json(200, {"rows": state_rows(), "records": record_rows(),
                                  "run": summary["run"],
                                  "agents": summary.get("agents", {})})
            return
        if path == "/api/models":
            self._send_json(200, {"models": merged_models(),
                                  "firmware": firmware_files()})
            return
        if path == "/api/firmware":
            self._send_json(200, {"files": firmware_rows(),
                                  "dir": str(base_path() / "firmware")})
            return
        if path == "/api/backups":
            self._send_json(200, {"files": backup_rows(),
                                  "dir": str(base_path() / "backups")})
            return
        if path == "/api/backups/file":
            name = (parse_qs(parsed.query).get("name") or [""])[0]
            self._send_json(200, {"name": name, "text": backup_text(name)})
            return
        if path == "/api/reports/file":
            name = (parse_qs(parsed.query).get("name") or [""])[0]
            target = report_file(name)
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(str(target))[0]
                             or "application/octet-stream")
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % target.name)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._harden()
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/api/compliance":
            self._send_json(200, compliance_rows())
            return
        if path == "/api/diagnostics":
            self._send_json(200, diagnostics_rows())
            return
        if path == "/api/rollout":
            location = (parse_qs(parsed.query).get("location") or [""])[0]
            apply_base()
            self._send_json(200, rollout_rows(location))
            return
        if path == "/api/scp":
            self._send_json(200, {"server": scp_status(), "files": collected_rows()})
            return
        if path == "/api/ftp":
            self._send_json(200, ftp_status())
            return
        if path.startswith("/api/devices/") and path.endswith("/log"):
            host = unquote(path[len("/api/devices/"):-len("/log")])
            lines = int((parse_qs(parsed.query).get("lines") or ["200"])[0] or 200)
            self._send_json(200, device_log(host, lines))
            return
        if path == "/api/locations":
            self._send_json(200, {"locations": location_rows(),
                                  "dir": str(base_path() / "locations")})
            return
        if path.startswith("/api/locations/"):
            name = safe_location_name(unquote(path[len("/api/locations/"):]))
            devices = orch.load_location_devices(name)
            self._send_json(200, {
                "name": name,
                "devices": [{"hostname": d.hostname, "ip": d.ip} for d in devices],
            })
            return
        if path == "/api/logs":
            since = int(parse_qs(parsed.query).get("since", ["0"])[0] or 0)
            with STATE_LOCK:
                items = [e for e in EVENTS if e["seq"] > since]
            self._send_json(200, {"events": items, "last": items[-1]["seq"] if items else since})
            return
        if path == "/api/tftp":
            self._send_json(200, orch.tftp_server_status())
            return
        if path == "/api/settings":
            with STATE_LOCK:
                snapshot = dict(SETTINGS)
                snapshot.pop("auth_token", None)
                snapshot["auth_token_set"] = bool(SETTINGS.get("auth_token"))
                snapshot["scp_password_set"] = bool(CREDS.get("scp_password"))
                snapshot["ftp_password_set"] = bool(CREDS.get("ftp_password"))
                snapshot["approval_password_set"] = bool(CREDS.get("approval_password"))
            self._send_json(200, snapshot)
            return
        self._send_json(404, {"error": "unknown endpoint"})

    def _discard(self, length: int) -> None:
        """Drain an unread body so keep-alive stays in sync."""
        remaining = max(0, int(length))
        if remaining > 4 * 1024 * 1024:
            # A forged length is not worth reading; drop the connection.
            self.close_connection = True
            return
        while remaining > 0:
            chunk = self.rfile.read(min(1024 * 256, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _post(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/firmware/upload":
            self._upload(parsed)
            return
        if parsed.path == "/api/inventory/inspect":
            self._inventory_upload(parsed)
            return
        self._consume()  # keep the connection in sync even if the route ignores it
        path = parsed.path
        if path == "/api/config/diff":
            self._send_json(200, config_diff(self._body()))
            return
        if path == "/api/config/restore":
            self._send_json(200, config_restore(self._body()))
            return
        if path == "/api/preflight":
            self._send_json(200, preflight_report(self._body()))
            return
        if path == "/api/preflight/live":
            self._send_json(200, live_preflight(self._body()))
            return
        if path == "/api/rollback/preview":
            self._send_json(200, rollback_preview(self._body()))
            return
        if path == "/api/rollback":
            self._send_json(200, rollback_device(self._body()))
            return
        if path == "/api/flash/preview":
            self._send_json(200, flash_preview(self._body()))
            return
        if path == "/api/flash/clean":
            self._send_json(200, flash_clean(self._body()))
            return
        if path.startswith("/api/locations/") and path.endswith("/devices"):
            location = unquote(path[len("/api/locations/"):-len("/devices")])
            body = self._body()
            body["location"] = location
            self._send_json(200, add_device_to_location(body))
            return
        if path == "/api/rollout":
            self._send_json(200, save_rollout_plan(self._body()))
            return
        if path == "/api/topology":
            self._send_json(200, topology_suggestions(self._body()))
            return
        if path == "/api/map":
            self._send_json(200, collect_map(self._body()))
            return
        if path == "/api/inventory/apply":
            self._send_json(200, apply_inventory(self._body()))
            return
        if path == "/api/scp/start":
            self._send_json(200, scp_start(self._body()))
            return
        if path == "/api/scp/stop":
            self._send_json(200, scp_stop())
            return
        if path == "/api/ftp/start":
            self._send_json(200, ftp_start(self._body()))
            return
        if path == "/api/ftp/stop":
            self._send_json(200, ftp_stop())
            return
        if path == "/api/run":
            self._send_json(200, start_run(self._body()))
            return
        if path == "/api/run/resume":
            self._send_json(200, resume_run(self._body()))
            return
        if path == "/api/run/rollback":
            self._send_json(200, rollback_wave(self._body()))
            return
        if path == "/api/preflight/probe":
            self._send_json(200, speed_probe(self._body()))
            return
        if path == "/api/audit":
            self._send_json(200, site_audit(self._body()))
            return
        if path == "/api/inventory/add":
            self._send_json(200, add_inventory_device(self._body()))
            return
        if path == "/api/device/cancel":
            self._send_json(200, cancel_device(self._body()))
            return
        if path == "/api/device/retry":
            self._send_json(200, retry_device(self._body()))
            return
        if path == "/api/audit/excel":
            self._send_json(200, audit_excel())
            return
        if path == "/api/kit/export":
            self._send_json(200, export_site_kit(self._body()))
            return
        if path == "/api/report/excel":
            self._send_json(200, build_excel_report(self._body()))
            return
        if path == "/api/stop":
            self._send_json(200, stop_run())
            return
        if path == "/api/scan":
            self._send_json(200, scan_devices(self._body()))
            return
        if path == "/api/models":
            self._send_json(200, save_model(self._body()))
            return
        if path == "/api/validate":
            self._send_json(200, run_self_test())
            return
        if path == "/api/tftp/start":
            body = self._body()
            host = str(body.get("host") or "0.0.0.0")
            port = int(body.get("port") or SETTINGS["tftp_port"] or 69)
            apply_base()
            orch.TFTP_SERVER_IP = ""
            server, error = orch.ensure_tftp_server(host_ip=host, port=port)
            if server is None:
                raise ApiError(400, error)
            add_event("INFO", "TFTP server started on %s:%d" % (host, server.port))
            self._send_json(200, server.status())
            return
        if path == "/api/tftp/stop":
            orch.stop_tftp_server()
            add_event("INFO", "TFTP server stopped")
            self._send_json(200, orch.tftp_server_status())
            return
        if path == "/api/settings":
            body = self._body()
            with STATE_LOCK:
                if body.get("base"):
                    candidate = Path(str(body["base"])).expanduser()
                    SETTINGS["base"] = str(candidate)
                if body.get("method") in ("scp", "tftp", "ftp", "auto"):
                    SETTINGS["method"] = body["method"]
                if body.get("tftp_port"):
                    SETTINGS["tftp_port"] = int(body["tftp_port"])
                SETTINGS["verify_hash"] = bool(body.get("verify_hash", SETTINGS["verify_hash"]))
                if "require_ticket" in body:
                    SETTINGS["require_ticket"] = bool(body["require_ticket"])
                if "change_ticket" in body:
                    SETTINGS["change_ticket"] = str(body.get("change_ticket") or "")
                if "webhook_url" in body:
                    SETTINGS["webhook_url"] = str(body.get("webhook_url") or "")
                if "webhook_redact" in body:
                    SETTINGS["webhook_redact"] = bool(body["webhook_redact"])
                if "require_approval" in body:
                    SETTINGS["require_approval"] = bool(body["require_approval"])
                if body.get("approval_password"):
                    CREDS["approval_password"] = str(body["approval_password"])
                if "window_enabled" in body:
                    SETTINGS["window_enabled"] = bool(body["window_enabled"])
                if body.get("window_stop"):
                    SETTINGS["window_stop"] = str(body["window_stop"])[:5]
                if body.get("scp_port"):
                    SETTINGS["scp_port"] = int(body["scp_port"])
                if body.get("scp_user"):
                    SETTINGS["scp_user"] = str(body["scp_user"])
                if body.get("scp_password"):
                    CREDS["scp_password"] = str(body["scp_password"])
                if body.get("ftp_port"):
                    SETTINGS["ftp_port"] = int(body["ftp_port"])
                if body.get("ftp_user"):
                    SETTINGS["ftp_user"] = str(body["ftp_user"])
                if body.get("ftp_password"):
                    CREDS["ftp_password"] = str(body["ftp_password"])
                for key in ("transfer_slots", "install_workers", "large_slots",
                            "reboot_slots"):
                    if body.get(key) is not None:
                        try:
                            low = 0 if key == "reboot_slots" else 1
                            SETTINGS[key] = max(low, min(50, int(body[key])))
                        except Exception:
                            pass
                if "staged_rollout" in body:
                    SETTINGS["staged_rollout"] = bool(body["staged_rollout"])
                if "one_shot" in body:
                    SETTINGS["one_shot"] = bool(body["one_shot"])
                if "auth_token" in body:
                    SETTINGS["auth_token"] = str(body.get("auth_token") or "")
                if "user" in body:
                    CREDS["user"] = str(body.get("user") or "")
                if body.get("password"):
                    CREDS["password"] = str(body["password"])
                if "enable" in body:
                    CREDS["enable"] = str(body.get("enable") or "")
                snapshot = dict(SETTINGS)
                snapshot.pop("auth_token", None)
                snapshot["auth_token_set"] = bool(SETTINGS.get("auth_token"))
                snapshot["scp_password_set"] = bool(CREDS.get("scp_password"))
                snapshot["ftp_password_set"] = bool(CREDS.get("ftp_password"))
                snapshot["approval_password_set"] = bool(CREDS.get("approval_password"))
            apply_base()
            self._send_json(200, {"saved": True, "settings": snapshot,
                                  "base_exists": base_path().exists()})
            return
        self._send_json(404, {"error": "unknown endpoint"})

    def _upload(self, parsed: Any) -> None:
        name = (parse_qs(parsed.query).get("name") or [""])[0]
        length = int(self.headers.get("Content-Length") or 0)
        try:
            result = save_upload(name, self.rfile, length)
            self._send_json(200, {"ok": True, **result})
        except ApiError as exc:
            self._discard(length)
            self._send_json(exc.code, {"error": exc.message})
        except Exception as exc:
            self._discard(length)
            traceback.print_exc()
            self._send_json(500, {"error": "%s: %s" % (type(exc).__name__, exc)})

    def _inventory_upload(self, parsed: Any) -> None:
        name = (parse_qs(parsed.query).get("name") or [""])[0]
        length = int(self.headers.get("Content-Length") or 0)
        try:
            result = read_inventory_upload(name, self.rfile, length)
            self._send_json(200, {"ok": True, **result})
        except ApiError as exc:
            self._discard(length)
            self._send_json(exc.code, {"error": exc.message})
        except Exception as exc:
            self._discard(length)
            traceback.print_exc()
            self._send_json(500, {"error": "%s: %s" % (type(exc).__name__, exc)})

    def _delete(self) -> None:
        self._consume()
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/models/"):
            prefix = unquote(parsed.path[len("/api/models/"):])
            self._send_json(200, delete_model(prefix))
            return
        if parsed.path.startswith("/api/firmware/"):
            name = unquote(parsed.path[len("/api/firmware/"):])
            self._send_json(200, delete_firmware(name))
            return
        self._send_json(404, {"error": "unknown endpoint"})


def build_server(host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="IOS-XE Upgrade Orchestrator")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--base", default=None, help="override the working base directory")
    parser.add_argument("--tls-cert", default=None, help="PEM certificate for HTTPS")
    parser.add_argument("--tls-key", default=None, help="PEM private key for HTTPS")
    parser.add_argument("--token", default=None, help="require this token on every API call")
    args = parser.parse_args(argv)

    if args.base:
        with STATE_LOCK:
            SETTINGS["base"] = str(Path(args.base).expanduser())
    if args.token:
        with STATE_LOCK:
            SETTINGS["auth_token"] = args.token
    apply_base()
    orch.load_model_catalogue()

    if (args.host not in ("127.0.0.1", "localhost", "::1")
            and not SETTINGS.get("auth_token")):
        print("  refusing to bind %s without --token" % args.host)
        print("  re-run with --token <long-random-string>, or use 127.0.0.1")
        return 2

    server = build_server(args.host, args.port)
    scheme = "http"
    if args.tls_cert and args.tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.tls_cert, args.tls_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"

    url = "%s://%s:%d/" % (scheme, args.host, args.port)
    print("  IOS-XE Upgrade Orchestrator")
    print("  base dir : %s" % base_path())
    print("  listening: %s" % url)
    print("  press Ctrl+C to stop")
    add_event("INFO", "console started on %s" % url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  shutting down")
    finally:
        server.server_close()
        orch.stop_tftp_server()
        try:
            scp_stop()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
