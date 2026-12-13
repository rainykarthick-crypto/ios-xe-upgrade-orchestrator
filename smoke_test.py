"""End-to-end verification of the Switch Upgrade Console.

Starts the real dashboard on an ephemeral port and drives every page and
option through its HTTP API:

  navigation  - every nav route has a page section, every id used by app.js
                exists in index.html
  read APIs   - health, summary, state, models, locations, logs, settings, tftp
  write APIs  - save settings, save credentials, add/delete model, self-tests
  TFTP        - starts the real server and downloads an image with a real
                TFTP client, comparing the bytes
  scan        - reads a simulated switch through the real peek_device path
  upgrade     - two full runs (SCP push and TFTP pull) against a simulated
                WS-C2960X, ending DONE on 15.2(7)E14

Run:  python smoke_test.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))

import dashboard as dash  # noqa: E402

orch = dash.orch

FW_NAME = "c2960x-universalk9-mz.152-7.E14.bin"
OLD_NAME = "c2960x-universalk9-mz.152-7.E6.bin"
FW_BYTES = os.urandom(300_000)
FW_MD5 = hashlib.md5(FW_BYTES).hexdigest()

TMP = Path(tempfile.mkdtemp(prefix="console_test_"))
(TMP / "firmware").mkdir()
(TMP / "locations").mkdir()
(TMP / "firmware" / FW_NAME).write_bytes(FW_BYTES)
(TMP / "locations" / "Smoke.txt").write_text("SMOKE-SW1=192.0.2.31\n", encoding="utf-8")
(TMP / "locations" / "Smoke2.txt").write_text("SMOKE-SW2=192.0.2.32\n", encoding="utf-8")
(TMP / "locations" / "Smoke3.txt").write_text("SMOKE-SW3=192.0.2.33\n", encoding="utf-8")

RESULTS: List[Tuple[str, bool, str]] = []


def safe(text: Any, limit: int = 60) -> str:
    """Printable ASCII for the Windows console code page."""
    return str(text).encode("ascii", "replace").decode("ascii")[:limit]


def check(name: str, fn: Any) -> bool:
    """A check returns True, or a string describing why it failed."""
    try:
        detail = fn()
        ok = detail is True
        RESULTS.append((name, ok, "" if ok else str(detail)))
        return ok
    except Exception as exc:
        RESULTS.append((name, False, "%s: %s" % (type(exc).__name__, exc)))
        traceback.print_exc()
        return False


# ---------------------------------------------------------------------------
#  Simulated switch
# ---------------------------------------------------------------------------
def tftp_get(host: str, port: int, filename: str, timeout: float = 10.0) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(struct.pack("!H", 1) + filename.encode() + b"\x00octet\x00", (host, port))
        data = b""
        expected = 1
        while True:
            packet, addr = sock.recvfrom(2048)
            opcode = struct.unpack("!H", packet[:2])[0]
            if opcode == 5:
                raise RuntimeError(packet[4:].decode("ascii", "replace"))
            block = struct.unpack("!H", packet[2:4])[0]
            chunk = packet[4:]
            if block == expected:
                data += chunk
                sock.sendto(struct.pack("!HH", 4, block), addr)
                expected = (expected % 65535) + 1
                if len(chunk) < 512:
                    return data
    finally:
        sock.close()


class Sim:
    def __init__(self, hostname: str, ip: str, version: str = "15.2(7)E6"):
        self.hostname = hostname
        self.ip = ip
        self.version = version
        self.running_image = OLD_NAME
        self.boot_image = OLD_NAME
        self.versions = {OLD_NAME: version}
        self.files = {OLD_NAME: 290000}
        self.md5 = {}
        self.sha256 = {}
        self.free = 39_845_888
        self.up = True
        self.reload_at = 0.0
        self.pending = None
        self.commands: List[str] = []
        self.neighbors: List[str] = []

    def tick(self) -> None:
        if not self.up and time.time() >= self.reload_at:
            img = self.pending
            if img in self.versions:
                self.version = self.versions[img]
                self.running_image = img
            self.up = True

    def command(self, line: str) -> str:
        c = line.strip()
        low = c.lower()
        if not c:
            return ""
        if low in ("no boot system", "write memory", "reload") or low.startswith("boot system flash:"):
            self.commands.append(c)

        if low.startswith("show version | include version"):
            return ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
                    "Version %s, RELEASE SOFTWARE (fc3)\n" % self.version)
        if low == "show version":
            return ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
                    "Version %s, RELEASE SOFTWARE (fc3)\n\n"
                    "cisco WS-C2960X-24TS-L (APM86XXX) processor (revision G0) "
                    "with 524288K bytes of memory.\n"
                    "Model number                    : WS-C2960X-24TS-L\n"
                    'System image file is "flash:/%s"\n' % (self.version, self.running_image))
        if low.startswith("show boot"):
            return "BOOT path-list      : flash:/%s\n" % self.boot_image
        if low.startswith("show lldp neighbors"):
            blocks = []
            for index, name in enumerate(self.neighbors):
                peer = next((sim for sim in REG.values()
                             if sim.hostname == name or sim.hostname == name.split(".")[0]), None)
                address = "Management Address: %s\n" % peer.ip if peer else ""
                blocks.append("Local Intf: Gi1/0/%d\nPort id: Gi1/0/%d\nSystem Name: %s\n%s"
                              % (index + 1, index + 2, name, address))
            return "\n".join(blocks)
        if low.startswith("show cdp neighbors"):
            blocks = []
            for index, name in enumerate(self.neighbors):
                blocks.append("Device ID: %s\nInterface: GigabitEthernet1/0/%d, "
                              "Port ID (outgoing port): GigabitEthernet1/0/%d\n"
                              % (name, index + 1, index + 2))
            return "\n".join(blocks)
        if low.startswith("show power inline"):
            return "Available:370.0(w)  Used:34.2(w)  Remaining:335.8(w)\n"
        if low.startswith("show mac address-table count"):
            return "Total Mac Addresses for this criterion: 12\n"
        if low == "show switch":
            return "% Invalid input detected at '^' marker.\n"
        if low.startswith("dir flash:"):
            arg = c[len("dir flash:"):].strip()
            if arg.lower().startswith("| include"):
                name = arg.split("include", 1)[1].strip()
                return ("   %d  Nov 29 2026 10:00:00  %s\n" % (self.files[name], name)) \
                    if name in self.files else ""
            if arg:
                name = arg.lstrip("/").strip()
                return ("Directory of flash:/\n\n  123  -rw-  %d  Nov 29 2026 "
                        "10:00:00  %s\n\n" % (self.files[name], name)) if name in self.files \
                    else "% Error opening flash:/%s\n" % name
            listing = "\n".join(
                "  %d  -rw-  %d  Nov 29 2026 10:00:00  %s" % (index + 1, size, name)
                for index, (name, size) in enumerate(self.files.items()))
            return ("Directory of flash:/\n\n%s\n\n128000000 bytes total "
                    "(%d bytes free)\n" % (listing, self.free))
        if low.startswith("verify /sha256"):
            name = c.split("flash:", 1)[1].strip()
            digest = self.sha256.get(name)
            if not digest:
                source = os.path.join(str(orch.FIRMWARE_DIR), name)
                if os.path.isfile(source):
                    with open(source, "rb") as handle:
                        digest = hashlib.sha256(handle.read()).hexdigest()
            if not digest:
                return "%%Error opening flash:/%s\n" % name
            return "Done!\n = %s\n" % digest
        if low.startswith("verify /md5"):
            name = c.split("flash:", 1)[1].strip()
            digest = self.md5.get(name)
            if not digest:
                return "%%Error opening flash:/%s\n" % name
            return "%%%%%%%%%%%%%%Done!\n = %s\n" % digest
        if low == "show privilege":
            return "Current privilege level is 15\n"
        if low == "show clock":
            return "Clock is not set\n"
        if low.startswith("show ip interface brief"):
            return ("Vlan1                  10.0.0.1      YES NVRAM  up     up\n"
                    "GigabitEthernet1/0/1   unassigned    YES unset  up     up\n")
        if low.startswith("show running-config | include ^ip http"):
            return ""
        if low.startswith("show running-config | include ^tftp-server"):
            return ""
        if low.startswith("show running-config | include ^ip scp server"):
            return ""
        if low.startswith("show running-config | section line vty"):
            return "line vty 0 4\n exec-timeout 10 0\n"
        if low == "show running-config":
            return "!\nhostname %s\n!\nend" % self.hostname
        if low == "configure terminal" or low == "end":
            return ""
        if low == "no boot system":
            self.boot_image = ""
            return ""
        if low.startswith("boot system flash:"):
            self.boot_image = c.split("flash:", 1)[1].strip()
            return ""
        if low.startswith("copy tftp://"):
            url = c[len("copy "):].split(" flash:", 1)[0]
            dest = c.split(" flash:", 1)[1].strip()
            body = url[len("tftp://"):]
            hostport, _, fname = body.partition("/")
            host, port = hostport, 69
            if ":" in hostport:
                host, port_s = hostport.rsplit(":", 1)
                port = int(port_s)
            data = tftp_get(host, port, fname)
            self.files[dest] = len(data)
            self.md5[dest] = hashlib.md5(data).hexdigest()
            self.sha256[dest] = hashlib.sha256(data).hexdigest()
            self.versions[dest] = orch.CLASSIC_TARGET_VERSION
            return ("Accessing tftp://%s/%s...\nLoading %s from %s: !!!\n[OK]\n\n"
                    "%d bytes copied in 1.0 secs\n" % (hostport, fname, fname, host, len(data)))
        if low.startswith("copy ftp://"):
            import ftplib
            url = c[len("copy "):].split(" flash:", 1)[0]
            dest = c.split(" flash:", 1)[1].strip()
            body = url[len("ftp://"):]
            creds, _, rest = body.rpartition("@")
            user, _, password = creds.partition(":")
            hostport, _, fname = rest.partition("/")
            host, port = hostport, 21
            if ":" in hostport:
                host, port_s = hostport.rsplit(":", 1)
                port = int(port_s)
            client = ftplib.FTP()
            client.connect(host, port, timeout=10)
            client.login(user, password)
            client.voidcmd("TYPE I")
            buf = bytearray()
            client.retrbinary("RETR " + fname, buf.extend)
            try:
                client.quit()
            except Exception:
                pass
            data = bytes(buf)
            self.files[dest] = len(data)
            self.md5[dest] = hashlib.md5(data).hexdigest()
            self.sha256[dest] = hashlib.sha256(data).hexdigest()
            self.versions[dest] = orch.CLASSIC_TARGET_VERSION
            return ("Accessing ftp://%s/%s...\n[OK]\n\n%d bytes copied in 1.0 secs\n"
                    % (hostport, fname, len(data)))
        if low.startswith("delete /force flash:"):
            name = c.split("flash:", 1)[1].strip()
            size = self.files.pop(name, 0)
            self.free += size
            self.md5.pop(name, None)
            self.versions.pop(name, None)
            return "Delete filename [%s]? \nDelete flash:%s? [confirm]" % (name, name)
        if low.startswith("install rollback"):
            return "Rollback to committed successful\n"
        if low == "write memory":
            return "Building configuration...\n[OK]\n"
        if low == "reload":
            return "Proceed with reload? [confirm]\n"
        if low.startswith("clock set") or low.startswith("exec-timeout") or low.startswith("line vty"):
            return ""
        if low.startswith("no ip ssh server algorithm"):
            return ""
        return ""


REG: Dict[str, Sim] = {}


class FakeConn:
    def __init__(self, sim: Sim):
        self.sim = sim
        self.buf = ""
        self.closed = False
        self.confirm_reload = False

    def write_channel(self, data: str) -> None:
        if self.closed:
            raise ConnectionResetError("channel closed")
        for raw in data.splitlines():
            line = raw.strip()
            if not line:
                if self.confirm_reload:
                    self.confirm_reload = False
                    self.buf += "%SYS-5-RELOAD: Reload requested by console.\n"
                    self.sim.pending = self.sim.boot_image
                    self.sim.up = False
                    self.sim.reload_at = time.time() + 0.3
                continue
            self.buf += self.sim.command(line)
            if line.lower() == "reload":
                self.confirm_reload = True
        self.buf += "\n%s#" % self.sim.hostname

    def read_channel(self) -> str:
        out, self.buf = self.buf, ""
        return out

    def send_command(self, cmd: str, **kwargs: Any) -> str:
        self.buf = ""
        self.write_channel(cmd + "\n")
        return self.read_channel()

    def disconnect(self) -> None:
        self.closed = True

    def is_alive(self) -> bool:
        return (not self.closed) and self.sim.up

    def find_prompt(self) -> str:
        return "%s#" % self.sim.hostname

    def enable(self) -> None:
        return None


def fake_ping(ip: str, timeout_ms: int = 0) -> bool:
    sim = REG[ip]
    sim.tick()
    return sim.up


def fake_ssh_port(ip: str, timeout: int = 5) -> bool:
    sim = REG[ip]
    sim.tick()
    return sim.up


def fake_connect(ip: str, host: str, user: str, pw: str, enable_pw: str = "",
                 fast: bool = False, timeout: int = 0) -> Any:
    sim = REG[ip]
    sim.tick()
    if not sim.up:
        raise ConnectionError("connection refused")
    return FakeConn(sim)


def fake_reachable(ip: str, attempts: int = 2, gap: float = 2.0) -> bool:
    sim = REG[ip]
    sim.tick()
    return sim.up


def fake_transfer_scp(dev: Any, user: str, pw: str, fw_file: str,
                      *args: Any, **kwargs: Any) -> Dict[str, Any]:
    sim = REG[dev.ip]
    sim.files[fw_file] = len(FW_BYTES)
    sim.md5[fw_file] = FW_MD5
    sim.sha256[fw_file] = hashlib.sha256(FW_BYTES).hexdigest()
    sim.versions[fw_file] = orch.CLASSIC_TARGET_VERSION
    return {"ok": True, "bytes": len(FW_BYTES), "local_size": len(FW_BYTES), "seconds": 0.2}


# fast timings so a simulated reload takes seconds, not minutes
orch.PROMPT_QUIET_SEC = 0.05
orch.POST_REBOOT_SETTLE_SEC = 0
orch.POST_REBOOT_DELAY_SEC = 0.05
orch.POST_REBOOT_MAX_ATTEMPTS = 40
orch.POST_REBOOT_SSH_WAIT_SEC = 10
orch.PING_DOWN_TIMEOUT_SEC = 2
orch.PING_DOWN_POLL_SEC = 0.05
orch.PING_UP_TIMEOUT_SEC = 5
orch.PING_UP_POLL_SEC = 0.05
orch.RECONNECT_DELAY_SEC = 0.05

orch._real_do_connect = orch.do_connect

orch._ping_once = fake_ping
orch.ssh_port_open = fake_ssh_port
orch.ssh_reachable = fake_reachable
orch.do_connect = fake_connect
orch._drain_and_answer_prompts = lambda conn, seconds=5.0: ""
orch.fix_clock_drift = lambda conn, host: False

REG["192.0.2.31"] = Sim("SMOKE-SW1", "192.0.2.31")
REG["192.0.2.32"] = Sim("SMOKE-SW2", "192.0.2.32")
REG["192.0.2.33"] = Sim("SMOKE-SW3", "192.0.2.33")

# a two-device site for the LLDP topology check
(TMP / "locations" / "Topo.txt").write_text(
    "TOPO-CORE-SW=192.0.2.41\nTOPO-ACC-SW1=192.0.2.42\n", encoding="utf-8")
_top_core = Sim("TOPO-CORE-SW", "192.0.2.41")
_top_core.neighbors = ["TOPO-ACC-SW1"]
_top_acc = Sim("TOPO-ACC-SW1", "192.0.2.42")
_top_acc.neighbors = ["TOPO-CORE-SW"]
REG["192.0.2.41"] = _top_core
REG["192.0.2.42"] = _top_acc


# ---------------------------------------------------------------------------
#  HTTP helpers
# ---------------------------------------------------------------------------
SERVER = dash.build_server("127.0.0.1", 0)
PORT = SERVER.server_address[1]
BASE_URL = "http://127.0.0.1:%d" % PORT
threading.Thread(target=SERVER.serve_forever, name="smoke-server", daemon=True).start()


def http(method: str, path: str, body: Any = None) -> Tuple[int, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE_URL + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def jget(path: str) -> Dict[str, Any]:
    code, raw = http("GET", path)
    return json.loads(raw.decode())


def jpost(path: str, body: Any) -> Tuple[int, Dict[str, Any]]:
    code, raw = http("POST", path, body)
    return code, json.loads(raw.decode())


def wait_run(timeout: float = 300.0) -> bool:
    deadline = time.time() + timeout
    time.sleep(0.4)
    while time.time() < deadline:
        data = jget("/api/summary")
        if not data.get("run", {}).get("active"):
            return True
        time.sleep(0.4)
    return False


# ---------------------------------------------------------------------------
#  Checks
# ---------------------------------------------------------------------------
def check_navigation() -> str:
    code, raw = http("GET", "/")
    html = raw.decode("utf-8")
    if code != 200:
        return "index returned %s" % code
    routes = set(re.findall(r'data-route="([a-z]+)"', html))
    pages = set(re.findall(r'data-page="([a-z]+)"', html))
    expected = {"overview", "fleet", "upgrade", "transfers", "models",
                "configs", "compliance", "map", "logs", "settings"}
    if routes != expected:
        return "nav routes %s" % sorted(routes)
    if pages != expected:
        return "page sections %s" % sorted(pages)

    _, js = http("GET", "/static/app.js")
    js_text = js.decode("utf-8")
    used = set(re.findall(r'\$\("#([A-Za-z0-9_-]+)"\)', js_text))
    present = set(re.findall(r'id="([A-Za-z0-9_-]+)"', html))
    # ids the page creates on the fly inside a modal
    dynamic = {"restore-go", "import-apply", "tool-body", "tool-check",
               "tool-rollback", "tool-clean", "tool-rb-go", "tool-clean-go"}
    missing = sorted(used - present - dynamic)
    if missing:
        return "app.js references missing ids: %s" % ", ".join(missing)
    if not js_text.strip() or "TITLES" not in js_text:
        return "app.js did not load"
    return True


def check_static() -> str:
    for name in ("style.css", "app.js"):
        code, raw = http("GET", "/static/" + name)
        if code != 200 or len(raw) < 500:
            return "%s -> %s (%d bytes)" % (name, code, len(raw))
    return True


def check_health() -> str:
    h = jget("/api/health")
    if not h.get("ok"):
        return "health not ok"
    if h.get("orchestrator") != orch.VERSION:
        return "orchestrator version mismatch"
    if not h.get("tftp_available"):
        return "tftp module not available"
    # pscp is optional (SFTP is the primary path and the repo does not
    # redistribute PuTTY), so only require that the field is reported.
    if "pscp" not in h or not h.get("pscp_path"):
        return "pscp status missing from health"
    return True


def check_models_builtin() -> str:
    d = jget("/api/models")
    prefixes = {m["prefix"] for m in d["models"]}
    if "WS-C2960X" not in prefixes:
        return "WS-C2960X missing from catalogue"
    row = next(m for m in d["models"] if m["prefix"] == "WS-C2960X")
    if row["version"] != orch.CLASSIC_TARGET_VERSION:
        return "unexpected classic target %s" % row["version"]
    return True


def check_model_crud() -> str:
    code, data = jpost("/api/models", {
        "prefix": "C9999SMOKE", "version": "17.9.1",
        "image": "c9999-smoke.bin", "family": "full",
    })
    if code != 200:
        return "add failed: %s" % data.get("error")
    d = jget("/api/models")
    row = next((m for m in d["models"] if m["prefix"] == "C9999SMOKE"), None)
    if not row or row["version"] != "17.9.1":
        return "added model not returned"
    if not row["custom"]:
        return "added model not flagged custom"

    code, raw = http("DELETE", "/api/models/C9999SMOKE")
    if code != 200:
        return "delete failed: %s" % raw.decode()[:80]
    d = jget("/api/models")
    if any(m["prefix"] == "C9999SMOKE" for m in d["models"]):
        return "model still present after delete"
    return True


def check_settings() -> str:
    code, data = jpost("/api/settings", {
        "base": str(TMP), "method": "tftp", "tftp_port": 6971,
        "verify_hash": True, "user": "smoke", "password": "smoke",
        "one_shot": False,
    })
    if code != 200:
        return "settings save failed: %s" % data.get("error")
    s = jget("/api/settings")
    if s.get("base") != str(TMP):
        return "base not applied"
    if s.get("method") != "tftp":
        return "method not applied"
    return True


def check_firmware_upload() -> str:
    name = "c9999-upload-test.bin"
    payload = os.urandom(5000)
    req = urllib.request.Request(
        BASE_URL + "/api/firmware/upload?name=" + name,
        data=payload, method="POST",
        headers={"Content-Type": "application/octet-stream"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            d = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return "upload HTTP %s: %s" % (exc.code, exc.read().decode()[:80])
    if not d.get("ok"):
        return "upload rejected"
    if d.get("md5") != hashlib.md5(payload).hexdigest():
        return "md5 mismatch after upload"
    path = TMP / "firmware" / name
    if not path.is_file() or path.stat().st_size != len(payload):
        return "file not written correctly"
    listing = jget("/api/firmware")
    if not any(f["name"] == name for f in listing.get("files", [])):
        return "uploaded file not listed"
    code, raw = http("DELETE", "/api/firmware/" + name)
    if code != 200:
        return "delete failed: %s" % raw.decode()[:80]
    if path.exists():
        return "file still on disk after delete"
    return True


def check_locations() -> str:
    d = jget("/api/locations")
    names = {l["name"] for l in d["locations"]}
    if "Smoke" not in names:
        return "Smoke location missing: %s" % names
    one = jget("/api/locations/Smoke")
    if not one["devices"] or one["devices"][0]["ip"] != "192.0.2.31":
        return "location devices wrong"
    return True


def check_validate() -> str:
    # the self-tests inspect do_connect() source; use the real one, not the fake
    saved = orch.do_connect
    orch.do_connect = orch._real_do_connect
    try:
        code, d = jpost("/api/validate", {})
    finally:
        orch.do_connect = saved
    if code != 200:
        return d.get("error", "validate failed")
    if not d.get("ok") or d.get("passed") != d.get("total") or d.get("total", 0) < 30:
        return "%s/%s passed | %s" % (d.get("passed"), d.get("total"),
                                      " ; ".join(d.get("output") or []))
    return True


def check_tftp_server() -> str:
    code, d = jpost("/api/tftp/start", {"host": "127.0.0.1", "port": 6971})
    if code != 200:
        return d.get("error", "start failed")
    time.sleep(0.2)
    data = tftp_get("127.0.0.1", 6971, FW_NAME)
    if data != FW_BYTES:
        return "downloaded %d bytes, expected %d" % (len(data), len(FW_BYTES))
    if hashlib.md5(data).hexdigest() != FW_MD5:
        return "md5 mismatch"
    time.sleep(0.3)
    status = jget("/api/tftp")
    if not status.get("running") or status.get("completed", 0) < 1:
        return "server status wrong after transfer"
    code, _ = jpost("/api/tftp/stop", {})
    if code != 200:
        return "stop failed"
    return True


def check_scan() -> str:
    code, d = jpost("/api/scan", {"locations": ["Smoke"]})
    if code != 200:
        return d.get("error", "scan failed")
    row = (d.get("devices") or [{}])[0]
    if row.get("model") != "WS-C2960X-24TS-L":
        return "model parsed as %r" % row.get("model")
    if row.get("version") != "15.2(7)E6":
        return "version parsed as %r" % row.get("version")
    if row.get("target") != orch.CLASSIC_TARGET_VERSION:
        return "target %r" % row.get("target")
    if row.get("on_target"):
        return "E6 reported as on target"
    return True


def check_run_scp() -> str:
    orch.TRANSFER_METHOD = "scp"
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {"locations": ["Smoke"], "method": "scp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "run did not finish"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "SMOKE-SW1"), None)
    if not rec:
        return "no record for SMOKE-SW1"
    if rec["status"] != "DONE":
        return "status %s: %s" % (rec["status"], rec["error"])
    if rec["post_version"] != orch.CLASSIC_TARGET_VERSION:
        return "post version %s" % rec["post_version"]
    return True


def check_run_tftp() -> str:
    # restore the real transfer path; the switch pulls over TFTP
    orch.transfer_firmware = orch._real_transfer_firmware
    orch.TFTP_PORT = 6971
    orch.TFTP_SERVER_IP = "127.0.0.1"
    orch.TFTP_DEADLINE_SEC = 60
    code, d = jpost("/api/run", {"locations": ["Smoke2"], "method": "tftp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "run did not finish"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "SMOKE-SW2"), None)
    if not rec:
        return "no record for SMOKE-SW2"
    if rec["status"] != "DONE":
        return "status %s: %s" % (rec["status"], rec["error"])
    if rec["post_version"] != orch.CLASSIC_TARGET_VERSION:
        return "post version %s" % rec["post_version"]
    sim = REG["192.0.2.32"]
    if FW_NAME not in sim.files:
        return "image not on simulated flash"
    return True


def check_summary() -> str:
    # live state resets at the start of every run, so give this check its own
    orch.transfer_firmware = fake_transfer_scp
    code, start = jpost("/api/run", {"locations": ["Smoke", "Smoke2"], "method": "scp",
                                     "dry_run": False, "verify_hash": True})
    if code != 200:
        return start.get("error", "run failed to start")
    if not wait_run():
        return "summary run did not finish"
    d = jget("/api/summary")
    s = jget("/api/state")
    if "agents" not in s or "transfer_slots" not in (s.get("agents") or {}):
        return "state did not report agent counts"
    rows = {r["key"]: r for r in s["rows"]}
    for host in ("SMOKE-SW1", "SMOKE-SW2"):
        row = rows.get(host)
        if not row:
            return "%s missing from live rows" % host
        if row.get("phase") != "DONE":
            return "%s phase %s" % (host, row.get("phase"))
        if not row.get("ip") or not row.get("label"):
            return "%s row incomplete" % host
    if d.get("records_done", 0) < 2:
        return "records_done %s" % d.get("records_done")
    stale = [key for key in rows if key.startswith("Switch_192.0.2.8")]
    if stale:
        return "stale rows from a previous run: %s" % sorted(stale)
    return True


def check_report_paths() -> str:
    """A crafted location name must not write reports outside reports/."""
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {
        "devices": [{"hostname": "SMOKE-SW1", "ip": "192.0.2.31",
                     "location": "../escape"}],
        "method": "scp", "dry_run": True, "verify_hash": False})
    if code != 200:
        return d.get("error", "dry-run failed to start")
    if not wait_run():
        return "dry-run did not finish"
    outside = list(TMP.glob("*escape*"))
    if outside:
        return "report escaped reports/: %s" % outside[0].name
    if not list((TMP / "reports").glob("*escape*")):
        return "report not written at all"
    return True


def check_skip_on_target() -> str:
    """A switch already on the target must not be transferred or reloaded."""
    calls = {"n": 0}
    real = orch.transfer_firmware

    def _must_not_run(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        calls["n"] += 1
        return {"ok": False, "error": "transfer must not run for an on-target switch"}

    orch.transfer_firmware = _must_not_run
    try:
        code, d = jpost("/api/run", {"locations": ["Smoke"], "method": "scp",
                                     "dry_run": False, "verify_hash": True})
        if code != 200:
            return d.get("error", "run failed to start")
        if not wait_run():
            return "on-target run did not finish"
    finally:
        orch.transfer_firmware = real
    if calls["n"]:
        return "on-target switch was sent to transfer"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "SMOKE-SW1"), None)
    if not rec:
        return "no record for SMOKE-SW1"
    if rec["status"] != "DONE":
        return "status %s: %s" % (rec["status"], rec["error"])
    if rec.get("stage") != "VERIFIED":
        return "stage %s, expected VERIFIED" % rec.get("stage")
    return True


def check_approval_and_window() -> str:
    stop = time.strftime("%H:%M", time.localtime(time.time() + 120))
    jpost("/api/settings", {"require_approval": True,
                            "approval_password": "approve-me",
                            "window_enabled": True, "window_stop": stop})
    try:
        code, d = jpost("/api/run", {"locations": ["Smoke2"], "method": "scp",
                                     "dry_run": True, "verify_hash": False})
        if code != 403:
            return "run without approval -> HTTP %s (expected 403)" % code
        code, d = jpost("/api/run", {"locations": ["Smoke2"], "method": "scp",
                                     "dry_run": True, "approval": "wrong"})
        if code != 403:
            return "wrong approval -> HTTP %s (expected 403)" % code
        code, d = jpost("/api/run", {"locations": ["Smoke2"], "method": "scp",
                                     "dry_run": True, "approval": "approve-me"})
        if code != 200:
            return d.get("error", "approved run failed to start")
        if not wait_run():
            return "approved run did not finish"
        summary = jget("/api/summary")
        if not (summary.get("run") or {}).get("stop_at"):
            return "change window deadline not set"
    finally:
        jpost("/api/settings", {"require_approval": False, "window_enabled": False})
    return True


def check_resume() -> str:
    reports = TMP / "reports"
    reports.mkdir(exist_ok=True)
    fake = reports / "Resume_20990101_000000.json"
    fake.write_text(json.dumps({"run_id": "20990101_000000", "devices": [
        {"hostname": "SMOKE-SW1", "ip": "192.0.2.31", "location": "Smoke",
         "status": "FAILED", "model": "WS-C2960X-24TS-L"}]}), encoding="utf-8")
    try:
        code, d = jpost("/api/run/resume", {"method": "scp", "dry_run": True})
        if code != 200:
            return d.get("error", "resume failed to start")
        if d.get("resumed_run") != "20990101_000000":
            return "resumed run %s" % d.get("resumed_run")
        if d.get("devices") != 1:
            return "resumed %s device(s)" % d.get("devices")
        if not wait_run():
            return "resume run did not finish"
    finally:
        try:
            fake.unlink()
        except OSError:
            pass
    return True


def check_excel_report() -> str:
    code, d = jpost("/api/report/excel", {})
    if code != 200:
        return d.get("error", "excel export failed")
    path = Path(str(d.get("path") or ""))
    if not path.is_file():
        return "workbook not written"
    try:
        import openpyxl
        wb = openpyxl.load_workbook(str(path), read_only=True)
        if not wb.sheetnames:
            return "workbook has no sheets"
        wb.close()
    except Exception as exc:
        return "workbook unreadable: %s" % exc
    if not d.get("name"):
        return "no download name returned"
    return True


def check_kit_export() -> str:
    kit = TMP / "sitekit"
    kit.mkdir(exist_ok=True)
    code, d = jpost("/api/kit/export", {"folder": str(kit), "location": "Smoke"})
    if code != 200:
        return d.get("error", "kit export failed")
    names = {item.get("name") for item in d.get("files") or []}
    if "Smoke.txt" not in names:
        return "location file not copied"
    local_images = list((TMP / "firmware").glob("*.bin"))
    if local_images and not any(str(n).lower().endswith(".bin") for n in names):
        return "no image copied"
    if not (kit / "SHA256SUMS.txt").is_file():
        return "checksums missing"
    return True


def check_site_audit() -> str:
    """The audit is read-only and the diagnostics list explains failures."""
    code, d = jpost("/api/audit", {"locations": ["Topo"]})
    if code != 200:
        return d.get("error", "audit failed")
    rows = d.get("rows") or []
    if len(rows) != 2:
        return "audit returned %d row(s)" % len(rows)
    core = next((r for r in rows if r["hostname"] == "TOPO-CORE-SW"), None)
    if core is None:
        return "audit lost the core switch"
    if not core.get("model"):
        return "audit did not read the model"
    if core.get("on_target") is None:
        return "audit did not decide on-target"
    sim = REG.get("192.0.2.41")
    if sim is not None and any("configure" in cmd.lower() for cmd in sim.commands):
        return "audit entered configuration mode"
    code, x = jpost("/api/audit/excel", {})
    if code != 200:
        return x.get("error", "audit excel failed")
    if not Path(str(x.get("path") or "")).is_file():
        return "audit workbook not written"
    fake = TMP / "reports" / "Diag_20990102_000000.json"
    fake.write_text(json.dumps({"run_id": "20990102_000000", "devices": [
        {"hostname": "Switch_192.0.2.31", "ip": "192.0.2.31", "location": "Smoke",
         "status": "FAILED", "error": "unreachable on tcp/22"}]}), encoding="utf-8")
    try:
        diag = jget("/api/diagnostics")
    finally:
        try:
            fake.unlink()
        except OSError:
            pass
    devices = diag.get("devices") or []
    if not devices:
        return "diagnostics is empty with a failed device on record"
    if devices[0].get("cause") != "No SSH answer":
        return "diagnosis cause %r" % devices[0].get("cause")
    if not devices[0].get("action"):
        return "diagnosis has no next step"
    return True


def check_config_upload() -> str:
    import ftplib
    import io
    import socket
    import struct
    from ftp_server import FtpServeServer
    from tftp_server import TFTPServer, OP_WRQ, OP_DATA, OP_ACK

    incoming = TMP / "backups" / "incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    port = 2126
    server = FtpServeServer(str(TMP / "firmware"), "collector", "secret",
                            host="127.0.0.1", port=port, upload_dir=str(incoming))
    server.start()
    try:
        client = ftplib.FTP()
        client.connect("127.0.0.1", server.port, timeout=10)
        client.login("collector", "secret")
        payload = b"Building configuration...\nhostname TEST\nversion 17.18\nend\n"
        client.storbinary("STOR ftp_test.cfg", io.BytesIO(payload))
        client.quit()
        target = incoming / "ftp_test.cfg"
        if not target.is_file() or target.read_bytes() != payload:
            return "FTP upload did not land"
        try:
            client = ftplib.FTP()
            client.connect("127.0.0.1", server.port, timeout=10)
            client.login("collector", "secret")
            client.storbinary("STOR hack.bin", io.BytesIO(b"x"))
            client.quit()
            return "FTP accepted a .bin upload"
        except ftplib.error_perm:
            pass
    finally:
        server.stop()

    tport = 6969
    tftp = TFTPServer(str(TMP / "firmware"), host="127.0.0.1", port=tport,
                      upload_dir=str(incoming))
    tftp.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        body = b"Building configuration...\nhostname TFTP\nend\n"
        request = struct.pack("!H", OP_WRQ) + b"tftp_test.cfg\x00octet\x00"
        sock.sendto(request, ("127.0.0.1", tport))
        ack, peer = sock.recvfrom(1024)
        if struct.unpack("!H", ack[:2])[0] != OP_ACK or ack[2:4] != b"\x00\x00":
            return "TFTP WRQ was not acknowledged"
        sock.sendto(struct.pack("!HH", OP_DATA, 1) + body, peer)
        ack, _peer = sock.recvfrom(1024)
        if struct.unpack("!HH", ack[:4])[0] != OP_ACK:
            return "TFTP data was not acknowledged"
    finally:
        sock.close()
        tftp.stop()
    target = incoming / "tftp_test.cfg"
    for _ in range(20):
        if target.is_file() and target.stat().st_size:
            break
        time.sleep(0.2)
    if not target.is_file() or target.read_bytes() != body:
        return "TFTP upload did not land"
    return True


def check_release_and_inventory() -> str:
    d = jget("/api/releases")
    releases = (d or {}).get("releases") or []
    if not releases:
        return "no releases listed"
    if not any("version" in rel for rel in releases):
        return "release entries have no version"
    folder = TMP / "locations"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "AuditAdd.txt"
    target.write_text("SEED-SW=192.0.2.210\n", encoding="utf-8")
    try:
        code, d = jpost("/api/inventory/add",
                        {"location": "AuditAdd", "hostname": "NEW-SW", "ip": "192.0.2.211"})
        if code != 200:
            return d.get("error", "add failed")
        text = target.read_text(encoding="utf-8")
        if "NEW-SW=192.0.2.211" not in text:
            return "device not written to the location file"
        code, d = jpost("/api/inventory/add",
                        {"location": "AuditAdd", "hostname": "NEW-SW", "ip": "192.0.2.211"})
        if code != 409:
            return "duplicate add returned %s" % code
        code, d = jpost("/api/inventory/add",
                        {"location": "AuditAdd", "hostname": "BAD", "ip": "not-an-ip"})
        if code != 400:
            return "bad ip returned %s" % code
    finally:
        try:
            target.unlink()
        except OSError:
            pass
    return True


def check_device_controls() -> str:
    code, d = jpost("/api/device/retry", {})
    if code != 400:
        return "retry without a device returned %s" % code
    code, d = jpost("/api/device/cancel", {})
    if code != 400:
        return "cancel without a key returned %s" % code
    code, d = jpost("/api/device/cancel", {"key": "Switch_192.0.2.31"})
    if code != 409:
        return "cancel with no active run returned %s" % code
    s = jget("/api/settings")
    if "one_shot" not in s:
        return "one_shot setting missing"
    return True


def check_logs() -> str:
    d = jget("/api/logs?since=0")
    if not d.get("events"):
        return "no events captured"
    levels = {e["level"] for e in d["events"]}
    if "INFO" not in levels:
        return "no INFO events"
    return True


def check_map() -> str:
    code, d = jpost("/api/map", {"locations": ["Topo"]})
    if code != 200:
        return d.get("error", "map failed")
    nodes = {node["id"]: node for node in d.get("nodes", [])}
    if "TOPO-CORE-SW" not in nodes or "TOPO-ACC-SW1" not in nodes:
        return "nodes missing from map"
    if not d.get("edges"):
        return "no links in map"
    edge = d["edges"][0]
    if not edge.get("local_port") or not edge.get("remote_port"):
        return "link ports missing"
    if edge.get("via") not in ("lldp", "cdp", "both"):
        return "link source missing: %s" % edge.get("via")
    links = d.get("links") or []
    if len(links) != 1:
        return "managed links %d (CDP/LLDP not merged)" % len(links)
    link = links[0]
    if not link.get("a_port") or not link.get("b_port"):
        return "merged link ports missing"
    if link.get("via") != "both":
        return "merged link source %s" % link.get("via")
    plan = d.get("plan") or {}
    order = plan.get("order") or []
    if order[:1] != ["TOPO-ACC-SW1"] or order[-1:] != ["TOPO-CORE-SW"]:
        return "plan order %s" % order
    if len(plan.get("waves") or []) != 2:
        return "plan waves %d" % len(plan.get("waves") or [])
    if not plan.get("warnings"):
        return "no single-path warning for the core"

    # LLDP advertises an FQDN while the inventory holds the short name
    _top_acc.neighbors = ["TOPO-CORE-SW.Bluestarindia"]
    try:
        fcode, fq = jpost("/api/map", {"locations": ["Topo"]})
    finally:
        _top_acc.neighbors = ["TOPO-CORE-SW"]
    if fcode != 200:
        return fq.get("error", "fqdn map failed")
    if len(fq.get("links") or []) != 1:
        return "fqdn neighbour not resolved (%d links)" % len(fq.get("links") or [])

    # duplicate hostnames must stay separate nodes, like the run table
    dcode, dup = jpost("/api/map", {"devices": [
        {"hostname": "Switch", "ip": "192.0.2.41"},
        {"hostname": "Switch", "ip": "192.0.2.42"}]})
    if dcode != 200:
        return dup.get("error", "duplicate map failed")
    ids = [node["id"] for node in dup.get("nodes") or []]
    if len(ids) != 2 or len(set(ids)) != 2:
        return "duplicate hostnames collapsed: %s" % ids
    labels = [node.get("label", "") for node in dup.get("nodes") or []]
    if not all(label.startswith("Switch · ") for label in labels):
        return "duplicate labels missing: %s" % labels
    if len(dup.get("links") or []) != 1:
        return "duplicate hosts not linked: %d" % len(dup.get("links") or [])
    core = nodes["TOPO-CORE-SW"]
    if not core.get("poe") or core["poe"].get("available") != 370.0:
        return "PoE not parsed"
    if core.get("macs") != 12:
        return "MAC count not parsed"
    if core.get("tier") != 2:
        return "tier %s" % core.get("tier")
    return True


def check_topology_rules() -> str:
    nodes = [
        {"id": "C", "ip": "10.0.0.1", "tier": 2, "label": "C"},
        {"id": "D1", "ip": "10.0.0.2", "tier": 1, "label": "D1"},
        {"id": "D2", "ip": "10.0.0.3", "tier": 1, "label": "D2"},
        {"id": "A1", "ip": "10.0.0.4", "tier": 0, "label": "A1"},
    ]
    links = [
        {"a": "C", "b": "D1", "a_port": "x", "b_port": "y"},
        {"a": "C", "b": "D2", "a_port": "x", "b_port": "y"},
        {"a": "D1", "b": "A1", "a_port": "x", "b_port": "y"},
        {"a": "D2", "b": "A1", "a_port": "x", "b_port": "y"},
    ]
    plan = dash.annotate_topology(nodes, links)
    if plan["order"][0] != "A1" or plan["order"][-1] != "C":
        return "order %s" % plan["order"]
    if not any("one at a time" in text for text in plan["warnings"]):
        return "redundant pair not flagged"
    group = (plan.get("redundant") or [{}])[0]
    if sorted(group.get("switches") or []) != ["D1", "D2"]:
        return "redundant group %s" % plan.get("redundant")
    if not plan["warnings"] or "cuts" not in plan["warnings"][0]:
        return "single-path warning missing"
    return True


def check_compliance() -> str:
    d = jget("/api/compliance")
    if not d.get("catalogue"):
        return "empty catalogue"
    if not any(c["prefix"] == "WS-C2960X" and c["eol"] for c in d["catalogue"]):
        return "2960X not flagged end-of-sale"
    if not d.get("devices"):
        return "no scanned device in compliance"
    return True


def check_preflight() -> str:
    code, d = jpost("/api/preflight", {"locations": ["Smoke"]})
    if code != 200:
        return d.get("error", "preflight failed")
    row = next((m for m in d.get("models", []) if m["prefix"] == "WS-C2960X"), None)
    if row is None:
        return "2960X missing from preflight"
    if not row.get("present"):
        return "image not seen in the firmware folder"
    dev = (d.get("devices") or [{}])[0]
    if dev.get("hostname") != "SMOKE-SW1":
        return "device missing from preflight"
    return True


def check_inventory() -> str:
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Location", "Hostname", "IP Address", "Model"])
    ws.append(["Imported", "IMP-SW1", "192.0.2.99", "C9300-48P"])
    path = TMP / "inventory-test.xlsx"
    wb.save(str(path))
    req = urllib.request.Request(
        BASE_URL + "/api/inventory/inspect?name=inventory-test.xlsx",
        data=path.read_bytes(), method="POST",
        headers={"Content-Type": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        d = json.loads(resp.read().decode())
    locations = d.get("locations") or []
    if not locations or locations[0]["devices"][0]["hostname"] != "IMP-SW1":
        return "workbook not parsed"
    code, applied = jpost("/api/inventory/apply", {"locations": locations})
    if code != 200 or not applied.get("written"):
        return "apply failed"
    written = TMP / "locations" / applied["written"][0]
    if not written.is_file() or "IMP-SW1=192.0.2.99" not in written.read_text():
        return "location file content wrong"
    return True


def check_scp_collector() -> str:
    code, d = jpost("/api/scp/start", {"host": "127.0.0.1", "port": 2029,
                                       "user": "collector", "password": "collecttest"})
    if code != 200:
        return d.get("error", "collector start failed")
    import paramiko
    payload = b"hostname SMOKE\n!\nend\n"
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect("127.0.0.1", port=2029, username="collector",
                       password="collecttest", look_for_keys=False,
                       allow_agent=False, timeout=10)
        chan = client.get_transport().open_session()
        chan.exec_command("scp -t .")
        chan.settimeout(10)
        if chan.recv(1) != b"\x00":
            return "collector did not acknowledge"
        chan.sendall(("C0644 %d collected.cfg\n" % len(payload)).encode())
        if chan.recv(1) != b"\x00":
            return "header rejected"
        chan.sendall(payload)
        chan.sendall(b"\x00")
        if chan.recv(1) != b"\x00":
            return "file not acknowledged"
        chan.sendall(b"\x01")
        try:
            chan.recv(1)
        except Exception:
            pass
        try:
            chan.close()
        except Exception:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass
    time.sleep(0.3)
    target = TMP / "collected" / "collected.cfg"
    if not target.is_file() or target.read_bytes() != payload:
        return "received file missing or different"
    jpost("/api/scp/stop", {})
    return True


def check_config_tools() -> str:
    root = TMP / "backups"
    root.mkdir(exist_ok=True)
    name = "SMOKE-SW1_20260101_000000_pre.cfg"
    text = ("!\nhostname SMOKE-SW1\n!\ninterface Vlan1\n"
            " ip address 10.0.0.1 255.255.255.0\n!\nend\n")
    (root / name).write_text(text, encoding="utf-8")
    code, d = jpost("/api/config/diff", {"hostname": "SMOKE-SW1", "ip": "192.0.2.31",
                                         "backup": name})
    if code != 200:
        return d.get("error", "diff failed")
    if "lines" not in d:
        return "no diff returned"
    code, r = jpost("/api/config/restore", {"hostname": "SMOKE-SW1", "ip": "192.0.2.31",
                                            "backup": name})
    if code != 200 or "count" not in r:
        return r.get("error", "restore dry-run failed")
    if r["count"] < 1:
        return "backup difference not detected"
    listing = jget("/api/backups")
    if not any(f["name"] == name for f in listing.get("files", [])):
        return "backup not listed"
    return True


def check_auth_token() -> str:
    code, _ = jpost("/api/settings", {"auth_token": "smoke-token"})
    if code != 200:
        return "could not set token"
    try:
        urllib.request.urlopen(BASE_URL + "/api/health", timeout=5)
        return "unauthenticated call was allowed"
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            return "expected 401, got %s" % exc.code
    req = urllib.request.Request(BASE_URL + "/api/health",
                                 headers={"X-Auth-Token": "smoke-token"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        if resp.status != 200:
            return "token rejected"
    clear = urllib.request.Request(
        BASE_URL + "/api/settings", data=b'{"auth_token": ""}', method="POST",
        headers={"Content-Type": "application/json", "X-Auth-Token": "smoke-token"})
    urllib.request.urlopen(clear, timeout=5).read()
    return True


def check_agent_settings() -> str:
    code, d = jpost("/api/settings", {"transfer_slots": 4, "install_workers": 8,
                                      "large_slots": 2, "staged_rollout": True,
                                      "one_shot": False})
    if code != 200:
        return d.get("error", "save failed")
    saved = jget("/api/settings")
    if (saved.get("transfer_slots"), saved.get("install_workers"),
            saved.get("large_slots")) != (4, 8, 2):
        return "settings did not persist"
    agents = jget("/api/summary").get("agents", {})
    if agents.get("transfer_slots") != 4 or agents.get("install_workers") != 8:
        return "summary agents %s" % agents
    return True


def check_rollout_plan() -> str:
    code, d = jpost("/api/rollout", {"location": "Smoke",
                                     "assignments": {"SMOKE-SW1": 2}})
    if code != 200:
        return d.get("error", "save failed")
    got = jget("/api/rollout?location=Smoke")
    tiers = {row["hostname"]: row["tier"] for row in got.get("devices", [])}
    if tiers.get("SMOKE-SW1") != 2:
        return "manual tier not applied"
    if got.get("waves", {}).get("core") != 1:
        return "wave counts %s" % got.get("waves")
    return True


def check_topology() -> str:
    code, d = jpost("/api/topology", {"locations": ["Topo"]})
    if code != 200:
        return d.get("error", "topology failed")
    rows = {row["hostname"]: row for row in d.get("devices", [])}
    core = rows.get("TOPO-CORE-SW")
    acc = rows.get("TOPO-ACC-SW1")
    if not core or not acc:
        return "devices missing from topology"
    if core["tier"] != 2:
        return "core tier %s" % core["tier"]
    if acc["tier"] != 1 or acc.get("hops") != 1:
        return "neighbour tier %s hops %s" % (acc["tier"], acc.get("hops"))
    return True


def check_ftp_server() -> str:
    code, d = jpost("/api/ftp/start", {"host": "127.0.0.1", "port": 2121,
                                       "user": "ftpuser", "password": "ftppass"})
    if code != 200:
        return d.get("error", "FTP start failed")
    import ftplib
    client = ftplib.FTP()
    try:
        client.connect("127.0.0.1", 2121, timeout=10)
        client.login("ftpuser", "ftppass")
        client.voidcmd("TYPE I")
        buf = bytearray()
        client.retrbinary("RETR " + FW_NAME, buf.extend)
        try:
            client.quit()
        except Exception:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass
    if bytes(buf) != FW_BYTES:
        return "downloaded bytes differ"
    time.sleep(0.3)
    status = jget("/api/ftp")
    if not status.get("running") or status.get("completed", 0) < 1:
        return "server status wrong after transfer"
    jpost("/api/ftp/stop", {})
    return True


def check_run_ftp() -> str:
    code, d = jpost("/api/settings", {"ftp_port": 2121, "ftp_user": "collector",
                                      "ftp_password": "collecttest"})
    if code != 200:
        return "could not set FTP settings"
    orch.FTP_PORT = 2121
    orch.FTP_SERVER_IP = "127.0.0.1"
    code, d = jpost("/api/run", {"locations": ["Smoke3"], "method": "ftp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "FTP run failed to start")
    if not wait_run():
        return "FTP run did not finish"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "SMOKE-SW3"), None)
    if not rec:
        return "no record for SMOKE-SW3"
    if rec["status"] != "DONE":
        return "status %s: %s" % (rec["status"], rec["error"])
    if rec["post_version"] != orch.CLASSIC_TARGET_VERSION:
        return "post version %s" % rec["post_version"]
    return True


def check_auto_method() -> str:
    """Auto mode: a classic switch must be served over FTP."""
    (TMP / "locations" / "Auto.txt").write_text(
        "AUTO-SW1=192.0.2.71\n", encoding="utf-8")
    REG["192.0.2.71"] = Sim("AUTO-SW1", "192.0.2.71")
    orch.transfer_firmware = orch._real_transfer_firmware
    code, d = jpost("/api/run", {"locations": ["Auto"], "method": "auto",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "auto run failed to start")
    if not wait_run():
        return "auto run did not finish"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "AUTO-SW1"), None)
    if not rec:
        return "no record for AUTO-SW1"
    if rec["status"] != "DONE":
        return "status %s: %s" % (rec["status"], rec["error"])
    if rec.get("post_version") != orch.CLASSIC_TARGET_VERSION:
        return "post version %s" % rec.get("post_version")
    return True


def check_wave_order() -> str:
    """Access must finish before the core wave starts."""
    (TMP / "locations" / "Waves.txt").write_text(
        "WAVE-ACC-SW1=192.0.2.51\nWAVE-CORE-SW=192.0.2.52\n", encoding="utf-8")
    REG["192.0.2.51"] = Sim("WAVE-ACC-SW1", "192.0.2.51")
    REG["192.0.2.52"] = Sim("WAVE-CORE-SW", "192.0.2.52")
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {"locations": ["Waves"], "method": "scp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "wave run did not finish"
    logs = sorted((TMP / "logs").glob("master_*.log"),
                  key=lambda path: path.stat().st_mtime)
    if not logs:
        return "no master log written"
    text = logs[-1].read_text(encoding="utf-8", errors="replace")
    access_at = text.find("access wave")
    core_at = text.find("core wave")
    if access_at < 0 or core_at < 0:
        return "wave markers missing from log"
    if access_at > core_at:
        return "core wave logged before access wave"
    state = jget("/api/state")
    for host in ("WAVE-ACC-SW1", "WAVE-CORE-SW"):
        rec = next((r for r in state["records"] if r["hostname"] == host), None)
        if rec is None or rec["status"] != "DONE":
            return "%s %s" % (host, rec and rec["status"])
    return True


def check_hash_strength() -> str:
    log = TMP / "logs" / "SMOKE-SW1.log"
    if not log.is_file():
        return "no device log"
    text = log.read_text(encoding="utf-8", errors="replace").lower()
    if "sha256 verified" not in text:
        return "hash verification did not use sha256"
    return True


def check_html_report() -> str:
    reports = sorted((TMP / "reports").glob("Smoke_*.html"))
    if not reports:
        return "no html report written"
    text = reports[-1].read_text(encoding="utf-8", errors="replace")
    if "upgrade report" not in text or "SMOKE-SW1" not in text:
        return "html report content wrong"
    return True


def check_auto_purge() -> str:
    """A short-on-space switch frees stale images instead of failing."""
    (TMP / "locations" / "Purge.txt").write_text("PURGE-SW1=192.0.2.71\n",
                                                 encoding="utf-8")
    sim = Sim("PURGE-SW1", "192.0.2.71")
    sim.running_image = "run.bin"
    sim.boot_image = "run.bin"
    sim.versions = {"run.bin": "15.2(7)E6"}
    sim.files = {"run.bin": 10_000_000, "stale.bin": 40_000_000}
    sim.free = 10_000_000
    REG["192.0.2.71"] = sim
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {"locations": ["Purge"], "method": "scp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "purge run did not finish"
    state = jget("/api/state")
    rec = next((r for r in state["records"] if r["hostname"] == "PURGE-SW1"), None)
    if rec is None or rec.get("status") != "DONE":
        return "status %s: %s" % (rec and rec.get("status"), rec and rec.get("error"))
    if "stale.bin" in sim.files:
        return "stale image was not purged"
    if sim.free <= 10_000_000:
        return "flash space was not recovered"
    return True


def check_firmware_name_normalised() -> str:
    payload = b"x" * 4096
    name = urllib.parse.quote("bad name .bin")
    req = urllib.request.Request(BASE_URL + "/api/firmware/upload?name=" + name,
                                 data=payload, method="POST",
                                 headers={"Content-Type": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        d = json.loads(resp.read().decode())
    if d.get("name") != "bad name.bin":
        return "stored as %r" % d.get("name")
    if not (TMP / "firmware" / "bad name.bin").is_file():
        return "file not on disk under the fixed name"
    http("DELETE", "/api/firmware/" + urllib.parse.quote("bad name.bin"))
    return True


def check_ws3650_catalogue() -> str:
    d = jget("/api/models")
    row = next((m for m in d.get("models", []) if m["prefix"] == "WS-C3650"), None)
    if row is None:
        return "WS-C3650 missing from the catalogue"
    if row["version"] != "16.12.14":
        return "target %r" % row["version"]
    return True


def check_scp_push_client() -> str:
    """Our own SCP client must deliver a file to an SCP sink."""
    from scp_server import ScpCollectServer
    root = TMP / "scp_sink"
    root.mkdir(exist_ok=True)
    server = ScpCollectServer(str(root), "pusher", "pushpass",
                              host="127.0.0.1", port=2033)
    server.start()
    try:
        source = TMP / "firmware" / FW_NAME
        result = orch._scp_push("127.0.0.1", "pusher", "pushpass",
                                str(source), FW_NAME, port=2033)
    finally:
        server.stop()
    if not result.get("ok"):
        return result.get("error", "scp push failed")
    received = root / FW_NAME
    if not received.is_file() or received.read_bytes() != FW_BYTES:
        return "received file differs from the source"
    return True


def check_duplicate_hostnames() -> str:
    """Two switches called 'Switch' must stay two distinct rows."""
    (TMP / "locations" / "Dup.txt").write_text(
        "Switch=192.0.2.81\nSwitch=192.0.2.82\n", encoding="utf-8")
    REG["192.0.2.81"] = Sim("Switch", "192.0.2.81")
    REG["192.0.2.82"] = Sim("Switch", "192.0.2.82")
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {"locations": ["Dup"], "method": "scp",
                                 "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "duplicate-name run did not finish"
    state = jget("/api/state")
    rows = state.get("rows", [])
    keys = {row.get("key") for row in rows}
    expected = {"Switch_192.0.2.81", "Switch_192.0.2.82"}
    if not expected.issubset(keys):
        return "state keys %s" % sorted(k for k in keys if k and k.startswith("Switch"))
    labels = {row.get("label") for row in rows}
    if not {"Switch · 81", "Switch · 82"}.issubset(labels):
        return "state labels %s" % sorted(l for l in labels if l)
    if any(not row.get("ip") for row in rows):
        return "state rows missing ip"
    if len(rows) != 2:
        return "%d live row(s) for two devices" % len(rows)
    records = [r for r in state.get("records", []) if r["hostname"] in expected]
    if len(records) != 2:
        return "%d record(s) for two devices" % len(records)
    bad = [(r["hostname"], r["status"]) for r in records if r["status"] != "DONE"]
    if bad:
        return "not done: %s" % bad
    return True


def check_device_selection() -> str:
    """A run with an explicit device list must touch only those switches."""
    (TMP / "locations" / "Pick.txt").write_text(
        "PICK-SW1=192.0.2.61\nPICK-SW2=192.0.2.62\nPICK-SW3=192.0.2.63\n",
        encoding="utf-8")
    for host, ip in (("PICK-SW1", "192.0.2.61"), ("PICK-SW2", "192.0.2.62"),
                     ("PICK-SW3", "192.0.2.63")):
        REG[ip] = Sim(host, ip)
    orch.transfer_firmware = fake_transfer_scp
    code, d = jpost("/api/run", {
        "devices": [{"hostname": "PICK-SW2", "ip": "192.0.2.62", "location": "Pick"}],
        "method": "scp", "dry_run": False, "verify_hash": True})
    if code != 200:
        return d.get("error", "run failed to start")
    if not wait_run():
        return "device-selection run did not finish"
    state = jget("/api/state")
    seen = {row["hostname"] for row in state.get("rows", [])}
    if "PICK-SW2" not in seen:
        return "selected device PICK-SW2 did not run"
    for other in ("PICK-SW1", "PICK-SW3"):
        if other in seen:
            return "%s ran although it was not selected" % other
    rec = next((r for r in state.get("records", []) if r["hostname"] == "PICK-SW2"), None)
    if rec is None or rec.get("status") != "DONE":
        return "PICK-SW2 status %s" % (rec and rec.get("status"))
    if rec.get("location") != "Pick":
        return "location not preserved: %s" % rec.get("location")
    if not list((TMP / "backups" / "Pick" / "192.0.2.62").glob("*_pre.cfg")):
        return "backup not stored under Pick/192.0.2.62"
    return True


def check_add_device() -> str:
    code, d = jpost("/api/locations/Smoke/devices",
                    {"hostname": "SMOKE-ADDED", "ip": "192.0.2.98"})
    if code != 200 or not d.get("added"):
        return d.get("error", "add failed")
    listing = jget("/api/locations/Smoke")
    if not any(dev["hostname"] == "SMOKE-ADDED" for dev in listing.get("devices", [])):
        return "device not present in the location"
    code, duplicate = jpost("/api/locations/Smoke/devices",
                            {"hostname": "SMOKE-ADDED", "ip": "192.0.2.98"})
    if code != 200 or duplicate.get("added"):
        return "duplicate device was accepted"
    return True


def check_live_preflight() -> str:
    code, d = jpost("/api/preflight/live", {
        "devices": [{"hostname": "SMOKE-SW1", "ip": "192.0.2.31", "location": "Smoke"}]})
    if code != 200:
        return d.get("error", "live pre-flight failed")
    row = (d.get("devices") or [{}])[0]
    if row.get("model") != "WS-C2960X-24TS-L":
        return "model %r" % row.get("model")
    if not row.get("image_present"):
        return "firmware image not seen on disk"
    if row.get("space_ok") is not True:
        return "space check %r" % row.get("space_ok")
    commands = row.get("commands") or []
    if "no boot system" not in commands or "write memory" not in commands:
        return "planned commands incomplete"
    return True


def check_rollback_and_clean() -> str:
    device = {"hostname": "SMOKE-SW1", "ip": "192.0.2.31", "location": "Smoke"}
    code, prev = jpost("/api/rollback/preview", {"devices": [device]})
    if code != 200:
        return prev.get("error", "rollback preview failed")
    if prev.get("platform") != "classic":
        return "platform %r" % prev.get("platform")
    if len(prev.get("images") or []) < 2:
        return "expected two images on flash"
    image = prev.get("suggested")
    if not image or not prev.get("can_rollback"):
        return "no rollback image available"
    code, dry = jpost("/api/rollback", {"devices": [device], "image": image})
    if code != 200 or not dry.get("dry_run"):
        return "rollback dry run failed"
    if "boot system flash:%s" % image not in (dry.get("plan") or []):
        return "rollback plan missing boot change"

    code, flash = jpost("/api/flash/preview", {"devices": [device]})
    if code != 200:
        return flash.get("error", "flash preview failed")
    removable = [item for item in flash.get("images", []) if item.get("removable")]
    if not removable:
        return "no removable image reported"
    name = removable[0]["name"]

    code, dry_clean = jpost("/api/flash/clean", {"devices": [device], "images": [name]})
    if code != 200 or not dry_clean.get("dry_run"):
        return "flash clean dry run failed"

    code, cleaned = jpost("/api/flash/clean",
                          {"devices": [device], "images": [name], "confirm": True})
    if code != 200 or name not in (cleaned.get("deleted") or []):
        return "flash delete failed"
    code, after = jpost("/api/flash/preview", {"devices": [device]})
    if any(item["name"] == name for item in after.get("images", [])):
        return "image still present after delete"
    return True


def check_backup_layout() -> str:
    root = TMP / "backups"
    pre = list(root.glob("Smoke/192.0.2.31/*_pre.cfg"))
    post = list(root.glob("Smoke/192.0.2.31/*_post.cfg"))
    if not pre:
        return "no pre snapshot under Smoke/192.0.2.31"
    if not post:
        return "no post snapshot under Smoke/192.0.2.31"
    listing = jget("/api/backups")
    row = next((f for f in listing.get("files", []) if f.get("location") == "Smoke"
                and f.get("ip") == "192.0.2.31"), None)
    if row is None:
        return "listing lost location/ip"
    return True


def check_keepalive_posts() -> str:
    """Several POSTs on one connection must all be parsed correctly."""
    import http.client
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    try:
        for index in range(3):
            body = json.dumps({"x": index})
            connection.request("POST", "/api/tftp/stop", body=body,
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            response.read()
            if response.status != 200:
                return "POST %d on keep-alive -> HTTP %s" % (index + 1, response.status)
        connection.request("GET", "/api/health")
        response = connection.getresponse()
        payload = response.read()
        if response.status != 200:
            return "GET after POSTs -> HTTP %s" % response.status
        if not json.loads(payload).get("ok"):
            return "health not ok after keep-alive"
    finally:
        connection.close()
    return True


def check_security() -> str:
    req = urllib.request.Request(
        BASE_URL + "/api/ftp/stop", data=b"{}", method="POST",
        headers={"Content-Type": "application/json",
                 "Origin": "https://evil.example"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return "cross-origin POST accepted (HTTP %s)" % resp.status
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            return "cross-origin POST -> HTTP %s, expected 403" % exc.code
    req = urllib.request.Request(BASE_URL + "/")
    with urllib.request.urlopen(req, timeout=10) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
    if "nosniff" not in headers.get("x-content-type-options", ""):
        return "missing X-Content-Type-Options"
    if "deny" not in headers.get("x-frame-options", "").lower():
        return "missing X-Frame-Options"

    # DNS rebinding: a foreign Host must be refused even when Origin matches
    req = urllib.request.Request(
        BASE_URL + "/api/ftp/stop", data=b"{}", method="POST",
        headers={"Content-Type": "application/json", "Host": "evil.example",
                 "Origin": "http://evil.example"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return "rebinding Host accepted (HTTP %s)" % resp.status
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            return "foreign Host -> HTTP %s, expected 403" % exc.code

    # a backup path may not leave the backups directory
    evil = TMP / "backups_evil"
    evil.mkdir(exist_ok=True)
    (evil / "canary.cfg").write_text("hostname CANARY\n", encoding="utf-8")
    req = urllib.request.Request(
        BASE_URL + "/api/backups/file?name=../backups_evil/canary.cfg")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if b"CANARY" in resp.read():
                return "backup path traversal read a file outside backups"
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 404):
            return "backup traversal -> HTTP %s" % exc.code

    # a location name may not leave the locations directory
    (TMP / "secret.txt").write_text("CANARY=10.9.9.9\n", encoding="utf-8")
    req = urllib.request.Request(BASE_URL + "/api/locations/..%2Fsecret")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if b"10.9.9.9" in resp.read():
                return "location path traversal read a file outside locations"
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 404):
            return "location traversal -> HTTP %s" % exc.code
    return True


# keep the real SCP transfer for reference before it is replaced
orch._real_transfer_firmware = orch.transfer_firmware

print("\n  Switch Upgrade Console - verification")
print("  ----------------------------------------\n")

check("navigation: 10 routes, all app.js ids exist", check_navigation)
check("static assets served", check_static)
check("health endpoint", check_health)
check("built-in catalogue includes 2960X", check_models_builtin)
check("settings: base + method + credentials", check_settings)
check("transfer agents are configurable", check_agent_settings)
check("firmware upload -> list -> delete", check_firmware_upload)
check("firmware filename normalised", check_firmware_name_normalised)
check("ws-c3650 in catalogue", check_ws3650_catalogue)
check("locations: list and detail", check_locations)
check("model add -> list -> delete", check_model_crud)
check("orchestrator self-tests via API", check_validate)
check("TFTP server: start, real download, stop", check_tftp_server)
check("FTP server: start, real download, stop", check_ftp_server)
check("fleet scan through peek_device", check_scan)
check("rollout plan (manual tiers)", check_rollout_plan)
check("LLDP topology suggestions", check_topology)
check("topology map collection", check_map)
check("connection-safe plan rules", check_topology_rules)
check("compliance view", check_compliance)
check("pre-flight image compatibility", check_preflight)
check("inventory import from Excel", check_inventory)
check("SCP collector receives a file", check_scp_collector)
check("upgrade run - SCP push", check_run_scp)
check("sha256 preferred over md5", check_hash_strength)
check("upgrade run - TFTP pull", check_run_tftp)
check("upgrade run - FTP pull", check_run_ftp)
check("auto transfer chooses FTP for classic", check_auto_method)
check("run only the selected devices", check_device_selection)
check("staged order: access before core", check_wave_order)
check("backups stored by location and IP", check_backup_layout)
check("html report written", check_html_report)
check("auto-purge stale image on low space", check_auto_purge)
check("add a device to a location file", check_add_device)
check("live pre-check: image, space, commands", check_live_preflight)
check("rollback preview and flash cleanup", check_rollback_and_clean)
check("scp push client delivers a file", check_scp_push_client)
check("duplicate hostnames stay separate", check_duplicate_hostnames)
check("summary and live device state", check_summary)
check("on-target switch is skipped", check_skip_on_target)
check("approval gate and change window", check_approval_and_window)
check("resume unfinished devices", check_resume)
check("excel report workbook", check_excel_report)
check("site kit export", check_kit_export)
check("site audit and diagnostics", check_site_audit)
check("device retry and cancel guards", check_device_controls)
check("release list and inventory add", check_release_and_inventory)
check("config upload over FTP and TFTP", check_config_upload)
check("config backup diff and restore", check_config_tools)
check("activity log stream", check_logs)
check("API token enforcement", check_auth_token)
check("CSRF and response hardening", check_security)
check("report paths stay inside reports/", check_report_paths)
check("keep-alive POST handling", check_keepalive_posts)

print()
print("  %-46s %-6s %s" % ("CHECK", "RESULT", "DETAIL"))
print("  " + "-" * 96)
for name, ok, detail in RESULTS:
    print("  %-46s %-6s %s" % (safe(name, 46), "PASS" if ok else "FAIL", safe(detail, 56)))

passed = sum(1 for _n, ok, _d in RESULTS if ok)
print("\n  %d/%d checks passed\n" % (passed, len(RESULTS)))

SERVER.shutdown()
SERVER.server_close()
orch.stop_tftp_server()
if os.environ.get("SMOKE_KEEP"):
    print("  workspace kept: %s" % TMP)
else:
    shutil.rmtree(TMP, ignore_errors=True)

sys.exit(0 if passed == len(RESULTS) else 1)
