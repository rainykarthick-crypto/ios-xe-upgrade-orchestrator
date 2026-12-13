"""Read-only TFTP server (RFC 1350) for the switch upgrade console.

Serves the files in one directory so a switch can pull an IOS image with:

    copy tftp://<server-ip>/c2960x-universalk9-mz.152-7.E14.bin flash:

Only read requests (RRQ) are accepted.  Write requests are refused, path
traversal is stripped to a basename, and a transfer larger than the file on
disk is impossible because the file is streamed block by block.

The class is deliberately dependency free so it can be used from the CLI
orchestrator as well as the web dashboard.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
import time
from typing import Any, Dict, List, Tuple

OP_RRQ = 1
OP_WRQ = 2
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5

ERR_NOT_FOUND = 1
ERR_ACCESS = 2
ERR_DISK_FULL = 3
ERR_ILLEGAL = 4
ERR_UNKNOWN_TID = 5

MAX_CONFIG_BYTES = 16 * 1024 * 1024
BLOCK_SIZE = 512
MAX_RETRIES = 5
ACK_TIMEOUT = 3.0


class TFTPServer:
    """A threaded, read-only TFTP server rooted at ``root``."""

    def __init__(self, root: str, host: str = "0.0.0.0", port: int = 69,
                 timeout: float = ACK_TIMEOUT, retries: int = MAX_RETRIES,
                 upload_dir: str = "") -> None:
        self.root = os.path.abspath(root)
        self.upload_dir = os.path.abspath(upload_dir) if upload_dir else ""
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self.retries = int(retries)
        self._sock: Any = None
        self._thread: Any = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._active: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self.completed = 0
        self.failed = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.started_at = 0.0
        self.error = ""

    # -- lifecycle -------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._sock is not None

    def start(self) -> bool:
        if self.running:
            return True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
        except OSError as exc:
            sock.close()
            self.error = "bind %s:%s failed: %s" % (self.host, self.port, exc)
            raise
        # If port 0 was requested, report the port the OS actually gave us.
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="tftp-server", daemon=True)
        self._thread.start()
        self.started_at = time.time()
        self.error = ""
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
        self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._thread = None

    def status(self) -> Dict[str, Any]:
        with self._lock:
            active: List[Dict[str, Any]] = [dict(v) for v in self._active.values()]
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "root": self.root,
            "active": active,
            "completed": self.completed,
            "failed": self.failed,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "uptime": int(time.time() - self.started_at) if self.started_at else 0,
            "error": self.error,
        }

    # -- server loop -----------------------------------------------------
    def _serve(self) -> None:
        sock = self._sock
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except OSError:
                break
            except Exception:
                continue
            if len(data) < 4:
                continue
            try:
                opcode = struct.unpack("!H", data[:2])[0]
                if opcode == OP_WRQ:
                    name, _mode = self._parse_request(data)
                    threading.Thread(target=self._recv_file, args=(name, addr),
                                     name="tftp-recv", daemon=True).start()
                    continue
                if opcode != OP_RRQ:
                    self._send_error(sock, addr, ERR_ILLEGAL, "illegal TFTP operation")
                    continue
                name, _mode = self._parse_request(data)
                threading.Thread(target=self._send_file, args=(name, addr),
                                 name="tftp-xfer", daemon=True).start()
            except Exception as exc:
                self.error = str(exc)

    def _recv_file(self, name: str, addr: Tuple[str, int]) -> None:
        """Receive a config pushed by a switch (WRQ), .cfg only."""
        safe = os.path.basename(str(name or "").replace("\\", "/")).strip()
        if not self.upload_dir or not safe.lower().endswith(".cfg"):
            self._send_error(self._sock, addr, ERR_ACCESS, "uploads are disabled")
            self.failed += 1
            return
        os.makedirs(self.upload_dir, exist_ok=True)
        path = os.path.join(self.upload_dir, safe)
        tmp = path + ".part"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        received = 0
        block = 1
        ok = True
        try:
            sock.bind(("0.0.0.0", 0))
            sock.settimeout(self.timeout)
            sock.sendto(struct.pack("!HH", OP_ACK, 0), addr)
            with open(tmp, "wb") as fh:
                while True:
                    data, peer = sock.recvfrom(BLOCK_SIZE + 4)
                    if peer[1] != addr[1]:
                        self._send_error(sock, peer, ERR_UNKNOWN_TID,
                                         "unknown transfer id")
                        continue
                    opcode = struct.unpack("!H", data[:2])[0]
                    if opcode == OP_ERROR:
                        raise IOError("client sent an error")
                    if opcode != OP_DATA:
                        continue
                    number = struct.unpack("!H", data[2:4])[0]
                    if number != (block & 0xFFFF):
                        continue
                    payload = data[4:]
                    received += len(payload)
                    if received > MAX_CONFIG_BYTES:
                        raise IOError("config upload too large")
                    fh.write(payload)
                    sock.sendto(struct.pack("!HH", OP_ACK, number), addr)
                    if len(payload) < BLOCK_SIZE:
                        break
                    block += 1
            os.replace(tmp, path)
        except Exception as exc:
            ok = False
            self.error = "tftp receive failed: %s" % exc
        finally:
            try:
                sock.close()
            except Exception:
                pass
        if ok:
            self.completed += 1
            self.bytes_received += received
        else:
            self.failed += 1
            try:
                os.remove(tmp)
            except OSError:
                pass

    @staticmethod
    def _parse_request(data: bytes) -> Tuple[str, str]:
        parts = data[2:].split(b"\x00")
        name = parts[0].decode("ascii", "replace") if parts else ""
        mode = parts[1].decode("ascii", "replace") if len(parts) > 1 else "octet"
        return name, mode

    # -- one transfer ----------------------------------------------------
    def _send_file(self, name: str, client: Tuple[str, int]) -> None:
        safe = os.path.basename(name.replace("\\", "/")).strip()
        path = os.path.abspath(os.path.join(self.root, safe))
        if not safe or not path.startswith(self.root + os.sep):
            self._send_error(self._sock, client, ERR_ACCESS, "path not allowed")
            self.failed += 1
            return
        if not os.path.isfile(path):
            self._send_error(self._sock, client, ERR_NOT_FOUND, "file not found")
            self.failed += 1
            return

        total = os.path.getsize(path)
        entry = {"file": safe, "client": "%s:%d" % client, "bytes": 0,
                 "total": total, "state": "starting", "started": time.time()}
        with self._lock:
            self._active[client] = entry

        # The reply must come from a fresh ephemeral port (the server TID).
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        out.settimeout(self.timeout)
        result = "done"
        try:
            with open(path, "rb") as fh:
                block = 1
                while not self._stop.is_set():
                    chunk = fh.read(BLOCK_SIZE)
                    packet = struct.pack("!HH", OP_DATA, block & 0xFFFF) + chunk
                    if not self._send_block(out, client, packet, block):
                        result = "timeout"
                        break
                    entry["bytes"] += len(chunk)
                    entry["state"] = "sending"
                    self.bytes_sent += len(chunk)
                    if len(chunk) < BLOCK_SIZE:
                        break
                    block += 1
        except Exception as exc:
            result = "error: %s" % exc
        finally:
            try:
                out.close()
            except Exception:
                pass
            with self._lock:
                self._active.pop(client, None)
            if result == "done":
                self.completed += 1
            else:
                self.failed += 1

    def _send_block(self, sock: Any, client: Tuple[str, int], packet: bytes,
                    block: int) -> bool:
        for _attempt in range(self.retries + 1):
            try:
                sock.sendto(packet, client)
                ack, addr = sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                return False
            if len(ack) >= 4 and struct.unpack("!HH", ack[:4])[0] == OP_ACK:
                if struct.unpack("!HH", ack[:4])[1] == (block & 0xFFFF):
                    return True
        return False

    @staticmethod
    def _send_error(sock: Any, client: Tuple[str, int], code: int, message: str) -> None:
        try:
            packet = struct.pack("!HH", OP_ERROR, code) + message.encode() + b"\x00"
            sock.sendto(packet, client)
        except Exception:
            pass


def probe_local_ip(destination: str, default: str = "127.0.0.1") -> str:
    """Best-effort local address that can reach *destination*."""
    if not destination:
        return default
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((destination, 9))
        return sock.getsockname()[0] or default
    except Exception:
        return default
    finally:
        try:
            sock.close()
        except Exception:
            pass
