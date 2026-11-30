"""Console-side SCP collector.

The switches already know how to *send* a file:

    copy flash:c2960x-universalk9-mz.152-7.E6.bin scp://collector@10.0.0.5/

This server is the other end of that copy.  It is a minimal SSH server with
an SCP sink: it accepts one authenticated user, writes each received file into
its root directory, and keeps counters for the dashboard.

Only the write direction (`scp -t`) is implemented.  Reads (`scp -f`) are
refused on purpose so the collector can never be used to pull files off the
console host.
"""

from __future__ import annotations

import hmac
import os
import socket
import threading
import time
from typing import Any, Dict, Optional, Tuple

try:  # pragma: no cover
    import paramiko
except Exception:  # pragma: no cover
    paramiko = None  # type: ignore

MAX_FILE_BYTES = 4 * 1024 * 1024 * 1024


class _Auth(paramiko.ServerInterface if paramiko else object):  # type: ignore[misc]
    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        self.command = ""
        self.client_user = ""

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        ok_user = hmac.compare_digest(username, self.username)
        ok_pass = hmac.compare_digest(password, self.password)
        if ok_user and ok_pass:
            self.client_user = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel: Any, command: bytes) -> bool:
        self.command = command.decode("utf-8", "replace")
        return True


class ScpCollectServer:
    """Receive images / configs pushed by a switch over SCP."""

    def __init__(self, root: str, username: str, password: str,
                 host: str = "0.0.0.0", port: int = 2022,
                 key_path: Optional[str] = None) -> None:
        self.root = os.path.abspath(root)
        self.username = username
        self.password = password
        self.host = host
        self.port = int(port)
        self.key_path = key_path or os.path.join(self.root, "scp_host_key")
        self._sock: Any = None
        self._thread: Any = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._active: Dict[str, Dict[str, Any]] = {}
        self.completed = 0
        self.failed = 0
        self.bytes_received = 0
        self.started_at = 0.0
        self.error = ""
        self._key: Any = None

    # -- lifecycle -------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._sock is not None

    def _host_key(self) -> Any:
        if self._key is not None:
            return self._key
        os.makedirs(os.path.dirname(self.key_path) or ".", exist_ok=True)
        if os.path.exists(self.key_path):
            self._key = paramiko.RSAKey(filename=self.key_path)
            return self._key
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(self.key_path)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        self._key = key
        return key

    def start(self) -> bool:
        if self.running:
            return True
        if paramiko is None:
            raise RuntimeError("paramiko is not installed")
        if not self.password:
            raise RuntimeError("a collector password is required")
        os.makedirs(self.root, exist_ok=True)
        self._host_key()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
        except OSError as exc:
            sock.close()
            self.error = "bind %s:%s failed: %s" % (self.host, self.port, exc)
            raise
        sock.listen(16)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="scp-collector", daemon=True)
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
            active = [dict(v) for v in self._active.values()]
        return {
            "running": self.running, "host": self.host, "port": self.port,
            "root": self.root, "user": self.username, "active": active,
            "completed": self.completed, "failed": self.failed,
            "bytes_received": self.bytes_received,
            "uptime": int(time.time() - self.started_at) if self.started_at else 0,
            "error": self.error,
        }

    # -- server loop -----------------------------------------------------
    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except OSError:
                break
            except Exception:
                continue
            threading.Thread(target=self._handle, args=(client, addr),
                             name="scp-conn", daemon=True).start()

    def _handle(self, client: Any, addr: Tuple[str, int]) -> None:
        transport = None
        try:
            client.settimeout(120)
            transport = paramiko.Transport(client)
            transport.add_server_key(self._host_key())
            transport.local_version = "SSH-2.0-UpgradeConsole"
            auth = _Auth(self.username, self.password)
            transport.start_server(server=auth)
            channel = transport.accept(30)
            if channel is None:
                return
            # accept() returns when the session opens; the exec request (which
            # carries "scp -t ...") arrives just after, so wait for it.
            deadline = time.time() + 10
            while not auth.command and time.time() < deadline:
                time.sleep(0.05)
            command = (auth.command or "").strip()
            if command.startswith("scp -t"):
                self._sink(channel, "%s:%d" % addr)
            else:
                try:
                    channel.sendall(b"\x01scp collector accepts uploads only\n")
                except Exception:
                    pass
        except Exception as exc:
            self.error = str(exc)
        finally:
            try:
                if transport is not None:
                    transport.close()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass

    # -- SCP sink --------------------------------------------------------
    def _sink(self, channel: Any, client_id: str) -> None:
        try:
            channel.sendall(b"\x00")
        except Exception:
            return
        try:
            while not self._stop.is_set():
                line = self._readline(channel)
                if not line:
                    break
                code = line[:1]
                if code == b"T":                      # mtime record
                    channel.sendall(b"\x00")
                    continue
                if code == b"E":                      # end of directory
                    channel.sendall(b"\x00")
                    break
                if code in (b"\x01", b"\x02"):        # error from the switch
                    break
                if code != b"C":
                    channel.sendall(b"\x01unexpected scp command\n")
                    break

                try:
                    _mode, size_text, name = line[1:].decode("utf-8", "replace").split(" ", 2)
                    size = int(size_text)
                except Exception:
                    channel.sendall(b"\x01bad scp header\n")
                    break
                if size < 0 or size > MAX_FILE_BYTES:
                    channel.sendall(b"\x01file too large\n")
                    break

                safe = os.path.basename(name.replace("\\", "/")).strip()
                if not safe:
                    channel.sendall(b"\x01bad filename\n")
                    break

                dest = os.path.join(self.root, safe)
                entry = {"file": safe, "client": client_id, "bytes": 0,
                         "total": size, "state": "receiving", "started": time.time()}
                with self._lock:
                    self._active[client_id] = entry
                channel.sendall(b"\x00")

                ok = True
                try:
                    with open(dest, "wb") as fh:
                        remaining = size
                        while remaining > 0:
                            chunk = channel.recv(min(65536, remaining))
                            if not chunk:
                                raise IOError("connection closed mid-file")
                            fh.write(chunk)
                            remaining -= len(chunk)
                            entry["bytes"] = size - remaining
                except Exception as exc:
                    ok = False
                    self.error = "receive %s failed: %s" % (safe, exc)

                status = b""
                try:
                    status = channel.recv(1)
                except Exception:
                    pass
                with self._lock:
                    self._active.pop(client_id, None)
                if ok and status == b"\x00":
                    self.completed += 1
                    self.bytes_received += size
                    try:
                        channel.sendall(b"\x00")
                    except Exception:
                        pass
                else:
                    self.failed += 1
                    try:
                        channel.sendall(b"\x01write failed\n")
                    except Exception:
                        pass
                    break
        finally:
            try:
                channel.sendall(b"\x00")
            except Exception:
                pass
            try:
                channel.close()
            except Exception:
                pass

    @staticmethod
    def _readline(channel: Any, limit: int = 4096) -> bytes:
        data = b""
        while len(data) < limit:
            try:
                ch = channel.recv(1)
            except Exception:
                return b""
            if not ch:
                return b""
            if ch == b"\n":
                return data
            # SCP's end-of-transfer marker is a bare 0x01/0x02 with no newline
            if ch in (b"\x01", b"\x02") and not data:
                return ch
            data += ch
        return data
