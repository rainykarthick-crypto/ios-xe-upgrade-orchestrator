"""Read-only FTP server (passive mode) for the upgrade console.

Cisco IOS can pull an image with either method:

    copy tftp://10.0.0.5/image.bin flash:image.bin
    copy ftp://collector:secret@10.0.0.5/image.bin flash:image.bin

This module implements the FTP side.  It supports one authenticated user,
passive data connections (PASV and EPSV, which is what IOS uses), TYPE I,
SIZE and RETR.  Uploads (STOR/STOU/APPE) and active mode (PORT) are refused,
so the server can only ever hand files out.

Standard library only - no pyftpdlib dependency.
"""

from __future__ import annotations

import hmac
import os
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

MAX_CONFIG_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024 * 1024
DATA_BACKLOG = 4


class FtpServeServer:
    """Minimal passive-mode FTP server rooted at ``root``.

    ``upload_dir`` enables authenticated STOR of ``.cfg`` files only, used by
    switches to push their running-config for backup.
    """

    def __init__(self, root: str, username: str, password: str,
                 host: str = "0.0.0.0", port: int = 21,
                 upload_dir: str = "") -> None:
        self.root = os.path.abspath(root)
        self.upload_dir = os.path.abspath(upload_dir) if upload_dir else ""
        self.username = username
        self.password = password
        self.host = host
        self.port = int(port)
        self._sock: Any = None
        self._thread: Any = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._active: Dict[str, Dict[str, Any]] = {}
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
        os.makedirs(self.root, exist_ok=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
        except OSError as exc:
            sock.close()
            self.error = "bind %s:%s failed: %s" % (self.host, self.port, exc)
            raise
        sock.listen(8)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="ftp-server", daemon=True)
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
            "bytes_sent": self.bytes_sent,
            "uptime": int(time.time() - self.started_at) if self.started_at else 0,
            "error": self.error,
        }

    # -- control loop ----------------------------------------------------
    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except OSError:
                break
            except Exception:
                continue
            threading.Thread(target=self._client, args=(client, addr),
                             name="ftp-client", daemon=True).start()

    def _client(self, client: Any, addr: Tuple[str, int]) -> None:
        client.settimeout(120)
        session = {"user": "", "authed": False, "type": "I", "cwd": "/",
                   "pasv": None, "addr": addr}
        try:
            self._say(client, "220 Upgrade Console FTP ready")
            while not self._stop.is_set():
                line = self._readline(client)
                if line is None:
                    break
                parts = line.split(" ", 1)
                verb = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""

                if verb == "USER":
                    session["user"] = arg
                    self._say(client, "331 Password required")
                elif verb == "PASS":
                    if (hmac.compare_digest(session["user"], self.username)
                            and hmac.compare_digest(arg, self.password)):
                        session["authed"] = True
                        self._say(client, "230 Logged in")
                    else:
                        session["authed"] = False
                        self._say(client, "530 Login incorrect")
                elif verb == "SYST":
                    self._say(client, "215 UNIX Type: L8")
                elif verb == "FEAT":
                    self._say(client, "211-Features:")
                    client.sendall(b" PASV\r\n EPSV\r\n SIZE\r\n TYPE I\r\n")
                    self._say(client, "211 End")
                elif verb == "NOOP":
                    self._say(client, "200 OK")
                elif verb == "TYPE":
                    session["type"] = (arg or "I").upper()
                    self._say(client, "200 Type set to %s" % session["type"])
                elif verb == "PWD":
                    self._say(client, '257 "/" is current directory')
                elif verb == "CWD":
                    session["cwd"] = arg or "/"
                    self._say(client, "250 Directory changed")
                elif verb in ("PASV", "EPSV"):
                    self._open_pasv(client, session, verb)
                elif verb == "SIZE":
                    self._size(client, arg)
                elif verb == "RETR":
                    self._retr(client, session, arg)
                elif verb in ("STOR", "STOU", "APPE"):
                    self._stor(client, session, arg)
                elif verb == "PORT":
                    self._say(client, "502 Active mode is not supported")
                elif verb == "QUIT":
                    self._say(client, "221 Bye")
                    break
                else:
                    self._say(client, "502 Command not implemented")
        except Exception as exc:
            self.error = str(exc)
        finally:
            self._close_pasv(session)
            try:
                client.close()
            except Exception:
                pass

    # -- data channel ----------------------------------------------------
    def _open_pasv(self, client: Any, session: Dict[str, Any], verb: str) -> None:
        self._close_pasv(session)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", 0))
        listener.listen(DATA_BACKLOG)
        listener.settimeout(30)
        session["pasv"] = listener
        port = listener.getsockname()[1]
        local_ip = client.getsockname()[0]
        if verb == "EPSV":
            self._say(client, "229 Entering Extended Passive Mode (|||%d|)" % port)
            return
        octets = local_ip.split(".")
        p1, p2 = port // 256, port % 256
        self._say(client, "227 Entering Passive Mode (%s,%s,%s,%s,%d,%d)"
                  % (octets[0], octets[1], octets[2], octets[3], p1, p2))

    def _close_pasv(self, session: Dict[str, Any]) -> None:
        listener = session.get("pasv")
        if listener is not None:
            try:
                listener.close()
            except Exception:
                pass
        session["pasv"] = None

    def _stor(self, client: Any, session: Dict[str, Any], name: str) -> None:
        if not session.get("authed"):
            self._say(client, "530 Not logged in")
            return
        if not self.upload_dir:
            self._say(client, "550 Uploads are disabled")
            self.failed += 1
            return
        safe = os.path.basename(str(name or "").replace("\\", "/")).strip()
        if not safe.lower().endswith(".cfg"):
            self._say(client, "550 Only .cfg uploads are accepted")
            self.failed += 1
            return
        listener = session.get("pasv")
        if listener is None:
            self._say(client, "425 Use PASV first")
            return
        os.makedirs(self.upload_dir, exist_ok=True)
        path = os.path.join(self.upload_dir, safe)
        tmp = path + ".part"
        received = 0
        ok = True
        data = None
        try:
            self._say(client, "150 Ok to send data")
            data, _peer = listener.accept()
            data.settimeout(60)
            with open(tmp, "wb") as fh:
                while True:
                    chunk = data.recv(65536)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > MAX_CONFIG_BYTES:
                        raise IOError("config upload too large")
                    fh.write(chunk)
            os.replace(tmp, path)
        except Exception as exc:
            ok = False
            self.error = "ftp receive failed: %s" % exc
        finally:
            if data is not None:
                try:
                    data.close()
                except Exception:
                    pass
            self._close_pasv(session)
        if ok:
            self.completed += 1
            self.bytes_received += received
            self._say(client, "226 Transfer complete (%d bytes)" % received)
        else:
            self.failed += 1
            try:
                os.remove(tmp)
            except OSError:
                pass
            self._say(client, "426 Transfer aborted")

    def _size(self, client: Any, name: str) -> None:
        path = self._path_for(name)
        if path is None or not os.path.isfile(path):
            self._say(client, "550 File not found")
            return
        self._say(client, "213 %d" % os.path.getsize(path))

    def _retr(self, client: Any, session: Dict[str, Any], name: str) -> None:
        if not session.get("authed"):
            self._say(client, "530 Not logged in")
            return
        listener = session.get("pasv")
        if listener is None:
            self._say(client, "425 Use PASV first")
            return
        path = self._path_for(name)
        if path is None or not os.path.isfile(path):
            self._say(client, "550 File not found")
            return
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            self._say(client, "550 File too large")
            return

        safe = os.path.basename(path)
        key = "%s:%d" % session["addr"]
        entry = {"file": safe, "client": key, "bytes": 0, "total": size,
                 "state": "sending", "started": time.time()}
        with self._lock:
            self._active[key] = entry

        sent = 0
        ok = True
        data = None
        try:
            self._say(client, "150 Opening binary mode data connection")
            data, _peer = listener.accept()
            data.settimeout(120)
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    data.sendall(chunk)
                    sent += len(chunk)
                    entry["bytes"] = sent
            try:
                data.close()
            except Exception:
                pass
        except Exception as exc:
            ok = False
            self.error = "ftp send failed: %s" % exc
        finally:
            self._close_pasv(session)
            with self._lock:
                self._active.pop(key, None)

        if ok:
            self.completed += 1
            self.bytes_sent += sent
            self._say(client, "226 Transfer complete (%d bytes)" % sent)
        else:
            self.failed += 1
            self._say(client, "426 Transfer aborted")

    # -- helpers ---------------------------------------------------------
    def _path_for(self, name: str) -> Optional[str]:
        safe = os.path.basename(str(name or "").replace("\\", "/")).strip()
        if not safe:
            return None
        path = os.path.abspath(os.path.join(self.root, safe))
        if not path.startswith(self.root + os.sep) and path != self.root:
            return None
        return path

    @staticmethod
    def _say(client: Any, text: str) -> None:
        try:
            client.sendall((text + "\r\n").encode("ascii", "replace"))
        except Exception:
            pass

    @staticmethod
    def _readline(client: Any, limit: int = 1024) -> Optional[str]:
        data = b""
        while len(data) < limit:
            try:
                ch = client.recv(1)
            except Exception:
                return None
            if not ch:
                return None
            if ch == b"\n":
                return data.decode("ascii", "replace").rstrip("\r")
            data += ch
        return data.decode("ascii", "replace").rstrip("\r")


def list_served_files(root: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not os.path.isdir(root):
        return rows
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            stat = os.stat(path)
            rows.append({"name": name, "size": stat.st_size,
                         "modified": time.strftime("%Y-%m-%d %H:%M",
                                                   time.localtime(stat.st_mtime))})
    return rows
