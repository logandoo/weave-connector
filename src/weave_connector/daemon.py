"""Resident session daemon: owns SSH connections/sessions so they survive MCP
client restarts. The MCP stdio server becomes a thin client over a unix socket.

Protocol: one JSON object per line.
  request  {"id": N, "token": T, "method": M, "args": {...}}
  response {"id": N, "ok": true, "result": ...} | {"id": N, "ok": false, "error": ...}
Bytes travel as {"__bytes__": "<base64>"}.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import time
from contextlib import suppress

from .config import load_settings, resolve_config_path, state_dir
from .session import CURRENT_CLIENT, CURRENT_CLIENT_KEY, Manager


def _config_identity() -> str:
    """Stable namespace for the daemon that serves one config file. Two agents
    in the same project share it; a different config path gets its own daemon,
    so profiles are never resolved against another config's definitions.
    realpath+expanduser resolve symlinks (`/tmp` vs `/private/tmp`); normcase
    handles case-insensitive filesystems."""
    p = os.path.normcase(os.path.realpath(os.path.expanduser(resolve_config_path())))
    return hashlib.sha256(p.encode()).hexdigest()[:16]


# sockaddr_un::sun_path is 104 bytes on macOS/BSD (108 on Linux) and the string
# must be NUL-terminated, so 103 is the longest bindable path there — measured,
# not assumed: a 104-byte bind raises "AF_UNIX path too long". A too-long path
# used to look like "the daemon is down" and silently degraded every call.
AF_UNIX_PATH_LIMIT = 103


def _checked_sock(sp: str) -> str:
    n = len(os.fsencode(sp))
    if n > AF_UNIX_PATH_LIMIT:
        raise ValueError(
            f"daemon socket path is {n} bytes, over the {AF_UNIX_PATH_LIMIT}-byte AF_UNIX "
            f"limit: {sp!r} — shorten WEAVE_CONNECTOR_STATE_DIR or WEAVE_CONNECTOR_DAEMON_SOCK")
    return sp


def sock_path() -> str:
    override = os.environ.get("WEAVE_CONNECTOR_DAEMON_SOCK")
    if override:
        return _checked_sock(override)
    return _checked_sock(
        os.path.join(state_dir(), "daemons", _config_identity(), "daemon.sock"))


def token_path() -> str:
    return os.path.join(os.path.dirname(sock_path()) or ".", "daemon.token")


def _encode(v):
    if isinstance(v, bytes):
        return {"__bytes__": base64.b64encode(v).decode()}
    if isinstance(v, dict):
        return {k: _encode(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_encode(x) for x in v]
    return v


def _decode(v):
    if isinstance(v, dict):
        if "__bytes__" in v:
            return base64.b64decode(v["__bytes__"])
        return {k: _decode(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_decode(x) for x in v]
    return v


ALLOWED_METHODS = {
    "ping", "list_profiles_info", "connect", "disconnect",
    "open_shell", "session_exec", "session_await", "session_reset",
    "session_write", "session_read", "session_signal", "session_resize",
    "session_list", "session_close", "session_transcript",
    "forward_open", "forward_list", "forward_close",
    "sftp_list", "sftp_read", "sftp_write", "sftp_upload", "sftp_download",
    "enroll", "status", "daemon_status", "daemon_stop",
}


class Daemon:
    def __init__(self):
        path = resolve_config_path()
        self.manager = Manager(load_settings(path), config_path=path,
                               config_found=os.path.exists(path))
        self._token = self._load_or_create_token()
        self._server = None
        self._stopping = asyncio.Event()
        # live control connections: client_id -> writer (registered via "hello")
        # client_id -> set of live control connections. A set (not a single
        # writer) keeps the documented shared WEAVE_CONNECTOR_CLIENT case
        # correct: the id dies only when its LAST control connection closes.
        self._clients: dict[str, set[asyncio.StreamWriter]] = {}

    @staticmethod
    def _load_or_create_token() -> str:
        tp = token_path()
        d = os.path.dirname(tp) or "."
        os.makedirs(d, exist_ok=True)
        # Only harden a directory we own (under the state dir). An explicit
        # WEAVE_CONNECTOR_DAEMON_SOCK may point into a shared project dir —
        # chmod 0700 there would silently break other users' access.
        try:
            root = os.path.realpath(state_dir())
            if os.path.commonpath([os.path.realpath(d), root]) == root:
                os.chmod(d, 0o700)
        except (OSError, ValueError):
            pass
        tok = secrets.token_hex(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(tp, flags, 0o600)
        except FileExistsError:
            fd = os.open(tp, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                return os.read(fd, 4096).decode().strip()
            finally:
                os.close(fd)
        try:
            os.write(fd, tok.encode())
        finally:
            os.close(fd)
        return tok

    def _register_client(self, client_id: str, client_key: str, writer):
        # Refcount control connections per id: the documented shared
        # WEAVE_CONNECTOR_CLIENT case has several live processes with one id;
        # the id is dead only when the last of them disconnects.
        self._clients.setdefault(client_id, set()).add(writer)
        self.manager.register_client(client_id, client_key)

    def _unregister_client(self, client_id: str, writer):
        writers = self._clients.get(client_id)
        if writers is None:
            return
        writers.discard(writer)
        if not writers:
            self._clients.pop(client_id, None)
            self.manager.client_gone(client_id)

    async def handle(self, reader, writer):
        control_clients: set[str] = set()
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    req = json.loads(line)
                except ValueError:
                    writer.write(json.dumps({"id": 0, "ok": False, "error": "bad json"}).encode() + b"\n")
                    await writer.drain()
                    continue
                rid = req.get("id", 0)
                if not hmac.compare_digest(str(req.get("token", "")), self._token):
                    writer.write(json.dumps({"id": rid, "ok": False, "error": "bad token"}).encode() + b"\n")
                    await writer.drain()
                    continue
                method = req.get("method", "")
                if method == "hello":
                    cid = str(req.get("client") or "")
                    if not cid:
                        resp = {"id": rid, "ok": False, "error": "hello requires client"}
                    else:
                        self._register_client(cid, str(req.get("client_key") or ""), writer)
                        control_clients.add(cid)
                        resp = {"id": rid, "ok": True,
                                "result": {"registered": True, "client": cid}}
                    writer.write(json.dumps(resp).encode() + b"\n")
                    await writer.drain()
                    continue
                args = _decode(req.get("args", {}))
                cid = str(req.get("client") or "")
                if not cid and method != "ping":
                    # A clientless request would map to CURRENT_CLIENT=None,
                    # i.e. full access to every session. Only the liveness ping
                    # is allowed without an identity.
                    resp = {"id": rid, "ok": False, "error": "client identity required"}
                elif method not in ALLOWED_METHODS:
                    resp = {"id": rid, "ok": False, "error": f"method not allowed: {method}"}
                else:
                    tok = CURRENT_CLIENT.set(cid or None)
                    ktok = CURRENT_CLIENT_KEY.set(req.get("client_key") or None)
                    try:
                        self.manager.reload_if_changed()
                        try:
                            if method == "ping":
                                result = {"pong": True}
                            elif method == "daemon_status":
                                result = {"daemon": True, "pid": os.getpid(),
                                          "sessions": len(self.manager.sessions),
                                          "clients": len(self._clients)}
                            elif method == "daemon_stop":
                                result = {"stopped": True}
                                writer.write(json.dumps({"id": rid, "ok": True, "result": _encode(result)}).encode() + b"\n")
                                await writer.drain()
                                self._stopping.set()
                                break
                            else:
                                fn = getattr(self.manager, method)
                                result = fn(**args)
                                if asyncio.iscoroutine(result):
                                    result = await result
                            resp = {"id": rid, "ok": True, "result": _encode(result)}
                        except Exception as exc:
                            from .config import scrub_text
                            self.manager.reload_if_changed()
                            resp = {"id": rid, "ok": False, "error": scrub_text(str(exc))}
                    finally:
                        CURRENT_CLIENT.reset(tok)
                        CURRENT_CLIENT_KEY.reset(ktok)
                writer.write(json.dumps(resp).encode() + b"\n")
                await writer.drain()
        finally:
            for cid in control_clients:
                self._unregister_client(cid, writer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def run(self):
        sp = sock_path()
        os.makedirs(os.path.dirname(sp) or ".", exist_ok=True)
        import fcntl
        lock_fd = os.open(os.path.join(os.path.dirname(sp) or ".", "daemon.lock"),
                          os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            return  # another daemon already owns this state dir
        if os.path.exists(sp):
            os.unlink(sp)  # safe: we hold the single-instance lock
        self._server = await asyncio.start_unix_server(self.handle, sp, limit=16 * 1024 * 1024)
        try:
            os.chmod(sp, 0o600)
        except OSError:
            pass
        async with self._server:
            await self._stopping.wait()
        await self.manager.shutdown()
        os.close(lock_fd)
        for p in (sp,):
            try:
                os.unlink(p)
            except OSError:
                pass


class DaemonClient:
    """One connection per call: calls run concurrently across tool invocations
    (a shared stream would serialize — and could deadlock signal-behind-exec).
    A separate long-lived control connection registers this client's identity so
    the daemon can scope sessions per client and detect when it dies."""

    def __init__(self, sock: str, token: str, client_id: str = "", client_key: str = ""):
        self._sock = sock
        self._token = token
        self._client_id = client_id
        self._client_key = client_key
        self._control_writer = None
        self._control_task = None

    async def register(self):
        reader, writer = await asyncio.open_unix_connection(self._sock, limit=16 * 1024 * 1024)
        req = {"id": 0, "token": self._token, "method": "hello",
               "client": self._client_id, "client_key": self._client_key, "args": {}}
        writer.write(json.dumps(req).encode() + b"\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5)
        resp = json.loads(line) if line else {}
        if not resp.get("ok"):
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()
            raise ConnectionError(f"daemon registration failed: "
                                  f"{resp.get('error', 'no response')}")
        self._control_writer = writer
        self._control_task = asyncio.create_task(self._drain(reader))

    async def _drain(self, reader):
        try:
            while await reader.readline():
                pass
        except Exception:
            pass

    async def call(self, method: str, **args):
        try:
            reader, writer = await asyncio.open_unix_connection(self._sock, limit=16 * 1024 * 1024)
        except (OSError, ConnectionError) as exc:
            raise ConnectionError(f"daemon unavailable: {exc}") from exc
        try:
            req = {"id": 1, "token": self._token, "method": method,
                   "client": self._client_id, "client_key": self._client_key,
                   "args": _encode(args)}
            writer.write(json.dumps(req).encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=600)
            if not line:
                raise ConnectionError("daemon closed the connection")
            resp = json.loads(line)
        except (OSError, ConnectionError):
            raise
        except ValueError as exc:
            raise ConnectionError(f"daemon protocol error: {exc}") from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        if not resp.get("ok"):
            raise ValueError(resp.get("error", "daemon error"))
        return _decode(resp.get("result"))

    async def close(self):
        if self._control_task is not None:
            self._control_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._control_task
            self._control_task = None
        if self._control_writer is not None:
            self._control_writer.close()
            with suppress(Exception):
                await self._control_writer.wait_closed()
            self._control_writer = None


class RemoteManager:
    """Proxy with the same flat surface as Manager; every call is an RPC."""

    def __init__(self, client: DaemonClient):
        self._client = client

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)

        async def call(**kwargs):
            return await self._client.call(name, **kwargs)

        def sync_call(**kwargs):
            return self._client.call(name, **kwargs)

        return call


async def daemon_ping() -> bool:
    try:
        tok = _read_token()
        c = DaemonClient(sock_path(), tok)
        r = await asyncio.wait_for(c.call("ping"), timeout=3)
        await c.close()
        return bool(r.get("pong"))
    except Exception:
        return False


def _read_token() -> str:
    fd = os.open(token_path(), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        return os.read(fd, 4096).decode().strip()
    finally:
        os.close(fd)


async def _registered_client(sp: str, client_id: str, client_key: str) -> DaemonClient:
    c = DaemonClient(sp, _read_token(), client_id, client_key)
    if client_id:
        await c.register()
    return c


async def ensure_daemon(client_id: str = "", client_key: str = "") -> DaemonClient:
    """Return a client to the resident daemon, auto-spawning one if absent.
    A flock on daemon.lock makes spawn single-instance. When client_id is
    given, a control connection registers it so sessions are scoped per client."""
    sp = sock_path()
    if await daemon_ping():
        return await _registered_client(sp, client_id, client_key)
    d = os.path.dirname(sp) or "."
    os.makedirs(d, exist_ok=True)
    import fcntl
    lock_fd = os.open(os.path.join(d, "daemon.lock"),
                      os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        can_spawn = True
    except OSError:
        can_spawn = False  # another client (or the daemon) is already on it
    start_log = os.path.join(d, "daemon-start.log")
    if can_spawn:
        # A child that dies at startup (import error, EADDRINUSE, EACCES, bad
        # config) must not be guessed at by the parent: keep its stderr.
        fh = None
        try:
            fh = os.open(start_log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError:
            fh = None
        try:
            await asyncio.create_subprocess_exec(
                sys.executable, "-m", "weave_connector.daemon",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=fh if fh is not None else asyncio.subprocess.DEVNULL,
                start_new_session=True)
        finally:
            if fh is not None:
                os.close(fh)
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    os.close(lock_fd)
    for _ in range(50):
        await asyncio.sleep(0.1)
        if await daemon_ping():
            return await _registered_client(sp, client_id, client_key)
    tail = ""
    try:
        with open(start_log, "rb") as f:
            data = f.read()
        tail = data[-400:].decode(errors="replace").strip()
    except OSError:
        pass
    from .config import scrub_text
    raise RuntimeError(f"daemon did not start (sock={sp})"
                       + (f" — child stderr: {scrub_text(tail)}" if tail else ""))


def main():
    asyncio.run(Daemon().run())


if __name__ == "__main__":
    main()
