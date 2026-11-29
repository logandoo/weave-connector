"""Daemon persistence e2e: a session opened via MCP server A survives A's death
and is usable via MCP server B (both proxy to the resident daemon).
Evidence: tests/evidence/daemon.log"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON = os.path.join(ROOT, ".venv", "bin", "python")
EVIDENCE = os.path.join(os.path.dirname(__file__), "evidence")
# AF_UNIX paths are capped at 103 bindable bytes on macOS/BSD: a deep repo path
# silently degrades the server to in-process mode, so the daemon state dir stays
# short ($TMPDIR on macOS is itself ~50 deep, hence the literal /tmp). mkdtemp is
# 0700 and unpredictable — a guessable /tmp name would expose the test credentials
# (the config is written 0644 before the daemon tightens the dir) and allow a
# pre-creation race against the run's cleanup.
_SHORT_TMP = "/tmp" if sys.platform == "darwin" else tempfile.gettempdir()
STATE = tempfile.mkdtemp(prefix="wc-daemon-", dir=_SHORT_TMP)
SOCK = os.path.join(STATE, "daemon.sock")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ssh_test_server import start_test_server

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def daemon_env():
    env = dict(os.environ)
    env.pop("WEAVE_CONNECTOR_CLIENT", None)   # ambient identity must not leak in
    env["WEAVE_CONNECTOR_CONFIG"] = os.path.join(STATE, "daemon_config.toml")
    env["WEAVE_CONNECTOR_STATE_DIR"] = STATE
    env["WEAVE_CONNECTOR_DAEMON_SOCK"] = SOCK
    env["WEAVE_CONNECTOR_DAEMON"] = "on"
    return env


async def drive(server_proc_factory, calls):
    """Run calls against a fresh MCP server subprocess; return results."""
    params = StdioServerParameters(command=PYTHON, args=["-m", "weave_connector.server"],
                                   env=daemon_env())
    out = []
    try:
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                for tool, args in calls:
                    res = await s.call_tool(tool, args)
                    out.append(json.loads(res.content[0].text if res.content else "{}"))
    finally:
        pass
    return out


def spawn_server():
    return subprocess.Popen([PYTHON, "-m", "weave_connector.server"],
                            env=daemon_env(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


async def acall(session, tool, args):
    res = await session.call_tool(tool, args)
    return json.loads(res.content[0].text if res.content else "{}")


class LiveServer:
    """One live MCP server process (its own client identity) sharing the daemon."""

    def __init__(self, env=None):
        self.env = env or daemon_env()
        self._cm = None
        self._cs = None

    async def __aenter__(self):
        params = StdioServerParameters(command=PYTHON,
                                       args=["-m", "weave_connector.server"],
                                       env=self.env)
        self._cm = stdio_client(params)
        r, w = await self._cm.__aenter__()
        self._cs = ClientSession(r, w)
        await self._cs.__aenter__()
        await self._cs.initialize()
        return self._cs

    async def __aexit__(self, *exc):
        await self._cs.__aexit__(*exc)
        await self._cm.__aexit__(*exc)


async def _run() -> int:
    with open(os.path.join(STATE, "daemon_config.toml"), "w") as f:
        f.write('[profiles.local-test]\nhost = "127.0.0.1"\nport = 10022\n'
                'username = "tester"\npassword = "secret"\naccept_unknown_host = true\n'
                '\n[profiles.local-test-2]\nhost = "127.0.0.1"\nport = 10022\n'
                'username = "tester"\npassword = "secret"\naccept_unknown_host = true\n'
                '\n[profiles.jumper]\nhost = "127.0.0.1"\nport = 10040\n'
                'username = "tester"\npassword = "secret"\naccept_unknown_host = true\n'
                '\n[profiles.jump-target]\nhost = "127.0.0.1"\nport = 10022\n'
                'username = "tester"\npassword = "secret"\naccept_unknown_host = true\n'
                'jump = "jumper"\n')
    ssh_server = await start_test_server(10022)
    jumper_server = await start_test_server(10040)

    # server A opens a named session through the daemon
    out = await drive(spawn_server, [
        ("ssh_shell_open", {"profile": "local-test", "name": "persist-1"}),
    ])
    sid = out[0].get("session_id", "")
    check("daemon_open_via_A", bool(sid), json.dumps(out[0])[:120])

    # bytes seam in daemon mode (raw write) + transcript
    outb = await drive(spawn_server, [
        ("ssh_shell_exec", {"session_id": sid, "command": "true"}),
        ("ssh_shell_read", {"session_id": sid, "cursor": 0}),
        ("ssh_shell_write", {"session_id": sid,
                             "data_base64": "ZWNobyBCWVRFU19PSwo="}),  # echo BYTES_OK\n
    ])
    cur_b = outb[1].get("cursor", 0)
    outb2 = await drive(spawn_server, [
        ("ssh_shell_read", {"session_id": sid, "cursor": cur_b, "wait_ms": 2000}),
    ])
    check("daemon_bytes_write", "BYTES_OK" in json.dumps(outb2[0]),
          f"w={json.dumps(outb[2])[:60]} r={json.dumps(outb2[0])[:120]}")

    # kill any MCP server A child (its stdio session ended already); the daemon lives
    # new server B: session still alive and usable
    out2 = await drive(spawn_server, [
        ("ssh_shell_list", {}),
        ("ssh_shell_exec", {"session_id": sid, "command": "echo SURVIVED"}),
        ("ssh_daemon_status", {}),
    ])
    listed = [t.get("session_id") for t in out2[0].get("sessions", [])]
    check("session_survives_server_death", sid in listed, f"listed={listed}")
    check("exec_via_B", "SURVIVED" in out2[1].get("output", ""), repr(out2[1].get("output"))[:80])
    check("daemon_status", out2[2].get("daemon") is True, json.dumps(out2[2])[:120])

    # --- multi-agent isolation: two live clients, one daemon (criteria 49-51) ---
    sid_a = ""
    async with LiveServer() as A, LiveServer() as C:
        ra = await acall(A, "ssh_shell_open", {"profile": "local-test", "name": "shared-a"})
        sid_a = ra.get("session_id", "")
        check("iso_open_A", bool(sid_a), json.dumps(ra)[:120])

        rc = await acall(C, "ssh_shell_list", {})
        listed_c = [t.get("session_id") for t in rc.get("sessions", [])]
        check("iso_list_hides_other", sid_a not in listed_c, f"listed={listed_c}")
        rc = await acall(C, "ssh_shell_list", {"all": True})
        all_sessions = {t.get("session_id"): t for t in rc.get("sessions", [])}
        check("iso_list_all_flags",
              sid_a in all_sessions and all_sessions[sid_a].get("owned_by_you") is False,
              json.dumps(all_sessions.get(sid_a, {}))[:160])

        ra_f = await acall(A, "ssh_forward_open",
                           {"profile": "local-test", "local_port": 0,
                            "remote_host": "127.0.0.1", "remote_port": 10022})
        fid = ra_f.get("forward_id", "")
        rc = await acall(C, "ssh_forward_list", {})
        check("iso_forward_list_hides",
              fid not in [f["forward_id"] for f in rc.get("forwards", [])],
              f"fid={fid} listed={rc.get('forwards')}")
        rc = await acall(C, "ssh_forward_close", {"forward_id": fid})
        check("iso_forward_close_refused", "error" in rc, json.dumps(rc)[:160])
        await acall(A, "ssh_forward_close", {"forward_id": fid})

        rc = await acall(C, "ssh_shell_exec", {"session_id": sid_a, "command": "echo HIJACK"})
        check("iso_exec_refused", "error" in rc and "HIJACK" not in json.dumps(rc),
              json.dumps(rc)[:160])
        rc = await acall(C, "ssh_shell_close", {"session_id": sid_a})
        check("iso_close_refused", "error" in rc, json.dumps(rc)[:160])

        rc = await acall(C, "ssh_shell_open", {"profile": "local-test", "name": "shared-a"})
        check("iso_name_refused_same_profile",
              "error" in rc and not rc.get("session_id"), json.dumps(rc)[:160])
        rc = await acall(C, "ssh_shell_open", {"profile": "local-test-2", "name": "shared-a"})
        check("iso_name_refused_cross_profile",
              "error" in rc and not rc.get("session_id"), json.dumps(rc)[:160])
        rc = await acall(C, "ssh_shell_open", {"name": "shared-a"})
        check("iso_name_refused_no_profile",
              "error" in rc and not rc.get("session_id"), json.dumps(rc)[:160])

        rc = await acall(C, "ssh_shell_open", {"profile": "local-test-2"})
        sid_c = rc.get("session_id", "")
        check("iso_open_C", bool(sid_c) and sid_c != sid_a, json.dumps(rc)[:120])
        rc = await acall(C, "ssh_shell_exec", {"session_id": sid_c, "command": "echo C_ONLY"})
        check("iso_C_own_exec", "C_ONLY" in rc.get("output", ""), repr(rc.get("output"))[:80])

        rc = await acall(C, "ssh_disconnect", {"profile": "local-test"})
        ra = await acall(A, "ssh_shell_exec", {"session_id": sid_a, "command": "echo A_ALIVE"})
        check("iso_disconnect_isolated", "A_ALIVE" in ra.get("output", ""),
              json.dumps(rc)[:100] + " " + repr(ra.get("output"))[:80])
        await acall(C, "ssh_shell_close", {"session_id": sid_c})

    # restart adoption (criterion 52): A's named session outlives A's process
    await asyncio.sleep(0.3)
    out_adopt = await drive(spawn_server, [
        ("ssh_shell_list", {}),
        ("ssh_shell_exec", {"session_id": sid_a, "command": "echo ADOPTED"}),
        ("ssh_shell_close", {"session_id": sid_a}),
    ])
    listed_adopt = [t.get("session_id") for t in out_adopt[0].get("sessions", [])]
    info_adopt = {t.get("session_id"): t for t in out_adopt[0].get("sessions", [])}.get(sid_a, {})
    check("iso_restart_adopts",
          sid_a in listed_adopt and info_adopt.get("owned_by_you") is True
          and info_adopt.get("orphaned") is False
          and "ADOPTED" in out_adopt[1].get("output", ""),
          f"listed={listed_adopt} info={json.dumps(info_adopt)[:120]}")

    # review Critical: with another live same-config client, a dead client's
    # session is NOT handed to the peer; the replacement reclaims it by name.
    async with LiveServer() as B:
        await acall(B, "ssh_shell_list", {})   # register B as a live peer first
        async with LiveServer() as A2:
            ra = await acall(A2, "ssh_shell_open", {"profile": "local-test", "name": "peer-a"})
            sid_pa = ra.get("session_id", "")
            check("peer_open", bool(sid_pa), json.dumps(ra)[:120])
        await asyncio.sleep(0.3)
        async with LiveServer() as D:
            rc = await acall(D, "ssh_shell_list", {})
            check("peer_restart_list_isolated",
                  sid_pa not in [t.get("session_id") for t in rc.get("sessions", [])],
                  f"listed={[t.get('session_id') for t in rc.get('sessions', [])]}")
            rc = await acall(D, "ssh_shell_open", {"profile": "local-test", "name": "peer-a"})
            check("peer_restart_named_adopt", rc.get("session_id") == sid_pa,
                  json.dumps(rc)[:160])
            rc = await acall(D, "ssh_shell_exec",
                             {"session_id": sid_pa, "command": "echo PEER_ADOPTED"})
            check("peer_restart_exec", "PEER_ADOPTED" in rc.get("output", ""),
                  repr(rc.get("output"))[:80])
            rc = await acall(B, "ssh_shell_list", {})
            check("peer_never_gets_it",
                  sid_pa not in [t.get("session_id") for t in rc.get("sessions", [])],
                  f"listed={[t.get('session_id') for t in rc.get('sessions', [])]}")
            await acall(D, "ssh_shell_close", {"session_id": sid_pa})

    # review Important: shared WEAVE_CONNECTOR_CLIENT — the id dies only when
    # its LAST control connection closes (refcounted liveness).
    env_shared = daemon_env()
    env_shared["WEAVE_CONNECTOR_CLIENT"] = "shared-agent"
    async with LiveServer(env_shared) as S1:
        rs = await acall(S1, "ssh_shell_open", {"profile": "local-test", "name": "shared-id"})
        sid_s = rs.get("session_id", "")
        rf = await acall(S1, "ssh_forward_open",
                         {"profile": "local-test", "local_port": 0,
                          "remote_host": "127.0.0.1", "remote_port": 10022})
        fid_s = rf.get("forward_id", "")
        check("shared_id_open", bool(sid_s) and bool(fid_s), json.dumps(rs)[:100])
        async with LiveServer(env_shared) as S2:
            rs2 = await acall(S2, "ssh_shell_list", {})
            check("shared_id_visible",
                  sid_s in [t.get("session_id") for t in rs2.get("sessions", [])],
                  f"listed={[t.get('session_id') for t in rs2.get('sessions', [])]}")
        rc = await acall(S1, "ssh_forward_list", {})
        check("shared_id_forward_survives_peer_exit",
              fid_s in [f["forward_id"] for f in rc.get("forwards", [])],
              f"fid={fid_s} listed={rc.get('forwards')}")
        rc = await acall(S1, "ssh_shell_exec",
                         {"session_id": sid_s, "command": "echo STILL_MINE"})
        check("shared_id_session_survives_peer_exit", "STILL_MINE" in rc.get("output", ""),
              repr(rc.get("output"))[:80])
        await acall(S1, "ssh_forward_close", {"forward_id": fid_s})
        await acall(S1, "ssh_shell_close", {"session_id": sid_s})

    # review Important: jump-host connection must survive the dead client while
    # the outer session is adopted (closing it would kill the tunnel).
    async with LiveServer() as JA:
        rj = await acall(JA, "ssh_shell_open", {"profile": "jump-target", "name": "jump-sess"})
        sid_j = rj.get("session_id", "")
        check("jump_open", bool(sid_j), json.dumps(rj)[:120])
    await asyncio.sleep(0.3)
    async with LiveServer() as JD:
        rj2 = await acall(JD, "ssh_shell_open", {"profile": "jump-target", "name": "jump-sess"})
        check("jump_adopt", rj2.get("session_id") == sid_j, json.dumps(rj2)[:160])
        rj3 = await acall(JD, "ssh_shell_exec",
                          {"session_id": sid_j, "command": "echo JUMP_ALIVE"})
        check("jump_exec_after_adopt", "JUMP_ALIVE" in rj3.get("output", ""),
              repr(rj3.get("output"))[:80])
        await acall(JD, "ssh_shell_close", {"session_id": sid_j})

    # review Important: forwards survive a client restart (no peers) and are
    # adopted at hello; the owner can close its own forward.
    async with LiveServer() as FA:
        rf2 = await acall(FA, "ssh_forward_open",
                          {"profile": "local-test", "local_port": 0,
                           "remote_host": "127.0.0.1", "remote_port": 10022})
        fid_f = rf2.get("forward_id", "")
        rc = await acall(FA, "ssh_forward_close", {"forward_id": fid_f})
        check("forward_owner_close", rc.get("closed") == fid_f, json.dumps(rc)[:120])
        rf3 = await acall(FA, "ssh_forward_open",
                          {"profile": "local-test", "local_port": 0,
                           "remote_host": "127.0.0.1", "remote_port": 10022})
        fid_f2 = rf3.get("forward_id", "")
    await asyncio.sleep(0.3)
    async with LiveServer() as FD:
        rc = await acall(FD, "ssh_forward_list", {})
        check("forward_adopted",
              fid_f2 in [f["forward_id"] for f in rc.get("forwards", [])],
              f"fid={fid_f2} listed={rc.get('forwards')}")
        rc = await acall(FD, "ssh_forward_close", {"forward_id": fid_f2})
        check("forward_adopted_close", rc.get("closed") == fid_f2, json.dumps(rc)[:120])

    # review Important: a clientless RPC must not get full access.
    from weave_connector.daemon import DaemonClient
    tok = open(os.path.join(STATE, "daemon.token")).read().strip()
    raw = DaemonClient(SOCK, tok)
    try:
        await raw.call("session_list")
        check("no_client_rejected", False, "clientless session_list succeeded")
    except ValueError as exc:
        check("no_client_rejected", "client identity required" in str(exc), str(exc)[:120])

    # per-config daemon socket namespace (criterion 53): stable, different per
    # config, symlink-equivalent.
    from weave_connector import daemon as wc_daemon
    saved = {k: os.environ.get(k) for k in
             ("WEAVE_CONNECTOR_CONFIG", "WEAVE_CONNECTOR_STATE_DIR",
              "WEAVE_CONNECTOR_DAEMON_SOCK")}
    cfg_a = os.path.join(STATE, "cfg-a.toml")
    cfg_b = os.path.join(STATE, "cfg-b.toml")
    link = os.path.join(STATE, "cfg-link.toml")
    try:
        os.environ["WEAVE_CONNECTOR_STATE_DIR"] = STATE
        os.environ.pop("WEAVE_CONNECTOR_DAEMON_SOCK", None)
        os.environ["WEAVE_CONNECTOR_CONFIG"] = cfg_a
        s1 = wc_daemon.sock_path()
        s1b = wc_daemon.sock_path()
        os.environ["WEAVE_CONNECTOR_CONFIG"] = cfg_b
        s2 = wc_daemon.sock_path()
        try:
            os.symlink(cfg_a, link)
        except FileExistsError:
            pass
        os.environ["WEAVE_CONNECTOR_CONFIG"] = link
        s3 = wc_daemon.sock_path()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check("config_socket_namespaced",
          s1 == s1b and s1 != s2 and "daemons" in s1, f"{s1} vs {s2}")
    check("config_socket_symlink_stable", s3 == s1, f"{s3} vs {s1}")

    # AF_UNIX guard: an over-long socket path is reported, never silently degraded
    saved_sock = os.environ.get("WEAVE_CONNECTOR_DAEMON_SOCK")
    os.environ["WEAVE_CONNECTOR_DAEMON_SOCK"] = os.path.join(STATE, "d" * 120, "daemon.sock")
    try:
        wc_daemon.sock_path()
        check("af_unix_path_guard", False, "no error for an over-limit path")
    except ValueError as exc:
        check("af_unix_path_guard", "AF_UNIX" in str(exc), str(exc)[:140])
    finally:
        if saved_sock is None:
            os.environ.pop("WEAVE_CONNECTOR_DAEMON_SOCK", None)
        else:
            os.environ["WEAVE_CONNECTOR_DAEMON_SOCK"] = saved_sock

    # the guard's constant must not exceed what the OS actually binds. The usable
    # budget is platform-specific (103 on macOS/BSD, 107 on Linux), so probe the
    # real maximum instead of asserting a fixed failure length.
    import socket as _sock
    probe_dir = os.path.join(STATE, "probe")
    os.makedirs(probe_dir, exist_ok=True)

    def _binds(n):
        path = (probe_dir + "/" + "p" * max(0, n - len(probe_dir) - 6) + ".sock")[:n]
        s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        try:
            s.bind(path)
            return True
        except OSError:
            return False
        finally:
            s.close()
            with contextlib.suppress(OSError):
                os.unlink(path)

    limit = wc_daemon.AF_UNIX_PATH_LIMIT
    os_max = limit
    while _binds(os_max + 1) and os_max < limit + 8:
        os_max += 1
    posixish = sys.platform.startswith(("darwin", "freebsd", "openbsd", "netbsd"))
    check("af_unix_limit_matches_os",
          _binds(limit) and limit <= os_max
          and (_binds(limit + 1) is False if posixish else True),
          f"limit={limit} os_max={os_max} platform={sys.platform}")

    # a refused daemon must be REPORTED to the agent, not silently degraded
    bad_env = daemon_env()
    bad_env["WEAVE_CONNECTOR_DAEMON_SOCK"] = os.path.join(STATE, "e" * 120, "daemon.sock")
    async with LiveServer(bad_env) as BS:
        rbs = await acall(BS, "ssh_daemon_status", {})
        check("daemon_refusal_reported",
              rbs.get("daemon") is False and "AF_UNIX" in json.dumps(rbs),
              json.dumps(rbs)[:200])

    # dead named session + reopen (reservation must not poison the name)
    outd = await drive(spawn_server, [
        ("ssh_shell_exec", {"session_id": sid, "command": "exit"}),
    ])
    await asyncio.sleep(0.5)
    outr = await drive(spawn_server, [
        ("ssh_shell_open", {"profile": "local-test", "name": "persist-1"}),
    ])
    ok_re = bool(outr[0].get("session_id")) and outr[0].get("session_id") != sid
    check("name_reuse_after_death", ok_re, json.dumps(outr[0])[:120])
    sid2 = outr[0].get("session_id", "")

    # stop daemon cleanly, then a fresh call must respawn and work (C2 recovery)
    out3 = await drive(spawn_server, [("ssh_daemon_stop", {})])
    check("daemon_stop", out3[0].get("stopped") is True, json.dumps(out3[0])[:120])
    outr2 = await drive(spawn_server, [
        ("ssh_shell_open", {"profile": "local-test", "name": "post-stop"}),
    ])
    ok_rec = bool(outr2[0].get("session_id"))
    check("post_stop_recovery", ok_rec, json.dumps(outr2[0])[:120])
    await drive(spawn_server, [("ssh_daemon_stop", {})])
    ssh_server.close()
    await ssh_server.wait_closed()
    jumper_server.close()
    await jumper_server.wait_closed()

    with open(os.path.join(EVIDENCE, "daemon.log"), "w") as f:
        for name, ok, detail in RESULTS:
            f.write(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}\n")
        passed = sum(1 for _, ok, _ in RESULTS if ok)
        f.write(f"\nTOTAL {passed}/{len(RESULTS)} PASS\n")
    print(f"\nTOTAL {passed}/{len(RESULTS)} PASS")
    return 0 if passed == len(RESULTS) else 1


async def _stop_daemon_quietly() -> None:
    """Best effort: a daemon that outlives a failed run must not linger in /tmp.
    Direct RPC — never ensure_daemon(), which would spawn one instead."""
    from weave_connector.daemon import DaemonClient
    with contextlib.suppress(Exception):
        with open(os.path.join(STATE, "daemon.token")) as fh:
            tok = fh.read().strip()
        c = DaemonClient(SOCK, tok, "cleanup", "cleanup")
        await asyncio.wait_for(c.call("daemon_stop"), timeout=5)
        await c.close()


async def main() -> int:
    try:
        return await _run()
    finally:
        await _stop_daemon_quietly()
        shutil.rmtree(STATE, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
