---
type: fix
trust: ✅ Verified
updated: 2026-11-29
commit: 45f1056
last_validated: 2026-11-29
triggers:
  - "src/weave_connector/session.py"
  - "src/weave_connector/daemon.py"
  - "src/weave_connector/server.py"
---
# Multi-agent connection/session isolation (daemon ownership)

## Symptom
Several agents (separate MCP server processes) use weave-connector against
different hosts. Agent C wanted host D but `ssh_shell_open(name=...)` returned
agent A's session on host B; `ssh_shell_list`/`ssh_status` showed everyone's
sessions; `ssh_disconnect` killed other agents' sessions.

## Root cause
- `Manager.open_shell` name-reuse branch returned the first alive session with
  a matching name BEFORE resolving the profile; with the profile omitted the
  profile check was skipped entirely.
- The daemon Manager was global: no session owner, global list/status/disconnect.
- One daemon socket (`~/.weave-connector/daemon.sock`) served every config;
  the daemon used whichever `WEAVE_CONNECTOR_CONFIG` the first spawner had.

## Fix (2026-11-29, commit 45f1056; initial b8aa7b0)
- `session.py`: `CURRENT_CLIENT`/`CURRENT_CLIENT_KEY` contextvars; `ShellSession.owner/client_key`;
  `_can_access` (owner only); `register_client`/`adopt_orphans`/`client_gone`;
  scoped `get_session`/`session_close`/`session_list(all)`/`status`/`disconnect`/`forward_*`;
  per-client session cap (32) + global hard cap (128, oldest orphan evicted).
- `open_shell`: reuse only if accessible; explicit profile must match; omitted
  profile reuses only the caller's own session. A dead client's orphan is
  adopted explicitly by name + exact profile (never implicitly, never handed
  to a live peer).
- `daemon.py`: long-lived control connection sends `hello` with client id/key;
  every RPC carries them; per-request contextvars; clientless session RPCs are
  rejected (only `ping` is clientless); control connections are refcounted per
  id (shared `WEAVE_CONNECTOR_CLIENT` dies only when its last process exits);
  socket path `~/.weave-connector/daemons/<sha256(realpath(config))[:16]>/daemon.sock`
  (override: `WEAVE_CONNECTOR_DAEMON_SOCK`; never chmods an override parent
  outside the state dir).
- `server.py`: `CLIENT_ID` = `WEAVE_CONNECTOR_CLIENT` or random per process;
  `CLIENT_KEY` = env or `cfg:<realpath config hash>`; `ssh_shell_list(all=)` /
  `ssh_forward_list(all=)`.
- Semantics: concurrent live clients are isolated. A restarted client adopts
  dead orphans at registration only when no same-config peer is live; with
  peers it reclaims by name+profile. Forwards are adopted the same way.
  `client_gone` keeps connections that a session, forward, or jump tunnel
  still depends on. Same config = same trust domain; set
  `WEAVE_CONNECTOR_CLIENT` for strict per-agent identity.

## Pitfall found by the public-copy run (v0.2.0)
AF_UNIX paths are capped at **104 bytes on macOS/BSD** and the string is NUL-terminated, so
**103 is the longest bindable path** (Linux: 107). The namespaced socket
(`<state>/daemons/<16hex>/daemon.sock`) exceeded it in the deeper public copy, and every
call silently fell back to a per-process in-process Manager — the daemon suite "passed"
while daemon durability was gone. Now: `sock_path()` raises with the byte count, and
`ssh_daemon_status` returns `{"daemon": false, "mode": "in-process", "reason": …}`.
Keep test/daemon state dirs short (the suite uses `tempfile.mkdtemp(prefix="wc-daemon-",
dir="/tmp")` — 0700 and unpredictable; macOS `$TMPDIR` is already ~50 deep, so
`tempfile.gettempdir()` is NOT short enough).

⛔ Never hardcode a platform limit into an assertion: the first boundary test asserted that
`limit+1` fails to bind, which is true only on macOS/BSD and would break the released suite
on Linux. Probe the OS maximum (`while binds(n+1): n += 1`) and assert `limit <= os_max`,
gating the platform-specific half on `sys.platform`.

## Operational notes
- The old global daemon (pre-fix) at `~/.weave-connector/daemon.sock` is no
  longer reached by new clients; its sessions are stranded until the process
  exits/reboot. New daemons live under `~/.weave-connector/daemons/`.
- Tests: `tests/test_daemon.py` 20/20 (two live clients, cross-client
  list/exec/close/reuse, disconnect isolation, restart adoption, socket
  namespace); full suite 138/138.
- Do not reintroduce a global name-reuse path: any `open_shell` reuse must go
  through `_can_access` + profile match.
