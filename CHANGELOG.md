# Changelog

All notable changes to weave-connector are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[semantic versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The AF_UNIX guard now uses the measured bindable maximum (103 bytes on macOS/BSD, not the
  nominal 104 — a 104-byte `bind()` fails), and a test binds both sides of the boundary so the
  constant cannot drift from what the OS actually accepts.

## [0.2.0] — 2026-11-29

Several agents can now share one resident daemon without landing on each other's hosts.
This release fixes cross-agent session/connection confusion — the case where agent C asks
for host D and silently ends up driving agent A's shell on host B.

### Added

- Per-client session ownership: every MCP server process registers a control connection
  (`hello`) carrying a client id and a config-scoped client key; shell sessions and port
  forwards record their owner.
- `ssh_shell_list(all=true)` and `ssh_forward_list(all=true)` to inspect other clients'
  entries, flagged with `owned_by_you` / `orphaned`.
- Restart durability: a new MCP process adopts the orphaned sessions/forwards of a dead
  same-config client. When another same-config client is still live the owner is ambiguous,
  so an orphan is reclaimed explicitly with `ssh_shell_open(profile=…, name=…)` instead of
  being handed to an unrelated agent.
- `WEAVE_CONNECTOR_CLIENT` environment variable to pin one identity across restarts (or to
  share a session namespace deliberately). Control connections are reference-counted per id,
  so a shared identity dies only when its last process exits.
- Daemon socket namespaced per config file:
  `~/.weave-connector/daemons/<sha256(realpath(config))[:16]>/daemon.sock` — a second
  project's profiles are never resolved against the first project's daemon.
- Per-client session cap (32) plus a global hard cap (128, oldest orphan evicted first).
- `ssh_daemon_status` reports a `reason` when the daemon was refused, so a server running
  in-process mode is visible instead of silently degraded.

### Changed

- Named-session reuse requires ownership and a matching profile. An omitted profile no longer
  inherits another client's session, and a cross-profile reuse is refused with an actionable
  error rather than silently returning the other host's shell.
- `ssh_shell_list` and `ssh_status` show only the calling client's sessions;
  `ssh_shell_exec` / `read` / `write` / `await` / `reset` / `signal` / `resize` / `close` /
  `transcript` on another client's `session_id` fail with "belongs to another client".
- `ssh_disconnect` closes only the caller's sessions and forwards, and keeps the SSH
  connection (and any jump tunnel) while another live client or an adopted session still
  depends on it.
- Session-scoped daemon RPCs without a client identity are rejected; only the liveness `ping`
  may be clientless. `ssh_daemon_stop` documents that it stops every client's sessions for
  that config.
- Error payloads no longer echo other clients' session or forward ids.

### Fixed

- A jump-host connection was torn down when the client that opened it died, killing the
  tunnelled sessions that orphan adoption is supposed to preserve.
- Port forwards were dropped on client death, contradicting the documented promise that
  shells, cursors and forwards survive MCP client restarts.
- `WEAVE_CONNECTOR_DAEMON_SOCK` pointing outside the state dir made the daemon `chmod 0700`
  that directory.
- Relative or symlinked config paths (`/tmp` vs `/private/tmp`, case-insensitive volumes)
  hashed to different daemon namespaces, splitting sessions across daemons.
- A relative `WEAVE_CONNECTOR_DAEMON_SOCK` with no directory component crashed the daemon
  at startup, silently dropping clients into in-process mode.
- A daemon socket path over the AF_UNIX limit (reachable when the repo or
  `WEAVE_CONNECTOR_STATE_DIR` sits deep in the filesystem) made every call fall back
  to in-process mode with no signal; the path is now validated with an actionable error and
  the refusal is reported by `ssh_daemon_status`.

### Migration

Restart the MCP client after upgrading. The pre-0.2.0 global daemon
(`~/.weave-connector/daemon.sock`) is no longer reached; its existing sessions stay open until
that process exits. For strict per-agent identity across restarts, set
`WEAVE_CONNECTOR_CLIENT=<name>` in each agent's MCP server environment.

## [0.1.0] — 2026-09-30

First public release (MIT): an MCP server that gives AI agents persistent, interactive SSH
shell sessions.

### Added

- Persistent SSH connections per host profile (asyncssh, keepalive, reconnect on demand) and
  persistent PTY shell sessions — `cd`, `export`, virtualenvs and running programs survive
  across tool calls (up to 32 sessions, idle reaper, capped ring buffer per session).
- Sentinel-marker completion protocol returning real exit codes, with per-exec nonces so
  remote output cannot spoof a marker; `ssh_shell_await` collects a timed-out command,
  `ssh_shell_reset` un-wedges a shell, cursor-streamed reads long-poll incremental output,
  raw base64 writes drive TUIs, plus control signals and PTY resize.
- Credential references resolved inside the server at connect time (`password_ref` /
  `key_ref` as `vault:` local 0600 file, `env:VAR`, `keychain:service/account` opt-in): secret
  values never enter tool arguments or model context. Output scrubbing covers raw, hex,
  base64 and base64url forms, tolerates PTY line-wrap noise and trims split-window fragments.
  `ssh_credential_enroll` stores credentials through below-model sources (hidden dialog,
  `env:WEAVE_ENROLL_*`, `file:`).
- Command risk gate (READ/CREATE free; MODIFY/SERVICE/DELETE/PRIVILEGE require `confirm=true`)
  and SFTP mutation gating, with an append-only `audit.jsonl` recording refs, profiles, hosts
  and paths — never values.
- `host_fingerprint` SHA256 pinning verified pre-auth (fail-closed; the pin is the sole trust
  root, `~/.ssh/known_hosts` is not consulted).
- SFTP list / read / write / upload / download with no-clobber download by default.
- Local port forwards (`ssh_forward_open|list|close`, separate tool surface so a host can
  grant shells without tunnels), ProxyJump through a profile's connection
  (`jump = "<profile>"`), and named sessions (`ssh_shell_open(name=…)`) with `sessions.json`
  recovery hints.
- Resident session daemon over a unix socket (0600 token, single-instance flock, auto-spawn,
  recovery after daemon death) so shells survive MCP client restarts; opt-in scrubbed
  transcripts (`record=true` + `ssh_shell_transcript`).
- Config hot-reload (mtime + permission check) so a profile added to `config.toml` is usable
  without restarting the server.
- MCP tool annotations (`readOnlyHint` / `destructiveHint`) and an agent-facing skill
  (`.opencode/skills/ssh-connector`) carrying the risk table, call budget and sub-agent
  discipline.
- Test harness: real stdio MCP clients driving a real asyncssh SSH server with a real PTY and
  bash on 127.0.0.1 — resolver, risk, e2e and daemon suites (126 checks) run through
  `script/linux/run_tests.sh`.

[Unreleased]: https://github.com/logandoo/weave-connector/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/logandoo/weave-connector/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/logandoo/weave-connector/releases/tag/v0.1.0
