# havoc

Havoc Framework integration plugin for MutaGen-ICE, targeting Havoc's
**Demon** agent over an HTTP listener (example listener: `testing`).

## Contents

| File | Purpose |
| --- | --- |
| `callback.py` | `havoc` callback plugin: authenticates to the teamserver's `wss://host:port/havoc/` WebSocket API, tracks Demon sessions (`Session.NewSession` / `MarkAsDead`) for `functionality_check`, and executes scenario commands (`shell ...`) for `c2_scenarios`. |
| `havoc_protocol.py` | Shared Havoc package protocol helpers and WebSocket client built on `websockets` (TLS, binary messages, ping/pong, fragmentation). |
| `requirements.txt` | Third-party Python dependency (`websockets`) for the callback and build tool. |
| `agent_compile.py` | Builds a stageless Demon payload through the running teamserver (Gate.Stageless build request), optionally syncing a candidate `payloads/Demon` source tree during compilation. |
| `config.json` | Example MutaGen-ICE project config using `~/repos/Havoc`, the `testing` HTTP listener and the default 5pider operator. |
| `interfacing.md` | Notes on the Havoc WebSocket protocol endpoints/packages used. |

## Python dependencies

The callback plugin and build tool connect to the teamserver with the
`websockets` sync client instead of implementing RFC 6455 framing themselves.
Install its requirements into the repository virtual environment:

```bash
uv pip install --python .venv/bin/python -r plugin/havoc/requirements.txt
# or: .venv/bin/python -m pip install -r plugin/havoc/requirements.txt
```

## Build tool

```bash
plugin/havoc/agent_compile.py \
  --root /home/dobin/repos/Havoc \
  --listener testing \
  --out dist/demon.x64.exe
```

Defaults match a local `havoc server -d` started from the Havoc root using
`data/havoc.yaotl`: `wss://127.0.0.1:40056/havoc/`, operator `5pider` /
`password1234` (override with `--url`/`--host`/`--port`, `--username`,
`--password`, `HAVOC_PASSWORD`, or `--verify-tls`). The tool prints the
resolved output path on stdout and build/progress logs on stderr.

Useful options:

```bash
plugin/havoc/agent_compile.py --help
plugin/havoc/agent_compile.py \
  --listener testing \
  --sleep 2 --jitter 10 \
  --sleep-technique Ekko \
  --sleep-jmp-gadget "jmp rax" \
  --indirect-syscall \
  --out dist/demon.x64.exe
```

(`--indirect-syscall`, `--sleep-technique`, `--sleep-jmp-gadget`,
`--stack-duplication`, `--proxy-loading`, `--amsi-etw-patch`, `--alloc`,
`--execute`, `--spawn64`, `--spawn32`, `--config FILE` etc. are available; see
`--help`.)

### Building modified Demon source

For MutaGen-ICE experiments, pass the worktree root with `--source .`. The
teamserver compiles from its own working directory (`<havoc-root>/payloads/Demon`),
so the tool backs up that directory, syncs the candidate's `payloads/Demon`
into it for the build, and restores the original afterwards:

```bash
plugin/havoc/agent_compile.py \
  --root /home/dobin/repos/Havoc \
  --source . \
  --listener testing \
  --out dist/demon.x64.exe
```

`--source` may point at a Havoc repo root (containing `payloads/Demon`) or
directly at a `payloads/Demon` directory. Use `--keep-source` to leave the
synced source in place. When `--source` is omitted, the teamserver's existing
Demon source is compiled.

## Starting the C2 server

Start the teamserver and configure the listener in the background:

```bash
.venv/bin/python plugin/havoc/start_c2.py
# usually needed for port 80 / root-owned data files:
sudo .venv/bin/python plugin/havoc/start_c2.py
```

The script launches `havoc server` with a generated profile matching the
callback credentials and ensures the HTTP listener from `build_command`
(default `testing` on `192.168.88.13:80`) is online; it creates or replaces it
over the WebSocket API if needed. Havoc restores listeners from
`data/teamserver.db`, so an existing matching listener is reused. Use
`--status` / `--stop` to manage the process; logs are written to
`projects/<project_id>/c2/`.

## Callback plugin

`functionality_check.callback` options:

| Option | Default | Meaning |
| --- | --- | --- |
| `type` | — | `havoc`. |
| `url` | unset | Full teamserver WebSocket URL (`wss://host:port/havoc/`); overrides host/port/path. |
| `host` | `127.0.0.1` | Teamserver host. |
| `port` | `40056` | Teamserver HTTPS/WebSocket port. |
| `path` | `/havoc/` | Teamserver WebSocket path (`endpoint` may also be used as a path or full URL). |
| `username` | `5pider` | Operator username from the Havoc profile (`HAVOC_USERNAME`). |
| `password` | `password1234` | Operator password from the Havoc profile (`HAVOC_PASSWORD`). The plugin sends its SHA3-256 hash, as the client does. |
| `verify_tls` | `false` | Verify the teamserver's TLS certificate (Havoc generates a self-signed cert by default). |
| `request_timeout_s` | `10` | Authentication wait timeout. |
| `connect_timeout_s` | `10` | Socket/connection timeout. |
| `sync_timeout_s` | `0.75` | Idle time used to drain the initial event-history replay (which includes active agents). |
| `drain_timeout_s` | `0.05` | Idle time for each poll while waiting for a new callback. |
| `timeout_s` | `30` | How long to wait for a new callback after execution. |
| `poll_interval_s` | `1` | Polling interval. |

The integration authenticates as a Havoc operator, processes the teamserver's
event replay and live `Session` packages, and returns active Demon sessions with
a safe summary (`id` = `NameID`, host/user/process/OS/IP/listener/check-in
fields). It never includes `Encryption` (`AESKey`/`AESIv`). A connection is
closed after each one-shot snapshot, `wait_for_new_callback` cycle and command
execution so the operator login stays free for the build tool's own WebSocket
login.

## Scenarios

Configured in `plugin/havoc/config.json` under `c2_scenarios`. The callback
plugin implements Havoc's Demon console `shell <command...>` command by sending
the same `Session.SendCommand` package as the Havoc client (a piped
`cmd.exe /c <command>` process), then collects `Session.Output` console events
until the agent reports the process exited.

| Scenario command | Notes |
| --- | --- |
| `shell <command...>` | Runs the command through `cmd.exe /c` on the target and captures stdout/stderr. |
| `shellcode inject {x64\|x86} <pid\|process-name> <file>` | Reads the shellcode file on the MutaGen-ICE host and injects it into the target process. Process names are resolved with `proc grep`; numeric PIDs are used directly. |

### Local program execution (`local_program_execution`)

1. `shell tasklist.exe` — executes `tasklist.exe` through the Havoc Demon agent
   and captures its output.

Expectation: command output contains `Image Name` and `tasklist.exe`, and
DetonatorAgent reports no EDR alerts during the full scenario runtime. Command
success is only a precondition; alerts emitted during or shortly after
execution fail the scenario.

### Shellcode injection (`shellcode_injection`)

The example scenario uses `create_temp_file.bin`, which creates
`%TEMP%\<current-pid>.txt` in the process where it executes, so the test can
prove the shellcode ran in the remote target rather than in the beacon:

1. `shell powershell ...` — removes stale `%TEMP%\<StartMenuExperienceHost pid>.txt`
   marker files from earlier runs.
2. `shellcode inject x64 StartMenuExperienceHost.exe data/shellcodes/create_temp_file.bin` —
   resolves the PID of `StartMenuExperienceHost.exe` with `proc grep` and injects the x64
   shellcode into that process.
3. `shell powershell ...` — checks that one of the current
   `StartMenuExperienceHost.exe` PIDs has its own `%TEMP%\<pid>.txt` marker file
   and prints `TARGET_INJECTION_OK pid=<pid>`.

Expectation: command output contains `Successful injected shellcode` and
`TARGET_INJECTION_OK`, and DetonatorAgent reports no EDR alerts during the full
scenario runtime. Checking the target-side marker matters: a change that executes
the shellcode in the beacon process (or skips injection) can still return
`Successful injected shellcode` but fails the marker check. Command success is
only a precondition; alerts emitted during or shortly after execution fail the
scenario.

## Example config

`config.json` uses:
- source: `/home/dobin/repos/Havoc`
- work tree (isolated from other projects): `projects/havoc/`
- build: `plugin/havoc/agent_compile.py` with `--source .` and `--listener testing`
- output: `dist/demon.x64.exe`
- callback detection: `type: "havoc"`, operator `5pider` on `127.0.0.1:40056`
- listener: HTTP listener `testing` (`192.168.88.13:80` in the example lab)

Run with:

```bash
python -m mutagen_ice.cli init plugin/havoc/config.json
python -m mutagen_ice.cli run plugin/havoc/config.json
```

See `test_havoc` tests at `plugin/havoc/test_havoc.py` for the unit coverage and
`interfacing.md` for the wire format.
