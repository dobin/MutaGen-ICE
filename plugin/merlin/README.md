# merlin

Merlin C2 integration plugin for MutaGen-ICE, targeting the **Windows agent**
built from candidate `~/repos/merlin-agent` source with an **H2C** listener.

## Contents

| File | Purpose |
| --- | --- |
| `agent_compile.py` | Runs the candidate worktree's `Makefile` target (`windows` by default) with the configured `PROTO`, `URL`, and `PSK`, then copies the built executable to `--out`. |
| `callback.py` | `merlin` callback plugin: talks to the Merlin server's authenticated gRPC API (default `127.0.0.1:50051`) and calls `rpc.Merlin/GetAgentRows`. |
| `merlin_rpc.proto` | Merlin `rpc.Merlin` protobuf/gRPC service definition (from Merlin v2 commit `93d6898783014a1ef301466cafe8cc4cc340b969`). |
| `merlin_rpc_pb2.py` | Generated protobuf message classes used by `callback.py`. |
| `requirements.txt` | Third-party Python dependencies for `callback.py` (`grpclib`, `h2`, `hpack`, `protobuf`). |
| `config.json` | Example MutaGen-ICE project config for `~/repos/merlin-agent`, H2C listener `192.168.88.13:8443`, PSK `notmerlin`, gRPC on `127.0.0.1:50051`. |
| `interfacing.md` | Notes on the Merlin agent build variables, output layout, and gRPC callback protocol. |

## Python dependencies

The callback plugin uses libraries instead of a hand-written gRPC/protobuf
stack. Install its requirements into the repository virtual environment:

```bash
uv pip install --python .venv/bin/python -r plugin/merlin/requirements.txt
# or: .venv/bin/python -m pip install -r plugin/merlin/requirements.txt
```

`merlin_rpc_pb2.py` is generated from `merlin_rpc.proto` (requires only
`grpcio-tools` at regeneration time):

```bash
uv run --no-project --with grpcio-tools==1.86.1 \
  python -m grpc_tools.protoc -I plugin/merlin \
  --python_out=plugin/merlin plugin/merlin/merlin_rpc.proto
```

## Build tool

```bash
plugin/merlin/agent_compile.py \
  --root . \
  --proto h2c \
  --url http://192.168.88.13:8443/ \
  --psk notmerlin \
  --sleep 1s \
  --out bin/merlinAgent-Windows-x64.exe
```

This is equivalent to running the following in the candidate source tree:

```bash
make windows PROTO=h2c URL=http://192.168.88.13:8443/ PSK=notmerlin SLEEP=1s
```

The Makefile writes its output to `bin/v<version>/<git-build>/merlinAgent-Windows-x64.exe`
(`bin/` is git-ignored by merlin-agent). `agent_compile.py` locates that file
and copies it to the stable `--out` path, which is what the MutaGen-ICE config
uses as `exe_path` (`bin/merlinAgent-Windows-x64.exe`). Progress goes to stderr
and the resolved output path is printed on stdout.

Useful options (see `--help`):

- `--root DIR` — candidate source tree (default: `.` or `MERLIN_AGENT_ROOT`).
- `--make BIN` — make executable (default: `make`).
- `--target NAME` — Makefile target (default: `windows`; also `windows-debug`, `linux`, `darwin`, ...).
- `--proto`, `--url`, `--psk` — agent build variables (`PROTO`, `URL`, `PSK`).
- `--sleep`, `--skew`, `--padding` (`PAD`), `--secure`, `--auth`, `--transforms`,
  `--http-client` (`HTTPCLIENT`), `--tags` (`TAGS`), `--proxy`, `--killdate`,
  `--retry`, `--user-agent` (`USERAGENT`).
- `--make-var KEY=VALUE` — repeatable extra Makefile variable assignment.
- `--out PATH` / `--output-name NAME` / `--timeout SECONDS`.

With `--root .` (as used by MutaGen-ICE) the worktree's own `main.go`,
`agent/`, `clients/`, etc. are compiled, so implementer changes to the agent
source are what gets tested.

## Merlin server setup

The tested lab configuration uses an H2C listener with PSK `notmerlin` on port
8443, while the CLI/gRPC control plane stays on the default
`127.0.0.1:50051`:

```text
use h2c
info
set Interface 0.0.0.0
set PSK notmerlin
set Port 8443
start
```

Start the server from `~/repos/merlin` (`./merlinServer-Linux-x64`; it opens
its data directory relative to the working directory). The gRPC server binds
`127.0.0.1:50051` and uses the default RPC password `merlin` (matching the
plugin config).

## Starting the C2 server

Start Merlin and create/start the required H2C listener in one step:

```bash
.venv/bin/python plugin/merlin/start_c2.py
```

Merlin does not persist listeners across restarts, so the script starts
`~/repos/merlin/merlinServer-Linux-x64` in the background and uses its gRPC
API to create/start the H2C listener from `build_command` (default
`0.0.0.0:8443`, PSK `notmerlin`). Use `--status` / `--stop` to manage the
process; logs are written to `projects/<project_id>/c2/`.

## Callback plugin

`functionality_check.callback` options:

| Option | Default | Meaning |
| --- | --- | --- |
| `type` | — | `merlin`. |
| `host` | `127.0.0.1` | Merlin gRPC server host (`MERLIN_RPC_HOST`). |
| `port` | `50051` | Merlin gRPC server port (`MERLIN_RPC_PORT`). |
| `addr` | unset | Alternative `host:port` (or `[ipv6]:port`) (`MERLIN_RPC_ADDR`). |
| `password` | `merlin` | RPC password, sent as gRPC `authorization` metadata; alias `pass` (`MERLIN_RPC_PASSWORD`, `MERLIN_PASSWORD`). |
| `verify_tls` | `false` | Verify the server's TLS certificate; alias `secure` (`MERLIN_RPC_VERIFY_TLS`). |
| `tls_ca` | unset | Optional CA file when verifying TLS; alias `ca_file` (`MERLIN_RPC_TLS_CA`). |
| `request_timeout_s` | `10` | Per-request socket timeout (`MERLIN_RPC_TIMEOUT_S`). |
| `timeout_s` | `30` | How long to wait for a new agent after execution. |
| `poll_interval_s` | `1` | Polling interval. |

The plugin uses `grpclib` for gRPC over HTTP/2/HPACK, generated `protobuf`
message classes from `merlin_rpc.proto`, and the standard library `shlex` for
scenario command tokenization (see `requirements.txt`). Each returned row is
normalized from the table headers (`Agent GUID` → `id`, `Transport`,
`Platform`, `Host`, `User`, `Process`, `Status`, `Last Checkin`, `Note`) and
tagged with `kind: "agent"`. Snapshot/wait detection uses the agent UUID.

Verify callback detection against a running server from the repo:

```bash
python - <<'PY'
from pprint import pprint
from mutagen_ice.callbacks import create_callback
from mutagen_ice.config import CallbackConfig
cb = create_callback(CallbackConfig(type="merlin", options={
    "host": "127.0.0.1", "port": 50051, "password": "merlin",
}))
pprint(cb.list_callbacks())
PY
```

## Example config

`config.json` uses:
- source: `/home/dobin/repos/merlin-agent` (copied to `projects/merlin/repo`),
- work tree: `projects/merlin/`,
- build: `plugin/merlin/agent_compile.py --root . --proto h2c --url http://192.168.88.13:8443/ --psk notmerlin --sleep 1s --out bin/merlinAgent-Windows-x64.exe`,
- output: `bin/merlinAgent-Windows-x64.exe` (ignored by merlin-agent's `bin` rule),
- callback detection: `type: "merlin"` on `127.0.0.1:50051` with password `merlin`.

Run with:

```bash
python -m mutagen_ice.cli init plugin/merlin/config.json
python -m mutagen_ice.cli run plugin/merlin/config.json
```

See `plugin/merlin/test_merlin.py` for unit coverage and `interfacing.md` for protocol
and build details.


#### Scenarios

The Merlin callback integration supports Merlin scenarios using Merlin CLI syntax in `c2_scenarios`, for example:

```json
"c2_scenarios": {
  "enabled": true,
  "runtime_s": 60,
  "scenarios": [
    {
      "name": "local_program_execution",
      "description": "Execute tasklist.exe through the Merlin agent using shell and run",
      "commands": ["shell tasklist.exe", "run tasklist.exe"],
      "expect_contains": ["Image Name", "tasklist.exe"]
    },
    {
      "name": "remote_program_execution",
      "description": "Upload the mingw hello-world PE and execute it via the spawn-to process with execute-pe",
      "commands": ["execute-pe /home/dobin/repos/Mutagen-ICE/data/exe/hello.exe"],
      "expect_contains": ["hello world from mingw"]
    },
    {
      "name": "shellcode_injection",
      "description": "Inject the print_message shellcode into StartMenuExperienceHost.exe through the Merlin agent",
      "commands": ["execute-shellcode remote StartMenuExperienceHost.exe /home/dobin/repos/Mutagen-ICE/data/shellcodes/print_message.bin"],
      "expect_contains": ["Shellcode remote method successfully executed"]
    }
  ]
}
```

Supported commands are `shell`, `run`/`exec`, `execute-shellcode` (`self`, `remote`, `RtlCreateUserThread`, `UserAPC`), `execute-assembly`, and `execute-pe`. For remote shellcode methods the target may be a numeric PID or a process name; process names are resolved with the agent's `ps` command (`PS` RPC) before injection. Shellcode may be supplied as a file path, hex (`0x90,0x90` or `\x90\x91`), or base64. Job stdout/stderr is collected from the Merlin `Listen` stream after `GetAllJobs` reports the job complete.
