# adaptixc2

AdaptixC2 Framework integration plugin for MutaGen-ICE, targeting the Default
HTTP Beacon.

Tested AdaptixC2 version:
* e99535c9ef4642190f7ea125c2983d1611f1a3f3
* Sept 25 2026

Agent: Default HTTP Beacon

## Contents

| File | Purpose |
| --- | --- |
| `agent_compile.py` | Rebuilds the AdaptixC2 beacon agent and generates payloads through the CLI/server API. |
| `callback.py` | `adaptixc2` callback plugin: talks to the JWT-authenticated HTTP API (`/agent/list`, `/agent/task/list`, `/agent/command/raw`). |
| `requirements.txt` | Third-party Python dependency for `agent_compile.py` (`PyYAML`). |
| `config.json` | Example MutaGen-ICE project config for `~/repos/AdaptixC2` and the default HTTP beacon. |
| `interfacing.md` | Notes on AdaptixC2 connection events, command automation and HTTP API paths. |

## Python dependencies

The build tool parses AdaptixC2's `profile.yaml` and agent `config.yaml` with
`PyYAML` instead of hand-written regex parsing. Install its requirements into
the repository virtual environment:

```bash
uv pip install --python .venv/bin/python -r plugin/adaptixc2/requirements.txt
# or: .venv/bin/python -m pip install -r plugin/adaptixc2/requirements.txt
```

The callback plugin (`callback.py`) uses only the Python standard library.

## Starting the C2 server

Start and configure AdaptixC2 for `config.json` in the background:

```bash
.venv/bin/python plugin/adaptixc2/start_c2.py
# or: python plugin/adaptixc2/start_c2.py
```

The script generates a matching profile from `dist/profile.yaml`, starts
`dist/adaptixserver` from the `dist/` working directory, and ensures the HTTP
listener exists with the callback address, encryption key and listener
watermark from `build_command`. AdaptixC2 restores listeners from its SQLite
database, so the script updates the listener row for the required watermark
when needed. Use `--status` / `--stop` to manage the process; logs are written
to `projects/<project_id>/c2/`.

## Scenarios

Configured in `plugin/adaptixc2/config.json` under `c2_scenarios`. Scenario
`commands` are AdaptixC2 agent command lines sent via `/agent/command/raw`
(see `interfacing.md`); the callback plugin polls `/agent/task/list` for the
completed task and returns its output for `expect_contains`/`expect_regex`.

| Scenario command | Notes |
| --- | --- |
| `ps run [-o] [-i] [-s] <program> [args...]` | Starts a program via the AdaptixC2 `ps run` command. `-o` captures stdout/stderr so output is returned to the scenario. |
| `ps list` | Lists processes. |
| `ps kill <pid>` | Terminates a process. |

### Local program execution (`local_program_execution`)

1. `ps run -o tasklist.exe` — executes `tasklist.exe` through the AdaptixC2
   agent and captures its output.

Expectation: command output contains `Image Name` and `tasklist.exe`, and
DetonatorAgent reports no EDR alerts during the full scenario runtime. Command
success is only a precondition; alerts emitted during or shortly after
execution fail the scenario.
