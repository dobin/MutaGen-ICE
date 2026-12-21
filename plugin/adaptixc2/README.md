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
