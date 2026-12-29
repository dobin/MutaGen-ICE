# MutaGen-ICE

Oracle-driven optimization loop.

```
best commit -> oracle (exploration) -> analyst hypothesis -> implementer in git worktree
            -> build + tests -> oracle (verification) -> accept/reject -> repeat
```

This is optimized for Defender/MDE. It works with basically all other EDRs (with DetonatorAgent support). 

Available C2 integration plugins:
* AdaptixC2
* Havoc
* Mythic with Xenon
* Mythic with Nomad-X
* Sliver
* Metasploit
* Metasploit staged
* Merlin

Results: [overview.md](https://github.com/dobin/MutaGen-ICE/blob/master/artefacts/overview.md). 

How this works: [ARCH.md](https://github.com/dobin/MutaGen-ICE/blob/master/artefacts/ARCH.md). 


## Requirements

For this to run, you need a specific setup: 
* A Windows VM with 
  * DetonatorAgent to execute your beacon
* A Linux VM with
  * This repo
  * OpenCode LLM Agent
  * your C2 framework server
  * a way to compile your C2 framework beacon
  * [optional] a way to get notified on incoming C2 connections

For LLM I currently recommend DeepSeek V4.1 Flash 1017 / 1214. 

Use freshly installed dedicated VMs as a lab setup. 

## Setup

Prepare your C2. Lets say its in ~/C2. It should include: 
* The server
  * running
* The beacon
  * fully working and able to connect to the C2 (from the remote DetonatorAgent VM)
  * as source, with compile instructions

This ICE modifies the beacon source code until the test comes back negative. 

DetonatorAgent VM is our oracle and test target, we bypass the EDR installed on it. 

*Note: make sure to properly configure the EDR whitelist/exception entry default 
`c:\RedEdr\data`*. If unsure, set "functionality_check.enabled = false" in the config.json. 
This will disable that the AI checks if the beacon still works correctly. It may
then bypass the EDR by breaking. 

You need to be able to do these things: 
* Start the C2
* Have the beacon working and configured in the current setup
* Re/compile the beacon (via REST API, C2 client, makefile, whatever)
* [optional] get notified on incoming C2 connections (for verification)

We need to create a config to set the required options to do all of above. Specially: 
* C2 git source path
* build command
* resulting exe path
* shared lab environment in `.env` (DetonatorAgent `detonate.py` path/server URL, callback IP, drop path)

Copy `.env.example` to `.env` and set the shared values for your lab. Select
the oracle script with `MUTAGEN_ORACLE_BACKEND=detonate` (`detonate.py`,
DetonatorAgent direct) or `detonatecmd` (`detonatecmd.py`, Detonator API/router,
e.g. for MDE), and configure its connection settings (`DETONATE_PY` +
`DETONATOR_SERVER`, or `DETONATE_CMD` + `DETONATOR_URL` + `DETONATOR_PROFILE`).
All plugins inherit the oracle command from `.env`, and their configs reference
`${CALLBACK_IP}` and `${WHITELISTED_DROPPATH}`. Any config string can use `${VAR}` / `${VAR:-default}` for other
shared, non-plugin-specific values. Plugin-specific settings stay in the
plugin's `config.json`.

Just let your LLM agent create the config. Prompt in your `Mutagen-ICE` repo directory: 
```
Create a plugin and config in plugin/c2/ for the C2 located in ~/C2.
Test it. 
```

It may need to code a bit. And require the admin credentials of the C2. That's ok. 

Make sure that everything works as intended (C2 server, beacon, compile, and properly
configured DetonatorAgent server) before creating the config. 

We now have a `plugin/c2/config.json`. 


## Run it

Make sure to start the C2, and configure the listeners. Each plugin has a
`start_c2.py` helper that starts the server in the background and ensures the
listener/configuration matches that plugin's `config.json`. 
Use `--status` to inspect and `--stop` to stop a server started by the script.

Initialize the project with the `plugin/c2/config.json`. This will also show if it works:

```
python -m mutagen_ice.cli init plugin/c2/config.json
```

This copies your sources into a per-project working copy under `projects/<project_id>/repo`, initializes git if needed, and builds the persistent worktree to verify that the executable and tests are produced (and to warm the build cache). All project state (working copy, git commits/refs, experiment DB, artifacts and worktrees) stays together in `projects/<project_id>/`. Changing `project_id` in a plugin config starts a separate project directory and keeps the previous project's results intact.

Once initialization succeeds, start the optimization loop:

```
python -m mutagen_ice.cli run plugin/c2/config.json
```

It will exit once it achieved its goal with the working source in git.

See [Details](#details) for configuration options, oracle output format, project management and where state is stored.

After a successful `init` the project is also registered by `project_id`, so later commands can use the project name instead of the config file.


## Scenarios

Once `run` finishes with a undetected file, you can test scenarios.
Scenarios are commands sent to the C2 beacon after it connects back to the C2 server, to instruct it
to perofrm post-exploitation instructions. Scenario expectations are the functionality gate for
scenario optimization: they should check the intended target-side effect, not just a success
message, so an evasion cannot pass by skipping or redirecting the operation (e.g. injecting into
the beacon process instead of the requested remote PID).

If a scenario execution triggers EDR alerts, the `scenario` command reuses the
same `Orchestrator` optimization loop as `run` (analyst -> implementer ->
build/test -> verify) with the scenario detonation acting as the oracle, until
the scenario is undetected (or `c2_scenarios.max_iterations`, falling back to
top-level `max_iterations`, is exhausted). The loop starts from the last
completed `run` snapshot; accepted candidates are recorded as normal experiments
and do not overwrite the project's best commit. Each iteration's hypothesis,
patch and artifacts live under `artifacts/experiment-*`, while scenario
detonations live under `artifacts/scenario-run-*/iteration-*`.

The scenarios configured in the `config.json` per plugin: 

```
"scenarios": [
  {
    "name": "local_program_execution",
    "description": "Execute tasklist.exe through the Meterpreter session using execute",
    "commands": [
      "execute -f tasklist.exe"
    ],
    "expect_contains": ["Process", "created."],
  },
  {
    "name": "shell",
    "description": "Execute tasklist.exe through the Meterpreter shell",
    "commands": [
      "shell tasklist.exe"
    ],
    "expect_contains": ["Image Name", "tasklist.exe"],
  },
  {
    "name": "migrate",
    "description": "Migrate Meterpreter into StartMenuExperienceHost.exe",
    "commands": [
      "migrate StartMenuExperienceHost.exe"
    ],
    "expect_contains": ["Migration completed successfully"],
  }
```

To execute a scenario, make sure `run` finished and produced a clean result. Then:

```
$ python3 -m mutagen_ice.cli scenario plugin/c2/config.json --scenario migrate
```


## Inspection

```
todo
```


## C2 Plugins

See [plugin/](https://github.com/dobin/MutaGen-ICE/tree/master/plugin)


## Commands

`python -m mutagen_ice.cli ...`:

| Command | Purpose |
| --- | --- |
| `init <config>` | Initialize the working copy and persistent worktree, verify the build/tests, and register the project. |
| `run <project-or-config> [--iterations N] [--table]` | Run the optimization loop. `--table` prints an experiment overview when it finishes. |
| `scenario <project-or-config> [--scenario NAME]` | Run configured C2 scenarios against the last completed `run` result, optimizing detected scenarios until undetected; prints concise command status and DetonatorAgent detection/alerts. |
| `history <project-or-config> [--table]` | Print experiment records as JSON lines, or use `--table` for a readable overview. |
| `report <project-or-config> [-o file.md]` | Write a Markdown report of all experiment phases, C2 scenario runs and their bypass attempts; by default, writes to `<work_dir>/history.md`. Alias: `export`. |
| `reset <project-or-config> [-y]` | Remove the experiment database, artifacts, worktrees, and candidate refs while keeping the registered project and imported working copy. |
| `scenario-reset <project-or-config> [-y]` | Remove C2 scenario runs/results, `scenario-run-*` artifacts and the `scenarios` worktree while keeping experiments, snapshots and the project. Alias: `reset-scenario`. |
| `delete <project-or-config> [-y]` | Delete the project registration and work directory. The original `source_path` is not touched. |

After initialization, use the project name in place of the JSON config file path for any command, for example `python -m mutagen_ice.cli run SimpleTestApp` or `python -m mutagen_ice.cli history SimpleTestApp --table`. Config file paths remain supported too.


## Details

See [DETAILS.md](https://github.com/dobin/MutaGen-ICE/blob/master/DETAILS.md) for more.. details. 
