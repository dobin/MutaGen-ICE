# Merlin scenarios

Configured in `plugin/merlin/config.json` under `c2_scenarios`.

## Scenario commands

The Merlin callback plugin translates scenario `commands` using Merlin CLI syntax into gRPC calls and polls job completion/results from the server's `GetAllJobs`/`Listen` APIs:

| Scenario command | Merlin RPC | Notes |
| --- | --- | --- |
| `shell <command...>` | `CMD` | Runs through the agent's default shell (`%COMSPEC% /c` on Windows). |
| `run <program> [args...]` | `CMD` | Direct process execution via the agent, no shell. `exec` is an alias. |
| `execute-shellcode self <shellcode>` | `ExecuteShellcode` | Allocates and executes shellcode in the agent process (`<shellcode>` may be a file path, hex like `0x90,0x90`, or base64). |
| `execute-shellcode remote <pid\|process-name> <shellcode>` | `ExecuteShellcode` (and `PS` for process names) | `CreateRemoteThreadEx` injection into the target. Process names are resolved to a PID with the agent's `ps` command (`PS` RPC), preferring an x64 match. Methods `RtlCreateUserThread` and `UserAPC` are also supported. |
| `execute-assembly <file> [args] [spawnto] [spawnto args]` | `ExecuteAssembly` | Uploads a local .NET assembly, converts to shellcode, and executes/injects it via the spawn-to process. |
| `execute-pe <file> [args] [spawnto] [spawnto args]` | `ExecutePE` | Same as `execute-assembly` for a PE file. |

A failed job or non-empty agent stderr marks the scenario failed; job stdout is returned as the command output for `expect_contains`/`expect_regex`.


## Local program execution (`local_program_execution`)

Executes the Windows `tasklist.exe` binary already present on the target through
the Merlin agent:

1. `shell tasklist.exe` — via the agent's default shell (`CMD` RPC).
2. `run tasklist.exe` — direct process execution without a shell (`CMD` RPC).

Expectation: command output contains `Image Name` and `tasklist.exe`, and
DetonatorAgent reports no EDR alerts during the full scenario runtime. Command
success is only a precondition; alerts emitted during or shortly after execution
fail the scenario.

## Remote program execution (`remote_program_execution`)

1. `execute-pe <local hello.exe>` — uploads the PE, converts it to shellcode
   on the server, and executes it via the spawn-to process (`ExecutePE` RPC).
   The scenario uses the shared test fixture `tests/testdata/hello.exe`, a small
   C program (`tests/testdata/hello.c`) cross-compiled with MinGW-w64
   (`tests/testdata/build_hello.sh`). The callback plugin reads the PE file from
   the MutaGen-ICE host before uploading.

Expectation: command output contains `hello world from mingw`, and
DetonatorAgent reports no EDR alerts during the full scenario runtime. Command
success is only a precondition; alerts emitted during or shortly after execution
fail the scenario.

## Shellcode injection (`shellcode_injection`)

1. `execute-shellcode remote StartMenuExperienceHost.exe data/shellcodes/print_message.bin` —
   resolves the PID of `StartMenuExperienceHost.exe` through the agent's `ps`
   command (`PS` RPC), then injects the x64 `print_message` shellcode into that
   process with `CreateRemoteThreadEx` (`ExecuteShellcode` RPC, `remote` method).

Expectation: command output contains `Shellcode remote method successfully executed`,
and DetonatorAgent reports no EDR alerts during the full scenario runtime. Command
success is only a precondition; alerts emitted during or shortly after execution
fail the scenario.

`execute-assembly` is intentionally not included (it is .NET-based).

Notes:
- The build command uses `--sleep 1s` (Merlin's default is `30s`) so agent
  commands are picked up and their results collected within the per-scenario
  timeouts.
- The Merlin server needs an H2C listener on port 8443 (PSK `notmerlin`) before
  running scenarios; create/start it from `merlinCLI` after every server restart.
- `execute-pe` converts the PE to shellcode with Donut and injects it into the
  spawn-to process. Use a native Windows PE such as `tests/testdata/hello.exe`;
  Wine builtin executables such as `tasklist.exe` can hang when
  converted/injected, even though `shell`/`run` execute them normally.
- Rebuild the shared helper PE with `tests/testdata/build_hello.sh` after
  editing `tests/testdata/hello.c` (requires `x86_64-w64-mingw32-gcc`).
