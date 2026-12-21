# Windows x64 test shellcodes

Small position-independent 64-bit Windows shellcodes used to verify that
shellcode execution works end-to-end. Each `.asm` source is assembled into a
raw binary `.bin` with NASM (`build.sh`).

| Source | Binary | Behaviour |
| --- | --- | --- |
| `print_message.asm` | `print_message.bin` | Writes `MutaGen-ICE\n` to stdout and returns. |
| `create_temp_file.asm` | `create_temp_file.bin` | Creates an empty `%TEMP%\<pid>.txt` for the current process and returns. |
| `exit_error.asm` | `exit_error.bin` | Calls `ExitProcess(42)` to terminate the process with error code `42` (`0x2A`). |

Notes:

- The shellcodes are position-independent. They locate `kernel32.dll` through
  the PEB, resolve `GetProcAddress` by ROR13 hash, and resolve the remaining
  WinAPI functions by name. This also handles forwarded `kernel32` exports.
- `print_message` and `create_temp_file` preserve the Windows x64 non-volatile
  registers and return to their caller. `exit_error` only returns if API
  resolution fails.
- `create_temp_file` uses `GetTempPathA` (the Windows temp directory, normally
  `%TEMP%`) and the current process ID from `GetCurrentProcessId`.
- `print_message` writes with `WriteFile` to the process's `STD_OUTPUT_HANDLE`.

Rebuild from this directory:

```sh
./build.sh
```

Requires NASM (`nasm -f bin`). No external libraries or link step are needed.
