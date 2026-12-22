#!/usr/bin/env python3
"""Start and configure a Sliver server for plugin/sliver/config.json.

Sliver restores persistent listeners from ``~/.sliver/sliver.db``. This script
starts the server in the background (with a held-open console stdin), makes
sure multiplayer and the operator config file exist, and ensures the HTTP
listener described by ``build_command`` (default ``$CALLBACK_IP``:8080) is
running. If the listener is missing it is created through ``sliver-client``.

Examples:
    python plugin/sliver/start_c2.py
    python plugin/sliver/start_c2.py --status
    python plugin/sliver/start_c2.py --stop
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PLUGIN_DIR = Path(__file__).resolve().parent
if str(PLUGIN_DIR.parent) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR.parent))

from c2_common import (  # noqa: E402
    ManagedProcess,
    build_command,
    callback_options,
    default_config_path,
    die,
    flag_value,
    info,
    load_config,
    make_arg_parser,
    parse_url,
    runtime_dir_for,
    tcp_open,
    wait_for,
    wait_tcp,
)

DEFAULT_OPERATOR_CONFIG = "~/.sliver-client/configs/mutagen.cfg"
DEFAULT_OPERATOR_NAME = "mutagen"
DEFAULT_MULTIPLAYER_HOST = "127.0.0.1"
DEFAULT_MULTIPLAYER_PORT = 31337
DEFAULT_DOMAIN = "dev2.lan"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def resolve_sliver_root(config: dict[str, Any]) -> Path:
    candidates: list[Path] = []
    for key in ("source_path", "repo_path"):
        value = config.get(key)
        if value:
            candidates.append(Path(str(value)).expanduser())
    env_root = os.environ.get("SLIVER_ROOT")
    if env_root:
        candidates.insert(0, Path(env_root).expanduser())
    candidates.append(Path.home() / "repos" / "sliver")
    for candidate in candidates:
        resolved = candidate.resolve()
        if (resolved / "sliver-server").is_file():
            return resolved
    die("Sliver source/binary directory not found (need sliver-server)")
    raise AssertionError("unreachable")


def read_operator_config(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        die(f"failed to read Sliver operator config {path}: {exc}")
    return data if isinstance(data, dict) else {}


def desired_http_listener(config: dict[str, Any], domain: str) -> dict[str, Any]:
    command = build_command(config)
    raw = flag_value(command, "--http")
    if not raw:
        die("build_command has no --http argument to derive the Sliver listener from")
    value = str(raw).strip()
    if not value.lower().startswith(("http://", "https://")):
        # Matches Sliver's ParseHTTPc2: prepend https:// to bare host:port,
        # then honour force-http=true for the actual listener protocol.
        url = parse_url("https://" + value)
        query = url["query"]
    else:
        url = parse_url(value)
        query = url["query"]
    host = url["hostname"] or "127.0.0.1"
    port = url["port"]
    if port is None:
        port = 443 if url["scheme"] == "https" else 80
    params = {}
    for item in (query or "").split("&"):
        if "=" in item:
            key, val = item.split("=", 1)
            params[key.strip().lower()] = val.strip().lower()
        elif item:
            params[item.strip().lower()] = "true"
    plain_http = params.get("force-http") in ("1", "true", "yes") or url["scheme"] == "http"
    if not plain_http:
        die("only plain HTTP Sliver listeners are supported by this plugin (use ?force-http=true)")
    return {
        "host": host,
        "port": int(port),
        "domain": domain,
        "secure": False,
    }


def cleanup_output(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r", "")


def run_sliver_rc(
    client: Path,
    config_path: Path,
    runtime: Path,
    commands: list[str],
    timeout: float = 30.0,
) -> tuple[int, str]:
    rc_path = runtime / "sliver-rc.txt"
    rc_path.write_text("\n".join(commands) + "\n", encoding="utf-8")
    try:
        result = subprocess.run(
            [str(client), "--config", str(config_path), "console", "--rc", str(rc_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return result.returncode, cleanup_output((result.stdout or "") + (result.stderr or ""))
    except subprocess.TimeoutExpired as exc:
        output = ""
        if exc.stdout:
            output = exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode("utf-8", errors="replace")
        raise RuntimeError(f"sliver-client timed out after {timeout:g}s\n{cleanup_output(output)[-2000:]}")
    finally:
        try:
            rc_path.unlink()
        except OSError:
            pass


def jobs_output_has_http_listener(output: str, port: int) -> bool:
    if "No active jobs" in output:
        return False
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if not re.search(r"\bhttp\b", stripped, re.IGNORECASE):
            continue
        if re.search(rf"(?<!\d){int(port)}(?!\d)", stripped):
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = make_arg_parser(__doc__ or "")
    parser.add_argument("--domain", default=os.environ.get("SLIVER_DOMAIN", DEFAULT_DOMAIN), help="HTTP listener domain (default: %(default)s)")
    parser.add_argument("--operator-name", default=DEFAULT_OPERATOR_NAME, help="operator name to create if the operator config is missing")
    parser.add_argument("--lhost", default=None, help="multiplayer bind host when creating a fresh operator/listener")
    parser.add_argument("--lport", type=int, default=None, help="multiplayer bind port when creating a fresh operator/listener")
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser() if args.config else default_config_path(__file__)
    config = load_config(config_path)
    runtime = runtime_dir_for(config, "sliver")
    manager = ManagedProcess(runtime, "sliver")
    callback = callback_options(config)
    root = resolve_sliver_root(config)
    server_binary = root / "sliver-server"
    client_raw = callback.get("client_binary") or callback.get("binary") or "sliver-client"
    client_path = Path(str(client_raw)).expanduser()
    if not client_path.is_absolute() and not client_path.is_file():
        candidate = root / str(client_raw)
        if candidate.is_file():
            client_path = candidate
        else:
            found = os.environ.get("PATH", "")
            resolved = None
            for directory in found.split(os.pathsep):
                candidate = Path(directory) / str(client_raw)
                if candidate.is_file():
                    resolved = candidate
                    break
            if resolved is not None:
                client_path = resolved
    operator_config_raw = (
        callback.get("config")
        or callback.get("config_path")
        or callback.get("operator_config")
        or os.environ.get("SLIVER_OPERATOR_CONFIG")
        or DEFAULT_OPERATOR_CONFIG
    )
    operator_config = Path(str(operator_config_raw)).expanduser()
    operator_data = read_operator_config(operator_config)
    mp_host = args.lhost or str(operator_data.get("lhost") or DEFAULT_MULTIPLAYER_HOST)
    try:
        mp_port = int(args.lport or operator_data.get("lport") or DEFAULT_MULTIPLAYER_PORT)
    except (TypeError, ValueError):
        mp_port = DEFAULT_MULTIPLAYER_PORT
    connect_host = "127.0.0.1" if mp_host in ("0.0.0.0", "::", "") else mp_host
    desired = desired_http_listener(config, args.domain)

    if args.status:
        manager.print_status()
        info(f"  multiplayer: {connect_host}:{mp_port} ({'open' if tcp_open(connect_host, mp_port) else 'closed'})")
        info(f"  operator config: {operator_config} ({'present' if operator_config.is_file() else 'missing'})")
        if tcp_open(connect_host, mp_port) and operator_config.is_file() and client_path.is_file():
            try:
                rc, output = run_sliver_rc(client_path, operator_config, runtime, ["jobs"], timeout=20.0)
                info("  jobs:")
                for line in output.splitlines():
                    info("    " + line)
            except Exception as exc:  # noqa: BLE001
                info(f"  jobs: failed ({exc})")
        return 0

    if args.stop:
        if manager.stop():
            print("Sliver server stopped")
            return 0
        print("Sliver server was not started by this script")
        return 1

    if not server_binary.is_file():
        die(f"Sliver server binary not found: {server_binary}")
    if not client_path.is_file():
        die(f"Sliver client binary not found: {client_path}")
    if not os.access(server_binary, os.X_OK):
        die(f"Sliver server binary is not executable: {server_binary}")

    if not tcp_open(connect_host, mp_port):
        info(f"[*] starting Sliver server: {server_binary}")
        proc = manager.start(
            [str(server_binary)],
            cwd=root,
            env=os.environ.copy(),
            keep_stdin_open=True,
        )
        try:
            # Persistent listeners from sliver.db usually start immediately. If
            # there is no persisted multiplayer listener, issue the server
            # console command through the open stdin FIFO.
            try:
                wait_tcp(connect_host, mp_port, min(2.0, args.timeout), "Sliver multiplayer listener", proc)
            except TimeoutError:
                if proc.poll() is not None:
                    raise
                info(f"[*] starting Sliver multiplayer listener on {mp_host}:{mp_port}")
                manager.send_command(f"multiplayer --lhost {mp_host} --lport {mp_port}")
                wait_tcp(connect_host, mp_port, args.timeout, "Sliver multiplayer listener", proc)
        except Exception as exc:  # noqa: BLE001
            tail = manager.log_tail()
            manager.stop()
            die(f"Sliver server failed to start: {exc}" + (f"\n--- log ---\n{tail}" if tail else ""))
        # Re-read the config after the server may have created certificates/DB.
        operator_data = read_operator_config(operator_config)
        if operator_config.is_file() and operator_data:
            mp_host = str(operator_data.get("lhost") or mp_host)
            try:
                mp_port = int(operator_data.get("lport") or mp_port)
            except (TypeError, ValueError):
                pass
            connect_host = "127.0.0.1" if mp_host in ("0.0.0.0", "::", "") else mp_host
    else:
        info(f"[*] Sliver server already running on {connect_host}:{mp_port}")

    if not operator_config.is_file():
        operator_config.parent.mkdir(parents=True, exist_ok=True)
        command = (
            f"new-operator --name {args.operator_name} --lhost {mp_host} "
            f"--lport {mp_port} --permissions all --save {operator_config}"
        )
        info(f"[*] creating Sliver operator config {operator_config}")
        if manager.is_running():
            manager.send_command(command)
        else:
            die(
                f"Sliver operator config is missing: {operator_config}. The server was "
                "not started by this script; create it with: " + command
            )
        try:
            wait_for(operator_config.is_file, min(args.timeout, 20.0), interval=0.2, description="Sliver operator config")
        except TimeoutError:
            tail = manager.log_tail()
            die(f"failed to create Sliver operator config" + (f"\n--- log ---\n{tail}" if tail else ""))

    try:
        rc, jobs = run_sliver_rc(client_path, operator_config, runtime, ["jobs"], timeout=30.0)
    except Exception as exc:  # noqa: BLE001
        die(f"failed to query Sliver jobs: {exc}")
    if jobs_output_has_http_listener(jobs, int(desired["port"])):
        info(f"[*] Sliver HTTP listener on port {desired['port']} already configured")
    else:
        command = f"http --lhost {desired['host']} --lport {desired['port']}"
        if desired["domain"]:
            command += f" --domain {desired['domain']}"
        info(f"[*] starting Sliver HTTP listener on {desired['host']}:{desired['port']}")
        rc, output = run_sliver_rc(client_path, operator_config, runtime, [command], timeout=30.0)
        time.sleep(0.3)
        try:
            rc2, jobs = run_sliver_rc(client_path, operator_config, runtime, ["jobs"], timeout=30.0)
        except Exception:
            rc2, jobs = rc, output
        if not jobs_output_has_http_listener(jobs, int(desired["port"])):
            # Some client versions print the success line without rendering a
            # table entry immediately; accept that if the port is actually open.
            if "Successfully started job" not in output:
                die(
                    f"failed to start Sliver HTTP listener: {output.strip() or jobs.strip() or 'no output'}"
                )

    listener_connect_host = "127.0.0.1" if desired["host"] in ("0.0.0.0", "::", "") else desired["host"]
    wait_tcp(listener_connect_host, int(desired["port"]), min(args.timeout, 15.0), "Sliver HTTP listener port")
    print(f"Sliver C2 ready: {connect_host}:{mp_port} (operator config {operator_config})")
    print(
        f"  listener: HTTP {desired['host']}:{desired['port']} "
        + (f"(domain {desired['domain']})" if desired["domain"] else "")
    )
    print(f"  log: {manager.log_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, TimeoutError, ValueError) as exc:
        die(str(exc))
