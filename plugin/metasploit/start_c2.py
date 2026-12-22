#!/usr/bin/env python3
"""Start and configure msfconsole for a Metasploit plugin config.

Runs ``msfconsole`` in the background with an ``exploit/multi/handler`` using
the exact payload from ``build_command`` and the ``msgrpc`` RPC plugin expected
by ``functionality_check.callback``. This works for both configs:

    python plugin/metasploit/start_c2.py
    python plugin/metasploit/start_c2.py --config plugin/metasploit/config_staged.json

The staged and stageless configs share the same handler/RPC ports, so the
script keeps state keyed by the RPC port and will stop a previously managed
handler when the requested payload changes. Use ``--status`` or ``--stop`` to
inspect or stop it.
"""

from __future__ import annotations

import http.client
import json
import os
import shlex
import ssl
import sys
import time
from pathlib import Path
from typing import Any

PLUGIN_DIR = Path(__file__).resolve().parent
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))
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
    runtime_dir_for,
    tcp_open,
    wait_for,
    wait_tcp,
)
from agent_compile import resolve_ruby  # noqa: E402

DEFAULT_RPC_HOST = "127.0.0.1"
DEFAULT_RPC_PORT = 55552
DEFAULT_RPC_ENDPOINT = "/api/"
DEFAULT_RPC_USERNAME = "msf"


def find_build_option(command: list[str], key: str) -> str | None:
    prefix = key.upper() + "="
    for item in command:
        text = str(item).strip()
        if text.upper().startswith(prefix):
            return text.split("=", 1)[1]
    for index, item in enumerate(command):
        if item == "--option" and index + 1 < len(command):
            text = str(command[index + 1])
            if "=" in text:
                k, v = text.split("=", 1)
                if k.strip().upper() == key.upper():
                    return v
    return None


def resolve_build_settings(config: dict[str, Any], args: Any) -> dict[str, Any]:
    command = build_command(config)
    payload = flag_value(command, "--payload")
    if not payload:
        die("build_command must include --payload for the Metasploit handler")
    raw_lport = flag_value(command, "--lport") or find_build_option(command, "LPORT")
    if not raw_lport:
        die("build_command must include --lport (or LPORT=...) for the Metasploit handler")
    try:
        lport = int(raw_lport)
    except ValueError:
        die(f"invalid Metasploit LPORT: {raw_lport!r}")
    if lport < 1 or lport > 65535:
        die(f"Metasploit LPORT out of range: {lport}")
    lhost_bind = args.handler_lhost or os.environ.get("MSF_HANDLER_LHOST") or "0.0.0.0"
    return {"payload": str(payload), "lport": lport, "handler_lhost": lhost_bind}


def desired_rpc_settings(callback: dict[str, Any]) -> dict[str, Any]:
    host = str(callback.get("host") or os.environ.get("MSF_RPC_HOST") or DEFAULT_RPC_HOST)
    port_raw = callback.get("port") or os.environ.get("MSF_RPC_PORT") or DEFAULT_RPC_PORT
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        die(f"invalid Metasploit RPC port: {port_raw!r}")
    endpoint = str(callback.get("endpoint") or callback.get("uri") or os.environ.get("MSF_RPC_ENDPOINT") or DEFAULT_RPC_ENDPOINT)
    if not endpoint.startswith("/"):
        endpoint = "/" + endpoint
    username = str(callback.get("username") or callback.get("user") or os.environ.get("MSF_RPC_USER") or DEFAULT_RPC_USERNAME)
    password = str(callback.get("password") or callback.get("pass") or os.environ.get("MSF_RPC_PASS") or "")
    if not password:
        die("Metasploit callback.password is required for msgrpc")
    ssl_enabled = bool(callback.get("ssl", False))
    verify_tls = bool(callback.get("verify_tls", False))
    request_timeout = float(callback.get("request_timeout_s", 10.0))
    bind_host = host if host not in ("", "localhost") else "127.0.0.1"
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "", "localhost") else host
    return {
        "host": bind_host,
        "connect_host": connect_host,
        "port": port,
        "endpoint": endpoint,
        "username": username,
        "password": password,
        "ssl": ssl_enabled,
        "verify_tls": verify_tls,
        "request_timeout_s": request_timeout,
    }


def msf_value(value: str) -> str:
    text = str(value)
    if not text or any(ch.isspace() or ch in "\"'" for ch in text):
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return text


def render_rc(settings: dict[str, Any], rpc: dict[str, Any]) -> str:
    lines = [
        "use exploit/multi/handler",
        f"set PAYLOAD {settings['payload']}",
        f"set LHOST {settings['handler_lhost']}",
        f"set LPORT {int(settings['lport'])}",
        "set ExitOnSession false",
        "run -j",
    ]
    load = (
        f"load msgrpc User={msf_value(rpc['username'])} "
        f"Pass={msf_value(rpc['password'])} "
        f"ServerHost={msf_value(rpc['host'])} "
        f"ServerPort={int(rpc['port'])}"
    )
    endpoint = str(rpc["endpoint"])
    if endpoint not in ("/api", "/api/"):
        load += f" URI={msf_value(endpoint.rstrip('/'))}"
    if rpc["ssl"]:
        load += " SSL=true"
    lines.append(load)
    return "\n".join(lines) + "\n"


def _decode_msgpack(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, list):
        return [_decode_msgpack(item) for item in value]
    if isinstance(value, dict):
        return {
            _decode_msgpack(key): _decode_msgpack(item)
            for key, item in value.items()
        }
    return value


def msgrpc_auth(rpc: dict[str, Any], timeout: float | None = None) -> bool:
    try:
        import msgpack
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            f"msgpack is required to verify msgrpc ({exc}); install plugin/metasploit/requirements.txt"
        ) from exc
    request_timeout = float(timeout if timeout is not None else rpc.get("request_timeout_s", 10.0))
    body = msgpack.packb(["auth.login", rpc["username"], rpc["password"]], use_bin_type=True)
    headers = {"Content-Type": "binary/message-pack", "Accept": "binary/message-pack"}
    if rpc["ssl"]:
        context = ssl._create_unverified_context() if not rpc.get("verify_tls") else ssl.create_default_context()
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            rpc["connect_host"], int(rpc["port"]), timeout=request_timeout, context=context
        )
    else:
        connection = http.client.HTTPConnection(
            rpc["connect_host"], int(rpc["port"]), timeout=request_timeout
        )
    try:
        connection.request("POST", rpc["endpoint"], body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        if response.status >= 400:
            raise RuntimeError(f"HTTP {response.status}")
        payload = _decode_msgpack(msgpack.unpackb(raw, raw=False, strict_map_key=False))
    finally:
        connection.close()
    if not isinstance(payload, dict):
        return False
    if payload.get("result") == "success" and payload.get("token"):
        return True
    detail = payload.get("error_message") or payload.get("error_string") or payload
    raise RuntimeError(f"msgrpc authentication failed: {detail}")


def state_matches(state: dict[str, Any], settings: dict[str, Any], rpc: dict[str, Any]) -> bool:
    expected = {
        "payload": settings["payload"],
        "lport": int(settings["lport"]),
        "handler_lhost": settings["handler_lhost"],
        "rpc_host": rpc["host"],
        "rpc_port": int(rpc["port"]),
        "rpc_endpoint": rpc["endpoint"],
        "rpc_username": rpc["username"],
        "rpc_password": rpc["password"],
        "rpc_ssl": bool(rpc["ssl"]),
    }
    for key, value in expected.items():
        if state.get(key) != value:
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = make_arg_parser(__doc__ or "")
    parser.add_argument("--root", default=None, help="metasploit-framework source tree (default: config source_path)")
    parser.add_argument("--ruby", default=None, help="Ruby executable (default: pinned .ruby-version / PATH)")
    parser.add_argument("--handler-lhost", default=None, help="handler bind address (default: 0.0.0.0)")
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser() if args.config else default_config_path(__file__)
    config = load_config(config_path)
    callback = callback_options(config)
    settings = resolve_build_settings(config, args)
    rpc = desired_rpc_settings(callback)

    # Both staged and stageless configs use the same RPC/handler ports, so keep
    # their runtime state under one shared location keyed by the RPC port.
    cache_root = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "mutagen-ice" / "c2"
    cache_root.mkdir(parents=True, exist_ok=True)
    manager = ManagedProcess(cache_root, f"metasploit-{rpc['port']}")
    state_path = cache_root / f"metasploit-{rpc['port']}.state.json"

    def read_state() -> dict[str, Any]:
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def write_state() -> None:
        state = {
            "payload": settings["payload"],
            "lport": int(settings["lport"]),
            "handler_lhost": settings["handler_lhost"],
            "rpc_host": rpc["host"],
            "rpc_port": int(rpc["port"]),
            "rpc_endpoint": rpc["endpoint"],
            "rpc_username": rpc["username"],
            "rpc_password": rpc["password"],
            "rpc_ssl": bool(rpc["ssl"]),
            "config": str(config_path.resolve()),
            "log": str(manager.log_path),
            "updated": time.time(),
        }
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    def handler_open() -> bool:
        return tcp_open("127.0.0.1", int(settings["lport"]), timeout=0.3)

    if args.status:
        running = manager.print_status()
        state = read_state()
        if state:
            info(
                f"  configured payload: {state.get('payload')} "
                f"LPORT={state.get('lport')} (from {state.get('config')})"
            )
        info(f"  msgrpc: {rpc['connect_host']}:{rpc['port']}{rpc['endpoint']} "
             f"({'open' if tcp_open(rpc['connect_host'], int(rpc['port'])) else 'closed'})")
        info(f"  handler port {settings['lport']}: {'open' if handler_open() else 'closed'}")
        if running and tcp_open(rpc["connect_host"], int(rpc["port"])):
            try:
                msgrpc_auth(rpc, timeout=3.0)
                info("  msgrpc login: OK")
            except Exception as exc:  # noqa: BLE001
                info(f"  msgrpc login: failed ({exc})")
        return 0

    if args.stop:
        stopped = manager.stop()
        try:
            state_path.unlink()
        except FileNotFoundError:
            pass
        if stopped:
            print("Metasploit server stopped")
            return 0
        print("Metasploit server was not started by this script")
        return 1

    root_raw = args.root or config.get("source_path") or os.environ.get("MSF_ROOT")
    if not root_raw:
        die("Metasploit source_path is not set in config and --root was not provided")
    root = Path(str(root_raw)).expanduser().resolve()
    for rel in ("msfconsole", "lib", "modules", "Gemfile"):
        if not (root / rel).exists():
            die(f"not a metasploit-framework source tree: {root} (missing {rel})")
    ruby = resolve_ruby(args.ruby, root)
    msfconsole = root / "msfconsole"
    if not msfconsole.is_file():
        die(f"msfconsole not found: {msfconsole}")

    state = read_state()
    if manager.is_running():
        if state_matches(state, settings, rpc) and tcp_open(rpc["connect_host"], int(rpc["port"])) and handler_open():
            info(
                f"[*] Metasploit handler already running with payload {settings['payload']} "
                f"on LPORT {settings['lport']}"
            )
            print(f"Metasploit C2 ready: msgrpc {rpc['connect_host']}:{rpc['port']}{rpc['endpoint']}")
            print(f"  handler: {settings['payload']} on {settings['handler_lhost']}:{settings['lport']}")
            print(f"  log: {manager.log_path}")
            return 0
        info("[*] restarting managed Metasploit handler with the new config")
        manager.stop()
        try:
            state_path.unlink()
        except FileNotFoundError:
            pass
        wait_for(
            lambda: not tcp_open(rpc["connect_host"], int(rpc["port"])) and not handler_open(),
            5.0,
            interval=0.1,
            description="Metasploit ports to close",
        )
    elif tcp_open(rpc["connect_host"], int(rpc["port"])) or handler_open():
        die(
            f"Metasploit ports are already in use (msgrpc {rpc['connect_host']}:{rpc['port']}, "
            f"handler {settings['lport']}). Stop the existing Metasploit server and rerun."
        )

    rc_path = cache_root / f"metasploit-{rpc['port']}.rc"
    rc_path.write_text(render_rc(settings, rpc), encoding="utf-8")
    try:
        os.chmod(rc_path, 0o600)
    except OSError:
        pass
    env = os.environ.copy()
    env["BUNDLE_GEMFILE"] = str(root / "Gemfile")
    ruby_bin = str(Path(ruby).resolve().parent)
    env["PATH"] = ruby_bin + os.pathsep + env.get("PATH", "")
    command = [ruby, str(msfconsole), "-q", "-r", str(rc_path)]
    info(
        f"[*] starting msfconsole with handler payload {settings['payload']} "
        f"on {settings['handler_lhost']}:{settings['lport']} and msgrpc at {rpc['connect_host']}:{rpc['port']}"
    )
    proc = manager.start(
        command,
        cwd=root,
        env=env,
        keep_stdin_open=True,
    )
    try:
        wait_tcp(rpc["connect_host"], int(rpc["port"]), args.timeout, "msgrpc RPC port", proc)
        wait_tcp("127.0.0.1", int(settings["lport"]), args.timeout, "Metasploit handler port", proc)
        wait_for(
            lambda: msgrpc_auth(rpc, timeout=3.0),
            args.timeout,
            interval=0.5,
            description="msgrpc authentication",
            proc=proc,
        )
    except Exception as exc:  # noqa: BLE001
        tail = manager.log_tail()
        manager.stop()
        die(
            f"Metasploit server failed to start: {exc}"
            + (f"\n--- log ---\n{tail}" if tail else "")
        )
    write_state()
    print(f"Metasploit C2 ready: msgrpc {rpc['connect_host']}:{rpc['port']}{rpc['endpoint']}")
    print(f"  handler: {settings['payload']} on {settings['handler_lhost']}:{settings['lport']}")
    print(f"  log: {manager.log_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, TimeoutError, ValueError) as exc:
        die(str(exc))
