#!/usr/bin/env python3
"""Start and configure a Merlin server for plugin/merlin/config.json.

Merlin does not persist its listeners across server restarts, so this script
starts ``merlinServer-Linux-x64`` in the background and then uses Merlin's gRPC
API to create and start the H2C listener expected by ``build_command`` (by
default 0.0.0.0:8443 with PSK ``notmerlin``).

Examples:
    python plugin/merlin/start_c2.py
    python plugin/merlin/start_c2.py --status
    python plugin/merlin/start_c2.py --stop
"""

from __future__ import annotations

import asyncio
import os
import re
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
    default_callback_ip,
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

try:
    from google.protobuf import empty_pb2
    from grpclib.client import Channel
    from grpclib.const import Cardinality
    import merlin_rpc_pb2 as rpc_pb2
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "error: Merlin startup script needs the plugin/merlin Python dependencies "
        f"({exc}); install plugin/merlin/requirements.txt in the active environment"
    )

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 50051
DEFAULT_PASSWORD = "merlin"
DEFAULT_PROTOCOL = "h2c"
DEFAULT_LISTENER_NAME = "mutagen-h2c"


def resolve_server_binary(config: dict[str, Any], explicit: str | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_bin = os.environ.get("MERLIN_SERVER_BINARY")
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    for key in ("server_binary", "c2_server_binary"):
        value = config.get(key)
        if value:
            candidates.append(Path(str(value)).expanduser())
    for key in ("server_path", "c2_server_path"):
        value = config.get(key)
        if value:
            candidates.append(Path(str(value)).expanduser() / "merlinServer-Linux-x64")
    source = config.get("source_path")
    if source:
        source_path = Path(str(source)).expanduser()
        candidates.append(source_path / "merlinServer-Linux-x64")
        candidates.append(source_path.parent / "merlin" / "merlinServer-Linux-x64")
    repo = config.get("repo_path")
    if repo:
        repo_path = Path(str(repo)).expanduser()
        candidates.append(repo_path / "merlinServer-Linux-x64")
        candidates.append(repo_path.parent / "merlin" / "merlinServer-Linux-x64")
    candidates.append(Path.home() / "repos" / "merlin" / "merlinServer-Linux-x64")
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_file():
            return resolved
    die(
        "Merlin server binary not found (merlinServer-Linux-x64). Pass "
        "--server-binary or set MERLIN_SERVER_BINARY."
    )
    raise AssertionError("unreachable")


class MerlinRPC:
    def __init__(self, host: str, port: int, password: str, verify_tls: bool, timeout: float = 10.0):
        self.host = host
        self.port = int(port)
        self.password = password
        self.verify_tls = verify_tls
        self.timeout = float(timeout)

    def _ssl_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2"])
        return context

    async def _call(self, path: str, request: Any, reply_type: type) -> Any:
        async with Channel(self.host, self.port, ssl=self._ssl_context()) as channel:
            async with channel.request(
                path,
                Cardinality.UNARY_UNARY,
                type(request),
                reply_type,
                timeout=self.timeout,
                metadata={"authorization": self.password},
            ) as stream:
                await stream.send_message(request, end=True)
                reply = await stream.recv_message()
        if reply is None:
            raise RuntimeError(f"Merlin gRPC {path} returned no response")
        return reply

    async def _unary(self, path: str, request: Any, reply_type: type) -> Any:
        return await self._call(path, request, reply_type)

    def unary(self, path: str, request: Any, reply_type: type) -> Any:
        return asyncio.run(self._unary(path, request, reply_type))

    def listener_snapshot(self) -> list[dict[str, Any]]:
        ids = self.unary("/rpc.Merlin/GetListenerIDs", empty_pb2.Empty(), rpc_pb2.Slice)
        entries: list[dict[str, Any]] = []
        for listener_id in ids.data:
            options = self.unary(
                "/rpc.Merlin/GetListenerOptions",
                rpc_pb2.ID(id=str(listener_id)),
                rpc_pb2.Options,
            )
            status = self.unary(
                "/rpc.Merlin/GetListenerStatus",
                rpc_pb2.ID(id=str(listener_id)),
                rpc_pb2.Message,
            )
            entries.append(
                {
                    "id": str(listener_id),
                    "options": dict(options.options),
                    "status": (status.message or "").strip(),
                }
            )
        return entries

    def default_listener_options(self, protocol: str) -> dict[str, str]:
        options = self.unary(
            "/rpc.Merlin/GetListenerDefaultOptions",
            rpc_pb2.String(data=protocol),
            rpc_pb2.Options,
        )
        return dict(options.options)

    def create_listener(self, options: dict[str, str]) -> str:
        reply = self.unary(
            "/rpc.Merlin/CreateListener",
            rpc_pb2.Options(options={str(k): str(v) for k, v in options.items()}),
            rpc_pb2.Message,
        )
        text = (reply.message or "").strip()
        if reply.error:
            raise RuntimeError(f"Merlin CreateListener failed: {text}")
        match = re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text)
        if match:
            return match.group(0)
        ids = self.unary("/rpc.Merlin/GetListenerIDs", empty_pb2.Empty(), rpc_pb2.Slice)
        if len(ids.data) == 1:
            return str(ids.data[0])
        # Find the newest listener matching the configured name.
        for entry in self.listener_snapshot():
            if entry["options"].get("Name") == options.get("Name"):
                return entry["id"]
        raise RuntimeError(f"Merlin CreateListener did not return a listener ID: {text or reply}")

    def start_listener(self, listener_id: str) -> None:
        reply = self.unary(
            "/rpc.Merlin/StartListener",
            rpc_pb2.ID(id=str(listener_id)),
            rpc_pb2.Message,
        )
        if reply.error:
            raise RuntimeError(f"Merlin StartListener failed: {reply.message}")

    def stop_listener(self, listener_id: str) -> None:
        reply = self.unary(
            "/rpc.Merlin/StopListener",
            rpc_pb2.ID(id=str(listener_id)),
            rpc_pb2.Message,
        )
        if reply.error:
            raise RuntimeError(f"Merlin StopListener failed: {reply.message}")

    def remove_listener(self, listener_id: str) -> None:
        reply = self.unary(
            "/rpc.Merlin/RemoveListener",
            rpc_pb2.ID(id=str(listener_id)),
            rpc_pb2.Message,
        )
        if reply.error:
            raise RuntimeError(f"Merlin RemoveListener failed: {reply.message}")


def desired_listener(config: dict[str, Any]) -> dict[str, Any]:
    command = build_command(config)
    protocol = (flag_value(command, "--proto", DEFAULT_PROTOCOL) or DEFAULT_PROTOCOL).lower()
    if protocol != "h2c":
        die(f"only the Merlin H2C listener is supported by this plugin (build_command uses --proto {protocol})")
    default_url = f"http://{default_callback_ip()}:8443/"
    url_value = flag_value(command, "--url", default_url) or default_url
    try:
        url = parse_url(url_value)
    except ValueError as exc:
        die(f"invalid build_command --url {url_value!r}: {exc}")
    port = url["port"]
    if port is None:
        port = 443 if url["scheme"] == "https" else 80
    psk = flag_value(command, "--psk", "notmerlin")
    if psk is None:
        psk = "notmerlin"
    path = url["path"] or "/"
    return {
        "protocol": "H2C",
        "merlin_protocol": "h2c",
        "name": "mutagen-h2c",
        "interface": "0.0.0.0",
        "port": int(port),
        "psk": str(psk),
        "urls": path,
        "callback_host": url["hostname"] or "127.0.0.1",
    }


def listener_matches_options(entry: dict[str, Any], desired: dict[str, Any]) -> bool:
    options = entry.get("options") or {}
    return (
        str(options.get("Protocol", "")).upper() == desired["protocol"]
        and str(options.get("Interface", "")) == desired["interface"]
        and str(options.get("Port", "")) == str(desired["port"])
        and str(options.get("PSK", "")) == desired["psk"]
        and str(entry.get("status", "")).strip().lower() == "running"
    )


def main(argv: list[str] | None = None) -> int:
    parser = make_arg_parser(__doc__ or "")
    parser.add_argument("--server-binary", default=None, help="path to merlinServer-Linux-x64")
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser() if args.config else default_config_path(__file__)
    config = load_config(config_path)
    runtime = runtime_dir_for(config, "merlin")
    manager = ManagedProcess(runtime, "merlin")
    callback = callback_options(config)

    host = str(callback.get("host", callback.get("addr", DEFAULT_HOST)).split(":")[0])
    if host in ("0.0.0.0", "::", ""):
        connect_host = "127.0.0.1"
        bind_host = "0.0.0.0"
    else:
        connect_host = host
        bind_host = host
    try:
        port = int(callback.get("port", DEFAULT_PORT))
    except (TypeError, ValueError):
        port = DEFAULT_PORT
    password = str(callback.get("password", callback.get("pass", DEFAULT_PASSWORD)))
    verify_tls = bool(callback.get("verify_tls", callback.get("secure", False)))
    request_timeout = float(callback.get("request_timeout_s", 10.0))
    desired = desired_listener(config)
    rpc = MerlinRPC(connect_host, port, password, verify_tls, timeout=request_timeout)

    if args.status:
        manager.print_status()
        if tcp_open(connect_host, port):
            try:
                entries = rpc.listener_snapshot()
                info(f"  gRPC API: ready at {connect_host}:{port}")
                for entry in entries:
                    opts = entry["options"]
                    info(
                        f"  listener: {opts.get('Name')} id={entry['id']} "
                        f"status={entry['status']} protocol={opts.get('Protocol')} "
                        f"bind={opts.get('Interface')}:{opts.get('Port')} psk={opts.get('PSK')}"
                    )
            except Exception as exc:  # noqa: BLE001
                info(f"  gRPC API: not ready ({exc})")
        else:
            info("  gRPC API: not reachable")
        return 0

    if args.stop:
        if manager.stop():
            print("Merlin server stopped")
            return 0
        print("Merlin server was not started by this script")
        return 1

    binary = resolve_server_binary(config, args.server_binary)
    if not os.access(binary, os.X_OK):
        die(f"Merlin server binary is not executable: {binary}")
    server_dir = binary.parent

    was_running = tcp_open(connect_host, port)
    if not was_running:
        info(f"[*] starting Merlin server: {binary} -addr {bind_host}:{port}")
        proc = manager.start(
            [str(binary), "-addr", f"{bind_host}:{port}", "-password", password],
            cwd=server_dir,
            env=os.environ.copy(),
        )
        try:
            wait_tcp(connect_host, port, args.timeout, "Merlin gRPC port", proc)
            wait_for(
                lambda: (rpc.listener_snapshot(), True)[1],
                args.timeout,
                interval=0.4,
                description="Merlin gRPC API",
                proc=proc,
            )
        except Exception as exc:  # noqa: BLE001
            tail = manager.log_tail()
            manager.stop()
            die(f"Merlin server failed to start: {exc}" + (f"\n--- log ---\n{tail}" if tail else ""))
    else:
        info(f"[*] Merlin server already running at {connect_host}:{port}")

    try:
        entries = rpc.listener_snapshot()
        matching = next((entry for entry in entries if listener_matches_options(entry, desired)), None)
        if matching is None:
            # Remove listeners that conflict with the desired H2C listener (same
            # name or same port) so StartListener does not fail on bind.
            for entry in entries:
                opts = entry.get("options") or {}
                same_name = str(opts.get("Name", "")) == desired["name"]
                same_port = (
                    str(opts.get("Protocol", "")).upper() == desired["protocol"]
                    and str(opts.get("Port", "")) == str(desired["port"])
                )
                if not (same_name or same_port):
                    continue
                info(f"[*] removing existing Merlin listener {opts.get('Name')} ({entry['id']})")
                if str(entry.get("status", "")).strip().lower() == "running":
                    rpc.stop_listener(entry["id"])
                rpc.remove_listener(entry["id"])
            options = rpc.default_listener_options(desired["merlin_protocol"])
            options.update(
                {
                    "Name": desired["name"],
                    "Interface": desired["interface"],
                    "Port": str(desired["port"]),
                    "PSK": desired["psk"],
                    "Protocol": desired["protocol"],
                    "URLS": desired["urls"],
                }
            )
            info(
                f"[*] creating Merlin H2C listener {desired['name']!r} "
                f"on {desired['interface']}:{desired['port']} (PSK {desired['psk']})"
            )
            listener_id = rpc.create_listener(options)
            rpc.start_listener(listener_id)
            wait_for(
                lambda: any(
                    entry["id"] == listener_id and listener_matches_options(entry, desired)
                    for entry in rpc.listener_snapshot()
                ),
                10.0,
                interval=0.2,
                description="Merlin listener to start",
            )
        else:
            info(f"[*] Merlin H2C listener already configured ({matching['id']})")
    except Exception as exc:  # noqa: BLE001
        tail = manager.log_tail()
        die(f"failed to configure Merlin listener: {exc}" + (f"\n--- log ---\n{tail}" if tail else ""))

    wait_tcp("127.0.0.1", int(desired["port"]), min(args.timeout, 10.0), "Merlin H2C listener port")
    print(f"Merlin C2 ready: {connect_host}:{port} (gRPC password {password!r})")
    print(
        f"  listener: {desired['name']} {desired['protocol']} "
        f"{desired['interface']}:{desired['port']} PSK {desired['psk']}"
    )
    print(f"  log: {manager.log_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, (RuntimeError, TimeoutError, ValueError)):
            die(str(exc))
        raise
