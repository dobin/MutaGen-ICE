#!/usr/bin/env python3
"""Start and configure an AdaptixC2 teamserver for plugin/adaptixc2/config.json.

The script:
  * starts ``dist/adaptixserver`` in the background from the AdaptixC2 dist
    directory (its data, extenders and certificates are relative to cwd),
  * makes sure the teamserver profile matches the callback credentials/endpoint
    in the MutaGen-ICE config,
  * makes sure the HTTP listener required by ``build_command`` exists with the
    configured callback address, encryption key and listener watermark.

Examples:
    python plugin/adaptixc2/start_c2.py
    python plugin/adaptixc2/start_c2.py --status
    python plugin/adaptixc2/start_c2.py --stop
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import sys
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
    host_port,
    info,
    json_request,
    load_config,
    make_arg_parser,
    parse_url,
    runtime_dir_for,
    tcp_open,
    wait_for,
    wait_tcp,
)

DEFAULT_PAGE_ERROR = (
    "<!DOCTYPE html>\n<html>\n<head>\n<title>ERROR 404 - Nothing Found</title>\n"
    "</head>\n<body>\n<h1 class=\"cover-heading\">ERROR 404 - PAGE NOT FOUND</h1>\n"
    "</div>\n</div>\n</div>\n</body>\n</html>"
)
DEFAULT_URIS = ["/api/v1/status", "/updates/check.php", "/content.html"]
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 6.2; rv:20.0) Gecko/20121202 Firefox/20.0"
)


def desired_listener_config(config: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    command = build_command(config)
    protocol = (flag_value(command, "--protocol", "http") or "http").lower()
    if protocol != "http":
        die(f"only AdaptixC2 HTTP listeners are supported by this plugin (build_command uses --protocol {protocol})")
    connect = flag_value(command, "--connect", "127.0.0.1:8080") or "127.0.0.1:8080"
    callbacks = [item.strip() for item in connect.split(",") if item.strip()]
    if not callbacks:
        die("build_command has an empty --connect value")
    try:
        first_host, first_port = host_port(callbacks[0])
    except ValueError as exc:
        die(str(exc))
    bind_port_arg = flag_value(command, "--bind-port")
    bind_port = int(bind_port_arg) if bind_port_arg else first_port
    bind_host = flag_value(command, "--bind-host", "0.0.0.0") or "0.0.0.0"
    key = flag_value(command, "--encrypt-key")
    if key is None:
        key = (existing or {}).get("encrypt_key") or secrets.token_hex(16)
    key = str(key).strip().lower()
    if len(key) != 32 or any(ch not in "0123456789abcdef" for ch in key):
        die("build_command --encrypt-key must be 32 hex characters")
    uri_arg = flag_value(command, "--uri")
    uris = (
        [item.strip() for item in uri_arg.split(",") if item.strip()]
        if uri_arg
        else list((existing or {}).get("uri") or DEFAULT_URIS)
    )
    user_agent_arg = flag_value(command, "--user-agent")
    user_agents = (
        [item.strip() for item in user_agent_arg.split(",") if item.strip()]
        if user_agent_arg
        else list((existing or {}).get("user_agent") or [DEFAULT_USER_AGENT])
    )
    listener = {
        "host_bind": bind_host,
        "port_bind": bind_port,
        "callback_addresses": callbacks,
        "encrypt_key": key,
        "ssl": False,
        "ssl_cert": "",
        "ssl_key": "",
        "ssl_cert_path": "",
        "ssl_key_path": "",
        "http_method": flag_value(command, "--http-method", "POST") or "POST",
        "uri": uris,
        "hb_header": flag_value(command, "--hb-header", "X-Beacon-Id") or "X-Beacon-Id",
        "user_agent": user_agents,
        "host_header": list((existing or {}).get("host_header") or []),
        "request_headers": (existing or {}).get("request_headers", "\r\n"),
        "response_headers": dict((existing or {}).get("response_headers") or {}),
        "x-forwarded-for": bool((existing or {}).get("x-forwarded-for", False)),
        "page-error": (existing or {}).get("page-error") or DEFAULT_PAGE_ERROR,
        "page-payload": (existing or {}).get("page-payload")
        or '{"status": "ok", "data": "<<<PAYLOAD_DATA>>>", "metrics": "sync"}',
        "server_headers": (existing or {}).get("server_headers", ""),
        "protocol": "http",
    }
    return listener


def write_profile(source: Path, destination: Path, callback: dict[str, Any], endpoint: dict[str, Any]) -> Path:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover
        die(f"PyYAML is required (install plugin/adaptixc2/requirements.txt): {exc}")
    try:
        profile = yaml.safe_load(source.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        die(f"failed to read Adaptix profile {source}: {exc}")
    if not isinstance(profile, dict):
        die(f"Adaptix profile {source} is not a YAML mapping")
    teamserver = profile.setdefault("Teamserver", {})
    if not isinstance(teamserver, dict):
        die("Adaptix profile Teamserver block is not a mapping")
    teamserver["interface"] = "0.0.0.0"
    teamserver["port"] = int(endpoint["port"])
    teamserver["endpoint"] = endpoint["path"] or "/endpoint"
    teamserver["password"] = str(callback.get("password", "pass"))
    if not bool(teamserver.get("only_password", False)):
        operators = teamserver.setdefault("operators", {})
        if not isinstance(operators, dict):
            operators = {}
            teamserver["operators"] = operators
        operators[str(callback.get("username", "operator1"))] = str(callback.get("password", "pass"))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
    return destination


def api_base(endpoint: dict[str, Any]) -> str:
    scheme = endpoint["scheme"] or "https"
    host = endpoint["hostname"] or "127.0.0.1"
    port = endpoint["port"] or 4321
    path = (endpoint["path"] or "/endpoint").rstrip("/")
    return f"{scheme}://{host}:{port}{path}"


def api_login(base: str, callback: dict[str, Any]) -> str:
    payload = json_request(
        "POST",
        f"{base}/login",
        payload={
            "username": str(callback.get("username", "operator1")),
            "password": str(callback.get("password", "pass")),
            "version": str(callback.get("version", "v1.2")),
        },
        verify_tls=bool(callback.get("verify_tls", False)),
        timeout=float(callback.get("request_timeout_s", 5.0)),
    )
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("AdaptixC2 login did not return an access_token")
    return token


def list_listeners(base: str, token: str, callback: dict[str, Any]) -> list[dict[str, Any]]:
    payload = json_request(
        "GET",
        f"{base}/listener/list",
        headers={"Authorization": f"Bearer {token}"},
        verify_tls=bool(callback.get("verify_tls", False)),
        timeout=float(callback.get("request_timeout_s", 5.0)),
    )
    if isinstance(payload, list):
        return [entry for entry in payload if isinstance(entry, dict)]
    return []


def listener_matches(
    entry: dict[str, Any] | None,
    desired_config: dict[str, Any],
    listener_name: str,
    watermark: str,
) -> tuple[bool, str]:
    if entry is None:
        return False, f"listener {listener_name!r} does not exist"
    if str(entry.get("l_name")) != listener_name:
        return False, f"unexpected listener name {entry.get('l_name')!r}"
    if str(entry.get("l_status", "")).lower() != "listen":
        return False, f"listener status is {entry.get('l_status')!r}"
    if str(entry.get("l_watermark", "")).lower() != watermark.lower():
        return False, (
            f"listener watermark is {entry.get('l_watermark')!r}, expected {watermark!r} "
            "(build_command --listener-watermark)"
        )
    try:
        data = json.loads(entry.get("l_data") or "{}")
    except (TypeError, ValueError) as exc:
        return False, f"listener l_data is invalid JSON: {exc}"
    checks = (
        ("callback_addresses", desired_config["callback_addresses"]),
        ("encrypt_key", desired_config["encrypt_key"]),
        ("host_bind", desired_config["host_bind"]),
        ("port_bind", desired_config["port_bind"]),
        ("http_method", desired_config["http_method"]),
    )
    for key, expected in checks:
        actual = data.get(key)
        if key == "callback_addresses":
            actual_list = [str(item).strip() for item in (actual or [])]
            expected_list = [str(item).strip() for item in expected]
            if actual_list != expected_list:
                return False, f"listener callback_addresses is {actual_list!r}, expected {expected_list!r}"
        elif actual != expected:
            return False, f"listener {key} is {actual!r}, expected {expected!r}"
    if desired_config["uri"] and list(data.get("uri") or []) != list(desired_config["uri"]):
        return False, f"listener uri is {data.get('uri')!r}, expected {desired_config['uri']!r}"
    return True, "listener matches config"


def update_listener_db(
    db_path: Path,
    listener_name: str,
    desired_config: dict[str, Any],
    watermark: str,
) -> bool:
    """Write the desired listener row directly into AdaptixC2's SQLite DB.

    The HTTP API cannot choose a listener watermark; the server only assigns one
    on restore from its database. The server must not be running when this is
    called.
    """
    if not db_path.is_file():
        return False
    conn = sqlite3.connect(str(db_path))
    try:
        try:
            row = conn.execute(
                "SELECT CreateTime FROM Listeners WHERE ListenerName = ?",
                (listener_name,),
            ).fetchone()
        except sqlite3.OperationalError:
            return False
        create_time = int(row[0]) if row and row[0] else int(time.time())
        conn.execute("DELETE FROM Listeners WHERE ListenerName = ?", (listener_name,))
        conn.execute(
            "INSERT INTO Listeners "
            "(ListenerName, ListenerRegName, ListenerConfig, ListenerStatus, CreateTime, Watermark, CustomData) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (
                listener_name,
                "BeaconHTTP",
                json.dumps(desired_config, separators=(",", ":")),
                "Listen",
                create_time,
                watermark.lower(),
            ),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def find_existing_listener_data(config: dict[str, Any], runtime: Path, listener_name: str) -> dict[str, Any] | None:
    # Best effort: reuse an existing row's listener settings as defaults.
    root = Path(str(config.get("source_path") or "~/repos/AdaptixC2")).expanduser()
    db_path = root / "dist" / "data" / "adaptixserver.db"
    if not db_path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT ListenerConfig FROM Listeners WHERE ListenerName = ?",
                (listener_name,),
            ).fetchone()
        finally:
            conn.close()
        if row and row[0]:
            data = json.loads(row[0])
            return data if isinstance(data, dict) else None
    except (sqlite3.Error, ValueError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = make_arg_parser(__doc__ or "")
    parser.add_argument("--listener-name", default=None, help="Adaptix listener name (default: build --listener or 'http')")
    parser.add_argument("--server-binary", default=None, help="path to adaptixserver binary")
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser() if args.config else default_config_path(__file__)
    config = load_config(config_path)

    runtime = runtime_dir_for(config, "adaptixc2")
    manager = ManagedProcess(runtime, "adaptixc2")
    callback = callback_options(config)
    endpoint_raw = str(callback.get("endpoint", "https://127.0.0.1:4321/endpoint"))
    endpoint = parse_url(endpoint_raw)
    if not endpoint["hostname"]:
        endpoint["hostname"] = "127.0.0.1"
    if endpoint["port"] is None:
        endpoint["port"] = 4321
    if not endpoint["path"] or endpoint["path"] == "/":
        endpoint["path"] = "/endpoint"
    base = api_base(endpoint)
    connect_host = endpoint["hostname"] if endpoint["hostname"] not in ("0.0.0.0", "::", "") else "127.0.0.1"
    connect_port = int(endpoint["port"])

    if args.status:
        manager.print_status()
        if tcp_open(connect_host, connect_port):
            try:
                token = api_login(base, callback)
                info(f"  API: ready at {base}")
                for entry in list_listeners(base, token, callback):
                    info(
                        "  listener: "
                        f"{entry.get('l_name')} status={entry.get('l_status')} "
                        f"watermark={entry.get('l_watermark')} "
                        f"bind={entry.get('l_bind_host')}:{entry.get('l_bind_port')} "
                        f"agents={entry.get('l_agent_addr')}"
                    )
            except Exception as exc:  # noqa: BLE001
                info(f"  API: not ready ({exc})")
        else:
            info("  API: not reachable")
        return 0

    if args.stop:
        stopped = manager.stop()
        if stopped:
            print("AdaptixC2 server stopped")
            return 0
        print("AdaptixC2 server was not started by this script")
        return 1

    root = Path(str(config.get("source_path") or "~/repos/AdaptixC2")).expanduser()
    dist_dir = root / "dist"
    binary = Path(args.server_binary).expanduser() if args.server_binary else dist_dir / "adaptixserver"
    if not binary.is_file():
        die(f"AdaptixC2 server binary not found: {binary}")
    if not os.access(binary, os.X_OK):
        die(f"AdaptixC2 server binary is not executable: {binary}")
    profile_source = dist_dir / "profile.yaml"
    if not profile_source.is_file():
        profile_source = root / "AdaptixServer" / "profile.yaml"
    if not profile_source.is_file():
        die(f"AdaptixC2 profile not found: {dist_dir / 'profile.yaml'}")
    profile_path = write_profile(profile_source, runtime / "adaptix-profile.yaml", callback, endpoint)

    command = build_command(config)
    listener_name = (
        args.listener_name
        or flag_value(command, "--listener")
        or "http"
    )
    if not listener_name:
        listener_name = "http"
    existing_data = find_existing_listener_data(config, runtime, listener_name)
    desired_config = desired_listener_config(config, existing_data)
    watermark = flag_value(command, "--listener-watermark")
    if not watermark:
        # Keep an existing listener's watermark if the build command omitted it.
        watermark = "deadbeef"
    watermark = str(watermark).strip()
    if len(watermark) > 8 or any(ch not in "0123456789abcdefABCDEF" for ch in watermark):
        die("build_command --listener-watermark must be up to 8 hex characters")

    db_path = dist_dir / "data" / "adaptixserver.db"
    was_running = tcp_open(connect_host, connect_port)
    started_here = False

    def start_server() -> None:
        nonlocal started_here
        info(f"[*] starting AdaptixC2 server: {binary} -profile {profile_path}")
        proc = manager.start(
            [str(binary), "-profile", str(profile_path)],
            cwd=dist_dir,
            env=os.environ.copy(),
        )
        started_here = True
        try:
            wait_tcp(connect_host, connect_port, args.timeout, "AdaptixC2 API port", proc)
            wait_for(
                lambda: api_login(base, callback),
                args.timeout,
                description="AdaptixC2 API login",
                proc=proc,
            )
        except (TimeoutError, RuntimeError, Exception) as exc:
            tail = manager.log_tail()
            manager.stop()
            die(f"AdaptixC2 server failed to start: {exc}" + (f"\n--- log ---\n{tail}" if tail else ""))

    def check_listener() -> tuple[bool, str, dict[str, Any] | None]:
        token = api_login(base, callback)
        listeners = list_listeners(base, token, callback)
        entry = next((item for item in listeners if str(item.get("l_name")) == listener_name), None)
        ok, reason = listener_matches(entry, desired_config, listener_name, watermark)
        return ok, reason, entry

    def wait_for_listener_restore(timeout: float) -> tuple[bool, str, dict[str, Any] | None]:
        # The HTTP API starts listening just before RestoreData() creates the
        # restored listeners, so poll briefly until the listener appears.
        last: tuple[bool, str, dict[str, Any] | None] = (False, "listener not restored yet", None)
        deadline = time.monotonic() + max(timeout, 0.1)
        while True:
            last = check_listener()
            if last[0] or time.monotonic() >= deadline:
                return last
            time.sleep(0.2)

    if not was_running:
        db_ready = update_listener_db(db_path, listener_name, desired_config, watermark)
        start_server()
        if db_ready:
            ok, reason, _ = wait_for_listener_restore(min(args.timeout, 10.0))
        else:
            ok, reason, _ = check_listener()
            if not ok:
                # A brand-new database was just created by the first server
                # run. Stop it, insert the listener row (the REST API cannot
                # set a watermark), and start once more so RestoreData starts it.
                info("[*] initializing AdaptixC2 listener configuration in the database")
                manager.stop()
                wait_for(
                    lambda: not tcp_open(connect_host, connect_port),
                    5.0,
                    interval=0.1,
                    description="AdaptixC2 port to close",
                )
                if not update_listener_db(db_path, listener_name, desired_config, watermark):
                    die("failed to initialize AdaptixC2 listener database")
                start_server()
                ok, reason, _ = wait_for_listener_restore(min(args.timeout, 10.0))
    else:
        info(f"[*] AdaptixC2 server already running at {base}")
        ok, reason, _ = check_listener()

    if not ok:
        if started_here:
            manager.stop()
            wait_for(
                lambda: not tcp_open(connect_host, connect_port),
                5.0,
                interval=0.1,
                description="AdaptixC2 port to close",
            )
            if not update_listener_db(db_path, listener_name, desired_config, watermark):
                die(f"AdaptixC2 listener configuration failed: {reason}")
            start_server()
            ok, reason, _ = wait_for_listener_restore(min(args.timeout, 10.0))
        if not ok:
            die(
                f"AdaptixC2 listener {listener_name!r} is not configured: {reason}. "
                "Stop the running AdaptixC2 server and run this script again, or "
                "configure the listener in the AdaptixC2 client."
            )

    listener_port = int(desired_config["port_bind"])
    listener_host = str(desired_config["callback_addresses"][0]).rsplit(":", 1)[0]
    wait_tcp(listener_host, listener_port, args.timeout, "AdaptixC2 listener port")
    print(f"AdaptixC2 C2 ready: {base} (operator {callback.get('username', 'operator1')})")
    print(f"  listener: {listener_name} on {desired_config['host_bind']}:{listener_port} -> {desired_config['callback_addresses'][0]}")
    print(f"  log: {manager.log_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, TimeoutError, ValueError) as exc:
        die(str(exc))
