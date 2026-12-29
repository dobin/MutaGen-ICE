"""Shared helpers for the Mythic plugin C2 startup scripts."""

from __future__ import annotations

import copy
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from c2_common import (
    build_command,
    die,
    flag_value,
    info,
    json_request,
    parse_url,
    tcp_open,
    wait_for,
)

CORE_SERVICES = (
    "mythic_postgres",
    "mythic_rabbitmq",
    "mythic_graphql",
    "mythic_nginx",
    "mythic_server",
    "mythic_react",
)

DEFAULT_HTTP_INSTANCE = {
    "port": 80,
    "key_path": "privkey.pem",
    "cert_path": "fullchain.pem",
    "debug": True,
    "use_ssl": False,
    "ServerHeaders": {
        "Cache-Control": "max-age=0, no-cache",
        "Connection": "keep-alive",
        "Content-Type": "application/javascript; charset=utf-8",
        "Pragma": "no-cache",
        "Server": "NetDNA-cache/2.2",
    },
    "error_file_path": "",
    "error_status_code": 404,
    "payloads": {},
    "bind_ip": "0.0.0.0",
}

DEFAULT_HTTPX_INSTANCE = {
    "port": 82,
    "key_path": "privkey.pem",
    "cert_path": "fullchain.pem",
    "debug": False,
    "use_ssl": False,
    "payloads": {},
    "bind_ip": "0.0.0.0",
}


def read_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return env
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].strip()
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            env[key] = value
    return env


def mythic_root_from_config(config: dict[str, Any], explicit: str | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_dir = os.environ.get("MYTHIC_DIR")
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    for key in ("mythic_dir", "mythic_root"):
        value = config.get(key)
        if value:
            candidates.append(Path(str(value)).expanduser())
    command = build_command(config)
    install_dir = flag_value(command, "--install-dir")
    if install_dir:
        parts = Path(str(install_dir)).expanduser().parts
        if "InstalledServices" in parts:
            index = parts.index("InstalledServices")
            if index > 0:
                candidates.append(Path(*parts[:index]))
    for key in ("source_path", "repo_path"):
        value = config.get(key)
        if not value:
            continue
        path = Path(str(value)).expanduser()
        parts = path.parts
        if "InstalledServices" in parts:
            index = parts.index("InstalledServices")
            if index > 0:
                candidates.append(Path(*parts[:index]))
    candidates.append(Path.home() / "repos" / "mythic")
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / "mythic-cli").is_file() and (resolved / "docker-compose.yml").is_file():
            return resolved
    die(
        "Mythic installation not found (need mythic-cli and docker-compose.yml). "
        "Pass --mythic-dir or set MYTHIC_DIR."
    )
    raise AssertionError("unreachable")


def resolve_callback_env(config: dict[str, Any], callback: dict[str, Any], mythic_root: Path) -> dict[str, str]:
    env_file_option = callback.get("env_file") or config.get("mythic_env_file") or os.environ.get("MYTHIC_ENV_FILE")
    env_file = Path(str(env_file_option)).expanduser() if env_file_option else mythic_root / ".env"
    dotenv = read_env_file(env_file)

    def pick(option_key: str, env_key: str, default: str = "") -> str:
        value = callback.get(option_key)
        if value not in (None, ""):
            return str(value)
        if os.environ.get(env_key):
            return str(os.environ[env_key])
        if dotenv.get(env_key):
            return str(dotenv[env_key])
        return default

    return {
        "hasura_url": str(callback.get("hasura_url") or callback.get("graphql_url") or "http://127.0.0.1:8080/v1/graphql"),
        "hasura_secret": pick("hasura_secret", "HASURA_SECRET"),
        "base_url": str(callback.get("base_url") or callback.get("endpoint") or callback.get("api_url") or "https://127.0.0.1:7443"),
        "username": pick("username", "MYTHIC_ADMIN_USER"),
        "password": pick("password", "MYTHIC_ADMIN_PASSWORD"),
        "verify_tls": bool(callback.get("verify_tls", False)),
        "request_timeout_s": float(callback.get("request_timeout_s", 10.0)),
    }


def hasura_ready(env: dict[str, str], timeout: float = 3.0) -> bool:
    secret = env.get("hasura_secret") or ""
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if secret:
        headers["x-hasura-admin-secret"] = secret
    try:
        payload = json_request(
            "POST",
            env["hasura_url"],
            payload={"query": "{ __typename }"},
            headers=headers,
            timeout=timeout,
            verify_tls=bool(env.get("verify_tls", False)),
        )
    except Exception:  # noqa: BLE001
        return False
    return isinstance(payload, dict) and not payload.get("errors") and isinstance(payload.get("data"), dict)


def api_ready(env: dict[str, str], timeout: float = 3.0) -> bool:
    parsed = parse_url(env["base_url"])
    host = parsed["hostname"] or "127.0.0.1"
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    port = parsed["port"] or (443 if parsed["scheme"] == "https" else 80)
    if not tcp_open(host, int(port), timeout=min(timeout, 0.5)):
        return False
    if not env.get("username") or not env.get("password"):
        return True
    try:
        payload = json_request(
            "POST",
            env["base_url"].rstrip("/") + "/auth",
            payload={"username": env["username"], "password": env["password"]},
            timeout=timeout,
            verify_tls=bool(env.get("verify_tls", False)),
        )
    except Exception:  # noqa: BLE001
        return False
    return isinstance(payload, dict) and bool(payload.get("access_token"))


def mythic_ready(env: dict[str, str], timeout: float = 3.0) -> bool:
    return hasura_ready(env, timeout=timeout) and api_ready(env, timeout=timeout)


def ensure_profile_instance(
    config_path: Path,
    desired_port: int,
    use_ssl: bool,
    default_instance: dict[str, Any],
) -> bool:
    """Ensure the profile's c2_code/config.json has an instance for the listener.

    Returns True when the file was changed and the profile container must be
    (re)started to pick it up.
    """
    data: dict[str, Any]
    if config_path.is_file():
        try:
            loaded = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            die(f"failed to read Mythic profile config {config_path}: {exc}")
        data = loaded if isinstance(loaded, dict) else {}
    else:
        data = {"instances": []}
    instances = data.get("instances")
    if not isinstance(instances, list):
        instances = []
    for instance in instances:
        if not isinstance(instance, dict):
            continue
        bind_ip = instance.get("bind_ip")
        if (
            int(instance.get("port", -1)) == int(desired_port)
            and bool(instance.get("use_ssl", False)) == bool(use_ssl)
            and bind_ip in (None, "", "0.0.0.0")
        ):
            return False
    base = copy.deepcopy(instances[0]) if instances and isinstance(instances[0], dict) else copy.deepcopy(default_instance)
    base["port"] = int(desired_port)
    base["use_ssl"] = bool(use_ssl)
    base["bind_ip"] = "0.0.0.0"
    base.setdefault("debug", default_instance.get("debug", False))
    base.setdefault("payloads", {})
    data["instances"] = [base]
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps(data, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")
    return True


def run_mythic_cli(root: Path, args: list[str], *, use_sudo: bool = False, timeout: float = 600.0) -> int:
    mythic_cli = root / "mythic-cli"
    if not mythic_cli.is_file():
        die(f"mythic-cli not found: {mythic_cli}")
    if not os.access(mythic_cli, os.X_OK):
        die(f"mythic-cli is not executable: {mythic_cli}")
    command = [str(mythic_cli)] + [str(item) for item in args]
    if use_sudo and os.geteuid() != 0:
        command = ["sudo"] + command
    info("[*] " + " ".join(command))
    try:
        result = subprocess.run(command, cwd=str(root), timeout=timeout)
    except subprocess.TimeoutExpired:
        die(f"mythic-cli {' '.join(args)} timed out after {timeout:g}s")
    return result.returncode


def wait_mythic_ready(
    env: dict[str, str],
    profile_port: int,
    timeout: float,
    proc: subprocess.Popen | None = None,
) -> None:
    wait_for(
        lambda: mythic_ready(env),
        timeout,
        interval=1.0,
        description="Mythic API/GraphQL",
        proc=proc,
    )
    wait_tcp_local(profile_port, timeout, "Mythic C2 profile port")


def wait_tcp_local(port: int, timeout: float, description: str) -> None:
    deadline = time.monotonic() + max(timeout, 0.1)
    while time.monotonic() < deadline:
        if tcp_open("127.0.0.1", int(port)):
            return
        time.sleep(0.25)
    raise TimeoutError(f"timed out waiting for {description} on 127.0.0.1:{port}")


def format_profile_instances(config_path: Path) -> str:
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        instances = data.get("instances") if isinstance(data, dict) else None
        return json.dumps(instances if isinstance(instances, list) else [], separators=(", ", ": "))
    except (OSError, ValueError):
        return "(missing)"
