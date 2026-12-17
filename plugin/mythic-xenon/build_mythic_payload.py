#!/usr/bin/env python3
"""Build a Xenon (httpx) payload through the Mythic REST/GraphQL API.

This is the Mythic counterpart to the AdaptixC2 plugin's ``agent_compile.py``.
It can be used standalone or as Mutagen-ICE's ``build_command``. When
``--source`` is supplied it temporarily installs that Xenon ``agent_code``
tree into Mythic's host-mounted service directory, triggers a Mythic build,
downloads the resulting payload, and restores the service directory.

Examples:
    plugin/mythic-xenon/build_mythic_payload.py \\
        --config ~/Downloads/agent_config.json \\
        --callback-domain http://192.168.88.13:82 \\
        --out dist/xenon_httpx.exe

    plugin/mythic-xenon/build_mythic_payload.py \\
        --source xenon/agent_code \\
        --install-dir ~/repos/mythic/InstalledServices/xenon/xenon/agent_code \\
        --config ~/Downloads/agent_config.json \\
        --callback-domain http://192.168.88.13:82 \\
        --out dist/xenon_httpx.exe

Credentials default to ``MYTHIC_ADMIN_USER``, ``MYTHIC_ADMIN_PASSWORD`` and
``HASURA_SECRET`` from the environment, falling back to ``~/repos/mythic/.env``
(override with ``--env-file`` or ``MYTHIC_ENV_FILE``).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import shutil
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid as uuidlib
from pathlib import Path
from typing import Any, Iterator

DEFAULT_BASE_URL = "https://127.0.0.1:7443"
DEFAULT_HASURA_URL = "http://127.0.0.1:8080/v1/graphql"
DEFAULT_MYTHIC_DIR = Path.home() / "repos" / "mythic"
DEFAULT_ENV_FILE = DEFAULT_MYTHIC_DIR / ".env"
DEFAULT_AGENT_CODE_DIR = DEFAULT_MYTHIC_DIR / "InstalledServices" / "xenon" / "xenon" / "agent_code"

PAYLOAD_QUERY = """
query GetPayload($uuid: String!) {
  payload(where: {uuid: {_eq: $uuid}}) {
    id
    uuid
    build_phase
    build_message
    build_stdout
    build_stderr
    description
    filemetum {
      agent_file_id
      filename
      size
    }
  }
}
"""


def load_dotenv(path: str | Path) -> dict[str, str]:
    values: dict[str, str] = {}
    env_path = Path(path).expanduser()
    if not env_path.is_file():
        return values
    try:
        text = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _default_value(env_name: str, dotenv: dict[str, str], fallback: str | None = None) -> str | None:
    value = os.environ.get(env_name)
    if value:
        return value
    value = dotenv.get(env_name)
    if value:
        return value
    return fallback


def _ssl_context(verify_tls: bool) -> ssl.SSLContext | None:
    if verify_tls:
        return None
    return ssl._create_unverified_context()


def _read_http_error(exc: urllib.error.HTTPError) -> str:
    try:
        return exc.read().decode("utf-8", errors="replace").strip()[:1000]
    except Exception:
        return ""


def _request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 30.0,
    verify_tls: bool = False,
) -> bytes:
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    context = _ssl_context(verify_tls) if url.lower().startswith("https://") else None
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.read()
    except urllib.error.HTTPError as e:
        detail = _read_http_error(e)
        raise RuntimeError(
            f"{method} {url} failed: HTTP {e.code}" + (f" ({detail})" if detail else "")
        ) from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RuntimeError(f"{method} {url} failed: {e}") from e


def _request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
    verify_tls: bool = False,
) -> Any:
    raw = _request(
        method,
        url,
        headers=headers,
        data=body,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if not raw.strip():
        return None
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        raise RuntimeError(f"{method} {url} returned invalid JSON: {e}") from e


def _multipart_body(
    fields: dict[str, str],
    files: dict[str, tuple[str, bytes, str]],
) -> tuple[bytes, str]:
    boundary = "----MutagenMythic" + uuidlib.uuid4().hex
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode("utf-8")
        )
    for name, (filename, content, content_type) in files.items():
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
        )
        chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def login(
    base_url: str,
    username: str,
    password: str,
    verify_tls: bool = False,
    timeout: float = 30.0,
) -> str:
    response = _request_json(
        "POST",
        f"{base_url.rstrip('/')}/auth",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        body=json.dumps({"username": username, "password": password}).encode("utf-8"),
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if not isinstance(response, dict):
        raise RuntimeError(f"Authentication failed: {response}")
    token = response.get("access_token")
    if not token:
        raise RuntimeError(f"Authentication failed: {response}")
    return str(token)


def upload_file(
    base_url: str,
    token: str,
    path: str | Path,
    comment: str,
    verify_tls: bool = False,
    timeout: float = 60.0,
) -> str:
    file_path = Path(path)
    body, content_type = _multipart_body(
        {"comment": comment},
        {
            "file": (
                file_path.name,
                file_path.read_bytes(),
                "application/json",
            )
        },
    )
    response = _request_json(
        "POST",
        f"{base_url.rstrip('/')}/api/v1.4/task_upload_file_webhook",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": content_type,
            "Accept": "application/json",
        },
        body=body,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    file_id = response.get("agent_file_id") if isinstance(response, dict) else None
    if not file_id:
        raise RuntimeError(f"File upload failed: {response}")
    return str(file_id)


def create_payload(
    base_url: str,
    token: str,
    payload_definition: dict,
    raw_c2_config_file_id: str,
    verify_tls: bool = False,
    timeout: float = 60.0,
) -> str:
    payload = {
        "selected_os": payload_definition["selected_os"],
        "payload_type": payload_definition["payload_type"],
        "filename": payload_definition["filename"],
        "description": payload_definition["description"],
        "commands": payload_definition.get("commands", []),
        "build_parameters": payload_definition.get("build_parameters", []),
        "c2_profiles": [
            {
                "c2_profile": "httpx",
                "c2_profile_parameters": {
                    "raw_c2_config": raw_c2_config_file_id,
                    "callback_domains": payload_definition["callback_domains"],
                    "domain_rotation": payload_definition.get("domain_rotation", "fail-over"),
                    "failover_threshold": payload_definition.get("failover_threshold", 5),
                    "encrypted_exchange_check": payload_definition.get(
                        "encrypted_exchange_check", True
                    ),
                    "callback_jitter": payload_definition.get("callback_jitter", 23),
                    "AESPSK": payload_definition.get("AESPSK", "aes256_hmac"),
                    "callback_interval": payload_definition.get("callback_interval", 10),
                    "killdate": payload_definition["killdate"],
                },
            }
        ],
    }
    response = _request_json(
        "POST",
        f"{base_url.rstrip('/')}/api/v1.4/createpayload_webhook",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=json.dumps({"input": {"payloadDefinition": json.dumps(payload)}}).encode("utf-8"),
        timeout=timeout,
        verify_tls=verify_tls,
    )
    payload_uuid = response.get("uuid") if isinstance(response, dict) else None
    if not payload_uuid:
        raise RuntimeError(f"Payload creation failed: {response}")
    return str(payload_uuid)


def wait_for_build(
    hasura_url: str,
    hasura_secret: str,
    payload_uuid: str,
    timeout: int = 180,
    poll_interval: float = 2.0,
    verify_tls: bool = False,
    quiet: bool = False,
) -> dict:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-hasura-admin-secret": hasura_secret,
    }
    deadline = time.time() + timeout
    last_phase = None
    while time.time() < deadline:
        body = _request_json(
            "POST",
            hasura_url,
            headers=headers,
            body=json.dumps(
                {"query": PAYLOAD_QUERY, "variables": {"uuid": payload_uuid}}
            ).encode("utf-8"),
            timeout=30,
            verify_tls=verify_tls,
        )
        if not isinstance(body, dict):
            raise RuntimeError(f"GraphQL returned unexpected response: {body}")
        if body.get("errors"):
            raise RuntimeError(f"GraphQL error: {body['errors']}")
        rows = (body.get("data") or {}).get("payload", [])
        if rows:
            payload = rows[0]
            phase = payload.get("build_phase")
            if phase != last_phase and not quiet:
                print(f"[*] build_phase={phase}")
                last_phase = phase
            if phase in ("success", "error"):
                return payload
        time.sleep(min(max(poll_interval, 0.05), max(deadline - time.time(), 0.05)))
    raise TimeoutError(f"Timed out waiting for payload {payload_uuid} to finish building")


def download_payload(
    base_url: str,
    agent_file_id: str,
    out_path: str | Path,
    verify_tls: bool = False,
    timeout: float = 300.0,
) -> Path:
    url = f"{base_url.rstrip('/')}/direct/download/{agent_file_id}"
    data = _request("GET", url, timeout=timeout, verify_tls=verify_tls)
    destination = Path(out_path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return destination


def _sync_ignore(directory: str, names: list[str]) -> set[str]:
    ignored = set()
    for name in names:
        if name in ("__pycache__", ".git", ".pytest_cache"):
            ignored.add(name)
        elif name.endswith((".pyc", ".pyo")):
            ignored.add(name)
    return ignored


def sync_tree(source: str | Path, destination: str | Path) -> None:
    src = Path(source).expanduser().resolve()
    dst = Path(destination).expanduser().resolve()
    if not src.is_dir():
        raise RuntimeError(f"Xenon source directory not found: {src}")
    if src == dst:
        return
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, symlinks=True, ignore=_sync_ignore)


@contextlib.contextmanager
def synced_source(
    source: str | Path | None,
    install_dir: str | Path | None,
    restore: bool = True,
) -> Iterator[Path | None]:
    """Install a Xenon agent_code tree for one Mythic build and restore it after."""
    if not source:
        yield None
        return
    src = Path(source).expanduser().resolve()
    dst = Path(install_dir).expanduser().resolve() if install_dir else DEFAULT_AGENT_CODE_DIR.resolve()
    if not src.is_dir():
        raise RuntimeError(f"Xenon source directory not found: {src}")
    if src == dst:
        print(f"[*] Xenon source already installed at {dst}")
        yield dst
        return

    had_destination = dst.exists()
    backup_dir: Path | None = None
    if restore and had_destination:
        backup_dir = Path(tempfile.mkdtemp(prefix="mythic-xenon-backup-"))
        shutil.copytree(dst, backup_dir / "agent_code", symlinks=True)
    try:
        if had_destination:
            shutil.rmtree(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, symlinks=True, ignore=_sync_ignore)
        print(f"[*] Synced Xenon source {src} -> {dst}")
        yield dst
    finally:
        try:
            if restore:
                if backup_dir is not None:
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(backup_dir / "agent_code", dst, symlinks=True)
                    print(f"[*] Restored Xenon service source {dst}")
                elif not had_destination and dst.exists():
                    shutil.rmtree(dst)
        finally:
            if backup_dir is not None and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)


def make_payload_definition(args: argparse.Namespace) -> dict:
    commands = [c.strip() for c in (args.commands or "").split(",") if c.strip()]
    build_parameters = [
        {"name": "debug", "value": bool(args.debug)},
        {"name": "output_type", "value": args.output_type},
        {"name": "spawnto_process", "value": args.spawnto_process},
        {"name": "dll_export_function", "value": args.dll_export_function},
        {"name": "custom_udrl", "value": False},
        {"name": "custom_postex_udrl", "value": False},
    ]
    return {
        "selected_os": args.selected_os,
        "payload_type": args.payload_type,
        "filename": args.filename,
        "description": args.description,
        "commands": commands,
        "build_parameters": build_parameters,
        "callback_domains": args.callback_domains or ["http://192.168.88.13:82"],
        "domain_rotation": args.domain_rotation,
        "failover_threshold": args.failover_threshold,
        "encrypted_exchange_check": True,
        "callback_jitter": args.callback_jitter,
        "callback_interval": args.callback_interval,
        "AESPSK": "aes256_hmac",
        "killdate": args.killdate,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Mythic API base URL (default: %(default)s)")
    parser.add_argument("--hasura-url", default=DEFAULT_HASURA_URL, help="Hasura GraphQL URL (default: %(default)s)")
    parser.add_argument("--env-file", default=None, help="Mythic .env file (default: ~/repos/mythic/.env)")
    parser.add_argument("--username", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--hasura-secret", default=None)
    parser.add_argument("--verify-tls", action="store_true", help="Verify Mythic HTTPS certificates")
    parser.add_argument(
        "--config",
        default=str(Path.home() / "Downloads" / "agent_config.json"),
        help="Single httpx agent variation JSON/TOML file (default: %(default)s)",
    )
    parser.add_argument("--payload-type", default="xenon", help="Payload type (default: %(default)s)")
    parser.add_argument("--os", dest="selected_os", default="Windows", help="Target OS")
    parser.add_argument("--filename", default="xenon_httpx", help="Payload filename")
    parser.add_argument(
        "--description",
        default="Built from mythic-xenon plugin",
        help="Payload description",
    )
    parser.add_argument(
        "--callback-domain",
        action="append",
        dest="callback_domains",
        default=None,
        help="Callback domain URL; may be passed multiple times",
    )
    parser.add_argument("--callback-interval", type=int, default=10)
    parser.add_argument("--callback-jitter", type=int, default=23)
    parser.add_argument("--failover-threshold", type=int, default=5)
    parser.add_argument(
        "--domain-rotation",
        default="fail-over",
        choices=["fail-over", "round-robin", "random"],
    )
    parser.add_argument(
        "--killdate",
        default=(dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=365)).isoformat(),
        help="Kill date YYYY-MM-DD (default: today + 365 days)",
    )
    parser.add_argument(
        "--output-type",
        default="exe",
        choices=["exe", "dll", "shellcode"],
        help="Xenon output type (default: %(default)s)",
    )
    parser.add_argument("--debug", action="store_true", help="Enable Xenon debug build")
    parser.add_argument(
        "--spawnto-process",
        default="svchost.exe",
        help="Xenon spawnto process build parameter (default: %(default)s)",
    )
    parser.add_argument(
        "--dll-export-function",
        default="DllRegisterServer",
        help="Xenon DLL export function build parameter (default: %(default)s)",
    )
    parser.add_argument(
        "--commands",
        default="",
        help="Comma-separated Mythic command names to include (default: none)",
    )
    parser.add_argument("--timeout", type=int, default=180, help="Build wait timeout in seconds")
    parser.add_argument(
        "--source",
        metavar="DIR",
        help="Xenon agent_code directory to sync into Mythic for this build",
    )
    parser.add_argument(
        "--install-dir",
        metavar="DIR",
        default=str(DEFAULT_AGENT_CODE_DIR),
        help="Host-mounted Mythic Xenon agent_code directory (default: %(default)s)",
    )
    parser.add_argument(
        "--keep-source",
        action="store_true",
        help="Do not restore --install-dir after the build",
    )
    parser.add_argument(
        "--out",
        "-o",
        metavar="FILE",
        default=None,
        help="Download the built payload to this file",
    )
    return parser


def run_build(args: argparse.Namespace) -> int:
    dotenv: dict[str, str] = {}
    env_file = args.env_file or os.environ.get("MYTHIC_ENV_FILE") or str(DEFAULT_ENV_FILE)
    dotenv = load_dotenv(env_file)
    username = args.username or _default_value("MYTHIC_ADMIN_USER", dotenv)
    password = args.password or _default_value("MYTHIC_ADMIN_PASSWORD", dotenv)
    hasura_secret = args.hasura_secret or _default_value("HASURA_SECRET", dotenv)
    if not username or not password:
        print(
            "error: set --username/--password or MYTHIC_ADMIN_USER/MYTHIC_ADMIN_PASSWORD",
            file=sys.stderr,
        )
        return 2
    if not hasura_secret:
        print("error: set --hasura-secret or HASURA_SECRET", file=sys.stderr)
        return 2

    config_path = Path(args.config).expanduser()
    if not config_path.is_file():
        print(f"error: HTTPX agent config not found: {config_path}", file=sys.stderr)
        return 2

    payload_definition = make_payload_definition(args)
    base_url = args.base_url
    verify_tls = bool(args.verify_tls)

    try:
        with synced_source(
            args.source,
            args.install_dir if args.source else None,
            restore=not args.keep_source,
        ):
            print(f"[*] Authenticating to {base_url} as {username}")
            token = login(base_url, str(username), str(password), verify_tls=verify_tls)

            print(f"[*] Uploading httpx agent config: {config_path}")
            file_id = upload_file(
                base_url,
                token,
                config_path,
                "raw_c2_config uploaded by mythic-xenon plugin",
                verify_tls=verify_tls,
            )
            print(f"[+] raw_c2_config file id: {file_id}")

            print("[*] Submitting payload build request")
            payload_uuid = create_payload(
                base_url,
                token,
                payload_definition,
                file_id,
                verify_tls=verify_tls,
            )
            print(f"[+] Payload UUID: {payload_uuid}")

            print("[*] Waiting for build to finish")
            payload = wait_for_build(
                args.hasura_url,
                str(hasura_secret),
                payload_uuid,
                args.timeout,
                verify_tls=verify_tls,
            )

            print(f"[*] Result: {payload['build_phase']}")
            print("--- Build message ---")
            print(payload.get("build_message") or "")
            if payload.get("build_stdout"):
                print("--- Stdout ---")
                print(payload["build_stdout"])
            if payload.get("build_stderr"):
                print("--- Stderr ---")
                print(payload["build_stderr"])

            filemeta = payload.get("filemetum") or {}
            if isinstance(filemeta, list):
                filemeta = filemeta[0] if filemeta else {}
            if filemeta:
                file_id_out = filemeta.get("agent_file_id")
                print(
                    f"[*] Output file: {file_id_out} "
                    f"({filemeta.get('size')} bytes)"
                )
                if file_id_out:
                    print(
                        f"[*] Download URL: {base_url.rstrip('/')}/direct/download/{file_id_out}"
                    )
            if payload.get("build_phase") != "success":
                return 1
            if args.out:
                if not filemeta or not filemeta.get("agent_file_id"):
                    print("error: build succeeded but no output file metadata was returned", file=sys.stderr)
                    return 1
                destination = download_payload(
                    base_url,
                    str(filemeta["agent_file_id"]),
                    args.out,
                    verify_tls=verify_tls,
                )
                print(f"[+] Payload downloaded to {destination} ({destination.stat().st_size} bytes)")
            return 0
    except (RuntimeError, TimeoutError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run_build(args)


if __name__ == "__main__":
    sys.exit(main())
