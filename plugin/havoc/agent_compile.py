#!/usr/bin/env python3
"""Build a Havoc Demon payload through the running teamserver's WebSocket API.

Examples:
    plugin/havoc/agent_compile.py --root ~/repos/Havoc --listener testing --out dist/demon.x64.exe
    plugin/havoc/agent_compile.py --root ~/repos/Havoc --source . --listener testing \
        --sleep 2 --jitter 10 --out dist/demon.x64.exe

For MutaGen-ICE experiments, pass ``--source`` pointing at the candidate repo
root (containing ``payloads/Demon``) or directly at its ``payloads/Demon``
directory. The candidate's Demon source is temporarily synced into the
teamserver's live ``payloads/Demon`` directory while the teamserver compiles,
then restored automatically (use ``--keep-source`` to leave it in place).

The tool authenticates to Havoc like the GUI client, requests a stageless
Demon build for the selected HTTP listener, receives the compiled executable
from the teamserver's Gate.Stageless response, and writes it to ``--out``.
Requires the ``websockets`` package (see ``requirements.txt``).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

PLUGIN_DIR = Path(__file__).resolve().parent
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

from havoc_protocol import (  # noqa: E402
    EVENT_GATE,
    EVENT_INIT_CONNECTION,
    EVENT_LISTENER,
    GATE_STAGELESS,
    INIT_ERROR,
    INIT_SUCCESS,
    LISTENER_ADD,
    LISTENER_REMOVE,
    VALID_FORMATS,
    HavocConnectionClosed,
    HavocError,
    HavocWebSocket,
    default_demon_config,
    make_build_package,
    make_login_package,
    merge_config,
    normalize_format,
    packet_event,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 40056
DEFAULT_PATH = "/havoc/"
DEFAULT_USERNAME = "5pider"
DEFAULT_PASSWORD = "password1234"
DEFAULT_LISTENER = "testing"


def info(message: str) -> None:
    print(message, file=sys.stderr)


def die(message: str, code: int = 1) -> None:
    print(f"havoc-build: error: {message}", file=sys.stderr)
    raise SystemExit(code)


def resolve_root(explicit: str | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    if os.environ.get("HAVOC_ROOT"):
        candidates.append(Path(os.environ["HAVOC_ROOT"]).expanduser())
    candidates.append(Path.cwd())
    candidates.append(Path.home() / "repos" / "Havoc")
    for candidate in candidates:
        root = candidate.resolve()
        if (root / "payloads" / "Demon").is_dir():
            return root
    if explicit:
        raise HavocError(f"not a Havoc source root: {Path(explicit).expanduser().resolve()} (missing payloads/Demon)")
    raise HavocError("could not locate Havoc root (missing payloads/Demon); pass --root or set HAVOC_ROOT")


def resolve_demon_source(source: str) -> Path:
    path = Path(source).expanduser().resolve()
    nested = path / "payloads" / "Demon"
    if nested.is_dir():
        return nested
    if (path / "src" / "Demon.c").is_file():
        return path
    raise HavocError(
        f"--source must be a Havoc repo root or Demon source directory: {path}"
    )


@contextmanager
def synced_source(source: Path | None, target: Path, keep: bool = False) -> Iterator[bool]:
    """Temporarily replace the teamserver's payloads/Demon with ``source``."""
    if source is None or source.resolve() == target.resolve():
        yield False
        return
    if not (source / "src" / "Demon.c").is_file():
        raise HavocError(f"Demon source is missing src/Demon.c: {source}")
    if not target.is_dir():
        raise HavocError(f"teamserver payloads/Demon directory not found: {target}")
    backup_root = Path(tempfile.mkdtemp(prefix="havoc-demon-source-"))
    backup = backup_root / "Demon"
    shutil.copytree(target, backup, symlinks=True)
    touched = False
    completed = False
    try:
        info(f"[*] Syncing candidate Demon source {source} -> {target}")
        touched = True
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(
            source,
            target,
            symlinks=True,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".idea"),
        )
        completed = True
        yield True
    finally:
        if touched and not (keep and completed):
            try:
                if target.exists():
                    shutil.rmtree(target)
                shutil.copytree(backup, target, symlinks=True)
                info(f"[*] Restored original Demon source in {target}")
            except Exception as exc:  # pragma: no cover - defensive restore notice
                info(f"[!] Failed to restore {target} from {backup}: {exc}")
        shutil.rmtree(backup_root, ignore_errors=True)


def connection_url(args: argparse.Namespace) -> str:
    if getattr(args, "url", None):
        return str(args.url)
    return HavocWebSocket.build_url(
        args.host, args.port, args.path, secure=not bool(getattr(args, "no_tls", False))
    )


def connect_teamserver(args: argparse.Namespace) -> tuple[HavocWebSocket, dict[str, dict]]:
    """Connect, authenticate, and collect the replayed listener state."""
    url = connection_url(args)
    ws = HavocWebSocket(url, verify_tls=bool(args.verify_tls), timeout=10.0)
    ws.connect()
    try:
        ws.send_json(make_login_package(args.username, args.password))
        deadline = time.monotonic() + 15.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HavocError(f"timed out waiting for Havoc authentication at {url}")
            package = ws.recv_json(timeout=remaining)
            if package is None:
                raise HavocError(f"timed out waiting for Havoc authentication at {url}")
            event, sub_event, info_map = packet_event(package)
            if event == EVENT_INIT_CONNECTION:
                if sub_event == INIT_SUCCESS:
                    break
                if sub_event == INIT_ERROR:
                    message = info_map.get("Message") or "authentication failed"
                    raise HavocError(f"Havoc authentication failed: {message}")

        listeners: dict[str, dict] = {}
        while True:
            package = ws.recv_json(timeout=0.75)
            if package is None:
                break
            event, sub_event, info_map = packet_event(package)
            if event != EVENT_LISTENER:
                continue
            name = info_map.get("Name")
            if name is None:
                continue
            if sub_event == LISTENER_ADD:
                listeners[str(name)] = info_map
            elif sub_event == LISTENER_REMOVE:
                listeners.pop(str(name), None)
        return ws, listeners
    except Exception:
        try:
            ws.close()
        except Exception:
            pass
        raise


def wait_for_build(ws: HavocWebSocket, timeout_s: float) -> tuple[bytes, str, list[str]]:
    deadline = time.monotonic() + max(float(timeout_s), 0.1)
    logs: list[str] = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = ("\n" + "\n".join(logs[-20:])) if logs else ""
            raise HavocError(f"timed out waiting for Havoc build after {timeout_s:g}s{detail}")
        try:
            package = ws.recv_json(timeout=remaining)
        except HavocConnectionClosed as exc:
            raise HavocError(f"teamserver disconnected during build: {exc}") from exc
        if package is None:
            continue
        event, sub_event, info_map = packet_event(package)
        if event != EVENT_GATE or sub_event != GATE_STAGELESS:
            continue
        payload_b64 = info_map.get("PayloadArray")
        if payload_b64:
            try:
                data = base64.b64decode(payload_b64)
            except Exception as exc:
                raise HavocError(f"teamserver returned invalid base64 payload: {exc}") from exc
            return data, str(info_map.get("FileName", "demon.x64.exe")), logs
        msg_type = str(info_map.get("MessageType", ""))
        message = str(info_map.get("Message", ""))
        if msg_type or message:
            if message:
                logs.append(f"[{msg_type or 'Info'}] {message}")
                info(f"[*] {msg_type or 'Info'}: {message}")
            if msg_type.strip().lower().startswith(("error", "erro")):
                raise HavocError("Havoc build failed:\n" + "\n".join(logs))


def add_build_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", metavar="DIR", help="Havoc teamserver root (contains payloads/Demon; default: HAVOC_ROOT, cwd, ~/repos/Havoc)")
    parser.add_argument("--source", metavar="DIR", help="candidate Havoc repo root or payloads/Demon source to compile")
    parser.add_argument("--keep-source", action="store_true", help="leave synced candidate source in the teamserver's payloads/Demon")
    parser.add_argument("--listener", default=DEFAULT_LISTENER, help="HTTP listener name (default: %(default)s)")
    parser.add_argument("--arch", choices=["x64", "x86"], default="x64", help="payload architecture (default: %(default)s)")
    parser.add_argument("--format", default="exe", help="payload format: exe, service, dll, reflective-dll, shellcode")
    parser.add_argument("--config", metavar="FILE", help="JSON file with Demon config overrides")
    parser.add_argument("--sleep", type=int, help="Demon sleep seconds (default: 2)")
    parser.add_argument("--jitter", type=int, help="Demon jitter percent (default: 0)")
    parser.add_argument("--indirect-syscall", action=argparse.BooleanOptionalAction, default=None, help="enable/disable indirect syscalls")
    parser.add_argument("--sleep-technique", help="WaitForSingleObjectEx, Foliage, Ekko, or Zilean")
    parser.add_argument("--sleep-jmp-gadget", help="None, jmp rax, or jmp rbx")
    parser.add_argument("--stack-duplication", action=argparse.BooleanOptionalAction, default=None, help="enable/disable stack duplication")
    parser.add_argument("--proxy-loading", help="proxy loading technique (default: None (LdrLoadDll))")
    parser.add_argument("--amsi-etw-patch", help="amsi/etw patch technique (default: None)")
    parser.add_argument("--alloc", help="injection allocation: Win32 or Native/Syscall")
    parser.add_argument("--execute", help="injection execute: Win32 or Native/Syscall")
    parser.add_argument("--spawn64", help=r"x64 spawn path (default: C:\Windows\System32\notepad.exe)")
    parser.add_argument("--spawn32", help=r"x86 spawn path (default: C:\Windows\SysWOW64\notepad.exe)")
    parser.add_argument("--service-name", help="service name for Windows Service Exe payloads")
    parser.add_argument("--out", "-o", default="demon.x64.exe", help="output payload path (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=300.0, help="build wait timeout in seconds (default: %(default)s)")

    parser.add_argument("--url", metavar="URL", help="full teamserver URL (default: wss://host:port/havoc/)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="teamserver host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="teamserver port (default: %(default)s)")
    parser.add_argument("--path", default=DEFAULT_PATH, help="teamserver websocket path (default: %(default)s)")
    parser.add_argument("--username", default=DEFAULT_USERNAME, help="operator username (default: %(default)s)")
    parser.add_argument("--password", default=os.environ.get("HAVOC_PASSWORD", DEFAULT_PASSWORD), help="operator password (default: password1234 or HAVOC_PASSWORD)")
    parser.add_argument("--verify-tls", action="store_true", help="verify the teamserver TLS certificate")
    parser.add_argument("--no-tls", action="store_true", help="use ws:// instead of wss://")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="havoc-agent-compile",
        description="Build a Havoc Demon payload via the running teamserver.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    add_build_args(parser)
    return parser


def make_config(args: argparse.Namespace) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if args.sleep is not None:
        kwargs["sleep"] = args.sleep
    if args.jitter is not None:
        kwargs["jitter"] = args.jitter
    if args.indirect_syscall is not None:
        kwargs["indirect_syscall"] = args.indirect_syscall
    if args.sleep_technique is not None:
        kwargs["sleep_technique"] = args.sleep_technique
    if args.sleep_jmp_gadget is not None:
        kwargs["sleep_jmp_gadget"] = args.sleep_jmp_gadget
    if args.stack_duplication is not None:
        kwargs["stack_duplication"] = args.stack_duplication
    if args.proxy_loading is not None:
        kwargs["proxy_loading"] = args.proxy_loading
    if args.amsi_etw_patch is not None:
        kwargs["amsi_etw_patch"] = args.amsi_etw_patch
    if args.alloc is not None:
        kwargs["alloc"] = args.alloc
    if args.execute is not None:
        kwargs["execute"] = args.execute
    if args.spawn64 is not None:
        kwargs["spawn64"] = args.spawn64
    if args.spawn32 is not None:
        kwargs["spawn32"] = args.spawn32
    if args.service_name is not None:
        kwargs["service_name"] = args.service_name
    config = default_demon_config(**kwargs)
    if args.config:
        try:
            raw = json.loads(Path(args.config).expanduser().read_text(encoding="utf-8"))
        except Exception as exc:
            raise HavocError(f"failed to read --config {args.config}: {exc}") from exc
        if not isinstance(raw, dict):
            raise HavocError(f"--config {args.config} must contain a JSON object")
        config = merge_config(config, raw)
    return config


def build_payload(args: argparse.Namespace) -> tuple[Path, bytes]:
    try:
        payload_format = normalize_format(args.format)
    except ValueError as exc:
        raise HavocError(str(exc)) from exc
    if payload_format not in VALID_FORMATS:  # pragma: no cover - normalize_format validates
        raise HavocError(f"unsupported format: {payload_format}")
    config = make_config(args)
    root = resolve_root(args.root)
    target = root / "payloads" / "Demon"
    source = resolve_demon_source(args.source) if args.source else None
    out_path = Path(args.out).expanduser().resolve()

    ws, listeners = connect_teamserver(args)
    try:
        entry = listeners.get(args.listener)
        if entry is None:
            available = ", ".join(sorted(listeners)) or "(none)"
            raise HavocError(
                f"listener {args.listener!r} not found on Havoc teamserver; available: {available}"
            )
        status = str(entry.get("Status", "Online"))
        if status.strip().lower() not in ("online", "true", "1"):
            detail = entry.get("Error")
            raise HavocError(
                f"listener {args.listener!r} is not online (status={status}"
                + (f", error={detail}" if detail else "") + ")"
            )
        info(
            f"[*] Using listener {args.listener!r} "
            f"({entry.get('Protocol', 'Http')}, {status})"
        )

        with synced_source(source, target, keep=bool(args.keep_source)):
            ws.send_json(
                make_build_package(
                    args.username,
                    args.listener,
                    config,
                    arch=args.arch,
                    payload_format=payload_format,
                )
            )
            data, filename, _logs = wait_for_build(ws, args.timeout)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)
        info(f"[+] Payload written to {out_path} ({len(data)} bytes, from {filename})")
        return out_path, data
    finally:
        try:
            ws.close()
        except Exception:
            pass
        # Give the teamserver a moment to process the close frame and release
        # this operator username before a follow-up functionality callback
        # connection logs in with the same credentials.
        time.sleep(0.2)


def run_build(args: argparse.Namespace) -> int:
    try:
        out_path, _data = build_payload(args)
    except (HavocError, OSError) as exc:
        print(f"havoc-build: error: {exc}", file=sys.stderr)
        return 1
    print(str(out_path))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run_build(args)


if __name__ == "__main__":
    sys.exit(main())
