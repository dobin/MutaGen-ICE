"""Shared helpers for the per-plugin C2 startup scripts.

Each plugin directory has a ``start_c2.py`` script that reads the plugin's
MutaGen-ICE ``config.json``, starts the matching C2 server in the background
when needed, and makes sure the listener/control interface expected by the
plugin is configured.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mutagen_ice.env import (  # noqa: E402
    DEFAULT_CALLBACK_IP,
    env_value,
    expand_env,
    load_env,
)


def default_callback_ip() -> str:
    """Shared lab callback IP from ``.env`` (``CALLBACK_IP``)."""
    return str(env_value("CALLBACK_IP", DEFAULT_CALLBACK_IP))


def info(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def die(message: str, code: int = 1) -> None:
    print(f"error: {message}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def default_config_path(script_file: str) -> Path:
    return Path(script_file).resolve().parent / "config.json"


def make_arg_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        default=None,
        help="MutaGen-ICE project config (default: config.json next to this script)",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--status", action="store_true", help="show C2 server and listener status")
    action.add_argument("--stop", action="store_true", help="stop a server started by this script")
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="seconds to wait for the server/listener to become ready (default: %(default)s)",
    )
    return parser


def load_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path).expanduser()
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        die(f"config not found: {config_path}")
    except (OSError, ValueError) as exc:
        die(f"failed to read config {config_path}: {exc}")
    if not isinstance(data, dict):
        die(f"config {config_path} must contain a JSON object")
    try:
        data = expand_env(data, load_env(config_path.parent))
    except ValueError as exc:
        die(f"failed to expand config {config_path}: {exc}")
    return data


def callback_options(config: dict[str, Any]) -> dict[str, Any]:
    function_check = config.get("functionality_check")
    if not isinstance(function_check, dict):
        return {}
    callback = function_check.get("callback")
    return callback if isinstance(callback, dict) else {}


def build_command(config: dict[str, Any]) -> list[str]:
    command = config.get("build_command")
    if not isinstance(command, list):
        return []
    return [str(item) for item in command]


def flag_value(command: list[str], flag: str, default: str | None = None) -> str | None:
    """Return the value of a CLI option from a build_command list."""
    value = default
    prefix = flag + "="
    for index, item in enumerate(command):
        if item == flag and index + 1 < len(command):
            value = command[index + 1]
        elif item.startswith(prefix):
            value = item[len(prefix):]
    return value


def host_port(value: str, default_port: int | None = None, default_host: str = "127.0.0.1") -> tuple[str, int]:
    """Parse ``host:port``, an URL, or a bare host."""
    text = str(value).strip()
    if "://" in text:
        url = parse_url(text)
        port = url["port"] if url["port"] is not None else default_port
        if port is None:
            raise ValueError(f"no port in {value!r}")
        return url["hostname"] or default_host, int(port)
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0:
            raise ValueError(f"invalid address {value!r}")
        host = text[1:closing]
        rest = text[closing + 1:]
        if rest.startswith(":"):
            return host, int(rest[1:])
        if default_port is not None:
            return host, int(default_port)
        raise ValueError(f"no port in {value!r}")
    if text.count(":") == 1:
        host, raw_port = text.rsplit(":", 1)
        if raw_port.isdigit():
            return host or default_host, int(raw_port)
    if default_port is not None:
        return text or default_host, int(default_port)
    raise ValueError(f"no port in {value!r}")


def parse_url(value: str) -> dict[str, Any]:
    from urllib.parse import urlsplit

    text = str(value).strip()
    if "://" not in text:
        text = "https://" + text
    parsed = urlsplit(text)
    try:
        port = parsed.port
    except ValueError:
        port = None
    return {
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "port": port,
        "path": parsed.path or "/",
        "query": parsed.query,
    }


def tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for(
    check: Callable[[], Any],
    timeout: float,
    interval: float = 0.25,
    description: str = "condition",
    proc: subprocess.Popen | None = None,
) -> Any:
    deadline = time.monotonic() + max(float(timeout), 0.05)
    last_exc: Exception | None = None
    while True:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited with status {proc.returncode} while waiting for {description}")
        try:
            result = check()
            if result:
                return result
        except Exception as exc:  # noqa: BLE001 - retry until timeout
            last_exc = exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = f": {last_exc}" if last_exc else ""
            raise TimeoutError(f"timed out waiting for {description}{detail}")
        time.sleep(min(interval, remaining))


def wait_tcp(
    host: str,
    port: int,
    timeout: float,
    description: str | None = None,
    proc: subprocess.Popen | None = None,
) -> None:
    wait_for(
        lambda: tcp_open(host, port),
        timeout,
        description=description or f"{host}:{port}",
        proc=proc,
    )


def http_request(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
    verify_tls: bool = False,
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    context = None
    if url.lower().startswith("https://") and not verify_tls:
        context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def json_request(
    method: str,
    url: str,
    *,
    payload: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
    verify_tls: bool = False,
) -> Any:
    request_headers = dict(headers or {})
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    request_headers.setdefault("Accept", "application/json")
    status, raw = http_request(
        method,
        url,
        body=body,
        headers=request_headers,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status >= 400:
        detail = raw.decode("utf-8", errors="replace").strip()[:500]
        raise RuntimeError(f"{method} {url} failed: HTTP {status}" + (f" ({detail})" if detail else ""))
    if not raw.strip():
        return None
    return json.loads(raw.decode("utf-8", errors="replace"))


def runtime_dir_for(config: dict[str, Any], plugin_name: str) -> Path:
    work_dir = config.get("work_dir")
    if work_dir:
        base = Path(str(work_dir)).expanduser()
    else:
        project_id = config.get("project_id")
        if project_id:
            base = REPO_ROOT / "projects" / str(project_id)
        else:
            base = Path.home() / ".cache" / "mutagen-ice"
    path = base / "c2"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return cleaned or "c2"


class ManagedProcess:
    """A background process with pid/log files and an optional self-held stdin FIFO."""

    def __init__(self, runtime_dir: Path, name: str, project_id: str | None = None):
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        stem = _safe_name(name if not project_id else f"{name}-{project_id}")
        self.name = name
        self.stem = stem
        self.pid_path = self.runtime_dir / f"{stem}.pid"
        self.log_path = self.runtime_dir / f"{stem}.log"
        self.meta_path = self.runtime_dir / f"{stem}.json"
        self.fifo_path = self.runtime_dir / f"{stem}.stdin"
        self.proc: subprocess.Popen | None = None

    # -- state ----------------------------------------------------------------

    def _read_meta(self) -> dict[str, Any]:
        try:
            data = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def pid(self) -> int | None:
        meta = self._read_meta()
        try:
            return int(meta.get("pid"))
        except (TypeError, ValueError):
            return None

    def is_running(self) -> bool:
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            pid = int(meta["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        cmdline_path = Path(f"/proc/{pid}/cmdline")
        expected = meta.get("cmd")
        if isinstance(expected, list) and cmdline_path.is_file():
            try:
                actual = cmdline_path.read_bytes().split(b"\0")
                actual_text = [part.decode("utf-8", errors="replace") for part in actual if part]
                if expected and actual_text and not any(
                    Path(part).name == Path(expected[0]).name for part in actual_text[:2]
                ):
                    # The pid was recycled by an unrelated process.
                    return False
            except OSError:
                pass
        return True

    def log_tail(self, lines: int = 40) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return "\n".join(text.splitlines()[-lines:])

    # -- lifecycle ------------------------------------------------------------

    def start(
        self,
        cmd: list[str],
        *,
        cwd: Path | str | None = None,
        env: dict[str, str] | None = None,
        keep_stdin_open: bool = False,
    ) -> subprocess.Popen:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        log_file = open(self.log_path, "ab")
        stdin_arg: int | Any = subprocess.DEVNULL
        fifo_fd: int | None = None
        try:
            if keep_stdin_open:
                try:
                    self.fifo_path.unlink()
                except FileNotFoundError:
                    pass
                os.mkfifo(self.fifo_path, 0o600)
                # O_RDWR means the child itself always holds a writer, so its
                # stdin never reaches EOF while the console waits for commands.
                fifo_fd = os.open(self.fifo_path, os.O_RDWR)
                stdin_arg = fifo_fd
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd) if cwd is not None else None,
                env=env,
                stdin=stdin_arg,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception:
            log_file.close()
            if fifo_fd is not None:
                os.close(fifo_fd)
            raise
        finally:
            if fifo_fd is not None:
                try:
                    os.close(fifo_fd)
                except OSError:
                    pass
        # The child has its own copy of the log fd.
        log_file.close()
        self.proc = proc
        meta = {
            "pid": proc.pid,
            "cmd": [str(part) for part in cmd],
            "cwd": str(cwd) if cwd is not None else None,
            "started": time.time(),
            "log": str(self.log_path),
            "fifo": str(self.fifo_path) if keep_stdin_open else None,
        }
        self.meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        return proc

    def send_command(self, line: str, timeout: float = 5.0) -> None:
        """Write a line to a process started with keep_stdin_open=True."""
        if not self.is_running():
            raise RuntimeError(f"{self.name} is not running")
        if not self.fifo_path.exists():
            raise RuntimeError(f"stdin FIFO not found: {self.fifo_path}")
        fd = os.open(self.fifo_path, os.O_WRONLY | os.O_NONBLOCK)
        try:
            data = (line.rstrip("\n") + "\n").encode("utf-8")
            deadline = time.monotonic() + timeout
            written = 0
            while written < len(data):
                try:
                    written += os.write(fd, data[written:])
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out writing to process stdin")
                    time.sleep(0.05)
        finally:
            os.close(fd)

    def stop(self, timeout: float = 10.0) -> bool:
        proc = self.proc
        pid = proc.pid if proc is not None and proc.poll() is None else self.pid()
        if pid is None or not self.is_running():
            self._remove_runtime_files()
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
            return False
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + max(timeout, 0.1)
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                break
            if not self._pid_alive(pid):
                break
            time.sleep(0.1)
        else:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            time.sleep(0.2)
        self._remove_runtime_files()
        return True

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def _remove_runtime_files(self) -> None:
        for path in (self.meta_path, self.pid_path, self.fifo_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass

    def print_status(self, *, extra: str | None = None) -> bool:
        running = self.is_running()
        pid = self.pid()
        if running and pid is not None:
            print(f"{self.name}: running (pid {pid})")
        else:
            print(f"{self.name}: not running (managed by this script)")
        print(f"  log: {self.log_path}")
        if extra:
            print(extra)
        return running
