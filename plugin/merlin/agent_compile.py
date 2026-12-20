#!/usr/bin/env python3
"""Compile a Merlin agent from candidate source using the repo's Makefile.

Runs ``make <target> PROTO=... URL=... PSK=...`` inside the candidate tree,
then copies the resulting executable (Makefile ``bin/v<version>/<git-build>/``
layout) to a stable output path.

Example (matching the lab setup):

    plugin/merlin/agent_compile.py \
        --root . \
        --proto h2c \
        --url http://192.168.88.13:8443/ \
        --psk notmerlin \
        --out bin/merlinAgent-Windows-x64.exe

MutaGen-ICE runs this from the candidate worktree with ``--root .``. Progress
goes to stderr and the resolved output path is printed on stdout.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_OUT = "bin/merlinAgent-Windows-x64.exe"

TARGET_OUTPUT_NAMES = {
    "windows": "merlinAgent-Windows-x64.exe",
    "windows-debug": "merlinAgent-Windows-x64-Debug.exe",
    "windows-garble": "merlinAgent-Windows-x64.exe",
    "windows-garble-debug": "merlinAgent-Windows-x64-Debug.exe",
    "linux": "merlinAgent-Linux-x64",
    "linux-garble": "merlinAgent-Linux-x64",
    "freebsd": "merlinAgent-FreeBSD-x64",
    "freebsd-garble": "merlinAgent-FreeBSD-x64",
    "darwin": "merlinAgent-Darwin-x64",
    "darwin-garble": "merlinAgent-Darwin-x64",
    "darwin-arm64": "merlinAgent-Darwin-arm64",
    "arm": "merlinAgent-Linux-arm",
    "arm64": "merlinAgent-Linux-arm64",
    "mips": "merlinAgent-Linux-mips",
}


def info(message: str) -> None:
    print(message, file=sys.stderr)


def die(message: str, code: int = 1) -> None:
    print(f"merlin-agent-compile: error: {message}", file=sys.stderr)
    raise SystemExit(code)


def resolve_root(explicit: str | None) -> Path:
    raw = explicit or os.environ.get("MERLIN_AGENT_ROOT") or "."
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        die(f"candidate source tree not found: {root}")
    for rel in ("Makefile", "main.go", "core/core.go"):
        if not (root / rel).exists():
            die(f"not a Merlin agent source tree: {root} (missing {rel})")
    return root


def parse_make_var(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise argparse.ArgumentTypeError(
            f"invalid --make-var {value!r}; expected KEY=VALUE"
        )
    key, val = value.split("=", 1)
    key = key.strip()
    if not key:
        raise argparse.ArgumentTypeError(f"invalid --make-var {value!r}; empty key")
    return key, val


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="merlin-agent-compile",
        description="Compile a Merlin agent from candidate source with its Makefile.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--root", metavar="DIR", default=None, help="candidate merlin-agent source tree (default: .)")
    parser.add_argument("--make", dest="make_bin", default="make", help="make executable (default: make)")
    parser.add_argument("--target", default="windows", help="Makefile target (default: windows)")
    parser.add_argument("--proto", default=None, help="PROTO value (h2c, h2, http, https, http3, ...)")
    parser.add_argument("--url", default=None, help="URL value (agent C2 URL)")
    parser.add_argument("--psk", default=None, help="PSK value (must match the listener)")
    parser.add_argument("--sleep", default=None, help="SLEEP value (e.g. 5s)")
    parser.add_argument("--skew", default=None, help="SKEW value")
    parser.add_argument("--padding", default=None, help="PAD value")
    parser.add_argument("--secure", default=None, help="SECURE value (true/false)")
    parser.add_argument("--auth", default=None, help="AUTH value (default opaque)")
    parser.add_argument("--transforms", default=None, help="TRANSFORMS value (default jwe,gob-base)")
    parser.add_argument("--http-client", default=None, help="HTTPCLIENT value (go/winhttp)")
    parser.add_argument("--tags", default=None, help="TAGS value for go build tags")
    parser.add_argument("--proxy", default=None, help="PROXY value")
    parser.add_argument("--killdate", default=None, help="KILLDATE value (unix epoch)")
    parser.add_argument("--retry", default=None, help="RETRY value (max retry count)")
    parser.add_argument("--user-agent", default=None, help="USERAGENT value")
    parser.add_argument(
        "--make-var",
        dest="make_vars",
        action="append",
        default=[],
        type=parse_make_var,
        metavar="KEY=VALUE",
        help="extra Makefile variable assignment, repeatable",
    )
    parser.add_argument("--output-name", default=None, help="override expected built agent filename")
    parser.add_argument("--out", "-o", default=DEFAULT_OUT, help=f"output agent path (default: {DEFAULT_OUT})")
    parser.add_argument("--timeout", type=float, default=600.0, help="build timeout seconds (default: 600)")
    return parser.parse_args(argv)


def build_make_command(args: argparse.Namespace, root: Path) -> list[str]:
    cmd = [args.make_bin, args.target]
    mapping: list[tuple[str, str | None]] = [
        ("PROTO", args.proto),
        ("URL", args.url),
        ("PSK", args.psk),
        ("SLEEP", args.sleep),
        ("SKEW", args.skew),
        ("PAD", args.padding),
        ("SECURE", args.secure),
        ("AUTH", args.auth),
        ("TRANSFORMS", args.transforms),
        ("HTTPCLIENT", args.http_client),
        ("TAGS", args.tags),
        ("PROXY", args.proxy),
        ("KILLDATE", args.killdate),
        ("RETRY", args.retry),
        ("USERAGENT", args.user_agent),
    ]
    for key, value in mapping:
        if value is not None:
            cmd.append(f"{key}={value}")
    for key, value in args.make_vars:
        cmd.append(f"{key}={value}")
    return cmd


def read_agent_version(root: Path) -> str:
    try:
        text = (root / "core" / "core.go").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        die(f"failed to read core/core.go: {exc}")
    match = re.search(r'var\s+Version\s*=\s*"([^"]*)"', text)
    if not match:
        die(f"could not find Version in {root / 'core' / 'core.go'}")
    return match.group(1)


def read_git_build(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def expected_output_path(
    root: Path, target: str, output_name: str | None, version: str, build: str
) -> Path:
    name = output_name or TARGET_OUTPUT_NAMES.get(target, TARGET_OUTPUT_NAMES["windows"])
    base = root / "bin" / f"v{version}"
    if build:
        base = base / build
    return base / name


def find_output(root: Path, output_name: str) -> Path | None:
    candidates = [
        p for p in root.glob(f"bin/v*/**/{output_name}") if p.is_file()
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = resolve_root(args.root)

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = (Path.cwd() / out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        if out_path.exists() or out_path.is_symlink():
            out_path.unlink()
    except OSError as exc:
        die(f"failed to remove existing output {out_path}: {exc}")

    version = read_agent_version(root)
    build = read_git_build(root)
    output_name = args.output_name or TARGET_OUTPUT_NAMES.get(
        args.target, TARGET_OUTPUT_NAMES["windows"]
    )
    expected = expected_output_path(root, args.target, args.output_name, version, build)
    cmd = build_make_command(args, root)

    info(f"[*] building Merlin agent with candidate source from {root} ...")
    env = os.environ.copy()
    try:
        result = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(args.timeout, 1.0),
        )
    except FileNotFoundError as exc:
        die(f"make executable not found ({args.make_bin}): {exc}")
    except subprocess.TimeoutExpired:
        die(f"agent build timed out after {args.timeout:g}s")

    if result.stdout.strip():
        print(result.stdout.rstrip(), file=sys.stderr)
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)
    if result.returncode != 0:
        detail = (result.stdout + "\n" + result.stderr).strip()
        die(f"make {args.target} failed (exit {result.returncode}):\n{detail[-2000:]}")

    built = expected if expected.is_file() else find_output(root, output_name)
    if built is None or not built.is_file():
        die(
            f"make reported success but {output_name} was not found under "
            f"{root / 'bin'} (expected {expected})"
        )
    if built.resolve() != out_path.resolve():
        shutil.copy2(built, out_path)
    if not out_path.is_file():
        die(f"failed to copy built agent to {out_path}")
    if out_path.stat().st_size == 0:
        die(f"built agent is empty: {out_path}")
    info(f"[+] agent written to {out_path} ({out_path.stat().st_size} bytes)")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
