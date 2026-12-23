#!/usr/bin/env python3
"""Compile a Sliver beacon from candidate source using a running Sliver server.

Sliver embeds its implant source into the server binary (``implant.FS``), so
modifying ``implant/...`` only affects newly generated beacons if the generator
itself is rebuilt from that source. This tool builds a small one-shot external
builder from the candidate tree, registers it with the running server over the
authenticated multiplayer gRPC API, asks the server to provision a beacon build,
compiles it locally with the candidate's embedded implant code, and writes the
resulting executable to ``--out``.

Example:
    plugin/sliver/agent_compile.py \
        --root . \
        --config ~/.sliver-client/configs/mutagen.cfg \
        --http "192.168.88.13:8080?force-http=true" \
        --os windows --arch amd64 --seconds 1 --jitter 1 \
        --out dist/beacon.exe

Sliver's large generated toolchain/template files (``server/assets/fs/src.zip``
and ``server/assets/fs/<os>/<arch>/*``) are downloaded, git-ignored files. They
are absent from fresh git worktrees, so this script hardlinks/copies them from
``--assets-dir`` (default: ``~/repos/sliver/server/assets/fs``) into the
candidate tree before building the external builder.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
BUILDER_SOURCE = PLUGIN_DIR / "sliver_builder.go"
DEFAULT_OPERATOR_CONFIG = Path.home() / ".sliver-client" / "configs" / "mutagen.cfg"
DEFAULT_ASSETS_DIR = Path.home() / "repos" / "sliver" / "server" / "assets" / "fs"
DEFAULT_SERVER_ROOT = Path.home() / ".sliver"
DEFAULT_BUILDER_ROOT = Path.home() / ".cache" / "mutagen-sliver" / "builder-root"


def info(message: str) -> None:
    print(message, file=sys.stderr)


def die(message: str, code: int = 1) -> None:
    print(f"sliver-agent-compile: error: {message}", file=sys.stderr)
    raise SystemExit(code)


def host_target() -> tuple[str, str]:
    system = platform.system().lower()
    goos = {"linux": "linux", "darwin": "darwin", "windows": "windows"}.get(system, system)
    machine = platform.machine().lower()
    goarch = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "i386": "386",
        "i686": "386",
    }.get(machine, machine)
    return goos, goarch


def resolve_root(explicit: str | None) -> Path:
    raw = explicit or os.environ.get("SLIVER_ROOT") or "."
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        die(f"candidate root not found: {root}")
    for rel in ("go.mod", "implant", "server"):
        if not (root / rel).exists():
            die(f"not a Sliver source tree: {root} (missing {rel})")
    return root


def resolve_operator_config(explicit: str | None) -> Path:
    value = explicit or os.environ.get("SLIVER_OPERATOR_CONFIG")
    path = Path(value).expanduser() if value else DEFAULT_OPERATOR_CONFIG
    if not path.is_file():
        die(
            f"Sliver operator config not found: {path}; pass --config or create one "
            "in the Sliver server console with: "
            "new-operator --name mutagen --lhost 127.0.0.1 --lport 31337 "
            "--permissions all --save ~/.sliver-client/configs/mutagen.cfg"
        )
    return path.resolve()


def resolve_assets_dir(explicit: str | None, root: Path) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    if os.environ.get("SLIVER_ASSETS_DIR"):
        candidates.append(Path(os.environ["SLIVER_ASSETS_DIR"]).expanduser())
    candidates.append(root / "server" / "assets" / "fs")
    candidates.append(DEFAULT_ASSETS_DIR)
    for candidate in candidates:
        candidate = candidate.resolve()
        if (candidate / "src.zip").is_file():
            return candidate
        nested = candidate / "server" / "assets" / "fs"
        if (nested / "src.zip").is_file():
            return nested.resolve()
    die(
        "Sliver downloaded assets not found (expected src.zip under "
        f"server/assets/fs); looked in: {', '.join(str(p) for p in candidates)}. "
        "Pass --assets-dir pointing at the source repo's server/assets/fs."
    )
    raise AssertionError("unreachable")


def _link_or_copy(source: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        if dest.exists() or dest.is_symlink():
            if dest.is_symlink():
                dest.unlink()
            elif dest.stat().st_size == source.stat().st_size:
                # Hard-linked/previous copy with the expected size.
                return
            else:
                dest.unlink()
        try:
            os.link(source, dest)
        except OSError:
            shutil.copy2(source, dest)
    except OSError as exc:
        die(f"failed to provision asset {dest} from {source}: {exc}")


def provision_assets(root: Path, assets_dir: Path) -> None:
    """Place git-ignored embedded asset files in the candidate worktree."""
    goos, goarch = host_target()
    dest_fs = root / "server" / "assets" / "fs"
    dest_fs.mkdir(parents=True, exist_ok=True)

    # All top-level *.zip files matched by server/assets/assets_*.go.
    for src in sorted(assets_dir.glob("*.zip")):
        _link_or_copy(src, dest_fs / src.name)
    # The host toolchain/garble assets directory.
    host_dir = assets_dir / goos / goarch
    if not host_dir.is_dir():
        die(f"host Sliver assets directory not found: {host_dir}")
    for src in sorted(host_dir.iterdir()):
        if src.is_file():
            _link_or_copy(src, dest_fs / goos / goarch / src.name)
    if not (dest_fs / "src.zip").is_file():
        die(f"missing src.zip in Sliver assets directory {assets_dir}")


def prepare_builder_root(server_root: Path, builder_root: Path) -> None:
    """Create an isolated Sliver root for the builder process.

    The builder links generator packages that initialize Sliver's SQLite DB.
    Giving it a separate root avoids concurrent DB migrations against the live
    server while sharing the (large) embedded Go/Zig toolchains via symlinks.
    """
    if not (server_root / "go").is_dir():
        die(
            f"Sliver server runtime directory not found: {server_root / 'go'}; "
            "start the Sliver server once so it unpacks its toolchain, or pass "
            "--server-root"
        )
    builder_root.mkdir(parents=True, exist_ok=True)
    (builder_root / "configs").mkdir(exist_ok=True)
    for name in ("go", "zig"):
        src = server_root / name
        dst = builder_root / name
        if not src.exists():
            if name == "zig":
                continue
            die(f"missing Sliver runtime directory: {src}")
        if dst.is_symlink() and not dst.exists():
            dst.unlink()
        if dst.exists() or dst.is_symlink():
            continue
        try:
            os.symlink(src, dst, target_is_directory=True)
        except OSError as exc:
            die(f"failed to link {dst} -> {src}: {exc}")


def write_builder_source(root: Path) -> Path:
    if not BUILDER_SOURCE.is_file():
        die(f"builder source not found: {BUILDER_SOURCE}")
    dest_dir = root / "dist" / "mutagen_builder"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "main.go"
    data = BUILDER_SOURCE.read_bytes()
    if not dest.is_file() or dest.read_bytes() != data:
        dest.write_bytes(data)
    return dest


def build_builder(root: Path, go_binary: str) -> Path:
    out_dir = root / "dist" / "mutagen_builder"
    binary = out_dir / ("sliver_builder.exe" if os.name == "nt" else "sliver_builder")
    cmd = [
        go_binary,
        "build",
        "-mod=vendor",
        "-trimpath",
        "-tags",
        "go_sqlite,server",
        "-ldflags",
        "-s -w",
        "-o",
        str(binary),
        "./dist/mutagen_builder",
    ]
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    info(f"[*] building Sliver external builder from candidate source ...")
    try:
        result = subprocess.run(
            cmd, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8"
        )
    except FileNotFoundError as exc:
        die(f"Go toolchain not found ({go_binary}): {exc}")
    if result.returncode != 0:
        detail = (result.stdout + "\n" + result.stderr).strip()
        die(f"failed to build Sliver external builder (exit {result.returncode}):\n{detail[-2000:]}")
    if not binary.is_file():
        die(f"go build did not produce {binary}")
    return binary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sliver-agent-compile",
        description="Compile a Sliver beacon from candidate source via an external builder.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--root", metavar="DIR", default=None, help="candidate Sliver source tree (default: .)")
    parser.add_argument("--config", metavar="FILE", default=None, help="Sliver operator/client config JSON")
    parser.add_argument("--assets-dir", metavar="DIR", default=None, help="Sliver server/assets/fs directory with downloaded assets")
    parser.add_argument("--server-root", metavar="DIR", default=None, help="live Sliver app dir (default: ~/.sliver)")
    parser.add_argument("--builder-root", metavar="DIR", default=None, help="isolated app dir for the builder process")
    parser.add_argument("--go", metavar="BIN", default="go", help="Go toolchain executable (default: go)")
    parser.add_argument("--out", "-o", required=True, help="output beacon path")
    parser.add_argument("--name", default="", help="implant name (default: server codename)")
    parser.add_argument("--builder-name", default="", help="external builder name")
    parser.add_argument("--os", default="windows", help="target OS (default: windows)")
    parser.add_argument("--arch", default="amd64", help="target architecture (default: amd64)")
    parser.add_argument("--http", required=True, help="HTTP(S) C2 URL(s), e.g. 192.168.88.13:8080?force-http=true")
    parser.add_argument("--c2profile", default="default", help="HTTP C2 profile name")
    parser.add_argument("--format", default="exe", help="output format: exe, service, shared, archive, shellcode")
    parser.add_argument("--seconds", type=int, default=60, help="beacon interval seconds (default: 60)")
    parser.add_argument("--minutes", type=int, default=0, help="beacon interval minutes")
    parser.add_argument("--hours", type=int, default=0, help="beacon interval hours")
    parser.add_argument("--days", type=int, default=0, help="beacon interval days")
    parser.add_argument("--jitter", type=int, default=30, help="beacon jitter seconds (default: 30)")
    parser.add_argument("--strategy", default="", help="connection strategy: r, rd, s")
    parser.add_argument("--reconnect", type=int, default=60, help="reconnect interval seconds")
    parser.add_argument("--poll-timeout", type=int, default=360, help="long-poll timeout seconds")
    parser.add_argument("--max-errors", type=int, default=1000, help="max connection errors")
    parser.add_argument("--debug", action="store_true", help="enable debug features")
    parser.add_argument("--evasion", action="store_true", help="enable evasion features")
    parser.add_argument("--skip-symbols", action="store_true", help="skip symbol obfuscation")
    parser.add_argument("--netgo", action="store_true", help="force netgo")
    parser.add_argument("--timeout", type=float, default=900.0, help="build timeout seconds (default: 900)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = resolve_root(args.root)
    config_path = resolve_operator_config(args.config)
    assets_dir = resolve_assets_dir(args.assets_dir, root)

    server_root = Path(args.server_root or os.environ.get("SLIVER_ROOT_DIR") or DEFAULT_SERVER_ROOT).expanduser().resolve()
    builder_root = Path(args.builder_root or os.environ.get("SLIVER_BUILDER_ROOT") or DEFAULT_BUILDER_ROOT).expanduser().resolve()

    provision_assets(root, assets_dir)
    write_builder_source(root)
    binary = build_builder(root, args.go)
    prepare_builder_root(server_root, builder_root)

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = (Path.cwd() / out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(binary),
        "--config",
        str(config_path),
        "--http",
        args.http,
        "--os",
        args.os,
        "--arch",
        args.arch,
        "--format",
        args.format,
        "--seconds",
        str(args.seconds),
        "--minutes",
        str(args.minutes),
        "--hours",
        str(args.hours),
        "--days",
        str(args.days),
        "--jitter",
        str(args.jitter),
        "--c2profile",
        args.c2profile,
        "--strategy",
        args.strategy,
        "--reconnect",
        str(args.reconnect),
        "--poll-timeout",
        str(args.poll_timeout),
        "--max-errors",
        str(args.max_errors),
        "--out",
        str(out_path),
        "--timeout",
        f"{max(args.timeout, 1.0):g}s",
    ]
    if args.name:
        cmd += ["--name", args.name]
    if args.builder_name:
        cmd += ["--builder-name", args.builder_name]
    if args.debug:
        cmd.append("--debug")
    if args.evasion:
        cmd.append("--evasion")
    if args.skip_symbols:
        cmd.append("--skip-symbols")
    if args.netgo:
        cmd.append("--netgo")

    env = os.environ.copy()
    env["SLIVER_ROOT_DIR"] = str(builder_root)
    info(f"[*] generating beacon via Sliver server (candidate source: {root}) ...")
    try:
        result = subprocess.run(
            cmd,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=max(args.timeout, 1.0) + 120.0,
        )
    except subprocess.TimeoutExpired:
        die(f"timed out after {args.timeout:g}s generating beacon")
    if result.stdout.strip():
        # Builder emits progress on stderr and the output path on stdout.
        for line in result.stdout.strip().splitlines()[:-1]:
            info(line)
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)
    if result.returncode != 0:
        die(f"beacon generation failed (exit {result.returncode})")
    if not out_path.is_file():
        die(f"generation reported success but {out_path} was not produced")
    info(f"[+] beacon written to {out_path} ({out_path.stat().st_size} bytes)")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
