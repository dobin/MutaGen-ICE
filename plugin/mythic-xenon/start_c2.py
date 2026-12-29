#!/usr/bin/env python3
"""Start and configure Mythic for the Xenon plugin (plugin/mythic-xenon/config.json).

Ensures Mythic's core containers, the ``httpx`` C2 profile and the Xenon payload
service are running, and that the ``httpx`` profile has a listener matching the
callback domain in ``build_command`` (default http://$CALLBACK_IP:82).

Examples:
    python plugin/mythic-xenon/start_c2.py
    python plugin/mythic-xenon/start_c2.py --sudo     # if docker needs root
    python plugin/mythic-xenon/start_c2.py --status
    python plugin/mythic-xenon/start_c2.py --stop
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

PLUGIN_DIR = Path(__file__).resolve().parent
for path in (PLUGIN_DIR.parent, PLUGIN_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from c2_common import (  # noqa: E402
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
    tcp_open,
    wait_for,
)
from mythic_common import (  # noqa: E402
    CORE_SERVICES,
    DEFAULT_HTTPX_INSTANCE,
    ensure_profile_instance,
    format_profile_instances,
    mythic_ready,
    mythic_root_from_config,
    resolve_callback_env,
    run_mythic_cli,
)

PROFILE_SERVICE = "httpx"
AGENT_SERVICE = "xenon"


def desired_listener(config: dict[str, Any]) -> dict[str, Any]:
    command = build_command(config)
    callback_domain = str(
        flag_value(command, "--callback-domain")
        or f"http://{default_callback_ip()}:82"
    )
    url = parse_url(callback_domain)
    use_ssl = url["scheme"] == "https"
    port = url["port"] or (443 if use_ssl else 80)
    return {
        "callback_domain": callback_domain,
        "host": url["hostname"] or "127.0.0.1",
        "port": int(port),
        "use_ssl": use_ssl,
    }


def main(argv: list[str] | None = None) -> int:
    parser = make_arg_parser(__doc__ or "")
    parser.set_defaults(timeout=180.0)
    parser.add_argument("--mythic-dir", default=None, help="Mythic installation directory (default: derived from config / ~/repos/mythic)")
    parser.add_argument("--sudo", action="store_true", help="run mythic-cli through sudo (needed when docker requires root)")
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser() if args.config else default_config_path(__file__)
    config = load_config(config_path)
    callback = callback_options(config)
    mythic_root = mythic_root_from_config(config, args.mythic_dir)
    env = resolve_callback_env(config, callback, mythic_root)
    desired = desired_listener(config)
    profile_config = mythic_root / "InstalledServices" / PROFILE_SERVICE / PROFILE_SERVICE / "c2_code" / "config.json"

    if args.status:
        print(f"Mythic root: {mythic_root}")
        print(f"  API/GraphQL: {'ready' if mythic_ready(env, timeout=2.0) else 'not ready'}")
        print(f"  profile {PROFILE_SERVICE}: {'listening' if tcp_open('127.0.0.1', desired['port']) else 'not listening'} on port {desired['port']}")
        print(f"  profile config: {profile_config}")
        print(f"    instances: {format_profile_instances(profile_config)}")
        return 0

    if args.stop:
        rc = run_mythic_cli(mythic_root, ["stop", PROFILE_SERVICE, AGENT_SERVICE], use_sudo=args.sudo, timeout=180.0)
        if rc == 0:
            print(f"Mythic services stopped: {PROFILE_SERVICE}, {AGENT_SERVICE}")
            return 0
        return rc

    if not (mythic_root / "InstalledServices" / PROFILE_SERVICE).is_dir():
        die(f"Mythic {PROFILE_SERVICE} C2 profile is not installed under {mythic_root / 'InstalledServices'}")

    config_changed = ensure_profile_instance(
        profile_config,
        desired["port"],
        bool(desired["use_ssl"]),
        DEFAULT_HTTPX_INSTANCE,
    )
    if config_changed:
        info(f"[*] updated {profile_config} for port {desired['port']} (use_ssl={desired['use_ssl']})")

    core_ready = mythic_ready(env, timeout=3.0)
    profile_listening = tcp_open("127.0.0.1", desired["port"])
    if core_ready and profile_listening and not config_changed:
        info(f"[*] Mythic and the {PROFILE_SERVICE} profile are already running")
    else:
        if core_ready:
            services = [PROFILE_SERVICE, AGENT_SERVICE]
        else:
            services = list(CORE_SERVICES) + [PROFILE_SERVICE, AGENT_SERVICE]
        info(f"[*] starting Mythic services: {', '.join(services)}")
        rc = run_mythic_cli(mythic_root, ["start", *services], use_sudo=args.sudo, timeout=900.0)
        if rc != 0:
            die(
                f"mythic-cli start failed (exit {rc}). Ensure Docker/Podman is running "
                "and retry, using --sudo if root is required."
            )
        wait_for(
            lambda: mythic_ready(env, timeout=5.0),
            args.timeout,
            interval=1.0,
            description="Mythic API/GraphQL",
        )
        wait_for(
            lambda: tcp_open("127.0.0.1", desired["port"]),
            args.timeout,
            interval=0.5,
            description=f"Mythic {PROFILE_SERVICE} listener port {desired['port']}",
        )

    print(f"Mythic C2 ready for Xenon: {env['base_url']} (Hasura {env['hasura_url']})")
    print(
        f"  profile: {PROFILE_SERVICE} {'https' if desired['use_ssl'] else 'http'} "
        f"on 0.0.0.0:{desired['port']} (callback {desired['callback_domain']})"
    )
    print(f"  profile config: {profile_config}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, TimeoutError, ValueError) as exc:
        die(str(exc))
