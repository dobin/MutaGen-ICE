# Mythic / NomadX (http) API interaction notes

Endpoints used by this plugin (defaults match `~/repos/mythic`):

| Step | Method / Endpoint | Auth |
| --- | --- | --- |
| Login | `POST https://127.0.0.1:7443/auth` with `{"username","password"}` | none; returns `access_token` |
| Create payload | `POST /api/v1.4/createpayload_webhook` with `{"input":{"payloadDefinition":"<json string>"}}` | `Authorization: Bearer <token>`; returns `uuid` |
| Poll build | `POST http://127.0.0.1:8080/v1/graphql`, query `payload(where: {uuid: {_eq: $uuid}})` | `x-hasura-admin-secret: <HASURA_SECRET>` |
| Download | `GET /direct/download/<agent_file_id>` | none |
| List callbacks | `POST http://127.0.0.1:8080/v1/graphql`, query `callback(order_by: {id: desc})` | `x-hasura-admin-secret: <HASURA_SECRET>` |

Unlike `httpx`, the built-in `http` profile has no agent config upload. The
payload definition embeds the profile parameters directly:

```json
{
  "c2_profiles": [
    {
      "c2_profile": "http",
      "c2_profile_parameters": {
        "callback_host": "http://192.168.88.13",
        "callback_port": 80,
        "get_uri": "index",
        "post_uri": "data",
        "query_path_name": "q",
        "headers": {"User-Agent": "..."},
        "AESPSK": "aes256_hmac",
        "encrypted_exchange_check": true,
        "callback_interval": 2,
        "callback_jitter": 23,
        "killdate": "2027-12-17",
        "proxy_host": "",
        "proxy_port": "",
        "proxy_user": "",
        "proxy_pass": ""
      }
    }
  ],
  "build_parameters": [
    {"name": "output_type", "value": "exe"},
    {"name": "sleep_mask", "value": "ekko"},
    {"name": "use_direct_syscalls", "value": false},
    {"name": "syscall_mode", "value": "none"}
  ]
}
```

`callback_host` must be `http(s)://host` without a port or path;
`get_uri`/`post_uri` must not start with `/`. The HTTP profile's config check
validates that the host scheme matches the listener's `use_ssl` setting, so the
default listener on port 80 (`use_ssl: false`) needs `http://...`.

NomadX sets `supports_dynamic_loading = False`; Mythic therefore associates all
registered `nomadx` commands with every payload, including `exit`, regardless
of the `commands` array in the payload definition.

The callback integration uses the callback row's integer `id` as the stable
session identifier, with fallback to `agent_callback_id`. It only requests
non-secret identity fields (`host`, `user`, `process_name`, `pid`, `os`,
`architecture`, `domain`, `ip`, `external_ip`, `active`, check-in times,
`operation_id`, and payload `uuid`/`payloadtype.name`), never `enc_key` or
`dec_key`, and defaults to filtering to `payload_type == "nomadx"`.

For source-driven builds, Mythic's NomadX service directory
`~/repos/mythic/InstalledServices/nomadx` is bind-mounted into the NomadX
container at `/Mythic/`. Syncing a worktree's `build.zig`, `build.zig.zon`,
`src/`, and `nomadx/custom-donut/` into that directory before submitting the
build makes Mythic compile the candidate source. The tool backs up and restores
those entries after the build unless `--keep-source` is supplied.

Credentials in `~/repos/mythic/.env` are parsed with the `python-dotenv`
library (see `requirements.txt`) rather than a hand-written `.env` parser.
