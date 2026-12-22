# Mythic / Xenon (httpx) API interaction notes

Endpoints used by this plugin (defaults match `~/repos/mythic`):

| Step | Method / Endpoint | Auth |
| --- | --- | --- |
| Login | `POST https://127.0.0.1:7443/auth` with `{"username","password"}` | none; returns `access_token` |
| Upload httpx config | `POST /api/v1.4/task_upload_file_webhook` multipart `file` + `comment` | `Authorization: Bearer <token>`; returns `agent_file_id` |
| Create payload | `POST /api/v1.4/createpayload_webhook` with `{"input":{"payloadDefinition":"<json string>"}}` | `Authorization: Bearer <token>`; returns `uuid` |
| Poll build | `POST http://127.0.0.1:8080/v1/graphql`, query `payload(where: {uuid: {_eq: $uuid}})` | `x-hasura-admin-secret: <HASURA_SECRET>` |
| Download | `GET /direct/download/<agent_file_id>` | none |
| List callbacks | `POST http://127.0.0.1:8080/v1/graphql`, query `callback(order_by: {id: desc})` | `x-hasura-admin-secret: <HASURA_SECRET>` |

`payloadDefinition` is a JSON-encoded string containing the `httpx` C2 profile
with `raw_c2_config` set to the uploaded agent config file ID. The uploaded
file must be a single httpx agent variation with top-level `name`, `get`, and
`post` keys (e.g. `~/Downloads/agent_config.json`).

The callback integration uses the callback row's integer `id` as the stable
session identifier, with fallback to `agent_callback_id`. It only requests
non-secret identity fields (`host`, `user`, `process_name`, `pid`, `os`,
`architecture`, `domain`, `ip`, `external_ip`, `active`, check-in times,
`operation_id`, and payload `uuid`/`payloadtype.name`), never `enc_key` or
`dec_key`.

For source-driven builds, Mythic's Xenon service directory
`~/repos/mythic/InstalledServices/xenon` is bind-mounted into the Xenon
container at `/Mythic/`. Syncing a worktree's `xenon/agent_code` into
`~/repos/mythic/InstalledServices/xenon/xenon/agent_code` before submitting the
build makes Mythic compile the candidate source. The tool backs up and restores
that directory after the build unless `--keep-source` is supplied.

Credentials in `~/repos/mythic/.env` are parsed with the `python-dotenv`
library, and the agent config upload is encoded as multipart form data with
`urllib3` (see `requirements.txt`) rather than hand-written code.
