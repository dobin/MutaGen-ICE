# Merlin integration notes

Tested against the Merlin server `v1.2.1` (build
`13e717501eb642a5facc0f89330fc071571d290a`) and merlin-agent `v2.5.1`.

## Agent build

The agent Makefile injects all configuration at link time via `-ldflags -X`:

```text
make windows PROTO=h2c URL=http://192.168.88.13:8443/ PSK=notmerlin
```

Relevant Makefile variables:

| Variable | Ldflag | Default |
| --- | --- | --- |
| `PROTO` | `main.protocol` | `h2` |
| `URL` | `main.url` | `https://127.0.0.1:443` |
| `PSK` | `main.psk` | `merlin` |
| `SLEEP` | `main.sleep` | `30s` |
| `SKEW` | `main.skew` | `3000` |
| `PAD` | `main.padding` | `4096` |
| `SECURE` | `main.secure` | `false` |
| `AUTH` | `main.auth` | `opaque` |
| `TRANSFORMS` | `main.transforms` | `jwe,gob-base` |
| `HTTPCLIENT` | `main.httpClient` | `go` |
| `TAGS` | Go build tags | empty |
| `USERAGENT` | `main.useragent` | Chrome 40 UA |
| `PROXY`, `KILLDATE`, `RETRY` | `main.proxy` etc. | empty / `0` / `7` |

Output directory is computed by the Makefile:

```text
VERSION=$(shell cat ./core/core.go |grep "var Version ="|cut -d"\"" -f2)
BUILD=$(shell git rev-parse HEAD)
DIR=bin/v${VERSION}/${BUILD}
```

so the Windows executable is written to
`bin/v<version>/<git-HEAD-sha>/merlinAgent-Windows-x64.exe`.
`plugin/merlin/agent_compile.py` computes the same path from
`core/core.go` + `git rev-parse HEAD`, runs `make`, and copies the result to
its stable `--out` path. If the expected file is missing it falls back to the
newest matching file under `bin/v*/**`.

`bin/` is listed in merlin-agent's `.gitignore`, so the built agent and the
helper output do not pollute candidate commits.

## Callback detection over gRPC

Merlin's server exposes a gRPC service (`rpc.Merlin`) on `127.0.0.1:50051`
(used by `merlinCLI`). Every unary and stream RPC is guarded by an interceptor
that requires the password in the `authorization` gRPC metadata key (default
`merlin`). The server always serves TLS with a generated self-signed
certificate; `merlinCLI -secure` is off by default, matching
`verify_tls: false` in the plugin config.

The plugin uses one unary RPC:

```proto
rpc GetAgentRows(google.protobuf.Empty) returns (TableData) {}

message TableRows { repeated string row = 1; }
message TableData {
  repeated string header = 1;
  repeated TableRows rows = 2;
}
```

`GetAgentRows` returns only alive agents with the same table `merlinCLI`
displays for `sessions`:

```text
Agent GUID | Transport | Platform | Host | User | Process | Status | Last Checkin | Note
```

The plugin maps those headers to `id`, `transport`, `platform`, `host`,
`user`, `process`, `status`, `last_checkin`, `note` and adds
`kind: "agent"`. The agent UUID is used for snapshot/new-callback detection.

### Minimal stdlib gRPC implementation

`callback.py` does not depend on `grpcio` or Python protobuf packages. For the
unary call it implements:

1. TLS connect with ALPN `h2` (`ssl`), skipping certificate verification
   unless `verify_tls` is set.
2. HTTP/2 client preface, empty `SETTINGS`, a `HEADERS` frame with
   HPACK-encoded literal fields:
   `:method POST`, `:scheme https`, `:path /rpc.Merlin/GetAgentRows`,
   `:authority <host>:<port>`, `content-type application/grpc`,
   `te trailers`, `authorization <password>`, `grpc-accept-encoding identity`,
3. A `DATA` frame carrying the 5-byte gRPC frame (`0x00` + 4-byte length) for
   the empty request message, with `END_STREAM`.
4. Reading response frames: ACK server `SETTINGS`/`PING`, collect stream 1
   `DATA` payloads until `END_STREAM`, strip the 5-byte gRPC prefix, and
   decode the protobuf `TableData` wire format.

Received HPACK header blocks are deliberately ignored; only frame framing and
`DATA` payloads are needed for a successful unary response. A gRPC error
(e.g. wrong password) arrives as trailers without `DATA`, which is reported as
"returned no response data".
