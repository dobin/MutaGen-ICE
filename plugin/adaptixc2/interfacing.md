# Agent Connection Events and Command Automation

## Short Answer

AdaptixC2 v1.2 has **no public webhook or headless event API**. To react when an agent connects and issue commands, use one of these paths:

## 1. AxScript (client-side, easiest)

AxScript provides:

- `event.on_new_agent(handler, agents, os, listeners)` — fires on new agent registration.
- `ax.execute_command(agentId, cmdline, ...)` — queues a command on an agent.

```js
function onNewBeacon(id) {
    const computer = ax.agent_info(id, "computer");
    ax.log("New beacon: " + id + " on " + computer);

    ax.execute_command(id, "ps list");
    ax.execute_command(id, "shell whoami");
}

event.on_new_agent(onNewBeacon, ["beacon"]);
```

Load the script via the client's **AxScript manager / Extender**, or add it to `Teamserver.axscripts` in `profile.yaml` (synced to clients).

**Limitations:**
- Event callbacks run in the C++ client, not the server. Server-side `event.*` handlers in `AdaptixServer/core/axscript/bridge_stubs.go` are no-ops.
- Requires a connected GUI client.
- Cannot directly send external webhooks (no HTTP API in AxScript).
- Restored agents don't retrigger `on_new_agent` after initial sync.

Relevant code:
- `AdaptixClient/Source/Client/AxScript/AxScriptManager.cpp` (`emitNewAgent`)
- `AdaptixClient/Source/Client/AxScript/BridgeEvent.cpp`
- `AdaptixServer/core/server/ts_agent.go` (`TsAgentCreate`)

## 2. Server-Side Go Event Hook (headless, small patch)

The server has an internal event manager (`AdaptixServer/core/eventing`):

```go
ts.EventManager.OnAgentNew("my-hook", eventing.HookPost, func(ev *eventing.EventDataAgentNew) error {
    // send webhook / notification here
    _ = ts.TsAxScriptParseAndExecute(ev.Agent.Id, "server", "ps list")
    return nil
})
```

Emitted events include `agent.new`, `agent.activate`, `agent.terminate`, and `agent.remove`. `agent.checkin` and `agent.update` are defined but not emitted yet.

This API is not exposed to AxScript, the HTTP API, or the extender plugin interface (`core/extender/utils.go`), so it must be added to the server startup code (or the extender interface extended).

## 3. External Integration via Existing HTTP/WebSocket API

JWT-authenticated endpoints used by the GUI:

- `POST {endpoint}/login` with `username`, `password`, `version` → tokens
- `GET {endpoint}/agent/list`
- `POST {endpoint}/agent/command/raw` with `{"id":"<agent_id>","cmdline":"ps list"}`
- `POST {endpoint}/agent/command/execute` with the parsed command payload

For real-time events, an external client can implement the GUI sync protocol: generate an OTP via `/otp/generate` (type `connect`), connect to `wss://.../connect?otp=...`, and subscribe to categories such as `agents` and `notifications`. This is an internal protocol and not documented as a stable public API.

## Recommendation

- **With a GUI client attached:** use AxScript `event.on_new_agent` + `ax.execute_command`.
- **Headless / 24-7 / external notifications:** add a small Go `OnAgentNew` hook in the server, or build an external service that polls `/agent/list` (or consumes the sync WebSocket) and calls `/agent/command/raw`.
