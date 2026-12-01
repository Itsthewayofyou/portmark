# A2A 1.0 HTTP Boundary

The HTTP adapter exposes a typed A2A-style JSON-RPC boundary for submitting signed Portmark agent envelopes.

The default adapter uses the local generated-style A2A subset in `a2a_types.py`.
Install `portmark[a2a]` and run `portmark serve --a2a-adapter sdk` to validate
Agent Card and `message/send` request shapes through the official `a2a-sdk` 1.0
protobuf types while retaining Portmark's hardened HTTP boundary, envelope
verification, rate limits, and audit checks.

## Agent Card

`GET /.well-known/agent-card.json` returns an Agent Card with:

- `supportedInterfaces` for JSON-RPC over HTTP, carrying the endpoint `url`,
  `protocolBinding` and `protocolVersion`
- default JSON input and output modes
- the `portmark` skill
- bearer security metadata when A2A auth is enabled, as a
  `httpAuthSecurityScheme` variant of the `SecurityScheme` oneof

The card contains only fields defined by the canonical `AgentCard` message in
`specification/a2a.proto`. In particular there is no top-level `url`,
`protocolVersion` or `security` field: the endpoint URL and protocol version
live inside `supportedInterfaces`. This matters because unknown fields are an
error to a strict client rather than something it skips, so a card carrying
extra fields fails to parse and the host becomes undiscoverable.

Both `--a2a-adapter local` and `--a2a-adapter sdk` serve a byte-identical card,
asserted by `test_local_and_sdk_agent_cards_are_identical` whenever the
`portmark[a2a]` extra is installed.

The card remains public so clients can discover the endpoint and required auth scheme. Do not place secrets or deployment-private topology in the card.

## Message Submission

Clients submit work to the card `url`, currently `/message:send`, using JSON-RPC:

```json
{
  "jsonrpc": "2.0",
  "id": "req-1",
  "method": "message/send",
  "params": {
    "message": {
      "messageId": "msg-1",
      "role": "user",
      "parts": [{"kind": "text", "text": "run this agent"}]
    },
    "metadata": {
      "portmark_envelope": {
        "manifest": {},
        "permit": {},
        "state": {},
        "previous_audit_hash": "",
        "previous_audit_sequence": 0,
        "previous_audit_host_id": "",
        "previous_audit_signature_key_id": "",
        "previous_audit_signature": "",
        "signature_key_id": "key-id",
        "signature": "base64url-signature"
      }
    }
  }
}
```

The signed envelope remains the security boundary. The A2A message fields provide protocol interoperability, while the host still verifies the envelope signature, issuer, audience, expiry, nonce, grants, budgets, and audit chain before execution.

### A paused task: `input-required`

A task that waits for the client (a tool call that needs a signed approval, or an agent that asks for
input) comes back as HTTP 200 with `status.state` `input-required` and `portmark_status`
`awaiting_input`. Its artifact carries `checkpoint_generation`. For an approval, `result` holds
`approval_required`, `tool`, `impact`, `arguments_hash`, `policy_version`, `policy_hash` and, for an
amount rule, `approval_reason` `amount`. The arguments themselves are not sent: they stay on the host.

To resume, send the SAME task again in a new envelope, signed by the same issuer:

1. Set `state.checkpoint_generation` to the answer's `checkpoint_generation`. The host compares it with
   the stored checkpoint and refuses a stale one (HTTP 400).
2. For an approval, put the signed `ApprovalToken` in `state.memory.approvals[<tool>]`. The token must
   carry the same `checkpoint_generation`, the answer's `arguments_hash` and `policy_hash`, and the
   permit's subject, audience and nonce ([POLICY.md](POLICY.md#approval-tokens)).
3. Re-sign the envelope and send it.

Today the resumed run asks the provider again, and the token's `arguments_hash` must match what the
provider proposes then. [APPROVAL_ROUND_TRIP.md](APPROVAL_ROUND_TRIP.md) replaces this with a replay
of the recorded call.

## Authentication

Set `PORTMARK_A2A_TOKEN` or pass `--a2a-token` to require:

```http
Authorization: Bearer <token>
```

Authentication is checked before JSON parsing, envelope deserialization, or host execution. Missing or invalid credentials receive a generic JSON-RPC error with HTTP 401.

## Network Limits

The Python reference server is a loopback origin, not a production edge server.
`portmark serve` refuses non-loopback binds such as `0.0.0.0`; expose it
publicly through a production HTTP front end such as Nginx. See
`deploy/nginx/portmark.conf` for a TLS-terminating reference front that
preserves the A2A routes, caps request body size, and adds proxy-side
rate/connection limits. The Agent Card is public discovery metadata, but it is
still rate-limited separately from message submission so anonymous GET traffic
cannot be left unbounded. The legacy `--allow-direct-a2a` flag and
`PORTMARK_ALLOW_DIRECT_A2A=1` environment variable are compatibility no-ops and
do not permit public direct binds.

When fronted by a reverse proxy you MUST configure two settings, or the boundary
misbehaves in production:

- `PORTMARK_A2A_PUBLIC_BASE_URL` / `--a2a-public-base-url`: the absolute
  `https://` base URL to advertise in the Agent Card (validated: https, has a
  host, no embedded credentials). Without it the card falls back to the local
  origin the proxy forwards (e.g. `http://127.0.0.1/message:send`), which is not
  reachable by peers.
- `PORTMARK_A2A_TRUSTED_PROXIES` / `--a2a-trusted-proxies`: comma/space-separated
  CIDRs of the proxy peers (e.g. `127.0.0.1/32` for a loopback Nginx). Only then
  is `X-Forwarded-For` honoured, and the per-client rate-limit window keys on the
  real forwarded client rather than the proxy address — otherwise every public
  user shares one window. `X-Forwarded-For` from any peer NOT in this list is
  ignored, so it cannot be spoofed. The proxy's own per-IP limiter still applies
  as the outer bound. Leave it unset to key strictly on the direct peer.

`POST /message:send` runs the agent (`host.run()`) off the event loop in a
bounded worker pool, so a slow provider, database call, or agent run does not
block the event loop. Health probes also need a free connection: uvicorn's
connection limit sits 16 above the run cap, so they still answer when every run
slot is busy. That headroom is the limit: about 16 idle or slow-header
connections can still fill it, so keep the proxy's header timeouts in front of
the backend. `GET /readyz` performs a bounded liveness probe
(a cheap query plus a schema-version check with a short database timeout) off the
event loop — it does not construct the store or run schema migrations.

`GET /.well-known/agent-card.json` is bounded independently:

- `PORTMARK_A2A_AGENT_CARD_RATE_LIMIT_PER_IP` /
  `--a2a-agent-card-rate-limit-per-ip` caps Agent Card GETs per client IP.
- `PORTMARK_A2A_AGENT_CARD_RATE_LIMIT_WINDOW_SECONDS` /
  `--a2a-agent-card-rate-limit-window-seconds` sets the Agent Card per-IP
  rate-limit window.

`GET /metrics` returns the in-process `RuntimeMetrics.snapshot()` JSON for
operators. It is never public discovery metadata: the endpoint returns HTTP 401
unless `PORTMARK_A2A_TOKEN` or `--a2a-token` is configured and the request
includes the matching `Authorization: Bearer <token>` header.

`POST /message:send` is bounded before envelope parsing and host execution:

- `PORTMARK_A2A_MAX_CONCURRENT_REQUESTS` / `--a2a-max-concurrent-requests`
  caps concurrent message submissions. Saturated servers return HTTP 503 with a
  generic JSON-RPC error. uvicorn's connection limit is set 16 above this cap, so
  health probes and the agent card still answer while every run slot is busy.
- `PORTMARK_A2A_RATE_LIMIT_PER_IP` / `--a2a-rate-limit-per-ip` caps accepted
  message submissions per client IP.
- `PORTMARK_A2A_RATE_LIMIT_WINDOW_SECONDS` /
  `--a2a-rate-limit-window-seconds` sets the per-IP rate-limit window.

Oversized submissions are still rejected from `Content-Length` alone before the
server reads the request body.

## Rejection Behavior

The adapter fails closed for:

- missing or invalid bearer auth
- saturated concurrent request capacity
- per-IP rate-limit exhaustion
- wrong content type
- malformed JSON
- unsupported JSON-RPC methods
- invalid message shape
- oversized requests
- envelope verification or execution failure

Client errors use JSON-RPC error envelopes and generic messages. Internal exception details are logged server-side only.

The HTTP status says who caused a failed submission; the body is the same generic error either way:

- **400**: the request was refused at admission (a bad signature, a bad permit, a replay, a refused
  grant), or its permit expired during the run.
- **200 with a `rejected` task**: the request was admitted, the provider proposed a well-formed action,
  and the host's policy refused it (a tool the permit does not grant, arguments outside the grant, a
  spend budget that would be exceeded). This is Portmark working, not failing. The task is closed and
  audited (`decision.refused`); the body is the task with `status.state` `rejected`, `portmark_status`
  `failed` and result `{"error": "decision refused"}`, never the refused arguments. The envelope is spent:
  sending it again is a replay (400). Metric reason: `decision_refused`.
- **500**: a server failure: anything else that goes wrong after the request was admitted (the configured
  provider's answer, a malformed decision), a bug, a storage fault, the host's own rollback floor or
  checkpoint keyring, its clock, or a tool failure the run could not settle. Where a failure happens
  decides this, not only the error's type: a malformed provider answer is refused as unsafe, but it is
  not the client's doing.

Most tool failures reach neither: a tool that fails while it runs ends the run as a normal task in state
`failed` (HTTP 200), with `tool.failed` in its audit chain.
- **503** with `Retry-After`: the remote witness (EV-013) could not be reached. The save was refused and
  nothing was committed, so the same request can be sent again once the witness is back.

A 5xx does not make it safe to replay a single-use signed envelope in general: a run that committed
before the failure has consumed its nonce, and the host refuses a replay of it.
