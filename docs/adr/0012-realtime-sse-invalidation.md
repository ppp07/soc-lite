# 0012. Realtime via polling plus SSE invalidation

- Status: Accepted
- Date: 2026-12-01

## Context

The dashboard and lists should feel live. ADR-0004 anticipated WebSockets with single-use
tickets. The owner decided on polling plus Server-Sent Events invalidation instead.

## Decision

- **No WebSockets.** `GET /api/v1/stream` is a one-way SSE stream.
- **Hints, not data.** Frames are `ready`, `invalidate {topics}` (`events|alerts|incidents|
  dashboard`) and `reauth`. The client refetches through the normal RBAC-checked REST
  endpoints, so the stream can never leak data and adds no authorization surface.
- **Auth.** The browser uses `fetch` with a streaming body, not `EventSource` (which cannot send
  headers), so the ordinary `Authorization: Bearer` header is used and no credential is ever in
  a URL (a `?access_token=` is not accepted). Viewer role or above.
- **Lifetime.** The server closes the stream when the access token expires (`reauth`), and
  re-reads the user every heartbeat (default 20 s), ending the stream if the user is inactive or
  their tokens were invalidated. The client refreshes its token and reconnects.
- **Hub.** In-process (ADR-0002). Each subscriber holds a *set* of pending topics, so bursts
  coalesce and memory per client is constant. Global (200) and per-user (5) caps return a
  generic 503.
- **Publishing.** A pure-ASGI middleware publishes after a *successful* write to
  ingest/alerts/incidents/detection; the periodic detector publishes when it creates or updates
  alerts. Existing services are untouched; bodies are never inspected.
- **Polling floor.** The dashboard polls every 30 s and lists every 60 s regardless, so
  correctness never depends on the stream. After a reconnect the client resyncs every live view.
- **Reconnect.** Exponential backoff (1 s to 30 s, +/-20% jitter); an immediate reconnect after
  a planned `reauth`; stops quietly when the session ends.
- **nginx.** `/api/v1/stream` has buffering off and a 1 h read timeout.

## When a stream ends

| Cause | Ends | Mechanism |
|---|---|---|
| Logout | immediately | the logout handler asks the hub to end that user's streams (`reauth: session_changed`); the user's other devices just refresh and reconnect |
| Refresh-token reuse detected, or the token's owner is no longer valid | immediately | same hub call from the refresh handler |
| Access token expires | at `exp` (at most 15 min) | `reauth: token_expired` |
| User deactivated, or password changed (`tokens_valid_from`) | within one heartbeat (default 20 s) | user re-read on every heartbeat |
| Role changed | not ended | every role may read the hints, and they are identical for all roles |
| Client disconnects | within one heartbeat | `is_disconnected` check |

Known limit: access tokens are not individually revocable, so a *stolen* access token can open a
new stream until it expires (at most 15 minutes), even after the victim logs out. This is the
same exposure the REST API has for that token.

## Consequences

- Single process only: a write handled by another worker would not wake this worker's
  subscribers (polling still catches it). A shared broker would be needed to scale out.
- A change appears within the stream latency when connected, or within one polling interval
  otherwise.
- Not verified here: behaviour through a real TLS-terminating proxy or CDN. Proxies that buffer
  SSE will degrade to polling.

## Alternatives considered

- WebSockets with tickets: more moving parts for one-way hints.
- `EventSource` with a ticket in the URL: puts a credential in URLs/logs.
- Pushing data in frames: would duplicate authorization logic.
