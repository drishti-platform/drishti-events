<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Drishti Events: API reference

The WebSocket protocol, the HTTP addresses of both ports, and the Java client library.

## 1. The WebSocket: `/events` (public port)

The events contract v1 of Drishti Elements (its CONTRACTS.md, "The events contract"), unchanged: text frames, sub-protocol `events.v1`,
a frame is a JSON object with a type `t`, a message may hold one frame or an array (a batch). Unknown fields and frame types are ignored.

### Signing in

| Who | How | Origin |
|---|---|---|
| a person (OIDC) | the access token in `hello.token`, or the sub-protocol `bearer.<base64url token>` beside `events.v1` | required, registered |
| a person (ticket) | the ticket in `hello.token` (or the sub-protocol) | required; an application of the ticket's realm |
| a service | `Authorization: Bearer <service key>` on the handshake request | not needed |

An unregistered Origin is refused with HTTP 403 before a socket exists. A refused sign-in gets `bye` and a close code.

```
C: {"t":"hello","v":1,"client":"blotter/1.0","token":"<jwt>"}
S: {"t":"welcome","v":1,"session":"s-…","time":1794000000000,"heartbeatMs":15000,"can":["publish","retained","replay","batch","hlc"],
    "limits":{"frameBytes":65536,"subs":50,"publishPerSecond":20},"tokenExpiresAt":1794000300000,"resumed":false,"server":"drishti-events/0.1.0"}
```

`welcome.server` is this server's addition (the product and version). `request`, `conflate` and `fidelity` are not offered: a `req` is
answered `res` with the error `no.responder`.

### Topics and channels

| Topic | Channel | Who hears it |
|---|---|---|
| `me.<rest>` | the signed-in person's own (stream `me`) | the same person's connections, in any application |
| `group.<name>.<rest>` | the group's (stream `group.<name>`) | connections whose sign-in carries the group |
| anything else | none | refused `topic.invalid` |

A pattern must begin with a literal `me.` or `group.<literal>.` (`*` is one segment, `>` the rest). Segments are letters, digits and
`_ - : ~`; at most 128 characters and 8 segments. `me.drishti-events.<rest>` belongs to the server (clients may subscribe, not publish).

### Frames

| Client → server | Notes |
|---|---|
| `hello` `{v, client, session?, token?}` | first frame; `session` resumes a session of the same person (`welcome.resumed`) |
| `sub` `{id, topic, after?, retained?}` | `after: {"me": {"epoch", "seq"}}` resumes within the replay window; `retained: true` sends the kept values once, marked `retained` |
| `unsub` `{id}` | |
| `pub` `{id, topic, data, key?, kind?, meta?, time, ack?}` | `id` (≤ 64 characters) is the idempotency key for 2 minutes; `ok` twice, published once |
| `replay` `{stream, epoch, from, to}` | missed messages again, or `gap` with `recoverable: false` |
| `auth` `{token}` | a fresh token for the same person; answered `auth {expiresAt}` |
| `ping` `{ts}` | answered `pong {ts, time}` |
| `bye` | closing on purpose |

| Server → client | Notes |
|---|---|
| `subd` `{id, streams: {"<stream>": {epoch, seq, at}}, recovered}` | `at` is the server's hlc |
| `msg` `{id, topic, stream, seq, data, time, source, key?, kind?, meta?, hlc, retained?, replayed?}` | `source` is written by the server: the application of the origin, or the service |
| `ok` `{id}` / `err` `{id?, code, detail, retry?}` | |
| `gap` `{stream, from, to, recoverable}` | messages a slow client did not get |
| `auth` `{need: true}` | the token ends soon: send `auth` |
| `bye` `{code, detail, reconnect?}` | then the close |

**Delivery.** Per channel in `seq` order; live delivery is at most once, with resume inside the window at least once (drop repeats by
id). A publisher's own connection hears its own message too (as every other subscriber of the topic). A publish replaces the retained
value of its topic and key when its rule says `retain` (the default). Nothing survives a restart: a new `epoch`, no values.

**Codes.** The contract's (`auth.required`, `auth.expired`, `forbidden`, `topic.invalid`, `limit.subs`, `limit.rate`, `limit.size`,
`no.responder`, `version`, `slow`, `restart`, `internal`) and this server's: `share.off` (the person's SHARE is off or locked off; the
detail gives a lock's reason), `limit.connections`, `frame.invalid`.

**Close codes.** 1000/1001 normal (1001 with `bye restart` and a jittered `reconnect.afterMs` at a planned stop), 1008 a slow client,
4400 a bad frame, 4401 not authenticated or the token expired, 4403 forbidden (origin, wss required, closed by an administrator), 4408 no
`hello` within 5 s, 4429 too fast or too many connections. Every frame, of any kind and before `hello` too, counts against
`limits.frames-per-second` (with `limits.frames-burst`); above it the connection gets `bye limit.rate` and 4429. Connections that have not
signed in yet are capped server-wide (`limits.unauthenticated-connections`), and one address holds at most `limits.unauthenticated-connections-per-address` of them (one IPv6 /48 at most twice that, and at most half of all places); one more gets `bye limit.connections` at once.

**HTTP bodies.** On both ports a request body is at most `limits.body-bytes`: a larger declared length is answered 413 before any of it
is read, and a body without a declared length is cut off at the limit (400). Request paths must be plain: percent-encoding, `;`,
backslashes, empty, `.` or `..` segments are answered 400.

### Over Server-Sent Events (the `fetch` transport)

For networks where a WebSocket cannot pass. The same frames, checks, channels and switches; only the carriage differs.

| Address | Request | Answer |
|---|---|---|
| `POST /events/stream` | `Accept: text/event-stream`, `Authorization: Bearer <person token or service key>`, a registered `Origin`, body `{"hello": {...}, "subs": [{"t":"sub",...}, ...]}` (at most `limits.frame-bytes`) | the stream: one event per frame, named by its `t`, the frame as its data; `: hb` every `heartbeatMs`; `Cache-Control: no-store`. 403 for an unregistered origin or plain http (unless `allow-insecure`); a refused token is a `bye` event, then the stream ends |
| `POST /events/send` | `Events-Session: <welcome.session>`, the stream's own `Origin`, a JSON array of frames (`sub`, `unsub`, `pub`, `replay`, `auth`, `ping`, `bye`) | `202`, the results arrive on the stream; 404 when no open stream has the session, 403 from another origin, 413 over the frame size |

The token may also be in `hello.token`. Resume works as on the WebSocket, with `after` in each `sub`; `Last-Event-ID` is not used
(events carry no `id:`). `GET /events/stream` with a cookie (`EventSource`) is not offered. Cross-origin calls are answered for registered
origins only, without credentials.

## 2. HTTP, public port

| Method and address | Auth | Body → answer |
|---|---|---|
| `GET /health` | none | `{"status":"UP"}` 200, or `{"status":"DOWN"}` 503 |
| `POST /api/v1/tickets` | `Bearer <application key>` | `{"user", "roles"?: [], "groups"?: []}` or `{"idToken"}` → `{"token", "expiresAt"}`; 401 without a known key or for an identity token not accepted; 400 for groups not on the application's list, or a `user` without `idToken` for an application with `require-id-token`; 429 while the address is paused after wrong keys |
| `GET /api/v1/me/switches` | `Bearer <person token>` | → `{"share", "receive", "locked": {"share"?: reason, "receive"?: reason}}` |
| `PUT /api/v1/me/switches` | `Bearer <person token>` | `{"share"?: bool, "receive"?: bool}` → the same shape; 409 `{"error":"locked","reason"}` when turning on a locked switch |

The switches addresses answer cross-origin requests (CORS) from registered origins only. A change is published to the person's
connections on `me.drishti-events.switch` (`kind: "switch"`, retained), with the same body.

## 3. HTTP, admin port (`/admin/api/v1`)

Sign in with `POST /session {"key"}` (204 and an HttpOnly, SameSite=Strict cookie; 401 for a wrong key; 429 while the address is paused after wrong keys; 403 when no admin sign-in is
configured), or send an OIDC token with the admin role in `Authorization: Bearer`. `DELETE /session` signs out. Every other address
answers 401 until signed in; requests with a body must be `application/json`.

| Address | Answer |
|---|---|
| `GET /overview` | version, start time, epoch, overall status, health rows, limits, counts |
| `GET /health` | `{status, components: [{component, status, words, checkedAt}]}` |
| `GET /connections` | rows: id, person, personHash, via, app, origin, since, subscriptions, sent, queued, dropped, tokenExpiresAt, share, receive |
| `POST /connections/close` | `{"id"}` or `{"person": "<hash>"}` → `{"closed": n}` |
| `GET /topics` | rows: channel, topic, key, retainedAgeMs, bytes, source, published, subscribers, seq |
| `POST /topics/clear` | `{"channel", "topic", "key"?}` → `{"cleared": n}` |
| `GET /rules` | `{file, fileTime, loadedAt, error, rules: [...]}` |
| `POST /rules/reload` | `{ok, error}` |
| `POST /rules/test` | `{"kind": "person"\|"service", "subject", "roles", "groups", "app", "action": "publish"\|"subscribe", "topic"}` → `{allowed, rule, reason}` |
| `GET /tail?after=<n>&pattern=<p>` | newest first: n, time, channel, topic, kind, source, bytes, receivers, data (masked unless listed) |

`GET /actuator/prometheus` (admin port) gives the metrics in Prometheus text.

## 4. The Java client library: `drishti-events-client`

`com.ash.drishtiplatform.events:drishti-events-client:0.1.0`; depends on the JDK and Jackson only. Thread-safe; listeners run on the
client's receiving thread (keep them short).

```java
EventsClient client = EventsClient.builder(URI.create("wss://events.example.org/events"))
        .origin("https://blotter.example.org")           // a person's application; a service sets .serviceKey(key) instead
        .token(() -> currentAccessToken())               // asked at each connect and when the server wants a fresh token
        .onState(s -> log.info("events: {}", s))         // CONNECTING, OPEN, CLOSED
        .build();
client.connect().get(5, TimeUnit.SECONDS);               // completes with the welcome frame
EventsClient.Subscription sub = client.subscribe("me.ctx.>", true, m -> show(m.topic(), m.data(), m.source()));
client.publish("me.ctx.instrument", Map.of("id", "CAD-IRS-5Y"), "instrument", "instrument")
        .exceptionally(e -> null);                        // fails with EventsException(code): share.off, forbidden, limit.rate, ...
sub.close();
client.close();
```

| Type | What |
|---|---|
| `EventsClient` | `connect()`, `subscribe(pattern, retained, listener)`, `publish(topic, data[, key, kind])`, `refreshToken()`, `state()`, `close()`. Reconnects with a growing pause (0.5 s to 30 s) unless closed with 4400 or 4403 or told `reconnect: false`; resubscribes from where each stream was; drops repeated message ids. A publish while not connected fails at once (`not.open`); nothing is queued. |
| `EventsClient.Subscription` | `ready()` (the `subd`, or the refusal), `pattern()`, `close()` |
| `EventsMessage` | id, topic, data (Jackson `JsonNode`), source, stream, seq, key, kind, time, retained, replayed |
| `EventsException` | `code()`, `retry()`, the server's words |
| `EventsTickets` | `new EventsTickets(baseUri, appKey).mint(user, roles, groups)` or `.mintForIdToken(idToken)` → `Ticket(token, expiresAt)`; 2-second timeout |
| `EventsTickets.health()` | `Health(state, words)`: `connected` when the public `/health` says UP, else `unreachable` with the reason; never throws, 2 seconds at most (for an operator's health page) |
