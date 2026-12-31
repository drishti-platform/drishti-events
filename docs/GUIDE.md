<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Drishti Events: the operators' guide

Install, configure, sign-in (OIDC first, tickets second), ports, health, metrics, the audit trail, the admin screen and the security
settings. Every setting is in [CONFIGURATION.md](CONFIGURATION.md); the protocol and the HTTP addresses are in [API.md](API.md).

## What the server is

Drishti Events is a separate server through which the applications one person has open tell each other what the person is doing: a
selection, a focus, a filter, "this instrument was picked". It carries signals of at most 16 KB, never rows, views or prices; the
receiving application loads the figures itself under its own access rules.

- **Connections.** Each page (or back-end service) holds one WebSocket to `/events`, or the Server-Sent Events pair where a WebSocket
  cannot pass. A connection signs in as a person (sections 4 and 5) or as a service (section 6), and a browser's `Origin` must belong to a
  registered application (section 3).
- **Topics.** `me.<rest>` is the signed-in person's own channel and `group.<name>.<rest>` a group's; anything else is refused. A publish
  replaces the retained value of its topic and key, so a page that opens later gets the last pick. Patterns, limits and frames:
  [API.md, Topics and channels](API.md#topics-and-channels).
- **Rules and switches** decide who may publish and subscribe what (section 7) and whether a person shares or receives at all (section 8).

## 1. Install

You need a JDK 25 and Python 3 (for the operator command; it uses the standard library only). No database, no broker.

1. Put `drishti-events-<version>.jar`, the `config/` folder and `tools/drishti_events.py` in one install folder, and point
   `DRISHTI_EVENTS_HOME` at it. A source checkout also works: build with `cd java && ./mvnw clean verify`; the command finds
   `java/events-server/target/drishti-events-<version>.jar`.
2. Choose the one folder the server writes to and point `DRISHTI_EVENTS_DATA` at it. It holds `audit/`, `logs/`, `switches/` and the
   PID file; nothing is written anywhere else. Both variables must be absolute paths.
3. Set the secrets as environment variables (never in a file of settings): the admin key (`DRISHTI_EVENTS_ADMIN_KEY`), the ticket
   secret (`DRISHTI_EVENTS_TICKET_SECRET`, at least 32 characters), one key per application that mints tickets and one per service
   publisher (their variable names are your choice, written in `config/application.yaml`).
4. `python tools/drishti_events.py start`. It starts the server in the background (`-Xmx256m`), waits until `/health` answers `UP` and
   prints the PID. `status`, `health` and `stop` follow; `stop` ends exactly the PID in `<data>/drishti-events.pid`.

On Windows the same commands run with `py tools\drishti_events.py ...`; nothing else is needed (no .exe, no service wrapper).

Without the command: `java -Xmx256m -jar drishti-events-<version>.jar --spring.config.additional-location=file:<home>/config/application.yaml`.

## 2. Ports and addresses

| Port | Setting | Serves | Bound to |
|---|---|---|---|
| 18500 public | `drishti.events.public.port` | `/events` (WebSocket), `/events/stream` and `/events/send` (Server-Sent Events), `/health`, `/api/v1/tickets`, `/api/v1/me/switches` | `0.0.0.0` (`public.address`) |
| 18501 admin | `drishti.events.admin.port` | `/admin/` (the admin screen), `/admin/api/v1/*`, `/actuator/prometheus` | `127.0.0.1` (`admin.address`) |

Each port answers only its own addresses (the admin port never serves `/events`, the public port never `/admin`). The side is decided
by the listener that accepted the connection, never by a header, and a request path that is not plain (percent-encoding, `;` path
parameters, backslashes, empty, `.` or `..` segments) is refused with 400 before anything else. Behind a proxy that
serves the server under a sub-path, set `drishti.events.base-path` (for example `/signals`). Set `public.advertised-url` to the address
applications use (`wss://events.example.org/events`); it appears in the admin screen.

**TLS.** Browsers on `https` pages need `wss://`. Terminate TLS at a proxy (listed in `drishti.events.trusted-proxies`, section 5, and
sending `X-Forwarded-Proto: https`; from any other peer the header is ignored) or at the server
(Spring Boot's `server.ssl.*`). A `ws://` connection is refused unless `drishti.events.allow-insecure=true`, which is for a demo on one
machine only.

## 3. Register the applications

Every browser connection carries an `Origin`; it must be listed under exactly one application. The application's id becomes the `source`
of every message it publishes (a browser cannot forge its origin). No wildcards.

```yaml
drishti:
  events:
    apps:
      - id: blotter
        origins: ["https://blotter.example.org"]
        key-env: BLOTTER_EVENTS_KEY        # only if this application mints tickets (section 5); at least 32 characters
        realm: desk
        groups: [fx-desk, rates-desk]      # the groups its tickets may name (section 5)
      - id: risk-card
        origins: ["https://risk.example.org", "https://risk-uat.example.org"]
```

## 4. Sign-in with the host applications' identity provider (OIDC), the recommended way

When the applications share one identity provider, their pages pass the person's access token (a JWT) in `hello` (or as the WebSocket
sub-protocol `bearer.<base64url token>`). The check is deliberately small, done with the JDK alone, and is exactly this:

1. The token's algorithm is **RS256, and only RS256**. The server's allow-list decides, never the token: `none`, HS256 (including a
   public key misused as an HMAC secret), RS384/512, PS*, ES* and anything else are refused. A token with `crit` header parameters is refused.
2. The key comes **only** from the configured `jwks-uri` (https; plain http only on a server started with `allow-insecure`, for the demo).
   Keys named or embedded in the token (`jku`, `x5u`, `jwk`, `x5c`) are never used. The keys are cached for `jwks-refresh-minutes`; a token
   naming an unknown key id (`kid`) fetches them again, at most once a minute. RSA keys under 2048 bits are skipped.
3. The signature matches that key.
4. `iss` equals `issuer`; `aud` (one string or a list) contains `audience`. Both settings are required.
5. `exp` is present and not past, and `nbf` (when present) not ahead, each allowing `clock-skew-seconds` (default 60).
6. The person is the value of `subject-claim` (default `sub`), a non-empty string.

Nothing else is checked in the token itself. Then the roles and groups are read from the claims you name (`roles-claim`, `groups-claim`;
each a list of strings, or one string of names apart by spaces or commas), and they gate what the person reaches:

- a group channel `group.<name>.*` is open, for subscribing and publishing, only to a token whose groups claim names that group; a token
  with no groups reaches only its person's own channel `me.*`;
- the rules' `role:<name>` entries match the roles claim;
- a name counts only when it is one topic segment (letters, digits and `_ - : ~`): a claimed `>`, `*`, `fx.desk`, a number or an object
  opens nothing.

```yaml
drishti:
  events:
    oidc:
      enabled: true
      issuer: https://login.example.org/realms/main
      audience: drishti-events
      jwks-uri: https://login.example.org/realms/main/protocol/openid-connect/certs
      subject-claim: sub
      roles-claim: realm_access.roles      # a dotted path reads a nested claim
      groups-claim: groups                 # each group opens the channel group.<name>
```

Before a token expires the server asks the client for a fresh one (`auth need`); a connection whose token has expired is closed with 4401.
The server refuses to start when OIDC is on and `issuer`, `audience` or `jwks-uri` is missing, or `jwks-uri` is not https.

## 5. Tickets, for applications with their own sign-in (and demos)

An application that signs people in itself (Drishti's console, a demo) gets a ticket for its signed-in person from its **back end**, which
holds the application key, and hands it to the page; the page signs in with it. Tickets live 5 minutes (`tickets.ttl-seconds`) and are
signed with the ticket secret.

```
POST /api/v1/tickets            Authorization: Bearer <application key>
{"user": "alice", "roles": ["trader"], "groups": ["fx-desk"]}
→ {"token": "...", "expiresAt": 1794000300000}
```

The person's channel is keyed by the realm and the user id. Applications sharing a `realm` must agree on user ids: that is your statement
as the operator, written in the configuration. A ticket is accepted only on a connection whose origin belongs to an application of the
ticket's realm. A realm is 1 to 64 of `a-z 0-9 . - _`; `oidc` and `service` are the server's own. The Java client has `EventsTickets`
for this call.

A ticket may name only the groups on the application's `groups` list; a request naming another group is refused (400). Keys
(application, service, admin) are at least 32 characters, or the server does not start. Ten wrong keys from one address within a minute
(`limits.key-failures`, `limits.key-failure-window-seconds`) pause that address (429) until the minute ends. The address is the
TCP peer (an IPv6 address counts by its /64; ten times as many from one /48 pause the whole /48). Behind a proxy that is not listed (below), every caller has the proxy's address, so one
caller's wrong keys pause them all: let application back ends and services reach Events directly, or list the proxy. Browsers sign in
with tokens, which are not counted.

**Behind a proxy.** List the proxies you run in `drishti.events.trusted-proxies` (IP addresses or CIDR ranges; empty by default). When
the TCP peer is listed, the client's address is read from `X-Forwarded-For`, from the right, past every listed address; that address is
the one counted, written in the audit trail and shown in the admin screen. From any other peer the header is ignored, so a caller cannot
choose the address it is counted under. A listed proxy must append the address it received the request from. The same list decides
whether `X-Forwarded-Proto: https` counts as TLS, so a listed proxy must also set that header itself and never pass the client's
value through (nginx passes it by default). For nginx, in every `location` that forwards to Events:

```nginx
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
```

```yaml
drishti:
  events:
    trusted-proxies: ["10.0.0.5", "10.1.0.0/16"]
```

**Tickets from an identity token.** An application that signs people in with the identity provider (Drishti's console) should pass the
person's ID token instead of naming the person: `{"idToken": "..."}`. The server checks it like an OIDC sign-in, with the application's
`id-token-audience` (its client id; required, there is no fallback), and takes the person, roles and groups from it (groups not on the
application's list are dropped). A token naming several audiences must name the application as its authorised party (`azp`). The ticket
ends no later than the token. With `require-id-token: true` the application can get tickets only this way, so a leaked application key
cannot name another person; the server does not start when such an application has no `id-token-audience`.

The ticket's person is the token's `subject-claim` in the application's realm. Choose the claim (`oidc.subject-claim`) so that it gives
the same user id the other applications of that realm name in their tickets; otherwise one person becomes two (and a person signed in
directly with an OIDC token is in the `oidc` realm, not in the application's).

### 5.1 Connect a Drishti console

The console is one such application. Three steps:

1. Register it here, as below (single sign-on shown).
2. Set the console's `events:` block and the Drishti server's `drishti.events.client.*` keys as Drishti's ADMIN_GUIDE says, in
   "Drishti Events: join, or stay out" (off as shipped).
3. Start this server, then the Drishti server and console. Check: the console's top bar shows the **Events** button as connected, the
   **Connections** tab of the admin screen (section 10) lists the person, and `python tools/drishti_events.py health` shows each
   component.

With single sign-on:

```yaml
drishti:
  events:
    oidc: {enabled: true, issuer: "https://idp.example.org", audience: drishti-events, jwks-uri: "https://idp.example.org/jwks"}
    apps:
      - id: drishti-console
        origins: ["https://drishti.example.org"]
        key-env: DRISHTI_CONSOLE_EVENTS_KEY      # at least 32 characters; the same value the Drishti server reads
        require-id-token: true
        id-token-audience: drishti-console       # the console's OIDC client id
        groups: [fx-desk, rates-desk]
```

A console with its own sign-in leaves `require-id-token` false and `id-token-audience` empty, and mints by key.

## 6. Service publishers

A back-end service with no browser (for example "a run finished") connects with its key in `Authorization: Bearer <key>` at the WebSocket
handshake, needs no Origin, and may only publish, to group topics its rule names (`service:<name>`). It has no channel of its own.

```yaml
    services:
      - {name: run-notifier, key-env: RUN_NOTIFIER_EVENTS_KEY}
```

## 7. Rules

`config/events-rules.yaml` is the one home of who may publish and subscribe what; first match wins, no match is refused. It is read at
start, re-read when the file changes (every `rules-check-seconds`) or from the admin screen; a file that does not parse leaves the
previous rules in force and shows the error in health. Check a file without a server: `python tools/drishti_events.py rules-check`.

```yaml
rules:
  - topics: [me.ctx.>, group.*.ctx.>]
    publish: [role:any]
    subscribe: [role:any]
    not: [role:sales-desk]   # excluded from both
    retain: true             # a publish replaces the retained value of its topic and key
    max_bytes: 4096          # lowers the 16 KB data limit
```

Group membership is checked before the rules (the token must carry the group), at every subscription and publish, and again for every
open subscription when a token is refreshed or the rules are reloaded.

## 8. The people's switches: SHARE and RECEIVE

Each person has one pair for all applications, kept on the server (`<data>/switches/switches.jsonl`) so it follows them everywhere.
SHARE off: the server refuses the person's publishes (`share.off`). RECEIVE off: nothing of the others reaches the person (the server's
own switch notices still do); turned on again, delivery starts from that moment, with no replay of what was missed. Applications read and
change the pair at `GET / PUT /api/v1/me/switches` with the person's token; every change is published to the person's applications on
`me.drishti-events.switch`. Defaults and locks per role:

```yaml
    switches:
      default-share: true
      default-receive: true
      locks:
        - {role: sales-desk, share-off: true, reason: "Sales desks do not broadcast context"}
```

## 9. Health, metrics, logs and the audit trail

- `GET /health` on the public port answers `{"status":"UP"}` (200) or `{"status":"DOWN"}` (503), nothing more. The admin port
  (`/admin/api/v1/health`, the admin screen's Health tab, `python tools/drishti_events.py health`) gives each component in words:
  transport, fan-out, tokens (JWKS age), rules, channels, switches, applications, audit. A missing identity provider or rules file is
  DEGRADED, never a failed start.
- Prometheus text at `http://127.0.0.1:18501/actuator/prometheus`: `drishti_events_connections`, `..._connections_app{app}`,
  `..._frames_in_total`, `..._frames_out_total`, `..._publish_total{result}`, `..._connections_refused_total{reason}`,
  `..._queue_depth`, `..._gaps_total`, `..._slow_closes_total`, `..._retained`, `..._channels`, `..._delivery_latency_seconds` (p50,
  p95, p99), and the JVM's own (heap).
- Logs: `<data>/logs/drishti-events.log`, one line per event; for JSON lines set Spring Boot's `logging.structured.format.file=ecs`.
- Audit: `<data>/audit/audit-<yyyy-mm-dd>.jsonl` (UTC days): connect, close, refusals (origin, token, realm, rule, limit), tickets
  minted, switch changes, rules reloaded, admin sign-in, tail opened, a connection closed or a value cleared by an admin. People appear as
  a short hash. Never a payload, a token, a key or a ticket, in the audit or the logs.

## 10. The admin screen

Open `http://127.0.0.1:18501/admin/` on the server's machine (or through an SSH tunnel; the admin port binds to loopback unless you set
`admin.address`). Sign in with the admin key; the server sets an HttpOnly, SameSite=Strict session cookie for `admin.session-minutes`.
An OIDC token with the role `events.admin` (`admin.role`) in `Authorization: Bearer` also works for the admin API.

| Tab | Shows | Actions |
|---|---|---|
| Connections | person, application, origin, sign-in kind, since, subscriptions, sent, queued, dropped, SHARE/RECEIVE, token expiry | close one; close all of a person's |
| Topics | channel, topic, key, retained for, bytes, source, the channel's published count and subscribers | clear a retained value |
| Rules | the rules in force, the file and when it was loaded, a tester: "may this sign-in publish or subscribe this topic?" with the matching rule | reload from the file |
| Live tail | the newest messages: time, channel, topic, kind, source, bytes, receivers | pause; filter by pattern |
| Health | each component in words | |

The tail masks every message's data (`{"$masked": true, "reason": "tail"}`) unless its topic matches `admin.tail-show-data-topics`, and
shows people only as a short hash; opening it is audited. The page loads only its own files (the Drishti Elements grid is vendored with
the server; see `admin/vendor/VENDOR.md`), with a strict Content-Security-Policy and no inline script.

### 10.1 Test a rule

The tester answers "may this sign-in publish or subscribe this topic?" from the rules in force, and names the rule that decided.

**In the UI:** **Rules** tab, "May this sign-in do this?": choose the kind (person or service), give the name, roles, groups and
application, choose publish or subscribe, enter the topic, press **Test**. The answer is *Yes* or *No* with the reason.

**From the command line** (`python tools/drishti_events.py rules-check` checks the file itself, without a server). The same question over
the admin API, with the admin key in the environment:

```
curl -s -c events.cookie -H 'Content-Type: application/json' -d "{\"key\": \"$DRISHTI_EVENTS_ADMIN_KEY\"}" \
  http://127.0.0.1:18501/admin/api/v1/session
curl -s -b events.cookie -H 'Content-Type: application/json' \
  -d '{"kind": "person", "subject": "alice", "roles": "trader", "groups": "fx-desk", "action": "publish", "topic": "group.fx-desk.ctx.instrument"}' \
  http://127.0.0.1:18501/admin/api/v1/rules/test
```

**The YAML** that answers it is `config/events-rules.yaml` (section 7). After editing it, press **Reload from the file** or wait for the
file check.

## 11. Memory and limits

The default heap is 256 MB. Messages live only in memory: per channel a replay ring of 256 messages or 2 minutes, at most 200 retained
values, and per connection a queue of at most 500 frames or 1 MB. The limits (frame 64 KB, data 16 KB, 20 publishes a second with a burst
of 40, 50 subscriptions, 20 connections per person, 5,000 per server, topics of at most 128 characters and 8 segments) are all settings.
A restart forgets every value; clients resume from their retained values.

## 12. Security settings

The defaults are safe for one machine behind nothing; check these before a shared deployment. Each protection and the test that holds it
is listed in [SECURITY_CHECKS.md](SECURITY_CHECKS.md).

| Concern | Settings (`drishti.events.`) | What they do |
|---|---|---|
| TLS | `allow-insecure` (false) | `ws://` and plain http are refused unless true; true is for a demo on one machine |
| Proxies | `trusted-proxies` (empty) | only from a listed peer are `X-Forwarded-For` (the address counted, audited and shown) and `X-Forwarded-Proto: https` (counted as TLS, and the admin cookie is then `Secure`) read (section 5); the `Forwarded` header and the PROXY protocol are not read |
| Wrong keys | `limits.key-failures` (10), `limits.key-failure-window-seconds` (60) | one count per address across every entrance (tickets, service keys, admin sign-in); past it the address gets 429 until the window ends, even with a right key |
| Unsigned connections | `limits.unauthenticated-connections` (200), `limits.unauthenticated-connections-per-address` (50) | connections that have not signed in are capped, with a share per address; one IPv6 /48 holds at most twice that share and at most half of the places |
| Identity tokens | `apps[].require-id-token`, `apps[].id-token-audience` | an application can get tickets only for the person of an ID token, so its key cannot name another person (section 5); give it an audience distinct from `oidc.audience`, since the two kinds of token are told apart by audience and authorised party only |
| Signing algorithm | `oidc.*` | RS256 only, keys only from `jwks-uri` (section 4) |
| Admin port | `admin.address` (`127.0.0.1`), `admin.key-env` | loopback unless you open it on purpose; keys are at least 32 characters or the server does not start |

## 13. What it is not

- **One node.** Channels, retained values and the replay window live in one server's memory; several nodes behind a load balancer do not
  share them. One node is sized for 5,000 connections at 256 MB of heap.
- **Not a store.** Nothing is durable except each person's SHARE and RECEIVE choices.
- **No data checks.** Topics such as `ctx.<type>` (instrument, counterparty, book, trade, asof, filter) with an object of ids are a
  convention; the server does not check data against a schema.
- **Rules are edited in the file.** The admin screen shows, tests and reloads them.
- **The live tail** is read by the admin page every two seconds over HTTP; the Elements events inspector does not attach to it. The
  Topics tab counts messages per channel, not per topic per minute.
