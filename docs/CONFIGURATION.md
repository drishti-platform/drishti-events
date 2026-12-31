<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Configuration

Every setting of Drishti Events. This document is generated from the server's settings classes (`python tools/drishti_events.py config-doc`); a test fails when it is stale, so it is always complete.

Settings come from `config/application.yaml` (the file named by `--spring.config.additional-location`), Java system properties (`-Ddrishti.events.public.port=18500`) or environment variables (the last column). Secrets are never settings: a setting names the environment variable that holds the secret (`...key-env`, `...secret-env`).

| Setting | Type | Default | Meaning | Environment variable |
|---|---|---|---|---|
| `drishti.events.data-dir` | string | (empty) | The one folder the server writes to (audit, logs, the PID file, the people's switches). Must be an absolute path. | `DRISHTI_EVENTS_DATADIR` |
| `drishti.events.rules-file` | string | (empty) | The rules file (absolute path): who may publish and subscribe which topics. Read at start, on reload and when the file changes. | `DRISHTI_EVENTS_RULESFILE` |
| `drishti.events.rules-check-seconds` | int | `10` | Seconds between checks of the rules file's time; a changed file is reloaded (the previous rules stay if it does not parse). 0: only the admin reload. | `DRISHTI_EVENTS_RULESCHECKSECONDS` |
| `drishti.events.allow-insecure` | boolean | `false` | Allow ws:// (no TLS) connections. Only for demos and tests on one machine; production uses wss:// at the server or a proxy. | `DRISHTI_EVENTS_ALLOWINSECURE` |
| `drishti.events.allow-missing-origin` | boolean | `false` | Allow a browser-less connection with no Origin header to sign in with a person's token (the conformance runner, tests). Off in production: a missing Origin is then allowed only with a service key. | `DRISHTI_EVENTS_ALLOWMISSINGORIGIN` |
| `drishti.events.base-path` | string | (empty) | A URL path prefix for every address (for a proxy that serves the server under a sub-path), for example /signals. Empty: none. | `DRISHTI_EVENTS_BASEPATH` |
| `drishti.events.trusted-proxies` | list of string | (empty) | The proxies (IP addresses or CIDR ranges) whose X-Forwarded-For and X-Forwarded-Proto headers are believed: the client address for the wrong-key counts, the audit trail and the admin screen, and https as TLS when allow-insecure is off. Empty (the default): no header is read and the address is the TCP peer. List only proxies you run that append the client's address to X-Forwarded-For and set X-Forwarded-Proto themselves, never passing the client's value through. | `DRISHTI_EVENTS_TRUSTEDPROXIES` |
| `drishti.events.public.port` | int | `18500` | The public port: /events, /health, /api/v1/*. | `DRISHTI_EVENTS_PUBLIC_PORT` |
| `drishti.events.public.address` | string | `0.0.0.0` | The address the public port binds to. | `DRISHTI_EVENTS_PUBLIC_ADDRESS` |
| `drishti.events.public.advertised-url` | string | (empty) | The address applications use to reach the server (shown in the admin screen and the start log), for example wss://events.example.org/events. Empty: built from the machine's real host name. | `DRISHTI_EVENTS_PUBLIC_ADVERTISEDURL` |
| `drishti.events.admin.port` | int | `18501` | The admin port: /admin, /admin/api/v1/*, /actuator/prometheus. | `DRISHTI_EVENTS_ADMIN_PORT` |
| `drishti.events.admin.address` | string | `127.0.0.1` | The address the admin port binds to; loopback unless an operator opens it on purpose. | `DRISHTI_EVENTS_ADMIN_ADDRESS` |
| `drishti.events.admin.key-env` | string | `DRISHTI_EVENTS_ADMIN_KEY` | The NAME of the environment variable holding the admin key (never the key itself; at least 32 characters). Unset variable: key sign-in is off. | `DRISHTI_EVENTS_ADMIN_KEYENV` |
| `drishti.events.admin.role` | string | `events.admin` | The role an OIDC token needs to use the admin screen. | `DRISHTI_EVENTS_ADMIN_ROLE` |
| `drishti.events.admin.session-minutes` | int | `480` | Minutes an admin session cookie lives. | `DRISHTI_EVENTS_ADMIN_SESSIONMINUTES` |
| `drishti.events.admin.tail-size` | int | `500` | Messages kept for the live tail (newest first). | `DRISHTI_EVENTS_ADMIN_TAILSIZE` |
| `drishti.events.admin.tail-show-data-topics` | list of string | (empty) | Topic patterns whose data an admin may unmask in the live tail; every other message shows its data masked. | `DRISHTI_EVENTS_ADMIN_TAILSHOWDATATOPICS` |
| `drishti.events.protocol.heartbeat-ms` | int | `15000` | The heartbeat the server asks of clients (welcome.heartbeatMs). | `DRISHTI_EVENTS_PROTOCOL_HEARTBEATMS` |
| `drishti.events.protocol.hello-timeout-ms` | int | `5000` | A connection that has not sent hello within this many milliseconds is closed (4408). | `DRISHTI_EVENTS_PROTOCOL_HELLOTIMEOUTMS` |
| `drishti.events.protocol.auth-need-seconds` | int | `30` | Seconds before a token expires when the server asks the client for a fresh one (auth need). | `DRISHTI_EVENTS_PROTOCOL_AUTHNEEDSECONDS` |
| `drishti.events.protocol.idle-timeout-ms` | int | `60000` | A connection that receives nothing (not even its own pings answered) for this many milliseconds is closed by the container. | `DRISHTI_EVENTS_PROTOCOL_IDLETIMEOUTMS` |
| `drishti.events.limits.frame-bytes` | int | `65536` | The largest frame a client may send, in bytes (welcome.limits.frameBytes). | `DRISHTI_EVENTS_LIMITS_FRAMEBYTES` |
| `drishti.events.limits.data-bytes` | int | `16384` | The largest data of one message, in bytes of JSON; a rule may lower it. | `DRISHTI_EVENTS_LIMITS_DATABYTES` |
| `drishti.events.limits.meta-bytes` | int | `1024` | The largest meta of one message, in bytes of JSON. | `DRISHTI_EVENTS_LIMITS_METABYTES` |
| `drishti.events.limits.publish-per-second` | int | `20` | Publishes a second per connection (welcome.limits.publishPerSecond). | `DRISHTI_EVENTS_LIMITS_PUBLISHPERSECOND` |
| `drishti.events.limits.publish-burst` | int | `40` | Publishes allowed at once above the rate before limit.rate. | `DRISHTI_EVENTS_LIMITS_PUBLISHBURST` |
| `drishti.events.limits.refused-before-close` | int | `40` | Refused publishes in a row after which the connection is closed (4429). | `DRISHTI_EVENTS_LIMITS_REFUSEDBEFORECLOSE` |
| `drishti.events.limits.subs` | int | `50` | Subscriptions per connection (welcome.limits.subs). | `DRISHTI_EVENTS_LIMITS_SUBS` |
| `drishti.events.limits.connections-per-person` | int | `20` | Open connections per person. | `DRISHTI_EVENTS_LIMITS_CONNECTIONSPERPERSON` |
| `drishti.events.limits.connections` | int | `5000` | Open connections per server. | `DRISHTI_EVENTS_LIMITS_CONNECTIONS` |
| `drishti.events.limits.retained-per-channel` | int | `200` | Retained values per channel; the oldest is dropped when a new topic would pass it. | `DRISHTI_EVENTS_LIMITS_RETAINEDPERCHANNEL` |
| `drishti.events.limits.topic-length` | int | `128` | The longest topic, in characters. | `DRISHTI_EVENTS_LIMITS_TOPICLENGTH` |
| `drishti.events.limits.topic-segments` | int | `8` | The most segments in a topic. | `DRISHTI_EVENTS_LIMITS_TOPICSEGMENTS` |
| `drishti.events.limits.queue-frames` | int | `500` | Frames waiting for one connection before the newest value per (topic, key) replaces the older and then the oldest leave (a gap). | `DRISHTI_EVENTS_LIMITS_QUEUEFRAMES` |
| `drishti.events.limits.queue-bytes` | int | `1048576` | Bytes waiting for one connection (same rule as queue-frames). | `DRISHTI_EVENTS_LIMITS_QUEUEBYTES` |
| `drishti.events.limits.slow-close-ms` | int | `30000` | A connection that takes nothing for this many milliseconds while frames wait is closed (bye slow). | `DRISHTI_EVENTS_LIMITS_SLOWCLOSEMS` |
| `drishti.events.limits.body-bytes` | int | `65536` | The largest HTTP request body, in bytes, on either port; a larger declared length is refused (413) before any of it is read, and a body without a declared length is cut off at the limit. | `DRISHTI_EVENTS_LIMITS_BODYBYTES` |
| `drishti.events.limits.unauthenticated-connections` | int | `200` | Open connections per server that have not signed in yet (before welcome); one more is closed at once (limit.connections). | `DRISHTI_EVENTS_LIMITS_UNAUTHENTICATEDCONNECTIONS` |
| `drishti.events.limits.unauthenticated-connections-per-address` | int | `50` | Of those, the most one client address may hold (an IPv6 address counts by its /64), so one address cannot take every place. One IPv6 /48 holds at most twice this, and at most half of unauthenticated-connections (never less than one address). Clients behind a proxy not listed in trusted-proxies share one address. | `DRISHTI_EVENTS_LIMITS_UNAUTHENTICATEDCONNECTIONSPERADDRESS` |
| `drishti.events.limits.frames-per-second` | int | `100` | Frames a second per connection, of every kind (hello, sub, unsub, pub, replay, auth, ping, ...); above the rate and its burst the connection is closed (limit.rate). Publishes also keep their own lower rate. | `DRISHTI_EVENTS_LIMITS_FRAMESPERSECOND` |
| `drishti.events.limits.frames-burst` | int | `200` | Frames allowed at once above frames-per-second. | `DRISHTI_EVENTS_LIMITS_FRAMESBURST` |
| `drishti.events.limits.key-failures` | int | `10` | Wrong keys (application, service or admin) from one address within the window after which that address is refused (429) until the window ends, even with a right key. The address is the TCP peer (an IPv6 address counts by its /64), or the forwarded client address when the peer is listed in trusted-proxies. Ten times this many from one IPv6 /48 pauses the whole /48. Callers behind a proxy or NAT that is not listed share one count, so one caller's wrong keys pause them all. | `DRISHTI_EVENTS_LIMITS_KEYFAILURES` |
| `drishti.events.limits.key-failure-window-seconds` | int | `60` | The window, in seconds, of key-failures; it starts at the first wrong key from the address. | `DRISHTI_EVENTS_LIMITS_KEYFAILUREWINDOWSECONDS` |
| `drishti.events.delivery.ring-size` | int | `256` | Messages kept per channel for replay and resume. | `DRISHTI_EVENTS_DELIVERY_RINGSIZE` |
| `drishti.events.delivery.ring-ms` | int | `120000` | Milliseconds a message stays in the replay window (whichever of size and age is smaller). | `DRISHTI_EVENTS_DELIVERY_RINGMS` |
| `drishti.events.delivery.dedupe-ms` | int | `120000` | Milliseconds a publish id is remembered: a publish seen again is acknowledged and not published twice. | `DRISHTI_EVENTS_DELIVERY_DEDUPEMS` |
| `drishti.events.delivery.retain-idle-minutes` | int | `480` | Minutes a channel and its retained values are kept after the last connection that could use it has gone. | `DRISHTI_EVENTS_DELIVERY_RETAINIDLEMINUTES` |
| `drishti.events.delivery.session-minutes` | int | `10` | Minutes a session id stays known for resume (welcome.resumed). | `DRISHTI_EVENTS_DELIVERY_SESSIONMINUTES` |
| `drishti.events.oidc.enabled` | boolean | `false` | Accept OIDC access tokens (RS256 only; see the guide for exactly what is checked). | `DRISHTI_EVENTS_OIDC_ENABLED` |
| `drishti.events.oidc.issuer` | string | (empty) | The issuer: the token's iss claim must equal it. Required when enabled. | `DRISHTI_EVENTS_OIDC_ISSUER` |
| `drishti.events.oidc.audience` | string | (empty) | The audience: the token's aud claim (a string or a list) must contain it. Required when enabled. | `DRISHTI_EVENTS_OIDC_AUDIENCE` |
| `drishti.events.oidc.jwks-uri` | string | (empty) | The identity provider's JWKS address, the only source of keys (https; http only with allow-insecure). Required when enabled. | `DRISHTI_EVENTS_OIDC_JWKSURI` |
| `drishti.events.oidc.subject-claim` | string | `sub` | The claim naming the person (a non-empty string). | `DRISHTI_EVENTS_OIDC_SUBJECTCLAIM` |
| `drishti.events.oidc.roles-claim` | string | `roles` | The claim holding the roles, read for the rules, not checked (a list or a space-separated string; a dotted path such as realm_access.roles reads nested claims). | `DRISHTI_EVENTS_OIDC_ROLESCLAIM` |
| `drishti.events.oidc.groups-claim` | string | `groups` | The claim holding the groups, read for group channels, not checked (same forms as roles). | `DRISHTI_EVENTS_OIDC_GROUPSCLAIM` |
| `drishti.events.oidc.clock-skew-seconds` | int | `60` | Seconds of clock difference allowed on exp and nbf. | `DRISHTI_EVENTS_OIDC_CLOCKSKEWSECONDS` |
| `drishti.events.oidc.jwks-refresh-minutes` | int | `60` | Minutes the JWKS keys are cached; a token naming an unknown key id also fetches them again (at most once a minute). | `DRISHTI_EVENTS_OIDC_JWKSREFRESHMINUTES` |
| `drishti.events.tickets.enabled` | boolean | `true` | Accept tickets and serve POST /api/v1/tickets. | `DRISHTI_EVENTS_TICKETS_ENABLED` |
| `drishti.events.tickets.secret-env` | string | `DRISHTI_EVENTS_TICKET_SECRET` | The NAME of the environment variable holding the ticket signing secret (at least 32 characters). Unset: a random secret for this run (tickets end with the run). | `DRISHTI_EVENTS_TICKETS_SECRETENV` |
| `drishti.events.tickets.ttl-seconds` | int | `300` | Seconds a ticket is valid. | `DRISHTI_EVENTS_TICKETS_TTLSECONDS` |
| `drishti.events.switches.default-share` | boolean | `true` | SHARE for a person who never chose. | `DRISHTI_EVENTS_SWITCHES_DEFAULTSHARE` |
| `drishti.events.switches.default-receive` | boolean | `true` | RECEIVE for a person who never chose. | `DRISHTI_EVENTS_SWITCHES_DEFAULTRECEIVE` |
| `drishti.events.switches.locks[].role` | string | (empty) | The role the lock applies to. | `DRISHTI_EVENTS_SWITCHES_LOCKS_0_ROLE` |
| `drishti.events.switches.locks[].share-off` | boolean | `false` | Hold SHARE off. | `DRISHTI_EVENTS_SWITCHES_LOCKS_0_SHAREOFF` |
| `drishti.events.switches.locks[].receive-off` | boolean | `false` | Hold RECEIVE off. | `DRISHTI_EVENTS_SWITCHES_LOCKS_0_RECEIVEOFF` |
| `drishti.events.switches.locks[].reason` | string | (empty) | The words the person sees. | `DRISHTI_EVENTS_SWITCHES_LOCKS_0_REASON` |
| `drishti.events.apps[].id` | string | (empty) | The application id: stamped as source on its messages. | `DRISHTI_EVENTS_APPS_0_ID` |
| `drishti.events.apps[].origins` | list of string | (empty) | The exact origins of the application's pages (scheme://host[:port]); no wildcards. | `DRISHTI_EVENTS_APPS_0_ORIGINS` |
| `drishti.events.apps[].key-env` | string | (empty) | The NAME of the environment variable holding the application key (at least 32 characters; mints tickets). Empty: the application cannot mint tickets. | `DRISHTI_EVENTS_APPS_0_KEYENV` |
| `drishti.events.apps[].realm` | string | `default` | The ticket realm: applications sharing a realm agree on their user ids (the operator's statement). Tickets are accepted only from an application of the same realm. 1 to 64 of a-z, 0-9, dot, dash, underscore, starting with a letter or digit; oidc and service are the server's own. | `DRISHTI_EVENTS_APPS_0_REALM` |
| `drishti.events.apps[].groups` | list of string | (empty) | The groups the application may name in a ticket (exact names, one topic segment each). A ticket request naming any other group is refused (400); groups from an identity token outside the list are dropped. Empty: the application names no groups. | `DRISHTI_EVENTS_APPS_0_GROUPS` |
| `drishti.events.apps[].require-id-token` | boolean | `false` | Tickets of this application only for the person of an identity token: POST /api/v1/tickets must carry idToken (an OIDC token of the configured issuer), and the person, roles and groups come from it, never from the request. Needs OIDC on. | `DRISHTI_EVENTS_APPS_0_REQUIREIDTOKEN` |
| `drishti.events.apps[].id-token-audience` | string | (empty) | The audience (aud) the application's identity tokens carry: its OIDC client id. Required with require-id-token; empty: the application takes no identity token. When a token names several audiences, its azp must equal this. | `DRISHTI_EVENTS_APPS_0_IDTOKENAUDIENCE` |
| `drishti.events.services[].name` | string | (empty) | The service name: stamped as source; rules name it service:<name>. | `DRISHTI_EVENTS_SERVICES_0_NAME` |
| `drishti.events.services[].key-env` | string | (empty) | The NAME of the environment variable holding the service key (at least 32 characters). | `DRISHTI_EVENTS_SERVICES_0_KEYENV` |

Lists (`apps`, `services`, `switches.locks`, `admin.tail-show-data-topics`) are written in YAML as lists; an environment variable addresses one item by its index, for example `DRISHTI_EVENTS_APPS_0_ID`.
