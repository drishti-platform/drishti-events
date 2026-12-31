---
# Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE.
name: Drishti Events
summary: >-
  A standalone server through which applications open in one person's browser, on different origins and hosts, tell each other what
  the person is doing: a selection, a focus, a filter, "instrument X picked". Signals, never bulk data. Memory first, one executable
  jar, a minimal admin screen of its own.
status: 0.1.0, the first release (Drishti s15)
coordinates:
  groupId: com.ash.drishtiplatform.events
  artifacts: "drishti-events (the server jar), drishti-events-client (the Java client library)"
  package: com.ash.drishtiplatform.events
java: 25
protocol: events contract v1 (the Drishti Elements events contract; this server adds no frame type)
ports: {public: 18500, admin: 18501}
depends-on:
  - "server: Spring Boot 3.5 (web, actuator), Micrometer Prometheus, SnakeYAML; no database, no broker"
  - "client: the JDK and Jackson; no Spring"
commands: {build: "cd java && ./mvnw clean verify", run: "python tools/drishti_events.py start", health: "python tools/drishti_events.py health"}
consumers:
  - "applications built with Drishti Elements (the apps scope)"
  - "Drishti's console and server (joining is a setting, off by default)"
docs: [docs/GUIDE.md, docs/API.md, docs/CONFIGURATION.md, docs/SECURITY_CHECKS.md, CHANGELOG.md]
licence: proprietary (LICENSE)
---

# Drishti Events

**Signals between the applications of one person, or one group.**

## Version 0.1.0

The first version, part of Drishti s15. It speaks the Drishti Elements events contract v1 (Elements 5.1.0 pages use it as it is), and Drishti's console
(framework 2.9.11.i15) can join it, off by default. It runs on its own: it needs no database, broker or other Drishti product.

## Two jobs, one way each

| Job | The one way | Carries | Who decides rights |
|---|---|---|---|
| Live data from a data owner to its own pages | the owner's live channel (for Drishti: its own channel and streams) | views, frames, rows, answers, alerts | the data owner, per row and per person |
| Signals between applications of one person (or one group) | **Drishti Events** | ids, selections, filters, context; at most 16 KB each | Drishti Events' topic rules; it knows no data |

Drishti Events never carries rows, views, frames or prices, and is never a hop for them. A receiving application loads the figures
itself, under its own access rules, from the id in the signal. The size cap, the rate cap and the absence of any data connector keep it so.

## What it does

- **Channels by topic prefix.** `me.<rest>` is the signed-in person's own channel: the server keys it by the person, whom the client
  can neither see nor name, so no topic reaches another person by construction. `group.<name>.<rest>` is a group's channel, open only to
  people whose sign-in carries the group. Anything else is refused.
- **Publish and subscribe** over a WebSocket (`/events`, sub-protocol `events.v1`): the events contract v1 as Drishti Elements defines
  it. The server writes `source` (the publishing application, from its origin), numbers each channel's stream (`epoch`, `seq`), stamps a
  hybrid logical clock (`hlc`), keeps the last value per topic and key (`retained`), and replays what a reconnecting client missed within
  a short window. A publish is idempotent by its id for two minutes. Where a WebSocket cannot pass, the same contract runs over
  Server-Sent Events (`POST /events/stream` and `/events/send`, the token in `Authorization`, never a cookie).
- **SHARE and RECEIVE, per person, honoured on the server.** One pair for all of a person's applications, remembered on the server: with
  SHARE off nothing the person publishes leaves; with RECEIVE off nothing of the others reaches them. An administrator sets the default
  and can lock a switch off for a role, with a reason the person sees.
- **Sign-in:** the host applications' identity provider (OIDC / JWT) first; tickets minted by an application's back end for its signed-in
  person second (for applications with their own sign-in and for demos); service keys for publishers without a browser. Every connection's
  Origin must belong to a registered application.
- **Limits** on frame and data size, publish rate, subscriptions, connections per person and per server, retained values, topic shape.
- **Operations:** `health()` on every component, a minimal admin screen on its own port (connections, topics, rules with a tester, a live
  tail with data masked), Prometheus metrics, an audit trail in JSON lines, one settings document.
- **A Java client library** (`drishti-events-client`): the JDK's WebSocket and Jackson, no Spring.

Nothing is durable: a restart forgets every value (a new epoch). A signal that must not be lost is not a signal; send it to the owning
application's own API.

## Start in two minutes

```
cd java && ./mvnw clean verify                       # builds java/events-server/target/drishti-events-0.1.0.jar
export DRISHTI_EVENTS_HOME=/opt/drishti-events      # the install folder (holds config/)
export DRISHTI_EVENTS_DATA=/var/lib/drishti-events  # the one folder the server writes to
python tools/drishti_events.py start                 # then: status, health, stop
```

Then open the admin screen at `http://127.0.0.1:18501/admin/` (sign in with the value of `DRISHTI_EVENTS_ADMIN_KEY`). The
[operators' guide](docs/GUIDE.md) covers installing, OIDC, tickets, connecting a Drishti console, ports, health, the admin screen and the security settings; the [API reference](docs/API.md)
covers the protocol, the HTTP addresses and the Java client; [CONFIGURATION.md](docs/CONFIGURATION.md) lists every setting.

## Repository layout

```
java/events-server   the server (Spring Boot): protocol, transport, channel, security, rules, person, audit, admin, health, config, api
java/events-client   the Java client library (JDK + Jackson)
config/              application.yaml (the settings) and events-rules.yaml (who may publish and subscribe what)
tools/               drishti_events.py, the operator command (standard library only)
docs/                GUIDE, API, CONFIGURATION (generated), SECURITY_CHECKS
```

Author: Ashutosh Sinha. Proprietary. All rights reserved (see [LICENSE](LICENSE)).
