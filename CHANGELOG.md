<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Changelog

## Unreleased (0.1.0)

The first version: a standalone server for signals between the applications of one person or one group.

- **Behind a proxy and under load.** The admin cookie is Secure behind a listed TLS proxy; one IPv6 /48 cannot fill the wrong-key table;
  one address, and one IPv6 /48, holds only its share of the not-yet-signed-in places; replayed and retained messages obey a slow client's queue limits; a
  socket refused while opening gives its place back; the Java client reads a refusal by its status and retries a 429; with no identity
  provider key yet, the provider is asked again every 5 seconds.
- **Applications of one person tell each other what the person is doing.** A WebSocket at `/events` speaking the Drishti Elements
  events contract v1: publish, subscribe, retained values, replay after a reconnect, idempotent publishes, a hybrid logical clock.
- **No topic reaches another person.** Topics `me.*` live on the signed-in person's own channel, keyed by the person; `group.<name>.*`
  only on a group's channel, for its members; anything else is refused.
- **Signals where a WebSocket cannot pass.** The same contract over Server-Sent Events: `POST /events/stream` opens the stream (the
  token in `Authorization`, never a cookie), `POST /events/send` takes the page's frames; same checks, same channels, same switches.
- **An operator's health line from the Java client.** `EventsTickets.health()` says connected or unreachable, in words, within two seconds.
- **The server names the sender.** Every message's `source` is the publishing application (from its registered origin) or service.
- **Sign in with the host applications' identity provider, checked simply.** RS256 access tokens only, keys only from the provider's
  JWKS address, then issuer, audience, expiry and not-before with a small clock skew, and the person from one claim; nothing else. Roles
  and groups from configured claims gate the group channels and the rules; only names that are one topic segment count, so a claimed
  wildcard opens nothing. A fresh token asked before expiry.
- **Tickets for applications with their own sign-in.** `POST /api/v1/tickets` with an application key; realms keep user ids apart.
- **Service publishers.** A back end publishes to group topics with a key, without a browser.
- **SHARE and RECEIVE switches per person, enforced by the server.** One pair for all applications, remembered on the server, changed
  at `/api/v1/me/switches`, announced to the person's applications; an administrator's default and locks per role with a reason.
- **Rules in one file.** Who may publish and subscribe which topics, first match wins, reloaded when the file changes.
- **Limits.** Frame and data size, publish rate, subscriptions, connections per person and server, retained values, topic shape; a slow
  client gets its newest values first and a `gap` for what it missed, and never delays the others.
- **Health, metrics and audit.** `health()` on every component, `/health` up or down, Prometheus metrics on the admin port, an audit
  trail in JSON lines with no payload, token, key or ticket.
- **Hardened before the first release.** The two ports are kept apart by the listener that accepted the connection and the routed
  path, and request paths that are not plain are refused; request bodies are limited before they are read; keys are at least 32
  characters and wrong keys at every entrance share one count per address (an IPv6 address by its /64, and a /48 is paused at ten times
  the limit, so one allocation cannot fill the address table; if many networks fill it at once, the addresses it has no room for share one
  count and are paused together); connections not signed in yet are capped, and every cap is taken atomically; every
  frame kind counts against a frame rate; a ticket names only the groups on its application's list; realm names are checked and the
  server's own realms reserved; the identity provider's key list is read up to its cap and asked again only after a pause when it
  fails; an application can get tickets for the person of an ID token (`idToken`, `require-id-token`, its own `id-token-audience`, `azp`
  when the token names several audiences), and such a ticket ends no later than the token. The checks and their tests are
  listed in docs/SECURITY_CHECKS.md.
- **A minimal admin screen of its own.** Connections, topics, rules with a tester, a live tail with data masked, health; vendored
  Drishti Elements grids, no CDN, no inline script.
- **A Java client library without Spring.** `drishti-events-client`: connect, subscribe, publish, reconnect with resume, tickets.
- **One settings document.** `docs/CONFIGURATION.md`, generated from the settings classes and checked by a test.
- **An operator command.** `python tools/drishti_events.py start | stop | status | health | rules-check | config-doc`.
- **Behind a proxy, the right client is counted.** `drishti.events.trusted-proxies` names the proxies whose forwarded address is believed,
  for the wrong-key pause, the audit trail and the admin screen, and whose `X-Forwarded-Proto` counts as TLS. None by default, so TLS ended
  at a proxy needs the proxy listed.
