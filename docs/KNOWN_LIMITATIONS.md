<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Known limitations

What this version does not do, so nobody has to find out by trying.

- **One node.** Channels, retained values and the replay window live in one server's memory. Several nodes behind a load balancer do
  not share them; run one node (it is sized for 5,000 connections at 256 MB of heap).
- **Nothing is durable.** A restart forgets every retained value and starts a new epoch; clients resume by reading retained values
  again. Only the people's SHARE/RECEIVE choices are kept on disk.
- **Server-Sent Events with `fetch` only.** The stream is `POST /events/stream` with the token in `Authorization`; `EventSource` with a
  cookie (`GET /events/stream`) is not offered and never will be: a cross-site cookie is what this server must not depend on.
- **No requests, conflation or fidelity.** `req` is answered `no.responder`; a slow client gets `gap` frames, never coalesced values.
- **Context types are a convention.** Topics `ctx.<type>` (instrument, counterparty, book, trade, asof, filter) with an object of ids;
  the server does not check data against a schema.
- **Rules are edited in the file.** The admin screen shows, tests and reloads them, but does not edit them.
- **Topics in the admin screen** show the channel's published count, not messages a minute per topic.
- **The live tail** is read by the admin page every two seconds over HTTP (no WebSocket of its own), so the Elements events inspector
  does not attach to it.
- **A slow client** is closed with 1008 and no `bye` frame.
- **The wss:// check** trusts the `X-Forwarded-Proto` header: it guards against a misconfigured deployment, it is not an access control.
- **One switch pair per person across all applications;** a different pair per application is not offered.
- **The Java client** keeps no outbox: a publish while disconnected fails at once.
- **OIDC tokens are RS256 only.** Tokens signed with RS384, RS512, PS256/384/512, ES256/384/512, EdDSA or HMAC are refused; configure
  the identity provider to sign access tokens with RS256. Keys come only from the JWKS address (no JWKS file, no keys in the token).
- **Forwarded addresses are not read.** Wrong keys are counted by the TCP peer address, so application back ends and services must
  reach the server directly rather than through a shared proxy; a setting that trusts the forwarded address from listed proxies is
  planned.
- **Identity tokens are told apart from access tokens only by audience and authorised party.** Give the console's client id as
  `id-token-audience`, distinct from the Events audience.
