<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Security checks

Each protection below has a test that fails without it. Tests live in `java/events-server/src/test/java/com/ash/drishtiplatform/events/`.

| # | Protection | Where | Test |
|---|---|---|---|
| 1 | The admin side (`/admin`, `/actuator`) is served only by the admin listener and the public side only by the public listener; the side is chosen by the listener that accepted the connection and the decoded, normalised path, never by a header | `PortGuard` | `SecurityChecksTest.adminPathsAreNeverServedOnThePublicPortWhateverTheSpelling`, `SecurityChecksTest.publicPathsAreNeverServedOnTheAdminPortWhateverTheSpelling` |
| 2 | Request paths that are not plain (percent-encoding, `;` path parameters, backslashes, empty, `.` or `..` segments) are refused with 400 before routing | `PortGuard.plain` | `SecurityUnitTest.onlyPlainPathsAreInterpreted`, and the two tests of row 1 |
| 3 | Application, service and admin keys are at least 32 characters, or the server does not start; the message names the variable, never the key | `Registry.checkLength`, `AdminAuth` | `SecurityUnitTest.keysShorterThan32CharactersAreRefusedAtStart` |
| 4 | Wrong keys (ticket requests, service handshakes, admin sign-in) are counted per address; past `limits.key-failures` in the window the address is answered 429 until the window ends, even with a right key | `KeyAttempts` | `SecurityChecksTest.wrongKeysAreThrottledPerAddressAndTheWindowEnds`, `SecurityUnitTest.keyAttemptsPauseAnAddressForTheRestOfTheWindow` |
| 5 | A request body over `limits.body-bytes` is refused: a declared length with 413 before any byte is read (the connection then closes), a body without a declared length cut off at the limit | `PortGuard`, `PortFilter` | `SecurityChecksTest.aBodyOverTheLimitIsRefusedBeforeItIsRead` |
| 6 | Connections that have not signed in yet are capped server-wide (`limits.unauthenticated-connections`) | `Broker.open`, `ConnectionCounts` | `SecurityChecksTest.unauthenticatedConnectionsAreCapped` |
| 7 | The server and per-person connection caps are checked and taken in one atomic step, so concurrent sign-ins cannot pass them | `ConnectionCounts` | `SecurityChecksTest.connectionsPerPersonHoldUnderConcurrentHellos`, `SecurityUnitTest.connectionCapsAreTakenAtomically` |
| 8 | Every frame kind, before and after `hello`, counts against `limits.frames-per-second`; frames that arrive after a close was asked are not handled | `Broker.frame`, `Connection.closing` | `SecurityChecksTest.everyFrameKindCountsAgainstTheFrameRate` |
| 9 | The rate limiter is safe when several request threads share one connection (Server-Sent Events) and holds no thread of its own | `RateLimiter` | `SecurityUnitTest.theRateLimiterIsSafeWhenSeveralThreadsShareIt` |
| 10 | A ticket names only the groups on its application's `groups` list | `TicketController` | `SecurityChecksTest.ticketGroupsMustBeOnTheApplicationsList` |
| 11 | Realm names are checked at start (1 to 64 of `a-z 0-9 . - _`); `oidc` and `service`, the server's own realms, cannot be given to an application | `Registry` | `SecurityUnitTest.realmNamesAreCheckedAndTheServersOwnRealmsAreReserved` |
| 12 | The identity provider's key list is read up to 1 MB and the connection closed after it; a failed read is retried only after a pause (5 s, doubling to 5 min), however many tokens arrive | `OidcTokens` | `SecurityUnitTest.theJwksReadStopsAtItsCap`, `SecurityUnitTest.anUnreachableIdentityProviderIsAskedAgainOnlyAfterAPause` |
| 13 | An application can get a ticket for the person of an ID token (`idToken`), checked like an OIDC sign-in with the application's audience; with `require-id-token` it cannot name the person itself | `TicketController`, `OidcTokens.check(token, audience)` | `SecurityChecksTest.anApplicationThatRequiresAnIdTokenGetsATicketForThePersonOfTheToken` |

The address used by row 4 is the TCP peer address. Behind a proxy every client shares the proxy's address, so a pause there pauses all
callers through that proxy; keep the admin listener on loopback and the application keys in back ends only.
