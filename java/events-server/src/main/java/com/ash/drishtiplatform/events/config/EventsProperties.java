/*
 * Drishti Events · signals between the applications of one person or one group.
 *
 * Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>.
 * All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 *
 * This file is the confidential and proprietary property of Ashutosh Sinha.
 * Unauthorised copying, use, modification, distribution or disclosure of this
 * file, via any medium, is strictly prohibited except with the express prior
 * written permission of the copyright holder.
 *
 * See the LICENSE file in the root of this repository for the full terms.
 */
package com.ash.drishtiplatform.events.config;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.boot.context.properties.bind.Name;

/**
 * Every setting of Drishti Events, under {@code drishti.events.*}. docs/CONFIGURATION.md is generated from this class
 * ({@link ConfigDoc}); a test fails when the document is stale.
 */
@ConfigurationProperties("drishti.events")
public record EventsProperties(
        @Doc("The one folder the server writes to (audit, logs, the PID file, the people's switches). Must be an absolute path.")
        @DefaultValue("") String dataDir,
        @Doc("The rules file (absolute path): who may publish and subscribe which topics. Read at start, on reload and when the file changes.")
        @DefaultValue("") String rulesFile,
        @Doc("Seconds between checks of the rules file's time; a changed file is reloaded (the previous rules stay if it does not parse). 0: only the admin reload.")
        @DefaultValue("10") int rulesCheckSeconds,
        @Doc("Allow ws:// (no TLS) connections. Only for demos and tests on one machine; production uses wss:// at the server or a proxy.")
        @DefaultValue("false") boolean allowInsecure,
        @Doc("Allow a browser-less connection with no Origin header to sign in with a person's token (the conformance runner, tests). Off in production: a missing Origin is then allowed only with a service key.")
        @DefaultValue("false") boolean allowMissingOrigin,
        @Doc("A URL path prefix for every address (for a proxy that serves the server under a sub-path), for example /signals. Empty: none.")
        @DefaultValue("") String basePath,
        @Doc("The proxies (IP addresses or CIDR ranges) whose X-Forwarded-For and X-Forwarded-Proto headers are believed: the client address for the wrong-key counts, the audit trail and the admin screen, and https as TLS when allow-insecure is off. Empty (the default): no header is read and the address is the TCP peer. List only proxies you run that append the client's address to X-Forwarded-For and set X-Forwarded-Proto themselves, never passing the client's value through.")
        @DefaultValue List<String> trustedProxies,
        @Doc("The public listener.") @Name("public") @DefaultValue Listener publicListener,
        @Doc("The admin listener and screen.") @DefaultValue Admin admin,
        @Doc("Protocol timings.") @DefaultValue Protocol protocol,
        @Doc("Limits per connection, person and server.") @DefaultValue Limits limits,
        @Doc("Delivery: replay window, idempotency window, retained values.") @DefaultValue Delivery delivery,
        @Doc("Sign-in with the host applications' identity provider (OIDC / JWT). The recommended production mode.") @DefaultValue Oidc oidc,
        @Doc("Tickets minted by an application's back end for its signed-in person (for applications with their own sign-in, and demos).") @DefaultValue Tickets tickets,
        @Doc("The people's SHARE and RECEIVE switches: defaults and locks per role.") @DefaultValue Switches switches,
        @Doc("The registered applications: an Origin header must belong to one of them.") @DefaultValue List<App> apps,
        @Doc("Service publishers (no browser): they sign in with a key at the handshake and only publish.") @DefaultValue List<Service> services) {

    /** The public listener (WebSocket, tickets, switches, health). */
    public record Listener(
            @Doc("The public port: /events, /health, /api/v1/*.") @DefaultValue("18500") int port,
            @Doc("The address the public port binds to.") @DefaultValue("0.0.0.0") String address,
            @Doc("The address applications use to reach the server (shown in the admin screen and the start log), for example wss://events.example.org/events. Empty: built from the machine's real host name.")
            @DefaultValue("") String advertisedUrl) {
    }

    /** The admin listener. */
    public record Admin(
            @Doc("The admin port: /admin, /admin/api/v1/*, /actuator/prometheus.") @DefaultValue("18501") int port,
            @Doc("The address the admin port binds to; loopback unless an operator opens it on purpose.") @DefaultValue("127.0.0.1") String address,
            @Doc("The NAME of the environment variable holding the admin key (never the key itself; at least 32 characters). Unset variable: key sign-in is off.")
            @DefaultValue("DRISHTI_EVENTS_ADMIN_KEY") String keyEnv,
            @Doc("The role an OIDC token needs to use the admin screen.") @DefaultValue("events.admin") String role,
            @Doc("Minutes an admin session cookie lives.") @DefaultValue("480") int sessionMinutes,
            @Doc("Messages kept for the live tail (newest first).") @DefaultValue("500") int tailSize,
            @Doc("Topic patterns whose data an admin may unmask in the live tail; every other message shows its data masked.")
            @DefaultValue List<String> tailShowDataTopics) {
    }

    /** Protocol timings. */
    public record Protocol(
            @Doc("The heartbeat the server asks of clients (welcome.heartbeatMs).") @DefaultValue("15000") int heartbeatMs,
            @Doc("A connection that has not sent hello within this many milliseconds is closed (4408).") @DefaultValue("5000") int helloTimeoutMs,
            @Doc("Seconds before a token expires when the server asks the client for a fresh one (auth need).") @DefaultValue("30") int authNeedSeconds,
            @Doc("A connection that receives nothing (not even its own pings answered) for this many milliseconds is closed by the container.") @DefaultValue("60000") int idleTimeoutMs) {
    }

    /** Limits. */
    public record Limits(
            @Doc("The largest frame a client may send, in bytes (welcome.limits.frameBytes).") @DefaultValue("65536") int frameBytes,
            @Doc("The largest data of one message, in bytes of JSON; a rule may lower it.") @DefaultValue("16384") int dataBytes,
            @Doc("The largest meta of one message, in bytes of JSON.") @DefaultValue("1024") int metaBytes,
            @Doc("Publishes a second per connection (welcome.limits.publishPerSecond).") @DefaultValue("20") int publishPerSecond,
            @Doc("Publishes allowed at once above the rate before limit.rate.") @DefaultValue("40") int publishBurst,
            @Doc("Refused publishes in a row after which the connection is closed (4429).") @DefaultValue("40") int refusedBeforeClose,
            @Doc("Subscriptions per connection (welcome.limits.subs).") @DefaultValue("50") int subs,
            @Doc("Open connections per person.") @DefaultValue("20") int connectionsPerPerson,
            @Doc("Open connections per server.") @DefaultValue("5000") int connections,
            @Doc("Retained values per channel; the oldest is dropped when a new topic would pass it.") @DefaultValue("200") int retainedPerChannel,
            @Doc("The longest topic, in characters.") @DefaultValue("128") int topicLength,
            @Doc("The most segments in a topic.") @DefaultValue("8") int topicSegments,
            @Doc("Frames waiting for one connection before the newest value per (topic, key) replaces the older and then the oldest leave (a gap).") @DefaultValue("500") int queueFrames,
            @Doc("Bytes waiting for one connection (same rule as queue-frames).") @DefaultValue("1048576") int queueBytes,
            @Doc("A connection that takes nothing for this many milliseconds while frames wait is closed (bye slow).") @DefaultValue("30000") int slowCloseMs,
            @Doc("The largest HTTP request body, in bytes, on either port; a larger declared length is refused (413) before any of it is read, and a body without a declared length is cut off at the limit.")
            @DefaultValue("65536") int bodyBytes,
            @Doc("Open connections per server that have not signed in yet (before welcome); one more is closed at once (limit.connections).")
            @DefaultValue("200") int unauthenticatedConnections,
            @Doc("Of those, the most one client address may hold (an IPv6 address counts by its /64), so one address cannot take every place. One IPv6 /48 holds at most twice this, and at most half of unauthenticated-connections (never less than one address). Clients behind a proxy not listed in trusted-proxies share one address.")
            @DefaultValue("50") int unauthenticatedConnectionsPerAddress,
            @Doc("Frames a second per connection, of every kind (hello, sub, unsub, pub, replay, auth, ping, ...); above the rate and its burst the connection is closed (limit.rate). Publishes also keep their own lower rate.")
            @DefaultValue("100") int framesPerSecond,
            @Doc("Frames allowed at once above frames-per-second.") @DefaultValue("200") int framesBurst,
            @Doc("Wrong keys (application, service or admin) from one address within the window after which that address is refused (429) until the window ends, even with a right key. The address is the TCP peer (an IPv6 address counts by its /64), or the forwarded client address when the peer is listed in trusted-proxies. Ten times this many from one IPv6 /48 pauses the whole /48. Callers behind a proxy or NAT that is not listed share one count, so one caller's wrong keys pause them all.")
            @DefaultValue("10") int keyFailures,
            @Doc("The window, in seconds, of key-failures; it starts at the first wrong key from the address.") @DefaultValue("60") int keyFailureWindowSeconds) {
    }

    /** Delivery. */
    public record Delivery(
            @Doc("Messages kept per channel for replay and resume.") @DefaultValue("256") int ringSize,
            @Doc("Milliseconds a message stays in the replay window (whichever of size and age is smaller).") @DefaultValue("120000") int ringMs,
            @Doc("Milliseconds a publish id is remembered: a publish seen again is acknowledged and not published twice.") @DefaultValue("120000") int dedupeMs,
            @Doc("Minutes a channel and its retained values are kept after the last connection that could use it has gone.") @DefaultValue("480") int retainIdleMinutes,
            @Doc("Minutes a session id stays known for resume (welcome.resumed).") @DefaultValue("10") int sessionMinutes) {
    }

    /** OIDC. */
    public record Oidc(
            @Doc("Accept OIDC access tokens (RS256 only; see the guide for exactly what is checked).") @DefaultValue("false") boolean enabled,
            @Doc("The issuer: the token's iss claim must equal it. Required when enabled.") @DefaultValue("") String issuer,
            @Doc("The audience: the token's aud claim (a string or a list) must contain it. Required when enabled.") @DefaultValue("") String audience,
            @Doc("The identity provider's JWKS address, the only source of keys (https; http only with allow-insecure). Required when enabled.") @DefaultValue("") String jwksUri,
            @Doc("The claim naming the person (a non-empty string).") @DefaultValue("sub") String subjectClaim,
            @Doc("The claim holding the roles, read for the rules, not checked (a list or a space-separated string; a dotted path such as realm_access.roles reads nested claims).") @DefaultValue("roles") String rolesClaim,
            @Doc("The claim holding the groups, read for group channels, not checked (same forms as roles).") @DefaultValue("groups") String groupsClaim,
            @Doc("Seconds of clock difference allowed on exp and nbf.") @DefaultValue("60") int clockSkewSeconds,
            @Doc("Minutes the JWKS keys are cached; a token naming an unknown key id also fetches them again (at most once a minute).") @DefaultValue("60") int jwksRefreshMinutes) {
    }

    /** Tickets. */
    public record Tickets(
            @Doc("Accept tickets and serve POST /api/v1/tickets.") @DefaultValue("true") boolean enabled,
            @Doc("The NAME of the environment variable holding the ticket signing secret (at least 32 characters). Unset: a random secret for this run (tickets end with the run).")
            @DefaultValue("DRISHTI_EVENTS_TICKET_SECRET") String secretEnv,
            @Doc("Seconds a ticket is valid.") @DefaultValue("300") int ttlSeconds) {
    }

    /** The people's switches. */
    public record Switches(
            @Doc("SHARE for a person who never chose.") @DefaultValue("true") boolean defaultShare,
            @Doc("RECEIVE for a person who never chose.") @DefaultValue("true") boolean defaultReceive,
            @Doc("Locks per role: a person with the role has the switch held off and sees the reason.") @DefaultValue List<Lock> locks) {
    }

    /** A lock of a switch for a role. */
    public record Lock(
            @Doc("The role the lock applies to.") @DefaultValue("") String role,
            @Doc("Hold SHARE off.") @DefaultValue("false") boolean shareOff,
            @Doc("Hold RECEIVE off.") @DefaultValue("false") boolean receiveOff,
            @Doc("The words the person sees.") @DefaultValue("") String reason) {
    }

    /** A registered application. */
    public record App(
            @Doc("The application id: stamped as source on its messages.") @DefaultValue("") String id,
            @Doc("The exact origins of the application's pages (scheme://host[:port]); no wildcards.") @DefaultValue List<String> origins,
            @Doc("The NAME of the environment variable holding the application key (at least 32 characters; mints tickets). Empty: the application cannot mint tickets.")
            @DefaultValue("") String keyEnv,
            @Doc("The ticket realm: applications sharing a realm agree on their user ids (the operator's statement). Tickets are accepted only from an application of the same realm. 1 to 64 of a-z, 0-9, dot, dash, underscore, starting with a letter or digit; oidc and service are the server's own.")
            @DefaultValue("default") String realm,
            @Doc("The groups the application may name in a ticket (exact names, one topic segment each). A ticket request naming any other group is refused (400); groups from an identity token outside the list are dropped. Empty: the application names no groups.")
            @DefaultValue List<String> groups,
            @Doc("Tickets of this application only for the person of an identity token: POST /api/v1/tickets must carry idToken (an OIDC token of the configured issuer), and the person, roles and groups come from it, never from the request. Needs OIDC on.")
            @DefaultValue("false") boolean requireIdToken,
            @Doc("The audience (aud) the application's identity tokens carry: its OIDC client id. Required with require-id-token; empty: the application takes no identity token. When a token names several audiences, its azp must equal this.")
            @DefaultValue("") String idTokenAudience) {
    }

    /** A service publisher. */
    public record Service(
            @Doc("The service name: stamped as source; rules name it service:<name>.") @DefaultValue("") String name,
            @Doc("The NAME of the environment variable holding the service key (at least 32 characters).") @DefaultValue("") String keyEnv) {
    }
}
