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
package com.ash.drishtiplatform.events;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.ash.drishtiplatform.events.config.Ports;
import com.ash.drishtiplatform.events.transport.Broker;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * The security checks of docs/SECURITY_CHECKS.md that need a running server: the two ports kept apart on the connector and the
 * normalised path, the body size limit, key attempt throttling, the connection caps, the rate on every frame kind, the groups an
 * application may name in a ticket, and tickets minted from an identity token.
 */
@AutoConfigureObservability(tracing = false)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT, classes = EventsApplication.class, properties = {
    "drishti.events.public.port=19652", "drishti.events.public.address=127.0.0.1", "drishti.events.admin.port=19653",
    "drishti.events.allow-insecure=true", "drishti.events.rules-check-seconds=0", "drishti.events.protocol.hello-timeout-ms=20000",
    "drishti.events.limits.body-bytes=4096", "drishti.events.limits.unauthenticated-connections=15",
    "drishti.events.limits.connections-per-person=2", "drishti.events.limits.frames-per-second=20", "drishti.events.limits.frames-burst=40",
    "drishti.events.limits.key-failures=5", "drishti.events.limits.key-failure-window-seconds=2",
    "drishti.events.apps[0].id=blotter", "drishti.events.apps[0].origins[0]=http://blotter.test", "drishti.events.apps[0].key-env=SEC_BLOTTER_KEY",
    "drishti.events.apps[0].realm=desk", "drishti.events.apps[0].groups[0]=fx", "drishti.events.apps[0].groups[1]=rates",
    "drishti.events.apps[1].id=console", "drishti.events.apps[1].origins[0]=http://console.test", "drishti.events.apps[1].key-env=SEC_CONSOLE_KEY",
    "drishti.events.apps[1].realm=desk", "drishti.events.apps[1].groups[0]=fx", "drishti.events.apps[1].require-id-token=true",
    "drishti.events.apps[1].id-token-audience=drishti-console",
    "drishti.events.admin.key-env=SEC_ADMIN_KEY",
    "drishti.events.oidc.enabled=true", "drishti.events.oidc.issuer=https://idp.test", "drishti.events.oidc.audience=drishti-events",
    "drishti.events.tickets.secret-env=SEC_TICKET_SECRET",
    "SEC_BLOTTER_KEY=sec-blotter-key-0123456789abcdef0123", "SEC_CONSOLE_KEY=sec-console-key-0123456789abcdef0123",
    "SEC_ADMIN_KEY=sec-admin-key-0123456789abcdef012345", "SEC_TICKET_SECRET=sec-ticket-secret-0123456789-0123456789"})
class SecurityChecksTest {

    private static final String BLOTTER_KEY = "sec-blotter-key-0123456789abcdef0123";
    private static final String CONSOLE_KEY = "sec-console-key-0123456789abcdef0123";
    private static final String ADMIN_KEY = "sec-admin-key-0123456789abcdef012345";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static TestTokens idp;

    @Autowired
    private Ports ports;

    @Autowired
    private Broker broker;

    private final HttpClient http = HttpClient.newHttpClient();

    @DynamicPropertySource
    static void paths(DynamicPropertyRegistry r) throws Exception {
        Path data = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "drishti-events-sec");
        Path rules = data.resolve("events-rules.yaml");
        Files.writeString(rules, """
                rules:
                  - topics: [me.ctx.>, group.*.ctx.>]
                    publish: [role:any]
                    subscribe: [role:any]
                """);
        idp = new TestTokens();
        com.sun.net.httpserver.HttpServer jwks = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        byte[] body = idp.jwks().getBytes(StandardCharsets.UTF_8);
        jwks.createContext("/jwks", x -> {
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        jwks.start();
        r.add("drishti.events.data-dir", () -> data.resolve("data").toString());
        r.add("drishti.events.rules-file", rules::toString);
        r.add("drishti.events.oidc.jwks-uri", () -> "http://127.0.0.1:" + jwks.getAddress().getPort() + "/jwks");
    }

    private HttpResponse<String> post(int port, String path, String auth, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (auth != null) {
            b.header("Authorization", auth);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String ticket(String user) throws Exception {
        HttpResponse<String> r = post(ports.publicPort(), "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"" + user + "\",\"roles\":[\"trader\"]}");
        assertEquals(200, r.statusCode(), r.body());
        return JSON.readTree(r.body()).path("token").asText();
    }

    private static JsonNode payload(String jwt) throws Exception {
        return JSON.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }

    private String adminCookie() throws Exception {
        HttpResponse<String> s = post(ports.adminPort(), "/admin/api/v1/session", null, "{\"key\":\"" + ADMIN_KEY + "\"}");
        assertEquals(204, s.statusCode(), s.body());
        return s.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
    }

    private void waitNoUnsignedConnections() throws InterruptedException {
        long until = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < until && broker.connections().stream().anyMatch(c -> !c.closed())) {
            Thread.sleep(50);
        }
    }

    @Test
    void replayedMessagesObeyTheQueueLimitOfASlowClient() throws Exception {
        java.util.concurrent.CountDownLatch never = new java.util.concurrent.CountDownLatch(1);
        com.ash.drishtiplatform.events.transport.Sink stuck = new com.ash.drishtiplatform.events.transport.Sink() {
            @Override
            public void write(List<String> frames) throws java.io.IOException {
                try {
                    never.await();
                } catch (InterruptedException e) {
                    throw new java.io.IOException(e);
                }
            }

            @Override
            public void close(int code, String words) {
                never.countDown();
            }

            @Override
            public String kind() {
                return "ws";
            }
        };
        Broker.Handshake hs = new Broker.Handshake("http://blotter.test", null, null, false, null, false, "203.0.113.77");
        var c = broker.open(stuck, hs);
        try {
            broker.onText(c, "{\"t\":\"hello\",\"v\":1,\"token\":\"" + ticket("slow") + "\"}", hs);
            String data = "x".repeat(15_000);
            for (int i = 0; i < 20; i++) {
                broker.onText(c, "{\"t\":\"pub\",\"id\":\"p" + i + "\",\"topic\":\"me.ctx.k" + i + "\",\"data\":\"" + data + "\"}", hs);
            }
            for (int i = 0; i < 6; i++) {
                broker.onText(c, "{\"t\":\"sub\",\"id\":\"s" + i + "\",\"topic\":\"me.ctx.>\",\"after\":{\"me\":{\"seq\":0}}}", hs);
            }
            assertTrue(c.dropped() > 0, "the replayed copies left the queue at its limit");
        } finally {
            broker.closed(c);
        }
    }

    // ------------------------------------------------------------------ HIGH: the admin port

    @Test
    void adminPathsAreNeverServedOnThePublicPortWhateverTheSpelling() throws Exception {
        String cookie = adminCookie();
        int pub = ports.publicPort();
        assertEquals(200, RawHttp.call(ports.adminPort(), "GET", "/admin/api/v1/overview", new String[] {"Cookie: " + cookie}, null).status(),
                "the admin API answers on the admin port");
        for (String target : List.of("/%61dmin/api/v1/overview", "/%61%64%6d%69%6e/api/v1/overview", "/admin;x/api/v1/overview",
                "/admin/api;x/v1/overview", "/x/../admin/api/v1/overview", "/./admin/api/v1/overview", "/x/%2e%2e/admin/api/v1/overview",
                "/admin%2fapi/v1/overview", "/%61ctuator/prometheus", "/actuator;x/prometheus", "//admin/api/v1/overview",
                "/admin\\api/v1/overview")) {
            RawHttp.Answer a = RawHttp.call(pub, "GET", target, new String[] {"Cookie: " + cookie}, null);
            assertTrue(a.status() == 400 || a.status() == 404, target + " on the public port answered " + a.status() + ": " + a.body());
            assertFalse(a.body().contains("\"connections\"") || a.body().contains("drishti_events"), target + " leaked admin data");
        }
        RawHttp.Answer spoof = RawHttp.call(pub, "GET", "/admin/api/v1/overview",
                new String[] {"Host: 127.0.0.1:" + ports.adminPort(), "Cookie: " + cookie}, null);
        assertEquals(404, spoof.status(), "the Host header never chooses the admin side");
        assertEquals(200, RawHttp.call(pub, "GET", "/health", new String[0], null).status(), "the public port still serves /health");
    }

    @Test
    void publicPathsAreNeverServedOnTheAdminPortWhateverTheSpelling() throws Exception {
        int admin = ports.adminPort();
        for (String target : List.of("/health", "/%68ealth", "/health;x", "/admin/../health", "/admin/%2e%2e/health", "/admin/../api/v1/tickets")) {
            RawHttp.Answer a = RawHttp.call(admin, "GET", target, new String[0], null);
            assertTrue(a.status() == 400 || a.status() == 404, target + " on the admin port answered " + a.status());
        }
    }

    // ------------------------------------------------------------------ MEDIUM

    @Test
    void aBodyOverTheLimitIsRefusedBeforeItIsRead() throws Exception {
        int pub = ports.publicPort();
        byte[] big = ("[" + "{\"t\":\"ping\"},".repeat(700) + "{\"t\":\"ping\"}]").getBytes(StandardCharsets.UTF_8);
        assertTrue(big.length > 4096);
        RawHttp.Answer send = RawHttp.call(pub, "POST", "/events/send", new String[] {"Content-Type: application/json", "Events-Session: s-none"}, big);
        assertEquals(413, send.status(), "a declared length over the limit is refused: " + send.head());
        RawHttp.Answer t = RawHttp.call(pub, "POST", "/api/v1/tickets",
                new String[] {"Content-Type: application/json", "Authorization: Bearer " + BLOTTER_KEY},
                ("{\"user\":\"alice\",\"pad\":\"" + "x".repeat(5000) + "\"}").getBytes(StandardCharsets.UTF_8));
        assertEquals(413, t.status(), "a ticket request over the limit is refused: " + t.head());
        // a declared length far over the limit is answered at once, without waiting for a body that never comes
        RawHttp.Answer lie = RawHttp.rawCall(pub, "POST /events/send HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                + "Events-Session: s-none\r\nContent-Length: 100000000\r\nConnection: close\r\n\r\n", new byte[0]);
        assertEquals(413, lie.status());
        // a chunked body (no declared length) is cut off at the limit
        StringBuilder chunked = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            String part = "x".repeat(1000);
            chunked.append(Integer.toHexString(part.length())).append("\r\n").append(part).append("\r\n");
        }
        chunked.append("0\r\n\r\n");
        RawHttp.Answer c = RawHttp.rawCall(pub, "POST /events/send HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                + "Events-Session: s-none\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", chunked.toString().getBytes(StandardCharsets.US_ASCII));
        assertTrue(c.status() == 413 || c.status() == 400, "a chunked body over the limit is refused: " + c.head());
    }

    @Test
    void wrongKeysAreThrottledPerAddressAndTheWindowEnds() throws Exception {
        int pub = ports.publicPort();
        for (int i = 0; i < 5; i++) {
            assertEquals(401, post(pub, "/api/v1/tickets", "Bearer wrong-key-" + i, "{\"user\":\"alice\"}").statusCode());
        }
        assertEquals(429, post(pub, "/api/v1/tickets", "Bearer wrong-key-x", "{\"user\":\"alice\"}").statusCode(), "the sixth wrong key in the window");
        assertEquals(429, post(pub, "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\"}").statusCode(),
                "during the pause even the right key is not checked");
        assertEquals(429, post(ports.adminPort(), "/admin/api/v1/session", null, "{\"key\":\"" + ADMIN_KEY + "\"}").statusCode(),
                "the pause covers admin sign-in from the same address");
        Thread.sleep(2300);
        assertEquals(200, post(pub, "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\"}").statusCode(), "the window has ended");
    }

    @Test
    void aForwardedAddressFromAnUnlistedPeerIsIgnored() throws Exception {
        Thread.sleep(2300); // a fresh window
        for (int i = 0; i < 5; i++) {
            assertEquals(401, forwarded(ports.publicPort(), "203.0.113." + i, "wrong-key-" + i));
        }
        assertEquals(429, forwarded(ports.publicPort(), "203.0.113.99", BLOTTER_KEY), "a new header value does not start a new count");
        Thread.sleep(2300);
    }

    private int forwarded(int port, String from, String key) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/tickets")).header("Content-Type", "application/json")
                .header("X-Forwarded-For", from).header("Authorization", "Bearer " + key)
                .POST(HttpRequest.BodyPublishers.ofString("{\"user\":\"alice\"}")).build(), HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    @Test
    void unauthenticatedConnectionsAreCapped() throws Exception {
        waitNoUnsignedConnections();
        URI ws = URI.create("ws://127.0.0.1:" + ports.publicPort() + "/events");
        List<RawSocket> open = new ArrayList<>();
        try {
            for (int i = 0; i < 15; i++) {
                open.add(RawSocket.open(ws, "http://blotter.test"));
            }
            RawSocket extra = RawSocket.open(ws, "http://blotter.test");
            open.add(extra);
            JsonNode bye = extra.next("bye");
            assertEquals("limit.connections", bye.path("code").asText(), bye.toString());
        } finally {
            open.forEach(s -> {
                try {
                    s.close();
                } catch (RuntimeException e) {
                    // already closed by the server
                }
            });
        }
    }

    @Test
    void connectionsPerPersonHoldUnderConcurrentHellos() throws Exception {
        waitNoUnsignedConnections();
        String token = ticket("carol");
        URI ws = URI.create("ws://127.0.0.1:" + ports.publicPort() + "/events");
        List<RawSocket> open = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            open.add(RawSocket.open(ws, "http://blotter.test"));
        }
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger welcomed = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(12);
        try {
            for (RawSocket s : open) {
                pool.submit(() -> {
                    go.await();
                    s.send("{\"t\":\"hello\",\"v\":1,\"token\":\"" + token + "\"}");
                    try {
                        s.next("welcome");
                        welcomed.incrementAndGet();
                    } catch (AssertionError e) {
                        // refused
                    }
                    return null;
                });
            }
            go.countDown();
            pool.shutdown();
            assertTrue(pool.awaitTermination(20, TimeUnit.SECONDS));
            assertEquals(2, welcomed.get(), "at most connections-per-person (2) hellos of one person are welcomed");
        } finally {
            pool.shutdownNow();
            open.forEach(s -> {
                try {
                    s.close();
                } catch (RuntimeException e) {
                    // already closed by the server
                }
            });
        }
    }

    @Test
    void everyFrameKindCountsAgainstTheFrameRate() throws Exception {
        waitNoUnsignedConnections();
        URI ws = URI.create("ws://127.0.0.1:" + ports.publicPort() + "/events");
        try (RawSocket s = RawSocket.open(ws, "http://blotter.test")) {
            s.send("{\"t\":\"hello\",\"v\":1,\"token\":\"" + ticket("dave") + "\"}");
            assertNotNull(s.next("welcome"));
            s.send("[" + "{\"t\":\"ping\",\"ts\":1},".repeat(199) + "{\"t\":\"ping\",\"ts\":1}]");
            JsonNode bye = s.next("bye");
            assertEquals("limit.rate", bye.path("code").asText(), bye.toString());
        } catch (RuntimeException e) {
            // closing a socket the server has closed
        }
        try (RawSocket s = RawSocket.open(ws, "http://blotter.test")) {
            s.send("{\"t\":\"hello\",\"v\":1,\"token\":\"" + ticket("erin") + "\"}");
            assertNotNull(s.next("welcome"));
            StringBuilder subs = new StringBuilder("[");
            for (int i = 0; i < 200; i++) {
                subs.append(i == 0 ? "" : ",").append("{\"t\":\"unsub\",\"id\":\"u").append(i).append("\"}");
            }
            s.send(subs.append("]").toString());
            assertEquals("limit.rate", s.next("bye").path("code").asText());
        } catch (RuntimeException e) {
            // closing a socket the server has closed
        }
    }

    // ------------------------------------------------------------------ LOW

    @Test
    void ticketGroupsMustBeOnTheApplicationsList() throws Exception {
        int pub = ports.publicPort();
        HttpResponse<String> bad = post(pub, "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\",\"groups\":[\"fx\",\"equities\"]}");
        assertEquals(400, bad.statusCode(), bad.body());
        assertTrue(bad.body().contains("equities"), bad.body());
        HttpResponse<String> ok = post(pub, "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\",\"groups\":[\"fx\",\"rates\"]}");
        assertEquals(200, ok.statusCode(), ok.body());
        assertEquals("[\"fx\",\"rates\"]", payload(JSON.readTree(ok.body()).path("token").asText()).path("groups").toString());
    }

    @Test
    void anApplicationThatRequiresAnIdTokenGetsATicketForThePersonOfTheToken() throws Exception {
        int pub = ports.publicPort();
        long exp = System.currentTimeMillis() / 1000 + 300;
        HttpResponse<String> named = post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"user\":\"mallory\"}");
        assertEquals(400, named.statusCode(), "this application may not name the person itself: " + named.body());
        String alice = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-console", "sub", "alice", "roles", List.of("trader"),
                "groups", List.of("fx", "equities"), "exp", exp));
        HttpResponse<String> ok = post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + alice + "\"}");
        assertEquals(200, ok.statusCode(), ok.body());
        JsonNode p = payload(JSON.readTree(ok.body()).path("token").asText());
        assertEquals("alice", p.path("sub").asText());
        assertEquals("desk", p.path("realm").asText());
        assertEquals("[\"fx\"]", p.path("groups").toString(), "groups of the token are kept only when on the application's list");
        HttpResponse<String> other = post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + alice + "\",\"user\":\"mallory\"}");
        assertEquals(400, other.statusCode(), "a user that differs from the token's person is refused");
        String wrongAud = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "someone-else", "sub", "alice", "exp", exp));
        assertEquals(401, post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + wrongAud + "\"}").statusCode());
    }

    // ------------------------------------------------------------------ G3b conditions

    private int streamStatus(String bearer) throws Exception {
        HttpRequest r = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ports.publicPort() + "/events/stream"))
                .header("Accept", "text/event-stream").header("Content-Type", "application/json").header("Authorization", "Bearer " + bearer)
                .POST(HttpRequest.BodyPublishers.ofString("{\"hello\":{\"t\":\"hello\",\"v\":1},\"subs\":[]}")).build();
        HttpResponse<java.io.InputStream> res = http.sendAsync(r, HttpResponse.BodyHandlers.ofInputStream()).get(5, TimeUnit.SECONDS);
        res.body().close();
        return res.statusCode();
    }

    @Test
    void streamServiceKeysAreCountedAndPausedLikeTheWebSocket() throws Exception {
        for (int i = 0; i < 5; i++) {
            assertEquals(401, streamStatus("wrong-service-key-0123456789-abcdef-" + i), "a wrong key on the stream is refused and counted");
        }
        assertEquals(429, streamStatus("wrong-service-key-0123456789-abcdef-x"), "the sixth wrong key in the window");
        assertEquals(429, post(ports.publicPort(), "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\"}").statusCode(),
                "one count for every entrance");
        Thread.sleep(2300);
        assertEquals(200, post(ports.publicPort(), "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"user\":\"alice\"}").statusCode());
    }

    @Test
    void adminSpellingsAndUpgradesOnTheWrongPortAreRefused() throws Exception {
        String cookie = adminCookie();
        for (String target : List.of("/Admin/api/v1/overview", "/ADMIN/", "/admin./", "/admin./api/v1/overview", "/actuator./prometheus",
                "/Actuator/prometheus", "/admin/index.html.")) {
            RawHttp.Answer a = RawHttp.call(ports.publicPort(), "GET", target, new String[] {"Cookie: " + cookie}, null);
            assertTrue(a.status() == 400 || a.status() == 404, target + " on the public port answered " + a.status());
        }
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> RawSocket.open(URI.create("ws://127.0.0.1:" + ports.adminPort() + "/events"), "http://blotter.test"), "no upgrade on the admin port");
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> RawSocket.open(URI.create("ws://127.0.0.1:" + ports.publicPort() + "/admin/api/v1/overview"), "http://blotter.test"),
                "no upgrade to an admin path on the public port");
        org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> RawSocket.open(URI.create("ws://127.0.0.1:" + ports.publicPort() + "/Events"), "http://blotter.test"),
                "the WebSocket path is exact");
    }

    @Test
    void identityTokensWithSeveralAudiencesNeedAzpAndTicketsEndWithTheToken() throws Exception {
        int pub = ports.publicPort();
        long now = System.currentTimeMillis() / 1000;
        String several = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", List.of("drishti-console", "other-client"), "sub", "alice",
                "exp", now + 300));
        assertEquals(401, post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + several + "\"}").statusCode(),
                "several audiences without azp");
        String wrongAzp = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", List.of("drishti-console", "other-client"), "azp",
                "other-client", "sub", "alice", "exp", now + 300));
        assertEquals(401, post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + wrongAzp + "\"}").statusCode());
        String withAzp = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", List.of("drishti-console", "other-client"), "azp",
                "drishti-console", "sub", "alice", "exp", now + 300));
        assertEquals(200, post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + withAzp + "\"}").statusCode());
        String shortLived = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-console", "sub", "alice", "exp", now + 60));
        HttpResponse<String> t = post(pub, "/api/v1/tickets", "Bearer " + CONSOLE_KEY, "{\"idToken\":\"" + shortLived + "\"}");
        assertEquals(200, t.statusCode(), t.body());
        assertTrue(JSON.readTree(t.body()).path("expiresAt").asLong() <= (now + 60) * 1000, "the ticket ends no later than the token: " + t.body());
        assertTrue(payload(JSON.readTree(t.body()).path("token").asText()).path("exp").asLong() <= now + 60);
        String forEvents = idp.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", "alice", "exp", now + 300));
        assertEquals(400, post(pub, "/api/v1/tickets", "Bearer " + BLOTTER_KEY, "{\"idToken\":\"" + forEvents + "\"}").statusCode(),
                "an application without id-token-audience takes no identity token (no fallback to the server's audience)");
    }
}
