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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.ash.drishtiplatform.events.client.EventsClient;
import com.ash.drishtiplatform.events.client.EventsException;
import com.ash.drishtiplatform.events.client.EventsMessage;
import com.ash.drishtiplatform.events.client.EventsTickets;
import com.ash.drishtiplatform.events.config.Ports;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * One server started in-process with raw clients: two people, isolation, SHARE and RECEIVE, group channels, a service, refusals, limits,
 * retained values and resume, the admin API, health and metrics, and no secret or payload in the logs or the audit.
 */
@AutoConfigureObservability(tracing = false)
@ExtendWith(OutputCaptureExtension.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT, classes = EventsApplication.class, properties = {
    "drishti.events.public.port=19650", "drishti.events.public.address=127.0.0.1", "drishti.events.admin.port=19651",
    "drishti.events.allow-insecure=true", "drishti.events.rules-check-seconds=0",
    "drishti.events.limits.subs=5", "drishti.events.limits.publish-per-second=20", "drishti.events.limits.publish-burst=40",
    "drishti.events.limits.data-bytes=2048",
    "drishti.events.apps[0].id=blotter", "drishti.events.apps[0].origins[0]=http://blotter.test", "drishti.events.apps[0].key-env=TEST_BLOTTER_KEY",
    "drishti.events.apps[0].realm=desk", "drishti.events.apps[0].groups[0]=fx", "drishti.events.apps[0].groups[1]=rates",
    "drishti.events.apps[1].id=risk-card", "drishti.events.apps[1].origins[0]=http://risk.test", "drishti.events.apps[1].key-env=TEST_RISK_KEY",
    "drishti.events.apps[1].realm=desk",
    "drishti.events.apps[2].id=other", "drishti.events.apps[2].origins[0]=http://other.test", "drishti.events.apps[2].realm=elsewhere",
    "drishti.events.services[0].name=runner", "drishti.events.services[0].key-env=TEST_RUNNER_KEY",
    "drishti.events.switches.locks[0].role=sales-desk", "drishti.events.switches.locks[0].share-off=true",
    "drishti.events.switches.locks[0].reason=Sales desks do not broadcast context",
    "drishti.events.admin.key-env=TEST_ADMIN_KEY", "drishti.events.admin.tail-show-data-topics[0]=group.fx.open.>",
    "drishti.events.oidc.enabled=true", "drishti.events.oidc.issuer=https://idp.test", "drishti.events.oidc.audience=drishti-events",
    "drishti.events.tickets.secret-env=TEST_TICKET_SECRET",
    "TEST_BLOTTER_KEY=blotter-app-key-0123456789-0123456789abcdef", "TEST_RISK_KEY=risk-app-key-0123456789-0123456789abcdef", "TEST_RUNNER_KEY=runner-svc-key-0123456789-0123456789abcdef",
    "TEST_ADMIN_KEY=admin-key-0123456789-0123456789abcdef", "TEST_TICKET_SECRET=ticket-secret-0123456789-0123456789"})
class EventsServerTest {

    private static final String MARK = "PAYLOAD-MARKER-7f3a";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static Path data;
    private static TestTokens idp;

    @Autowired
    private Ports ports;

    private final List<EventsClient> clients = new ArrayList<>();
    private final HttpClient http = HttpClient.newHttpClient();

    @DynamicPropertySource
    static void paths(DynamicPropertyRegistry r) throws Exception {
        data = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "drishti-events-test");
        Path rules = data.resolve("events-rules.yaml");
        Files.writeString(rules, """
                rules:
                  - topics: [me.ctx.>, me.big.>]
                    publish: [role:any]
                    subscribe: [role:any]
                  - topics: group.*.ctx.>
                    publish: [role:any]
                    subscribe: [role:any]
                    max_bytes: 512
                  - topics: [group.*.run.>, group.*.open.>]
                    publish: [service:runner, role:any]
                    subscribe: [role:any]
                    retain: false
                """);
        idp = new TestTokens();
        // the identity provider's JWKS over plain http (allowed only because the test server runs with allow-insecure)
        com.sun.net.httpserver.HttpServer jwks = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        byte[] body = idp.jwks().getBytes(java.nio.charset.StandardCharsets.UTF_8);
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

    @AfterEach
    void closeClients() {
        clients.forEach(EventsClient::close);
        clients.clear();
    }

    private URI ws() {
        return URI.create("ws://127.0.0.1:" + ports.publicPort() + "/events");
    }

    private String ticket(String user, List<String> roles, List<String> groups) {
        return new EventsTickets(URI.create("http://127.0.0.1:" + ports.publicPort()), "blotter-app-key-0123456789-0123456789abcdef").mint(user, roles, groups).token();
    }

    private EventsClient client(String origin, String token) {
        EventsClient c = EventsClient.builder(ws()).origin(origin).token(() -> token).reconnect(false).build();
        clients.add(c);
        return c;
    }

    private EventsClient connected(String origin, String token) throws Exception {
        EventsClient c = client(origin, token);
        c.connect().get(5, TimeUnit.SECONDS);
        return c;
    }

    private static BlockingQueue<EventsMessage> listen(EventsClient c, String pattern, boolean retained) throws Exception {
        BlockingQueue<EventsMessage> q = new LinkedBlockingQueue<>();
        c.subscribe(pattern, retained, q::add).ready().get(5, TimeUnit.SECONDS);
        return q;
    }

    private static EventsException refusal(CompletableFuture<?> f) {
        CompletionException e = assertThrows(CompletionException.class, f::join);
        assertTrue(e.getCause() instanceof EventsException, String.valueOf(e.getCause()));
        return (EventsException) e.getCause();
    }

    private HttpResponse<String> httpCall(String method, int port, String path, String auth, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
        if (auth != null) {
            b.header("Authorization", auth);
        }
        if (body != null) {
            b.header("Content-Type", "application/json");
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void twoPeopleAreIsolatedAndAPersonsAppsHearEachOther() throws Exception {
        String alice = ticket("alice", List.of("trader"), List.of());
        EventsClient blotter = connected("http://blotter.test", alice);
        EventsClient card = connected("http://risk.test", alice);
        EventsClient bob = connected("http://risk.test", ticket("bob", List.of("trader"), List.of()));
        BlockingQueue<EventsMessage> cardQ = listen(card, "me.ctx.>", false);
        BlockingQueue<EventsMessage> bobQ = listen(bob, "me.ctx.>", false);
        blotter.publish("me.ctx.instrument", Map.of("id", "CAD-IRS-5Y", "m", MARK), "instrument", "instrument").get(5, TimeUnit.SECONDS);
        EventsMessage m = cardQ.poll(5, TimeUnit.SECONDS);
        assertNotNull(m);
        assertEquals("me.ctx.instrument", m.topic());
        assertEquals("CAD-IRS-5Y", m.data().path("id").asText());
        assertEquals("blotter", m.source(), "the server stamps the source from the origin");
        assertEquals("me", m.stream());
        assertNull(bobQ.poll(300, TimeUnit.MILLISECONDS), "the same topic of another person is never heard");

        EventsClient late = connected("http://risk.test", alice);
        BlockingQueue<EventsMessage> lateQ = listen(late, "me.ctx.>", true);
        EventsMessage kept = lateQ.poll(5, TimeUnit.SECONDS);
        assertNotNull(kept, "an application opened later reads the retained value");
        assertTrue(kept.retained());
        assertEquals("CAD-IRS-5Y", kept.data().path("id").asText());
    }

    @Test
    void shareAndReceiveSwitchesAreHonouredByTheServer() throws Exception {
        String carol = ticket("carol", List.of("trader"), List.of("fx"));
        String dan = ticket("dan", List.of("trader"), List.of("fx"));
        EventsClient c1 = connected("http://blotter.test", carol);
        EventsClient c2 = connected("http://risk.test", carol);
        EventsClient d1 = connected("http://risk.test", dan);
        BlockingQueue<EventsMessage> switchQ = listen(c2, "me.drishti-events.switch", false);
        BlockingQueue<EventsMessage> danQ = listen(d1, "group.fx.ctx.>", false);

        int port = ports.publicPort();
        HttpResponse<String> r = httpCall("PUT", port, "/api/v1/me/switches", "Bearer " + carol, "{\"share\":false}");
        assertEquals(200, r.statusCode(), r.body());
        assertFalse(JSON.readTree(r.body()).path("share").asBoolean());
        EventsMessage sw = switchQ.poll(5, TimeUnit.SECONDS);
        assertNotNull(sw, "the person's other applications hear the change");
        assertFalse(sw.data().path("share").asBoolean());
        assertEquals("drishti-events", sw.source());
        assertEquals("share.off", refusal(c1.publish("group.fx.ctx.pick", Map.of("id", 1))).code());
        assertNull(danQ.poll(300, TimeUnit.MILLISECONDS), "nothing of the person left");
        httpCall("PUT", port, "/api/v1/me/switches", "Bearer " + carol, "{\"share\":true}");
        c1.publish("group.fx.ctx.pick", Map.of("id", 2)).get(5, TimeUnit.SECONDS);
        assertEquals(2, danQ.poll(5, TimeUnit.SECONDS).data().path("id").asInt());

        assertEquals(200, httpCall("PUT", port, "/api/v1/me/switches", "Bearer " + dan, "{\"receive\":false}").statusCode());
        c1.publish("group.fx.ctx.pick", Map.of("id", 3)).get(5, TimeUnit.SECONDS);
        assertNull(danQ.poll(400, TimeUnit.MILLISECONDS), "RECEIVE off: nothing arrives");
        httpCall("PUT", port, "/api/v1/me/switches", "Bearer " + dan, "{\"receive\":true}");
        c1.publish("group.fx.ctx.pick", Map.of("id", 4)).get(5, TimeUnit.SECONDS);
        EventsMessage back = danQ.poll(5, TimeUnit.SECONDS);
        assertEquals(4, back.data().path("id").asInt(), "RECEIVE on again: from now, without the missed message");

        HttpResponse<String> got = httpCall("GET", port, "/api/v1/me/switches", "Bearer " + dan, null);
        assertTrue(JSON.readTree(got.body()).path("receive").asBoolean());
        assertTrue(Files.readString(data.resolve("data/switches/switches.jsonl")).contains("desk:dan"), "remembered on the server");

        String sales = ticket("sam", List.of("sales-desk"), List.of("fx"));
        HttpResponse<String> locked = httpCall("PUT", port, "/api/v1/me/switches", "Bearer " + sales, "{\"share\":true}");
        assertEquals(409, locked.statusCode());
        assertTrue(locked.body().contains("Sales desks do not broadcast context"));
        EventsClient s1 = connected("http://blotter.test", sales);
        EventsException e = refusal(s1.publish("me.ctx.x", 1));
        assertEquals("share.off", e.code());
        assertTrue(e.getMessage().contains("Sales desks"), "a locked switch gives its reason");
    }

    @Test
    void groupChannelsAreForMembersAndServicesOnlyPublish() throws Exception {
        EventsClient member = connected("http://blotter.test", ticket("erin", List.of("trader"), List.of("fx")));
        EventsClient outsider = connected("http://blotter.test", ticket("frank", List.of("trader"), List.of("rates")));
        BlockingQueue<EventsMessage> q = listen(member, "group.fx.run.>", false);
        EventsException refused = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> outsider.subscribe("group.fx.run.>", false, m -> { }).ready().get(5, TimeUnit.SECONDS)).getCause() instanceof EventsException x ? x : null;
        assertNotNull(refused);
        assertEquals("forbidden", refused.code());
        assertEquals("forbidden", refusal(outsider.publish("group.fx.ctx.x", 1)).code());

        EventsClient svc = EventsClient.builder(ws()).serviceKey("runner-svc-key-0123456789-0123456789abcdef").reconnect(false).build();
        clients.add(svc);
        svc.connect().get(5, TimeUnit.SECONDS);
        svc.publish("group.fx.run.finished", Map.of("run", "R-42"), null, "run.finished").get(5, TimeUnit.SECONDS);
        EventsMessage m = q.poll(5, TimeUnit.SECONDS);
        assertNotNull(m);
        assertEquals("runner", m.source());
        assertEquals("topic.invalid", refusal(svc.publish("me.ctx.x", 1)).code(), "a service has no channel of its own");
        assertThrows(Exception.class, () -> svc.subscribe("group.fx.run.>", false, x -> { }).ready().get(5, TimeUnit.SECONDS));
        assertEquals("topic.invalid", refusal(member.publish("prices.fx.USDCAD", 1)).code());
        assertEquals("forbidden", refusal(member.publish("me.drishti-events.switch", 1)).code(), "the server's own topic");
    }

    @Test
    void anOidcTokensGroupsClaimGatesGroupChannels() throws Exception {
        long exp = System.currentTimeMillis() / 1000 + 600;
        EventsClient fx = connected("http://blotter.test", idp.person("hana", List.of("trader"), List.of("fx", ">"), exp));
        EventsClient none = connected("http://blotter.test", idp.person("ivan", List.of("trader"), List.of(), exp));
        EventsClient jade = connected("http://risk.test", idp.person("jade", List.of("trader"), List.of("fx"), exp));
        BlockingQueue<EventsMessage> q = listen(jade, "group.fx.ctx.>", false);
        assertEquals("forbidden", refusal(none.publish("group.fx.ctx.x", 1)).code(), "no groups claim: no group channel");
        assertThrows(java.util.concurrent.ExecutionException.class, () -> fx.subscribe("group.rates.ctx.>", false, m -> { }).ready().get(5, TimeUnit.SECONDS),
                "a claimed '>' opens no other group");
        fx.publish("group.fx.ctx.pick", Map.of("id", 1)).get(5, TimeUnit.SECONDS);
        assertNotNull(q.poll(5, TimeUnit.SECONDS), "the claimed group is open to both of its members");
    }

    @Test
    void theJavaClientSaysWhetherTheServerAnswers() throws Exception {
        EventsTickets.Health up = new EventsTickets(URI.create("http://127.0.0.1:" + ports.publicPort()), "blotter-app-key-0123456789-0123456789abcdef").health();
        assertEquals("connected", up.state(), up.words());
        int closed;
        try (java.net.ServerSocket s = new java.net.ServerSocket(0)) {
            closed = s.getLocalPort();
        }
        EventsTickets.Health down = new EventsTickets(URI.create("http://127.0.0.1:" + closed), "k").health();
        assertEquals("unreachable", down.state());
        assertTrue(down.words().startsWith("the events server cannot be reached"), down.words());
    }

    @Test
    void signInRefusals() throws Exception {
        assertThrows(Exception.class, () -> client("http://evil.test", ticket("a", List.of(), List.of())).connect().get(5, TimeUnit.SECONDS),
                "an unregistered origin is refused at the handshake");
        assertThrows(Exception.class, () -> client("http://blotter.test", null).connect().get(5, TimeUnit.SECONDS), "no token");
        assertThrows(Exception.class, () -> client("http://blotter.test", "garbage").connect().get(5, TimeUnit.SECONDS), "not a token");
        assertThrows(Exception.class, () -> client(null, ticket("a", List.of(), List.of())).connect().get(5, TimeUnit.SECONDS),
                "no Origin and no service key");
        assertThrows(Exception.class, () -> client("http://other.test", ticket("a", List.of(), List.of())).connect().get(5, TimeUnit.SECONDS),
                "a ticket of another realm");
        EventsClient badSvc = EventsClient.builder(ws()).serviceKey("wrong-key").reconnect(false).build();
        clients.add(badSvc);
        assertThrows(Exception.class, () -> badSvc.connect().get(5, TimeUnit.SECONDS));
        long exp = System.currentTimeMillis() / 1000 + 600;
        String oidc = idp.person("grace", List.of("trader"), List.of(), exp);
        JsonNode w = connected("http://blotter.test", oidc).connect().get(5, TimeUnit.SECONDS);
        assertEquals(exp * 1000, w.path("tokenExpiresAt").asLong());
        assertEquals(List.of("publish", "retained", "replay", "batch", "hlc"), JSON.convertValue(w.path("can"), List.class));
        assertEquals("drishti-events/" + Version.VALUE, w.path("server").asText());
        String wrongIssuer = idp.token("RS256", "rsa1", Map.of("iss", "https://other.test", "aud", "drishti-events", "sub", "x", "exp", exp));
        assertThrows(Exception.class, () -> client("http://blotter.test", wrongIssuer).connect().get(5, TimeUnit.SECONDS));
        assertEquals(401, httpCall("POST", ports.publicPort(), "/api/v1/tickets", "Bearer nope", "{\"user\":\"a\"}").statusCode());
    }

    @Test
    void limits() throws Exception {
        EventsClient c = connected("http://blotter.test", ticket("henry", List.of("trader"), List.of("fx")));
        assertEquals("limit.size", refusal(c.publish("me.big.x", Map.of("s", "x".repeat(3000)))).code());
        assertEquals("limit.size", refusal(c.publish("group.fx.ctx.x", Map.of("s", "x".repeat(600)))).code(), "a rule lowers the size");
        assertEquals("topic.invalid", refusal(c.publish("me." + "x".repeat(130), 1)).code());
        assertEquals("topic.invalid", refusal(c.publish("me.a.b.c.d.e.f.g.h", 1)).code());
        for (int i = 0; i < 5; i++) {
            c.subscribe("me.ctx.s" + i, false, m -> { }).ready().get(5, TimeUnit.SECONDS);
        }
        EventsException subs = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> c.subscribe("me.ctx.s9", false, m -> { }).ready().get(5, TimeUnit.SECONDS)).getCause() instanceof EventsException x ? x : null;
        assertEquals("limit.subs", subs.code());
        List<CompletableFuture<Void>> burst = new ArrayList<>();
        for (int i = 0; i < 70; i++) {
            burst.add(c.publish("me.ctx.burst", i));
        }
        long refused = burst.stream().filter(f -> {
            try {
                f.get(5, TimeUnit.SECONDS);
                return false;
            } catch (Exception e) {
                return e.getCause() instanceof EventsException x && "limit.rate".equals(x.code());
            }
        }).count();
        assertTrue(refused >= 20, "refused " + refused + " of 70 sent at once");
    }

    @Test
    void duplicatesAndResume() throws Exception {
        String ivy = ticket("ivy", List.of("trader"), List.of());
        EventsClient pub = connected("http://blotter.test", ivy);
        EventsClient sub = connected("http://risk.test", ivy);
        BlockingQueue<EventsMessage> q = listen(sub, "me.ctx.feed", false);
        pub.publish("me.ctx.feed", 1).get(5, TimeUnit.SECONDS);
        EventsMessage first = q.poll(5, TimeUnit.SECONDS);
        assertNotNull(first);
        assertTrue(first.seq() > 0);
        // a raw publish sent twice with one id is acknowledged twice and published once
        try (RawSocket raw = RawSocket.open(ws(), "http://blotter.test")) {
            raw.send("{\"t\":\"hello\",\"v\":1,\"client\":\"raw\",\"token\":\"" + ivy + "\"}");
            assertEquals("welcome", raw.next("welcome").path("t").asText());
            raw.send("{\"t\":\"pub\",\"id\":\"dup-1\",\"topic\":\"me.ctx.feed\",\"data\":2,\"time\":1}");
            raw.send("{\"t\":\"pub\",\"id\":\"dup-1\",\"topic\":\"me.ctx.feed\",\"data\":2,\"time\":1}");
            assertEquals("dup-1", raw.next("ok").path("id").asText());
            assertEquals("dup-1", raw.next("ok").path("id").asText());
            raw.send("{\"t\":\"sub\",\"id\":1,\"topic\":\"me.ctx.feed\",\"after\":{\"me\":{\"epoch\":null,\"seq\":" + first.seq() + "}}}");
            JsonNode subd = raw.next("subd");
            assertTrue(subd.path("recovered").asBoolean(), subd.toString());
            JsonNode replayed = raw.next("msg");
            assertTrue(replayed.path("replayed").asBoolean());
            assertEquals(2, replayed.path("data").asInt());
            raw.send("{\"t\":\"req\",\"id\":\"r1\",\"topic\":\"me.ctx.q\",\"data\":null,\"ttl\":1000}");
            assertEquals("no.responder", raw.next("res").path("error").path("code").asText());
            raw.send("{\"t\":\"ping\",\"ts\":42}");
            assertEquals(42, raw.next("pong").path("ts").asLong());
        }
        assertEquals(2, q.poll(5, TimeUnit.SECONDS).data().asInt());
        assertNull(q.poll(300, TimeUnit.MILLISECONDS), "published once");
    }

    @Test
    void serverSentEventsTransport() throws Exception {
        String kim = ticket("kim", List.of("trader"), List.of());
        URI stream = URI.create("http://127.0.0.1:" + ports.publicPort() + "/events/stream");
        String body = "{\"hello\":{\"t\":\"hello\",\"v\":1,\"client\":\"sse-test\"},\"subs\":[{\"t\":\"sub\",\"id\":1,\"topic\":\"me.ctx.>\"}]}";
        try (SseStream s = SseStream.open(http, stream, "http://risk.test", kim, body)) {
            assertEquals(200, s.status);
            String session = s.next("welcome").path("session").asText();
            assertEquals(1, s.next("subd").path("id").asInt());
            EventsClient blotter = connected("http://blotter.test", kim);
            BlockingQueue<EventsMessage> wsQ = listen(blotter, "me.ctx.>", false);
            blotter.publish("me.ctx.instrument", Map.of("id", "CAD-IRS-5Y"), "instrument", "instrument").get(5, TimeUnit.SECONDS);
            JsonNode m = s.next("msg");
            assertEquals("CAD-IRS-5Y", m.path("data").path("id").asText(), "a WebSocket publish reaches a stream of the same person");
            assertEquals("blotter", m.path("source").asText());
            wsQ.poll(5, TimeUnit.SECONDS);
            String pub = "[{\"t\":\"pub\",\"id\":\"sse-p1\",\"topic\":\"me.ctx.book\",\"data\":{\"id\":\"B1\"},\"time\":1}]";
            assertEquals(202, send(session, "http://risk.test", pub).statusCode());
            assertEquals("sse-p1", s.next("ok").path("id").asText());
            EventsMessage heard = wsQ.poll(5, TimeUnit.SECONDS);
            assertNotNull(heard, "a stream's publish reaches the person's WebSocket");
            assertEquals("risk-card", heard.source(), "the source is the stream's application");
            assertEquals(403, send(session, "http://blotter.test", pub).statusCode(), "a send from another origin");
            assertEquals(404, send("s-unknown", "http://risk.test", pub).statusCode());
            try (SseStream bob = SseStream.open(http, stream, "http://risk.test", ticket("bob2", List.of("trader"), List.of()), body)) {
                bob.next("subd");
                assertEquals(202, send(session, "http://risk.test", "[{\"t\":\"pub\",\"id\":\"sse-p2\",\"topic\":\"me.ctx.x\",\"data\":1,\"time\":1}]")
                        .statusCode());
                assertTrue(bob.silent("msg", 300), "another person's stream hears nothing");
            }
            assertNull(s.mismatch, "every event is named by its frame's type");
        }
        try (SseStream refused = SseStream.open(http, stream, "http://nowhere.test", kim, body)) {
            assertEquals(403, refused.status, "an unregistered origin");
        }
        try (SseStream key = SseStream.open(http, stream, "http://risk.test", "not-a-token-and-not-a-key", body)) {
            assertEquals(401, key.status, "a bearer that is not a signed token is a key, checked and counted at once");
        }
        try (SseStream bad = SseStream.open(http, stream, "http://risk.test", "eyJhbGciOiJIUzI1NiJ9.e30.c2ln", body)) {
            assertEquals("auth.required", bad.next("bye").path("code").asText());
            long until = System.currentTimeMillis() + 5000;
            while (!bad.ended && System.currentTimeMillis() < until) {
                Thread.sleep(50);
            }
            assertTrue(bad.ended, "the stream ends after the bye");
        }
    }

    private HttpResponse<String> send(String session, String origin, String frames) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ports.publicPort() + "/events/send")).header("Events-Session", session)
                .header("Origin", origin).header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(frames)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void adminHealthMetricsAndNoSecretsInLogs(CapturedOutput output) throws Exception {
        String jack = ticket("jack", List.of("trader"), List.of("fx"));
        EventsClient c = connected("http://blotter.test", jack);
        c.publish("group.fx.ctx.pick", Map.of("m", MARK)).get(5, TimeUnit.SECONDS);
        c.publish("group.fx.open.note", Map.of("visible", "yes")).get(5, TimeUnit.SECONDS);
        int admin = ports.adminPort();
        int pub = ports.publicPort();
        assertEquals(404, httpCall("GET", pub, "/admin/api/v1/overview", null, null).statusCode(), "no admin on the public port");
        assertEquals(404, httpCall("GET", pub, "/actuator/prometheus", null, null).statusCode());
        assertEquals(404, httpCall("GET", admin, "/health", null, null).statusCode(), "the admin port serves admin only");
        assertEquals("{\"status\":\"UP\"}", httpCall("GET", pub, "/health", null, null).body());
        assertEquals(401, httpCall("GET", admin, "/admin/api/v1/connections", null, null).statusCode());
        assertEquals(401, httpCall("POST", admin, "/admin/api/v1/session", null, "{\"key\":\"wrong\"}").statusCode());
        HttpResponse<String> s = httpCall("POST", admin, "/admin/api/v1/session", null, "{\"key\":\"admin-key-0123456789-0123456789abcdef\"}");
        assertEquals(204, s.statusCode());
        String cookie = s.headers().firstValue("Set-Cookie").orElseThrow();
        assertTrue(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), cookie);
        String session = cookie.substring(0, cookie.indexOf(';'));
        HttpResponse<String> conns = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + admin + "/admin/api/v1/connections"))
                .header("Cookie", session).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(conns.body().contains("\"app\":\"blotter\""), conns.body());
        HttpResponse<String> tail = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + admin + "/admin/api/v1/tail"))
                .header("Cookie", session).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(tail.body().contains("\"$masked\":true"), "data masked by default");
        assertTrue(tail.body().contains("\"visible\":\"yes\""), "an unmaskable topic shows its data");
        assertFalse(tail.body().contains(MARK));
        assertFalse(tail.body().contains("jack"), "people are hashed in the tail");
        HttpResponse<String> test = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + admin + "/admin/api/v1/rules/test"))
                .header("Cookie", session).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"kind\":\"person\",\"roles\":\"trader\",\"groups\":\"fx\",\"action\":\"publish\",\"topic\":\"group.fx.ctx.x\"}"))
                .build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(JSON.readTree(test.body()).path("allowed").asBoolean(), test.body());
        HttpResponse<String> health = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + admin + "/admin/api/v1/health"))
                .header("Cookie", session).build(), HttpResponse.BodyHandlers.ofString());
        for (String comp : List.of("transport", "fanout", "tokens", "rules", "channels", "switches", "applications", "audit")) {
            assertTrue(health.body().contains("\"component\":\"" + comp + "\""), comp);
        }
        HttpResponse<String> page = httpCall("GET", admin, "/admin/", null, null);
        assertEquals(200, page.statusCode());
        assertTrue(page.headers().firstValue("Content-Security-Policy").orElse("").contains("script-src 'self'"));
        assertFalse(page.body().contains("<script>"), "no inline script");
        assertFalse(page.body().contains("http://") || page.body().contains("https://"), "no outside address on the admin page");
        HttpResponse<String> promRes = httpCall("GET", admin, "/actuator/prometheus", null, null);
        String prom = promRes.body();
        assertTrue(prom.contains("drishti_events_publish_total"), "metrics: " + promRes.statusCode() + " " + prom.substring(0, Math.min(300, prom.length())));
        assertTrue(prom.contains("drishti_events_delivery_latency"));

        String logs = output.getAll();
        String audit;
        try (Stream<Path> files = Files.list(data.resolve("data/audit"))) {
            audit = files.map(p -> {
                try {
                    return Files.readString(p);
                } catch (java.io.IOException e) {
                    throw new IllegalStateException(e);
                }
            }).reduce("", String::concat);
        }
        assertTrue(audit.contains("\"event\":\"connect\"") && audit.contains("\"event\":\"ticket\"") && audit.contains("\"event\":\"admin.signin\""));
        for (String secret : List.of(MARK, jack, "blotter-app-key-0123456789-0123456789abcdef", "runner-svc-key-0123456789-0123456789abcdef", "admin-key-0123456789-0123456789abcdef",
                "ticket-secret-0123456789-0123456789", session.substring(session.indexOf('=') + 1))) {
            assertFalse(logs.contains(secret), "a secret or payload in the logs");
            assertFalse(audit.contains(secret), "a secret or payload in the audit");
        }
    }
}
