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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import com.ash.drishtiplatform.events.config.ClientAddress;
import com.ash.drishtiplatform.events.admin.AdminAuth;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.config.PortGuard;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.OidcTokens;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.transport.ConnectionCounts;
import com.ash.drishtiplatform.events.transport.RateLimiter;

/** The security checks of docs/SECURITY_CHECKS.md that need no server: key lengths, realm names, the rate limiter, the JWKS read. */
class SecurityUnitTest {

    private static final String GOOD_KEY = "k".repeat(32);

    private static EventsProperties props(Map<String, String> m) {
        return new Binder(new MapConfigurationPropertySource(m)).bindOrCreate("drishti.events", EventsProperties.class);
    }

    private static Registry registry(Map<String, String> settings, Map<String, String> env) {
        EventsProperties p = props(settings);
        return new Registry(p.apps(), p.services(), env::get);
    }

    @Test
    void keysShorterThan32CharactersAreRefusedAtStart() {
        Map<String, String> app = Map.of("drishti.events.apps[0].id", "blotter", "drishti.events.apps[0].origins[0]", "https://b.test",
                "drishti.events.apps[0].key-env", "B_KEY");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> registry(app, Map.of("B_KEY", "short-key-123")));
        assertTrue(e.getMessage().contains("B_KEY") && !e.getMessage().contains("short-key-123"), "names the variable, never the key: " + e.getMessage());
        assertDoesNotThrow(() -> registry(app, Map.of("B_KEY", GOOD_KEY)));
        Map<String, String> svc = Map.of("drishti.events.services[0].name", "runner", "drishti.events.services[0].key-env", "R_KEY");
        assertThrows(IllegalArgumentException.class, () -> registry(svc, Map.of("R_KEY", "x".repeat(31))));
        assertDoesNotThrow(() -> registry(svc, Map.of("R_KEY", GOOD_KEY)));
        EventsProperties.Admin admin = props(Map.of()).admin();
        assertThrows(IllegalArgumentException.class, () -> new AdminAuth(admin, "admin-key-1", null, false, System::currentTimeMillis));
        assertDoesNotThrow(() -> new AdminAuth(admin, GOOD_KEY, null, false, System::currentTimeMillis));
    }

    @Test
    void realmNamesAreCheckedAndTheServersOwnRealmsAreReserved() {
        for (String bad : List.of("oidc", "service", "Desk Team", "desk:a", "", "a".repeat(65))) {
            Map<String, String> m = new HashMap<>(Map.of("drishti.events.apps[0].id", "blotter", "drishti.events.apps[0].origins[0]", "https://b.test"));
            m.put("drishti.events.apps[0].realm", bad);
            assertThrows(IllegalArgumentException.class, () -> registry(m, Map.of()), "realm '" + bad + "'");
        }
        for (String good : List.of("default", "desk", "risk-desk.ny_1")) {
            assertDoesNotThrow(() -> registry(Map.of("drishti.events.apps[0].id", "blotter", "drishti.events.apps[0].origins[0]", "https://b.test",
                    "drishti.events.apps[0].realm", good), Map.of()));
        }
    }

    @Test
    void theRateLimiterIsSafeWhenSeveralThreadsShareIt() throws Exception {
        RateLimiter r = new RateLimiter(1, 100, 0);
        AtomicInteger allowed = new AtomicInteger();
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        for (int t = 0; t < 8; t++) {
            pool.submit(() -> {
                go.await();
                for (int i = 0; i < 20_000; i++) {
                    if (r.take(0)) {
                        allowed.incrementAndGet();
                    }
                }
                return null;
            });
        }
        go.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
        assertEquals(100, allowed.get(), "exactly the burst is allowed at one instant, whatever the threads");
    }

    @Test
    void anUnreachableIdentityProviderIsAskedAgainOnlyAfterAPause() throws Exception {
        EventsProperties.Oidc s = new EventsProperties.Oidc(true, "https://idp.test", "drishti-events", "https://idp.test/jwks", "sub", "roles",
                "groups", 60, 60);
        AtomicInteger fetches = new AtomicInteger();
        long[] now = {1_800_000_000_000L};
        TestTokens idp = new TestTokens();
        boolean[] down = {false};
        OidcTokens check = new OidcTokens(s, false, () -> now[0], uri -> {
            fetches.incrementAndGet();
            if (down[0]) {
                throw new IOException("down");
            }
            return idp.jwks();
        });
        String token = idp.person("alice", List.of(), List.of(), now[0] / 1000 + 100_000);
        check.check(token);
        down[0] = true;
        now[0] += 3_601_000;                                            // the keys are due: the old ones serve while the provider is down
        for (int i = 0; i < 20; i++) {
            check.check(token);
        }
        assertEquals(2, fetches.get(), "twenty tokens while the provider is down ask it once");
        now[0] += 4_000;
        check.check(token);
        assertEquals(2, fetches.get(), "still within the first pause (5 s)");
        now[0] += 1_100;
        check.check(token);
        assertEquals(3, fetches.get(), "asked again after the pause");
        now[0] += 5_100;
        check.check(token);
        assertEquals(3, fetches.get(), "with keys held the pause doubles after each failure in a row");
    }

    @Test
    void theJwksReadStopsAtItsCap() throws Exception {
        AtomicLong written = new AtomicLong();
        CountDownLatch done = new CountDownLatch(1);
        com.sun.net.httpserver.HttpServer server = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newSingleThreadExecutor());
        server.createContext("/jwks", x -> {
            try {
                x.sendResponseHeaders(200, 0);
                OutputStream out = x.getResponseBody();
                byte[] chunk = new byte[64 * 1024];
                java.util.Arrays.fill(chunk, (byte) ' ');
                for (int i = 0; i < 1024; i++) {
                    out.write(chunk);
                    written.addAndGet(chunk.length);
                }
                out.close();
            } catch (IOException e) {
                // the client stopped reading: expected
            } finally {
                done.countDown();
                x.close();
            }
        });
        server.start();
        try {
            EventsProperties.Oidc s = new EventsProperties.Oidc(true, "https://idp.test", "drishti-events",
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks", "sub", "roles", "groups", 60, 60);
            OidcTokens check = new OidcTokens(s, true, System::currentTimeMillis);
            String token = new TestTokens().person("alice", List.of(), List.of(), System.currentTimeMillis() / 1000 + 300);
            assertThrows(AuthException.class, () -> check.check(token));
            assertTrue(check.lastError() != null && check.lastError().contains("1 MB"), String.valueOf(check.lastError()));
            done.await(10, TimeUnit.SECONDS);
            assertTrue(written.get() < 24L * 1024 * 1024, "the server could write only about the cap before the read stopped: " + written.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void onlyPlainPathsAreInterpreted() {
        for (String ok : List.of("/", "/events", "/admin/", "/admin/api/v1/overview", "/admin/vendor/drishti-elements/4.2.1/drishti-elements.js",
                "/api/v1/me/switches")) {
            assertTrue(PortGuard.plain(ok), ok);
        }
        for (String bad : List.of("", "admin", "/%61dmin/", "/admin;x/", "/a/../admin", "/./admin", "/admin/.", "//admin", "/admin//x", "/admin\\x",
                "/a b", "/\u00e9")) {
            assertTrue(!PortGuard.plain(bad), bad);
        }
        assertTrue(PortGuard.isAdminPath("/admin") && PortGuard.isAdminPath("/admin/x") && PortGuard.isAdminPath("/actuator/prometheus"));
        assertTrue(!PortGuard.isAdminPath("/administrator") && !PortGuard.isAdminPath("/actuators") && !PortGuard.isAdminPath("/events"));
    }

    @Test
    void connectionCapsAreTakenAtomically() throws Exception {
        ConnectionCounts counts = new ConnectionCounts(50, 50, 1000, 3);
        AtomicInteger pending = new AtomicInteger();
        AtomicInteger signed = new AtomicInteger();
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        for (int t = 0; t < 16; t++) {
            pool.submit(() -> {
                go.await();
                for (int i = 0; i < 100; i++) {
                    if (counts.tryPending("10.0.0.1")) {
                        pending.incrementAndGet();
                    }
                    if (counts.trySigned("realm:alice") == null) {
                        signed.incrementAndGet();
                    }
                }
                return null;
            });
        }
        go.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
        assertEquals(50, pending.get());
        assertEquals(3, signed.get(), "one person never passes the cap, however many hellos race");
        assertEquals("person", counts.trySigned("realm:alice"));
        assertEquals(null, counts.trySigned("realm:bob"));
        counts.releaseSigned("realm:alice");
        assertEquals(null, counts.trySigned("realm:alice"), "a released place can be taken again");
        assertEquals(4, counts.signed(), "alice 3 and bob 1");
        ConnectionCounts server = new ConnectionCounts(1, 1, 2, 10);
        assertEquals(null, server.trySigned(null));
        assertEquals(null, server.trySigned("r:a"));
        assertEquals("server", server.trySigned("r:b"));
    }

    @Test
    void keyAttemptsPauseAnAddressForTheRestOfTheWindow() {
        long[] now = {1_000};
        KeyAttempts a = new KeyAttempts(3, 10_000, () -> now[0]);
        for (int i = 0; i < 3; i++) {
            assertTrue(!a.blocked("10.0.0.1"));
            a.failed("10.0.0.1");
        }
        assertTrue(a.blocked("10.0.0.1"));
        assertTrue(!a.blocked("10.0.0.2"), "another address is not paused");
        now[0] += 9_999;
        assertTrue(a.blocked("10.0.0.1"));
        now[0] += 1;
        assertTrue(!a.blocked("10.0.0.1"), "the window has ended");
        a.failed("10.0.0.1");
        assertTrue(!a.blocked("10.0.0.1"), "a new window starts with one failure");
    }

    @Test
    void pastTheTableUntrackedAddressesShareOneCount() {
        long[] now = {1_000};
        KeyAttempts a = new KeyAttempts(3, 60_000, () -> now[0]);
        for (int i = 0; i < KeyAttempts.MAX_ADDRESSES; i++) {
            String addr = "10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255);
            for (int k = 0; k < 3; k++) {
                a.failed(addr);
            }
        }
        assertTrue(a.blocked("10.0.0.5"), "a tracked address stays paused");
        assertTrue(!a.blocked("192.0.2.1"), "nothing counted past the table yet");
        for (int k = 0; k < 3; k++) {
            a.failed("192.0.2." + k);
        }
        assertTrue(a.blocked("192.0.2.200"), "untracked addresses share one count");
        now[0] += 60_000;
        assertTrue(!a.blocked("192.0.2.200"), "the shared window ends too");
        assertTrue(a.size() <= KeyAttempts.MAX_ADDRESSES);
    }

    @Test
    void silentSocketsOfOneAddressDoNotTakeEveryPendingPlace() {
        ConnectionCounts counts = new ConnectionCounts(4, 2, 100, 10);
        assertTrue(counts.tryPending("10.0.0.1"));
        assertTrue(counts.tryPending("10.0.0.1"));
        assertTrue(!counts.tryPending("10.0.0.1"), "one address has its share");
        assertTrue(counts.tryPending("10.0.0.2"), "another still signs in");
        counts.releasePending("10.0.0.1");
        assertTrue(counts.tryPending("10.0.0.1"));
        assertEquals(3, counts.pending());
    }

    @Test
    void oneSlash48ChangingItsSlash64DoesNotTakeEveryPendingPlace() {
        ConnectionCounts counts = new ConnectionCounts(200, 50, 100, 10);
        int taken = 0;
        for (int i = 0; i < 1_000; i++) {
            if (counts.tryPending("2001:db8:1:" + Integer.toHexString(i) + "::1")) {
                taken++;
            }
        }
        assertEquals(100, taken, "half of the places");
        assertTrue(counts.tryPending("2001:db8:2::1"), "another /48 still signs in");
        assertTrue(counts.tryPending("10.0.0.1"), "and an IPv4 caller");
        counts.releasePending("2001:db8:1:0::1");
        assertTrue(counts.tryPending("2001:db8:1:ffff::1"), "a place given back is free for the /48 again");
        assertTrue(!counts.tryPending("2001:db8:1:fffe::1"));
    }

    @Test
    void ipv6AddressesAreCountedPerSlash64() {
        KeyAttempts a = new KeyAttempts(3, 60_000, () -> 1_000);
        a.failed("2001:db8:1:2::1");
        a.failed("2001:db8:1:2:aaaa::2");
        a.failed("2001:db8:1:2:ffff:ffff:ffff:ffff");
        assertTrue(a.blocked("2001:db8:1:2::99"), "one /64 is one count");
        assertTrue(a.blocked("[2001:db8:1:2::7]"), "the bracketed form too");
        assertTrue(!a.blocked("2001:db8:1:3::1"), "the next /64 is another count");
        assertTrue(!a.blocked("10.0.0.1"));
    }

    @Test
    void oneSlash48ChangingItsSlash64IsPausedAtTheSlash48AndNobodyElseIs() {
        long[] now = {1_000};
        KeyAttempts a = new KeyAttempts(3, 60_000, () -> now[0]);
        int allowed = 0;
        for (int i = 0; i <= KeyAttempts.MAX_ADDRESSES; i++) {
            String addr = "2001:db8:1:" + Integer.toHexString(i) + "::1";
            if (!a.blocked(addr)) {
                allowed++;
                a.failed(addr);
            }
        }
        assertEquals(3 * KeyAttempts.GROUP_FACTOR, allowed);
        assertTrue(a.blocked("2001:db8:1:ffff::1"), "a /64 of that /48 never seen is paused too");
        assertEquals(allowed, a.size(), "the /48 cannot fill the table");
        assertTrue(!a.blocked("2001:db8:2::1"), "another /48");
        assertTrue(!a.blocked("10.0.0.1"), "an IPv4 caller");
        now[0] += 60_000;
        assertTrue(!a.blocked("2001:db8:1:ffff::1"), "the window of the /48 ends too");
    }

    @Test
    void anApplicationThatRequiresIdTokensMustNameTheirAudience() {
        Map<String, String> m = new HashMap<>(Map.of("drishti.events.apps[0].id", "console", "drishti.events.apps[0].origins[0]", "https://c.test",
                "drishti.events.apps[0].require-id-token", "true"));
        assertThrows(IllegalArgumentException.class, () -> registry(m, Map.of()));
        m.put("drishti.events.apps[0].id-token-audience", "drishti-console");
        assertDoesNotThrow(() -> registry(m, Map.of()));
    }

    @Test
    void adminSpellingsAreOneSide() {
        for (String p : List.of("/Admin", "/ADMIN/", "/aDmIn/api/v1/overview", "/Actuator/prometheus")) {
            assertTrue(PortGuard.isAdminPath(p), p);
        }
        for (String bad : List.of("/admin.", "/admin./x", "/actuator.", "/a/b.", "/admin/index.html.")) {
            assertTrue(!PortGuard.plain(bad), bad);
        }
        assertTrue(PortGuard.plain("/admin/vendor/drishti-elements/4.2.1/x.js"), "dots inside a segment are fine");
    }

    @Test
    void forwardedAddressesAreReadOnlyFromTrustedProxies() {
        ClientAddress none = new ClientAddress(List.of());
        assertEquals("10.0.0.5", none.resolve("10.0.0.5", List.of("203.0.113.9")), "by default no header is read");
        ClientAddress c = new ClientAddress(List.of("10.0.0.5", "10.1.0.0/16", "fd00::/8"));
        assertEquals("198.51.100.7", c.resolve("198.51.100.7", List.of("203.0.113.9")), "an unlisted peer is the client");
        assertEquals("203.0.113.9", c.resolve("10.0.0.5", List.of("203.0.113.9")));
        assertEquals("203.0.113.9", c.resolve("10.0.0.5", List.of("1.2.3.4, 203.0.113.9, 10.1.2.3")), "what the client wrote is never reached");
        assertEquals("203.0.113.9", c.resolve("10.0.0.5", List.of("1.2.3.4", "203.0.113.9:5123")), "several header lines; a port is dropped");
        assertEquals("10.0.0.5", c.resolve("10.0.0.5", List.of()), "no header: the proxy");
        assertEquals("10.0.0.5", c.resolve("10.0.0.5", List.of("evil.example.org")), "never a name");
        assertEquals("10.1.0.9", c.resolve("10.0.0.5", List.of("junk, 10.1.0.9")), "the nearest known hop");
        assertEquals("10.1.0.9", c.resolve("10.0.0.5", List.of("10.1.0.9")), "all listed: the leftmost");
        assertEquals(java.net.InetAddress.ofLiteral("2001:db8::1").getHostAddress(), c.resolve("fd00::1", List.of("[2001:db8::1]:443")));
    }

    @Test
    void trustedProxiesMustBeAddressesOrRanges() {
        for (String bad : List.of("proxy.example.org", "10.0.0.0/0", "10.0.0.0/33", "10.0.0/8", "1", "fd00::/x")) {
            assertThrows(IllegalStateException.class, () -> new ClientAddress(List.of(bad)), bad);
        }
    }

    @Test
    void forwardedProtoIsBelievedOnlyFromTrustedProxies() {
        assertFalse(new ClientAddress(List.of()).forwardedHttps("127.0.0.1", List.of("https")), "by default no header is read");
        ClientAddress c = new ClientAddress(List.of("10.0.0.5"));
        assertFalse(c.forwardedHttps("198.51.100.7", List.of("https")), "an unlisted peer");
        assertTrue(c.forwardedHttps("10.0.0.5", List.of("https")));
        assertFalse(c.forwardedHttps("10.0.0.5", List.of("https, http")), "the proxy's own value counts");
        assertFalse(c.forwardedHttps("10.0.0.5", List.of()));
    }
}
