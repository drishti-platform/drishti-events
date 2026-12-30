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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.ash.drishtiplatform.events.config.Ports;

/** A running server that trusts the loopback as its proxy: each forwarded client has its own wrong-key count and audit address. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT, classes = EventsApplication.class, properties = {
    "drishti.events.public.port=19654", "drishti.events.public.address=127.0.0.1", "drishti.events.admin.port=19655",
    "drishti.events.allow-insecure=true", "drishti.events.rules-check-seconds=0", "drishti.events.trusted-proxies=127.0.0.1",
    "drishti.events.limits.key-failures=3",
    "drishti.events.apps[0].id=blotter", "drishti.events.apps[0].origins[0]=http://blotter.test", "drishti.events.apps[0].key-env=TP_BLOTTER_KEY",
    "TP_BLOTTER_KEY=tp-blotter-key-0123456789abcdef0123", "drishti.events.admin.key-env=TP_ADMIN_KEY",
    "TP_ADMIN_KEY=tp-admin-key-0123456789abcdef0123456"})
class TrustedProxyTest {

    private static final String KEY = "tp-blotter-key-0123456789abcdef0123";
    private static final String ADMIN_KEY = "tp-admin-key-0123456789abcdef0123456";
    private static Path data;

    @Autowired
    private Ports ports;

    private final HttpClient http = HttpClient.newHttpClient();

    @DynamicPropertySource
    static void paths(DynamicPropertyRegistry r) throws Exception {
        data = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "drishti-events-proxy").resolve("data");
        r.add("drishti.events.data-dir", data::toString);
    }

    private int ticket(String forwardedFor, String key) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ports.publicPort() + "/api/v1/tickets"))
                .header("Content-Type", "application/json").header("X-Forwarded-For", forwardedFor).header("Authorization", "Bearer " + key)
                .POST(HttpRequest.BodyPublishers.ofString("{\"user\":\"alice\"}")).build(), HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    @Test
    void theAdminCookieIsSecureWhenTheListedProxyTerminatedTls() throws Exception {
        for (String proto : new String[] {"https", "http"}) {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ports.adminPort() + "/admin/api/v1/session"))
                    .header("Content-Type", "application/json").header("X-Forwarded-Proto", proto)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"key\":\"" + ADMIN_KEY + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(204, r.statusCode(), r.body());
            assertEquals("https".equals(proto), r.headers().firstValue("Set-Cookie").orElseThrow().contains("Secure"), proto);
        }
    }

    @Test
    void eachForwardedClientIsCountedAndAuditedOnItsOwn() throws Exception {
        for (int i = 0; i < 3; i++) {
            assertEquals(401, ticket("198.51.100." + i + ", 203.0.113.9", "wrong-key-" + i), "what stands left of the client changes nothing");
        }
        assertEquals(429, ticket("203.0.113.9", KEY), "that client is paused");
        assertEquals(200, ticket("203.0.113.10", KEY), "another client behind the same proxy is not");
        StringBuilder audit = new StringBuilder();
        try (var files = Files.list(data.resolve("audit"))) {
            for (Path f : files.toList()) {
                audit.append(Files.readString(f));
            }
        }
        assertTrue(audit.toString().contains("\"address\":\"203.0.113.9\""), audit.toString());
        assertTrue(audit.toString().contains("\"address\":\"203.0.113.10\""), audit.toString());
    }
}
