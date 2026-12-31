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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.ash.drishtiplatform.events.config.Ports;

/** No error answer of either port carries a stack trace, a class name or a path of the server, whatever the caller accepts. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT, classes = EventsApplication.class, properties = {
    "drishti.events.public.port=19658", "drishti.events.public.address=127.0.0.1", "drishti.events.admin.port=19659",
    "drishti.events.allow-insecure=true", "drishti.events.rules-check-seconds=0",
    "drishti.events.apps[0].id=blotter", "drishti.events.apps[0].origins[0]=http://blotter.test", "drishti.events.apps[0].key-env=EA_BLOTTER_KEY",
    "EA_BLOTTER_KEY=ea-blotter-key-0123456789abcdef0123"})
@Import(ErrorAnswersTest.Failing.class)
class ErrorAnswersTest {

    private static final String KEY = "Authorization: Bearer ea-blotter-key-0123456789abcdef0123";
    private static final String SECRET = "/srv/secret/place/keys.txt";
    private static final String JSON = "Content-Type: application/json";

    /** Endpoints that fail in a way nothing handles. */
    @TestConfiguration(proxyBeanMethods = false)
    @Import(Boom.class)
    static class Failing {
    }

    @RestController
    static class Boom {
        @GetMapping("/test/boom")
        String boom() {
            throw new IllegalStateException("cannot read " + SECRET);
        }
    }

    private static Path data;

    @Autowired
    private Ports ports;

    @DynamicPropertySource
    static void paths(DynamicPropertyRegistry r) throws Exception {
        data = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "drishti-events-errors").resolve("data");
        r.add("drishti.events.data-dir", data::toString);
    }

    private void clean(int port, int status, String method, String target, String body, String... headers) throws Exception {
        for (String accept : new String[] {"Accept: application/json", "Accept: text/html"}) {
            String[] all = java.util.Arrays.copyOf(headers, headers.length + 1);
            all[headers.length] = accept;
            RawHttp.Answer a = RawHttp.call(port, method, target, all, body == null ? null : body.getBytes(StandardCharsets.UTF_8));
            String what = method + " " + target + " " + accept + " -> " + a.status() + "\n" + a.body();
            if (accept.endsWith("json")) {
                assertEquals(status, a.status(), what);
            } else {
                assertTrue(a.status() >= 400, what); // a page is not offered: the refusal may be 406 instead
            }
            for (String leak : List.of("Exception", "\tat ", "com.ash", "org.spring", "org.apache", "jakarta.", "java.", "tools.jackson", "Tomcat",
                    "secret", "cannot read", "/home/", data.getParent().toString(), System.getProperty("user.dir"))) {
                assertFalse(a.body().contains(leak), leak + " in " + what);
            }
        }
    }

    @Test
    void anUnhandledFailureSaysOnlyThatItFailed() throws Exception {
        clean(ports.publicPort(), 500, "GET", "/test/boom", null);
    }

    @Test
    void refusedRequestsNameNothingInside() throws Exception {
        int p = ports.publicPort();
        clean(p, 400, "POST", "/api/v1/tickets", "{not json", JSON, KEY);
        clean(p, 400, "POST", "/api/v1/tickets", "[1]", JSON, KEY);
        clean(p, 401, "POST", "/api/v1/tickets", "{}", JSON);
        clean(p, 401, "GET", "/api/v1/me/switches", null);
        clean(p, 404, "GET", "/nothing/here", null);
        clean(p, 405, "DELETE", "/api/v1/tickets", null);
        clean(p, 415, "POST", "/api/v1/tickets", "x", "Content-Type: text/plain", KEY);
        clean(p, 400, "GET", "/api/%2e%2e/x", null);
        clean(ports.adminPort(), 401, "GET", "/admin/api/v1/health", null);
        clean(ports.adminPort(), 404, "GET", "/api/v1/tickets", null);
    }
}
