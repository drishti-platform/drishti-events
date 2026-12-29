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

/** A server that wants TLS and trusts another address as its proxy: the loopback's own word about https counts for nothing. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT, classes = EventsApplication.class, properties = {
    "drishti.events.public.port=19656", "drishti.events.public.address=127.0.0.1", "drishti.events.admin.port=19657",
    "drishti.events.allow-insecure=false", "drishti.events.rules-check-seconds=0", "drishti.events.trusted-proxies=192.0.2.1",
    "drishti.events.apps[0].id=blotter", "drishti.events.apps[0].origins[0]=http://blotter.test"})
class ForwardedProtoTest {

    @Autowired
    private Ports ports;

    @DynamicPropertySource
    static void paths(DynamicPropertyRegistry r) throws Exception {
        Path data = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "drishti-events-proto").resolve("data");
        r.add("drishti.events.data-dir", data::toString);
    }

    @Test
    void anUntrustedPeerSayingHttpsIsStillRefused() throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ports.publicPort() + "/events/stream"))
                        .header("Origin", "http://blotter.test").header("Content-Type", "application/json").header("X-Forwarded-Proto", "https")
                        .POST(HttpRequest.BodyPublishers.ofString("{}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(403, r.statusCode(), r.body());
        assertTrue(r.body().contains("https"), r.body());
    }
}
