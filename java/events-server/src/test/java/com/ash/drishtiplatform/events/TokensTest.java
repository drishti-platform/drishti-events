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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TicketService;
import com.ash.drishtiplatform.events.security.TokenVerifier;

class TokensTest {

    private static final long NOW = 1_800_000_000_000L;
    private static final String APP_KEY = "app-key-0123456789-0123456789abcdef";
    private static final String SVC_KEY = "svc-key-0123456789-0123456789abcdef";

    @Test
    void tickets() throws Exception {
        long[] now = {NOW};
        TicketService s = new TicketService("y".repeat(40), 300_000, () -> now[0]);
        TokenVerifier v = new TokenVerifier(null, s, true);
        TicketService.Ticket t = s.mint("blotter", "desk", "alice", List.of("trader"), List.of("fx"));
        Principal p = v.verify(t.token());
        assertEquals("desk:alice", p.personKey());
        assertEquals("blotter", p.app());
        assertEquals("ticket", p.via());
        TicketService foreign = new TicketService("z".repeat(40), 300_000, () -> now[0]);
        assertThrows(AuthException.class, () -> v.verify(foreign.mint("a", "desk", "alice", List.of(), List.of()).token()));
        now[0] += 301_000;
        assertEquals("auth.expired", assertThrows(AuthException.class, () -> v.verify(t.token())).code());
        assertThrows(AuthException.class, () -> v.verify("not.a.token"));
        assertThrows(AuthException.class, () -> new TokenVerifier(null, s, false).verify(s.mint("a", "r", "u", List.of(), List.of()).token()), "tickets off");
    }

    @Test
    void registryOrigins() {
        var app = new EventsProperties.App("blotter", List.of("https://Blotter.example.org:443", "http://127.0.0.1:18511"), "K", "default", List.of(), false, "");
        Registry r = new Registry(List.of(app), List.of(new EventsProperties.Service("runner", "S")), n -> Map.of("K", APP_KEY, "S", SVC_KEY).get(n));
        assertEquals("blotter", r.appForOrigin("https://blotter.example.org").id());
        assertEquals("blotter", r.appForOrigin("http://127.0.0.1:18511").id());
        assertEquals(null, r.appForOrigin("http://127.0.0.1:18512"));
        assertEquals(null, r.appForOrigin("null"));
        assertEquals("blotter", r.appByKey(APP_KEY).id());
        assertEquals(null, r.appByKey(APP_KEY + " "));
        assertEquals("runner", r.serviceByKey(SVC_KEY).name());
        assertThrows(IllegalArgumentException.class, () -> new Registry(List.of(new EventsProperties.App("x", List.of("https://*.example.org"), "", "d", List.of(), false, "")),
                List.of(), n -> null));
    }
}
