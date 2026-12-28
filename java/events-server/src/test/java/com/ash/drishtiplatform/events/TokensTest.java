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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Jwks;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TicketService;
import com.ash.drishtiplatform.events.security.TokenVerifier;

class TokensTest {

    private static final long NOW = 1_800_000_000_000L;

    private static EventsProperties.Oidc oidc(Path jwks) {
        return new EventsProperties.Oidc(true, "https://idp.test", "drishti-events", "", jwks.toString(), "sub", "realm_access.roles", "groups", 30, 60);
    }

    @Test
    void oidcTokensRsaAndEc(@TempDir Path dir) throws Exception {
        TestTokens t = new TestTokens();
        Path f = dir.resolve("jwks.json");
        Files.writeString(f, t.jwks());
        TicketService tickets = new TicketService("x".repeat(32), 300_000, () -> NOW);
        TokenVerifier v = new TokenVerifier(oidc(f), new Jwks("", f, 3_600_000, () -> NOW), tickets, true, () -> NOW);
        long exp = NOW / 1000 + 600;
        Principal p = v.verify(t.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", List.of("x", "drishti-events"), "sub", "alice",
                "realm_access", Map.of("roles", List.of("trader")), "groups", "fx rates", "exp", exp)));
        assertEquals("oidc:alice", p.personKey());
        assertTrue(p.roles().contains("trader"));
        assertTrue(p.groups().contains("rates"));
        assertEquals("oidc:bob", v.verify(t.token("ES256", "ec1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", "bob", "exp", exp)))
                .personKey());
        assertEquals("the token's issuer is not the configured one", assertThrows(AuthException.class,
                () -> v.verify(t.token("RS256", "rsa1", Map.of("iss", "https://evil.test", "aud", "drishti-events", "sub", "a", "exp", exp)))).getMessage());
        assertEquals("auth.expired", assertThrows(AuthException.class,
                () -> v.verify(t.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", "a", "exp", NOW / 1000 - 60)))).code());
        assertThrows(AuthException.class, () -> v.verify(t.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "other", "sub", "a", "exp", exp))));
        TestTokens other = new TestTokens();
        assertThrows(AuthException.class, () -> v.verify(other.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", "a",
                "exp", exp))), "signed by another key");
        String forged = t.token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", "a", "exp", exp));
        String[] parts = forged.split("\\.");
        String none = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes()) + "." + parts[1] + ".";
        assertThrows(AuthException.class, () -> v.verify(none), "alg none is refused");
    }

    @Test
    void tickets() throws Exception {
        long[] now = {NOW};
        TicketService s = new TicketService("y".repeat(40), 300_000, () -> now[0]);
        TokenVerifier v = new TokenVerifier(new EventsProperties.Oidc(false, "", "", "", "", "sub", "roles", "groups", 30, 60), null, s, true, () -> now[0]);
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
        assertThrows(AuthException.class, () -> new TokenVerifier(new EventsProperties.Oidc(false, "", "", "", "", "sub", "roles", "groups", 30, 60), null, s,
                false, () -> NOW).verify(s.mint("a", "r", "u", List.of(), List.of()).token()), "tickets off");
    }

    @Test
    void registryOrigins() {
        var app = new EventsProperties.App("blotter", List.of("https://Blotter.example.org:443", "http://127.0.0.1:18511"), "K", "default");
        Registry r = new Registry(List.of(app), List.of(new EventsProperties.Service("runner", "S")), n -> Map.of("K", "app-key", "S", "svc-key").get(n));
        assertEquals("blotter", r.appForOrigin("https://blotter.example.org").id());
        assertEquals("blotter", r.appForOrigin("http://127.0.0.1:18511").id());
        assertEquals(null, r.appForOrigin("http://127.0.0.1:18512"));
        assertEquals(null, r.appForOrigin("null"));
        assertEquals("blotter", r.appByKey("app-key").id());
        assertEquals(null, r.appByKey("app-key "));
        assertEquals("runner", r.serviceByKey("svc-key").name());
        assertThrows(IllegalArgumentException.class, () -> new Registry(List.of(new EventsProperties.App("x", List.of("https://*.example.org"), "", "d")),
                List.of(), n -> null));
    }
}
