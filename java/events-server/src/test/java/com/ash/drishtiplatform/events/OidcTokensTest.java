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

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Jwt;
import com.ash.drishtiplatform.events.security.OidcTokens;
import com.ash.drishtiplatform.events.security.Principal;

/** The OIDC token check: RS256 only, keys from the configured JWKS only, iss, aud, exp and nbf with the skew, the person claim. */
class OidcTokensTest {

    private static final long NOW = 1_800_000_000_000L;
    private static final EventsProperties.Oidc SETTINGS = new EventsProperties.Oidc(true, "https://idp.test", "drishti-events",
            "https://idp.test/jwks", "sub", "realm_access.roles", "groups", 60, 60);

    private TestTokens idp;
    private final AtomicInteger fetches = new AtomicInteger();
    private final long[] now = {NOW};
    private OidcTokens check;

    @BeforeEach
    void setUp() throws Exception {
        idp = new TestTokens();
        check = new OidcTokens(SETTINGS, false, () -> now[0], uri -> {
            fetches.incrementAndGet();
            assertEquals("https://idp.test/jwks", uri.toString());
            return idp.jwks();
        });
    }

    private Map<String, Object> claims(Object... overrides) {
        Map<String, Object> c = new HashMap<>(Map.of("iss", "https://idp.test", "aud", List.of("other", "drishti-events"), "sub", "alice",
                "exp", NOW / 1000 + 600, "realm_access", Map.of("roles", List.of("trader")), "groups", "fx rates"));
        for (int i = 0; i < overrides.length; i += 2) {
            if (overrides[i + 1] == null) {
                c.remove((String) overrides[i]);
            } else {
                c.put((String) overrides[i], overrides[i + 1]);
            }
        }
        return c;
    }

    private String rs256(Map<String, Object> claims) throws Exception {
        return idp.token("RS256", "rsa1", claims);
    }

    private String refusal(String token) {
        return assertThrows(AuthException.class, () -> check.check(token)).getMessage();
    }

    @Test
    void aGoodTokenNamesThePersonWithRolesAndGroups() throws Exception {
        Principal p = check.check(rs256(claims()));
        assertEquals("oidc:alice", p.personKey());
        assertTrue(p.roles().contains("trader"));
        assertTrue(p.groups().contains("rates"));
        assertEquals(NOW + 600_000, p.expiresAt());
        assertEquals(1, check.size(), "only the RSA key of the JWKS is kept; the EC key is skipped");
    }

    @Test
    void onlyNamesThatAreOneTopicSegmentGateGroupChannelsAndRules() throws Exception {
        Principal p = check.check(rs256(claims("groups", List.of("fx", ">", "*", "fx.desk", "", 7, Map.of("a", 1), "rates-2"),
                "realm_access", Map.of("roles", List.of("trader", "desk.fx", "risk_viewer")))));
        assertEquals(java.util.Set.of("fx", "rates-2"), p.groups(), "a claimed wildcard, dotted name, number or object opens no channel");
        assertEquals(java.util.Set.of("trader", "risk_viewer"), p.roles());
        assertEquals(java.util.Set.of("fx", "rates"), check.check(rs256(claims("groups", "fx, rates"))).groups(), "names apart by commas or spaces");
        assertTrue(check.check(rs256(claims("groups", Map.of("fx", true)))).groups().isEmpty(), "an object is no names");
        assertTrue(check.check(rs256(claims("groups", 5))).groups().isEmpty(), "a number is no names");
        Principal none = check.check(rs256(claims("groups", null, "realm_access", null)));
        assertTrue(none.groups().isEmpty() && none.roles().isEmpty(), "no claims: the person's own channel only");
    }

    @Test
    void onlyRs256IsAccepted() throws Exception {
        String good = rs256(claims());
        String payload = good.split("\\.")[1];
        String none = TestTokens.b64("{\"alg\":\"none\",\"kid\":\"rsa1\"}".getBytes(StandardCharsets.UTF_8)) + "." + payload + ".";
        assertEquals("the token's algorithm is not accepted (only RS256)", refusal(none));
        // HS256 signed with the provider's public key as the secret (the classic confusion attack)
        String h = TestTokens.b64("{\"alg\":\"HS256\",\"kid\":\"rsa1\"}".getBytes(StandardCharsets.UTF_8));
        String hs = h + "." + payload + "." + TestTokens.b64(Jwt.hs256(idp.rsa.getPublic().getEncoded(), (h + "." + payload).getBytes(StandardCharsets.US_ASCII)));
        assertEquals("the token's algorithm is not accepted (only RS256)", refusal(hs));
        assertEquals("the token's algorithm is not accepted (only RS256)", refusal(idp.token("ES256", "ec1", claims())));
        assertEquals("the token's algorithm is not accepted (only RS256)", refusal(idp.token(Map.of("alg", "RS384", "kid", "rsa1"), claims())));
    }

    @Test
    void issuerAndAudienceMustBeTheConfiguredOnes() throws Exception {
        assertEquals("the token's issuer is not the configured one", refusal(rs256(claims("iss", "https://evil.test"))));
        assertEquals("the token's issuer is not the configured one", refusal(rs256(claims("iss", null))));
        assertEquals("the token is not for this audience", refusal(rs256(claims("aud", "other"))));
        assertEquals("the token is not for this audience", refusal(rs256(claims("aud", null))));
        assertEquals("oidc:alice", check.check(rs256(claims("aud", "drishti-events"))).personKey(), "aud as one string");
    }

    @Test
    void expiryAndNotBeforeWithTheSkew() throws Exception {
        AuthException expired = assertThrows(AuthException.class, () -> check.check(rs256(claims("exp", NOW / 1000 - 61))));
        assertEquals("auth.expired", expired.code());
        assertEquals("oidc:alice", check.check(rs256(claims("exp", NOW / 1000 - 30))).personKey(), "within the 60 s skew");
        assertEquals("the token has no expiry", refusal(rs256(claims("exp", null))));
        assertEquals("the token is not valid yet", refusal(rs256(claims("nbf", NOW / 1000 + 120))));
        assertEquals("oidc:alice", check.check(rs256(claims("nbf", NOW / 1000 + 30))).personKey(), "nbf within the skew");
    }

    @Test
    void anUnknownKeyIdFetchesTheKeysAgainAtMostOnceAMinute() throws Exception {
        check.check(rs256(claims()));
        assertEquals(1, fetches.get());
        String unknown = idp.token("RS256", "rotated", claims());
        assertEquals("the token's key is not one of the identity provider's keys", refusal(unknown));
        now[0] += 61_000;
        assertEquals("the token's key is not one of the identity provider's keys", refusal(unknown));
        assertEquals(2, fetches.get(), "fetched again once, after the pause");
        assertEquals("the token's key is not one of the identity provider's keys", refusal(unknown));
        assertEquals(2, fetches.get(), "not again within the minute");
    }

    @Test
    void withNoKeyYetTheProviderIsAskedAgainAfterTheFirstPauseEveryTime() throws Exception {
        AtomicInteger tries = new AtomicInteger();
        OidcTokens down = new OidcTokens(SETTINGS, false, () -> now[0], uri -> {
            tries.incrementAndGet();
            throw new java.io.IOException("down");
        });
        String token = rs256(claims());
        for (int i = 1; i <= 8; i++) {
            assertThrows(AuthException.class, () -> down.check(token));
            assertEquals(i, tries.get());
            now[0] += 5_000;
        }
    }

    @Test
    void keysInTheTokenAreNeverUsed() throws Exception {
        TestTokens attacker = new TestTokens();
        Map<String, Object> header = Map.of("alg", "RS256", "kid", "rsa1", "jku", "https://evil.test/jwks", "x5u", "https://evil.test/cert",
                "jwk", Frames.JSON.readTree(attacker.jwks()).path("keys").get(0));
        assertEquals("the token's signature does not match the identity provider's keys", refusal(attacker.token(header, claims())));
        assertEquals("the token has critical header parameters, which are not accepted",
                refusal(idp.token(Map.of("alg", "RS256", "kid", "rsa1", "crit", List.of("exp")), claims())));
    }

    @Test
    void aTamperedTokenIsRefused() throws Exception {
        String[] parts = rs256(claims()).split("\\.");
        String otherPayload = TestTokens.b64(Frames.text(Frames.JSON.valueToTree(claims("sub", "mallory"))).getBytes(StandardCharsets.UTF_8));
        assertEquals("the token's signature does not match the identity provider's keys", refusal(parts[0] + "." + otherPayload + "." + parts[2]));
        char[] sig = parts[2].toCharArray();
        sig[10] = sig[10] == 'A' ? 'B' : 'A';
        assertEquals("the token's signature does not match the identity provider's keys", refusal(parts[0] + "." + parts[1] + "." + new String(sig)));
        assertEquals("the token is not a signed JWT", refusal(parts[0] + "." + parts[1]));
        assertEquals("the token names no person", refusal(rs256(claims("sub", ""))));
    }

    @Test
    void theSettingsAreCheckedAtStart() {
        assertThrows(IllegalStateException.class, () -> new OidcTokens(new EventsProperties.Oidc(true, "https://idp.test", "drishti-events",
                "http://idp.test/jwks", "sub", "roles", "groups", 60, 60), false, () -> NOW), "http only with allow-insecure");
        new OidcTokens(new EventsProperties.Oidc(true, "https://idp.test", "drishti-events", "http://127.0.0.1:1/jwks", "sub", "roles", "groups",
                60, 60), true, () -> NOW);
        assertThrows(IllegalStateException.class, () -> new OidcTokens(new EventsProperties.Oidc(true, "https://idp.test", "", "https://idp.test/jwks",
                "sub", "roles", "groups", 60, 60), false, () -> NOW), "the audience is required");
    }
}
