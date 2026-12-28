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
package com.ash.drishtiplatform.events.security;

import java.security.PublicKey;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * Checks a person's token: an OIDC / JWT access token of the identity provider the host applications share (issuer, audience, JWKS
 * signature, expiry; subject, roles and groups from the configured claims), or a ticket of this server.
 */
public final class TokenVerifier {

    private final EventsProperties.Oidc oidc;
    private final Jwks jwks;
    private final TicketService tickets;
    private final boolean ticketsOn;
    private final LongSupplier clock;

    /**
     * @param oidc the OIDC settings
     * @param jwks the identity provider's keys (null when OIDC is off)
     * @param tickets the ticket service
     * @param ticketsOn whether tickets are accepted
     * @param clock ms
     */
    public TokenVerifier(EventsProperties.Oidc oidc, Jwks jwks, TicketService tickets, boolean ticketsOn, LongSupplier clock) {
        this.oidc = oidc;
        this.jwks = jwks;
        this.tickets = tickets;
        this.ticketsOn = ticketsOn;
        this.clock = clock;
    }

    /**
     * @param token the token
     * @return the person
     * @throws AuthException when refused (the words never contain the token)
     */
    public Principal verify(String token) throws AuthException {
        if (token == null || token.isBlank()) {
            throw new AuthException(Frames.AUTH_REQUIRED, "no token");
        }
        Jwt jwt = Jwt.parse(token);
        String alg = jwt.alg();
        if ("HS256".equals(alg) && TicketService.ISSUER.equals(jwt.payload().path("iss").asText())) {
            if (!ticketsOn) {
                throw new AuthException(Frames.AUTH_REQUIRED, "tickets are not accepted by this server");
            }
            return tickets.verify(jwt);
        }
        if (!oidc.enabled() || jwks == null) {
            throw new AuthException(Frames.AUTH_REQUIRED, "OIDC sign-in is not configured on this server");
        }
        if (!alg.startsWith("RS") && !alg.startsWith("ES") && !alg.startsWith("PS")) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token's algorithm is not accepted");
        }
        PublicKey key = jwks.key(jwt.kid());
        if (key == null || !jwt.verify(key)) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token's signature does not match the identity provider's keys");
        }
        JsonNode p = jwt.payload();
        long now = clock.getAsLong();
        long leeway = oidc.leewaySeconds() * 1000L;
        if (!oidc.issuer().isEmpty() && !oidc.issuer().equals(p.path("iss").asText())) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token's issuer is not the configured one");
        }
        if (!oidc.audience().isEmpty() && !audienceHas(p.path("aud"), oidc.audience())) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token is not for this audience");
        }
        long exp = p.path("exp").asLong(0) * 1000;
        if (exp == 0 || exp + leeway <= now) {
            throw new AuthException(Frames.AUTH_EXPIRED, "the token has expired");
        }
        if (p.hasNonNull("nbf") && p.get("nbf").asLong() * 1000 - leeway > now) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token is not valid yet");
        }
        String sub = path(p, oidc.subjectClaim()).asText("");
        if (sub.isEmpty()) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token names no person");
        }
        return new Principal(Principal.Kind.PERSON, "oidc", sub, TicketService.strings(path(p, oidc.rolesClaim())),
                TicketService.strings(path(p, oidc.groupsClaim())), null, exp, "oidc");
    }

    private static boolean audienceHas(JsonNode aud, String want) {
        if (aud.isArray()) {
            for (JsonNode a : aud) {
                if (want.equals(a.asText())) {
                    return true;
                }
            }
            return false;
        }
        return want.equals(aud.asText());
    }

    private static JsonNode path(JsonNode root, String dotted) {
        JsonNode n = root;
        if (root.has(dotted)) {
            return root.get(dotted);
        }
        for (String s : dotted.split("\\.")) {
            n = n.path(s);
        }
        return n;
    }

    /** @return the JWKS holder, or null when OIDC is off */
    public Jwks jwks() {
        return jwks;
    }
}
