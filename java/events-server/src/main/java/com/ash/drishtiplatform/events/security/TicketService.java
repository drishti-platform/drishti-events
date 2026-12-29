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

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Tickets: short-lived HS256 JWTs this server signs for a person, on the request of an application's back end holding its key. The
 * person is named by the application; applications sharing a realm agree on user ids.
 */
public final class TicketService {

    /** The issuer written in every ticket. */
    public static final String ISSUER = "drishti-events";

    private final byte[] secret;
    private final boolean generated;
    private final long ttlMs;
    private final LongSupplier clock;

    /** A minted ticket. @param token the JWT @param expiresAt ms */
    public record Ticket(String token, long expiresAt) {
    }

    /**
     * @param secret the signing secret, or null for a random one for this run
     * @param ttlMs ms a ticket lives
     * @param clock ms
     */
    public TicketService(String secret, long ttlMs, LongSupplier clock) {
        if (secret != null && secret.length() < 32) {
            throw new IllegalArgumentException("the ticket secret must be at least 32 characters");
        }
        if (secret == null) {
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            this.secret = b;
            this.generated = true;
        } else {
            this.secret = secret.getBytes(StandardCharsets.UTF_8);
            this.generated = false;
        }
        this.ttlMs = ttlMs;
        this.clock = clock;
    }

    /**
     * @param app the minting application's id
     * @param realm its realm
     * @param user the person's id in the realm
     * @param roles roles
     * @param groups groups
     * @return the ticket
     */
    public Ticket mint(String app, String realm, String user, Collection<String> roles, Collection<String> groups) {
        return mint(app, realm, user, roles, groups, Long.MAX_VALUE);
    }

    /**
     * @param app the minting application's id
     * @param realm its realm
     * @param user the person's id in the realm
     * @param roles roles
     * @param groups groups
     * @param notAfter ms: the ticket ends no later (the end of the identity token it was minted from)
     * @return the ticket
     */
    public Ticket mint(String app, String realm, String user, Collection<String> roles, Collection<String> groups, long notAfter) {
        long now = clock.getAsLong();
        long exp = Math.min(now + ttlMs, notAfter);
        ObjectNode h = Frames.JSON.createObjectNode().put("alg", "HS256").put("typ", "JWT");
        ObjectNode p = Frames.JSON.createObjectNode().put("iss", ISSUER).put("typ", "ticket").put("sub", user).put("app", app).put("realm", realm)
                .put("iat", now / 1000).put("exp", exp / 1000).put("jti", UUID.randomUUID().toString());
        ArrayNode r = p.putArray("roles");
        roles.forEach(r::add);
        ArrayNode g = p.putArray("groups");
        groups.forEach(g::add);
        Base64.Encoder e = Base64.getUrlEncoder().withoutPadding();
        String input = e.encodeToString(Frames.text(h).getBytes(StandardCharsets.UTF_8)) + "."
                + e.encodeToString(Frames.text(p).getBytes(StandardCharsets.UTF_8));
        String sig = e.encodeToString(Jwt.hs256(secret, input.getBytes(StandardCharsets.US_ASCII)));
        return new Ticket(input + "." + sig, (exp / 1000) * 1000);
    }

    /**
     * @param jwt a parsed HS256 token
     * @return the person it names
     * @throws AuthException when it is not a good, unexpired ticket of this server
     */
    public Principal verify(Jwt jwt) throws AuthException {
        if (!jwt.verifyHs256(secret)) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the ticket's signature is not this server's");
        }
        JsonNode p = jwt.payload();
        if (!ISSUER.equals(p.path("iss").asText()) || !"ticket".equals(p.path("typ").asText())) {
            throw new AuthException(Frames.AUTH_REQUIRED, "not a ticket of this server");
        }
        long exp = p.path("exp").asLong(0) * 1000;
        if (exp <= clock.getAsLong()) {
            throw new AuthException(Frames.AUTH_EXPIRED, "the ticket has expired");
        }
        String sub = p.path("sub").asText("");
        if (sub.isEmpty()) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the ticket names no person");
        }
        return new Principal(Principal.Kind.PERSON, p.path("realm").asText("default"), sub, strings(p.path("roles")), strings(p.path("groups")),
                p.path("app").asText(null), exp, "ticket");
    }

    static Set<String> strings(JsonNode n) {
        Set<String> out = new LinkedHashSet<>();
        if (n.isArray()) {
            n.forEach(x -> out.add(x.asText()));
        } else if (n.isTextual()) {
            for (String s : n.asText().split("[\\s,]+")) {
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        }
        return Set.copyOf(out);
    }

    /** @return whether the secret was generated for this run (tickets end with the run) */
    public boolean generatedSecret() {
        return generated;
    }
}
