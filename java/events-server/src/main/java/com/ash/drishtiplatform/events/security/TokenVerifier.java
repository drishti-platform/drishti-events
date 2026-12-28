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

import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.protocol.Frames;

/**
 * Checks a person's token: a ticket of this server (HS256 with this server's own secret), or else an OIDC access token of the identity
 * provider the host applications share, checked by {@link OidcTokens} (RS256 only).
 */
public final class TokenVerifier {

    private final OidcTokens oidc;
    private final TicketService tickets;
    private final boolean ticketsOn;

    /**
     * @param oidc the OIDC check, or null when OIDC is off
     * @param tickets the ticket service
     * @param ticketsOn whether tickets are accepted
     */
    public TokenVerifier(OidcTokens oidc, TicketService tickets, boolean ticketsOn) {
        this.oidc = oidc;
        this.tickets = tickets;
        this.ticketsOn = ticketsOn;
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
        if ("HS256".equals(jwt.alg()) && TicketService.ISSUER.equals(jwt.payload().path("iss").asText())) {
            if (!ticketsOn) {
                throw new AuthException(Frames.AUTH_REQUIRED, "tickets are not accepted by this server");
            }
            return tickets.verify(jwt);
        }
        if (oidc == null) {
            throw new AuthException(Frames.AUTH_REQUIRED, "OIDC sign-in is not configured on this server");
        }
        return oidc.check(token);
    }

    /** @return the OIDC check, or null when OIDC is off */
    public OidcTokens oidc() {
        return oidc;
    }
}
