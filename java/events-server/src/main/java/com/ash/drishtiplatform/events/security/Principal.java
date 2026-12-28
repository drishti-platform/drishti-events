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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Set;

/**
 * Who is connected: a person (from an OIDC token or a ticket) or a service (from its key).
 * @param kind person or service
 * @param realm "oidc", a ticket realm, or "service"
 * @param subject the person's id in the realm, or the service name
 * @param roles roles
 * @param groups groups (each opens group.<name>)
 * @param app the application the ticket was minted for (tickets), else null
 * @param expiresAt ms when the token ends; 0 never (service keys)
 * @param via "oidc", "ticket" or "service-key"
 */
public record Principal(Kind kind, String realm, String subject, Set<String> roles, Set<String> groups, String app, long expiresAt, String via) {

    /** A person or a service. */
    public enum Kind { PERSON, SERVICE }

    /** @return the key of the person's own channel and switches (realm and subject); clients never see it */
    public String personKey() {
        return realm + ":" + subject;
    }

    /** @return a short hash of the person, for the tail and the audit */
    public String shortHash() {
        return shortHash(personKey());
    }

    /**
     * @param text any text
     * @return the first 12 hex characters of its SHA-256
     */
    public static String shortHash(String text) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h, 0, 6);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** @return whether this is a person */
    public boolean isPerson() {
        return kind == Kind.PERSON;
    }
}
