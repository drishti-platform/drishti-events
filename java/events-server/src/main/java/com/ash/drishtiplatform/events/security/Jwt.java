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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * A compact JWS read with the JDK alone, for this server's own tickets (HS256 against this server's secret). OIDC tokens are checked by
 * {@link OidcTokens}.
 * @param header the header
 * @param payload the claims
 * @param signingInput the bytes signed
 * @param signature the signature
 */
public record Jwt(JsonNode header, JsonNode payload, byte[] signingInput, byte[] signature) {

    /**
     * @param token a compact JWS
     * @return the parsed token (not yet checked)
     * @throws AuthException when it is not a JWS
     */
    public static Jwt parse(String token) throws AuthException {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token is not a signed JWT");
        }
        try {
            Base64.Decoder d = Base64.getUrlDecoder();
            JsonNode h = Frames.JSON.readTree(d.decode(parts[0]));
            JsonNode p = Frames.JSON.readTree(d.decode(parts[1]));
            if (h == null || !h.isObject() || p == null || !p.isObject()) {
                throw new AuthException(Frames.AUTH_REQUIRED, "the token is not a signed JWT");
            }
            return new Jwt(h, p, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), d.decode(parts[2]));
        } catch (IOException | IllegalArgumentException e) {
            throw new AuthException(Frames.AUTH_REQUIRED, "the token is not a signed JWT");
        }
    }

    /** @return the alg header */
    public String alg() {
        return header.path("alg").asText("");
    }

    /**
     * @param secret the HMAC secret
     * @return whether the token is HS256 and its signature is good
     */
    public boolean verifyHs256(byte[] secret) {
        if (!"HS256".equals(alg())) {
            return false;
        }
        return MessageDigest.isEqual(hs256(secret, signingInput), signature);
    }

    /**
     * @param secret the secret
     * @param input the bytes
     * @return HMAC-SHA256
     */
    public static byte[] hs256(byte[] secret, byte[] input) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
