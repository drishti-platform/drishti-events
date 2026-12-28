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
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * A compact JWS (JWT) read and checked with the JDK alone: RS256/384/512, PS256/384/512, ES256/384/512 against a public key, HS256 against
 * a secret. {@code alg: none} and anything else are refused.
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

    /** @return the kid header, or null */
    public String kid() {
        return header.hasNonNull("kid") ? header.get("kid").asText() : null;
    }

    /**
     * @param key the public key
     * @return whether the signature is good for the token's alg
     */
    public boolean verify(PublicKey key) {
        try {
            Signature s = signatureFor(alg());
            if (s == null) {
                return false;
            }
            s.initVerify(key);
            s.update(signingInput);
            return s.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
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

    private static Signature signatureFor(String alg) throws GeneralSecurityException {
        return switch (alg) {
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "RS384" -> Signature.getInstance("SHA384withRSA");
            case "RS512" -> Signature.getInstance("SHA512withRSA");
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
            case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
            case "PS256" -> pss("SHA-256", MGF1ParameterSpec.SHA256, 32);
            case "PS384" -> pss("SHA-384", MGF1ParameterSpec.SHA384, 48);
            case "PS512" -> pss("SHA-512", MGF1ParameterSpec.SHA512, 64);
            default -> null;
        };
    }

    private static Signature pss(String digest, MGF1ParameterSpec mgf, int salt) throws GeneralSecurityException {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(new PSSParameterSpec(digest, "MGF1", mgf, salt, 1));
        return s;
    }
}
