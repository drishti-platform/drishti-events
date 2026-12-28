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

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.ash.drishtiplatform.events.protocol.Frames;

/** A local identity provider for tests: an RSA and an EC key, their JWKS, and signed tokens. */
final class TestTokens {

    final KeyPair rsa;
    final KeyPair ec;

    TestTokens() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        rsa = g.generateKeyPair();
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC");
        e.initialize(new ECGenParameterSpec("secp256r1"));
        ec = e.generateKeyPair();
    }

    static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static byte[] unsigned(java.math.BigInteger n, int len) {
        byte[] b = n.toByteArray();
        if (b.length == len) {
            return b;
        }
        byte[] out = new byte[len];
        int copy = Math.min(len, b.length);
        System.arraycopy(b, b.length - copy, out, len - copy, copy);
        return out;
    }

    String jwks() {
        RSAPublicKey r = (RSAPublicKey) rsa.getPublic();
        ECPublicKey p = (ECPublicKey) ec.getPublic();
        byte[] n = r.getModulus().toByteArray();
        if (n[0] == 0) {
            n = java.util.Arrays.copyOfRange(n, 1, n.length);
        }
        return Frames.text(Frames.JSON.valueToTree(Map.of("keys", List.of(
                Map.of("kty", "RSA", "kid", "rsa1", "use", "sig", "n", b64(n), "e", b64(r.getPublicExponent().toByteArray())),
                Map.of("kty", "EC", "kid", "ec1", "crv", "P-256", "x", b64(unsigned(p.getW().getAffineX(), 32)), "y", b64(unsigned(p.getW().getAffineY(), 32)))))));
    }

    String token(String alg, String kid, Map<String, Object> claims) throws Exception {
        return token(Map.of("alg", alg, "kid", kid, "typ", "JWT"), claims);
    }

    /** Signs with the RSA key for RS*, the EC key for ES*, whatever the header says otherwise. */
    String token(Map<String, Object> header, Map<String, Object> claims) throws Exception {
        String alg = String.valueOf(header.get("alg"));
        String h = b64(Frames.text(Frames.JSON.valueToTree(header)).getBytes(StandardCharsets.UTF_8));
        String p = b64(Frames.text(Frames.JSON.valueToTree(claims)).getBytes(StandardCharsets.UTF_8));
        Signature s = Signature.getInstance(alg.startsWith("RS") ? "SHA256withRSA" : "SHA256withECDSAinP1363Format");
        s.initSign(alg.startsWith("RS") ? rsa.getPrivate() : ec.getPrivate());
        s.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + b64(s.sign());
    }

    String person(String sub, List<String> roles, List<String> groups, long expSeconds) throws Exception {
        return token("RS256", "rsa1", Map.of("iss", "https://idp.test", "aud", "drishti-events", "sub", sub, "roles", roles, "groups", groups,
                "exp", expSeconds));
    }
}
