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
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * The identity provider's signing keys (a JWKS), from its address or a file, refreshed on a timer and when a token names an unknown key
 * (at most once a minute). RSA and EC (P-256, P-384, P-521) keys; others are skipped.
 */
public final class Jwks {

    private static final long UNKNOWN_KID_PAUSE_MS = 60_000;

    private final String uri;
    private final Path file;
    private final long refreshMs;
    private final LongSupplier clock;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ReentrantLock lock = new ReentrantLock();
    private volatile Map<String, PublicKey> keys = Map.of();
    private volatile long loadedAt;
    private volatile long triedAt;
    private volatile String lastError;

    /**
     * @param uri the JWKS address, or empty
     * @param file the JWKS file (absolute), or null
     * @param refreshMs ms between refreshes
     * @param clock ms
     */
    public Jwks(String uri, Path file, long refreshMs, LongSupplier clock) {
        this.uri = uri == null || uri.isBlank() ? null : uri;
        this.file = file;
        this.refreshMs = refreshMs;
        this.clock = clock;
    }

    /**
     * @param kid the key id named by a token, or null (then the only key, when there is one)
     * @return the key, or null
     */
    public PublicKey key(String kid) {
        long now = clock.getAsLong();
        if (loadedAt == 0 || now - loadedAt > refreshMs) {
            load(now);
        }
        PublicKey k = pick(kid);
        if (k == null && now - triedAt > UNKNOWN_KID_PAUSE_MS) {
            load(now);
            k = pick(kid);
        }
        return k;
    }

    private PublicKey pick(String kid) {
        Map<String, PublicKey> m = keys;
        if (kid != null) {
            return m.get(kid);
        }
        return m.size() == 1 ? m.values().iterator().next() : null;
    }

    private void load(long now) {
        if (!lock.tryLock()) {
            return;
        }
        try {
            triedAt = now;
            String text;
            if (file != null) {
                text = Files.readString(file);
            } else if (uri != null) {
                HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(uri)).timeout(Duration.ofSeconds(5)).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() != 200) {
                    throw new IOException("the JWKS address answered " + r.statusCode());
                }
                text = r.body();
            } else {
                throw new IOException("neither a JWKS address nor a JWKS file is set");
            }
            keys = parse(text);
            loadedAt = now;
            lastError = null;
        } catch (IOException | RuntimeException e) {
            lastError = e.getMessage();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            lastError = "interrupted";
        } finally {
            lock.unlock();
        }
    }

    /**
     * @param json a JWKS document
     * @return its usable keys by kid (a key with no kid is stored under "")
     */
    public static Map<String, PublicKey> parse(String json) {
        Map<String, PublicKey> out = new HashMap<>();
        try {
            JsonNode root = Frames.JSON.readTree(json);
            for (JsonNode k : root.path("keys")) {
                if (k.hasNonNull("use") && !"sig".equals(k.get("use").asText())) {
                    continue;
                }
                PublicKey pk = toKey(k);
                if (pk != null) {
                    out.put(k.path("kid").asText(""), pk);
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("the JWKS is not JSON");
        }
        return Map.copyOf(out);
    }

    private static PublicKey toKey(JsonNode k) {
        try {
            Base64.Decoder d = Base64.getUrlDecoder();
            switch (k.path("kty").asText()) {
                case "RSA": {
                    BigInteger n = new BigInteger(1, d.decode(k.path("n").asText()));
                    BigInteger e = new BigInteger(1, d.decode(k.path("e").asText()));
                    return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
                }
                case "EC": {
                    String curve = switch (k.path("crv").asText()) {
                        case "P-256" -> "secp256r1";
                        case "P-384" -> "secp384r1";
                        case "P-521" -> "secp521r1";
                        default -> null;
                    };
                    if (curve == null) {
                        return null;
                    }
                    AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
                    ap.init(new ECGenParameterSpec(curve));
                    ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
                    ECPoint w = new ECPoint(new BigInteger(1, d.decode(k.path("x").asText())), new BigInteger(1, d.decode(k.path("y").asText())));
                    return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
                }
                default:
                    return null;
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return null;
        }
    }

    /** @return ms when the keys were last loaded, 0 never */
    public long loadedAt() {
        return loadedAt;
    }

    /** @return the last load's error in words, or null */
    public String lastError() {
        return lastError;
    }

    /** @return how many keys are held */
    public int size() {
        return keys.size();
    }
}
