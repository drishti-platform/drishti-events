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
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.protocol.Topics;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * The check of a person's OIDC access token, kept as small as it can safely be, with the JDK alone. Exactly these checks, in this order,
 * and nothing else:
 * <ol>
 * <li>The token is a compact JWS of three parts, and its header's {@code alg} is {@code RS256}. The allowed algorithm is fixed here, never
 *     taken from the token: {@code none}, HS256 (a public key used as an HMAC secret), PS*, ES* and every other value are refused. A header
 *     with {@code crit} is refused. {@code jku}, {@code x5u}, {@code jwk} and {@code x5c} in the header are never read.</li>
 * <li>The key is one of the RSA keys published at the configured JWKS address (https; plain http only on a server started with
 *     {@code allow-insecure}). The keys are cached; they are fetched again after {@code jwks-refresh-minutes}, or when a token names a key id
 *     that is not cached, at most once a minute.</li>
 * <li>The RS256 signature over the first two parts matches that key.</li>
 * <li>{@code iss} equals the configured issuer; {@code aud} (a string or a list) contains the configured audience.</li>
 * <li>{@code exp} is present and not past, {@code nbf} (when present) not ahead, each with the configured clock skew (default 60 s).</li>
 * <li>The person is the value of one configured claim (default {@code sub}); it must be a non-empty string.</li>
 * </ol>
 * Then the roles and groups claims (defaults {@code roles} and {@code groups}; a dotted path such as {@code realm_access.roles} reaches
 * inside an object). They are what gates the rest: a group channel {@code group.<name>.*} is open only to a token whose groups claim
 * names that group, and the rules' {@code role:<name>} entries match the roles claim. Each claim is absent, a string (names apart by spaces or commas)
 * or a list of strings; a name counts only when it is one topic segment (letters, digits and {@code _ - : ~}), so a claimed {@code >},
 * {@code *}, {@code fx.desk} or a number opens nothing. Any other shape (an object, a number) counts as no names. A token with no groups
 * reaches only its person's own channel {@code me.*}.
 */
public final class OidcTokens {

    /** The one accepted algorithm. */
    public static final String ALG = "RS256";
    private static final long UNKNOWN_KID_PAUSE_MS = 60_000;
    private static final int MAX_JWKS_BYTES = 1 << 20;
    private static final long FIRST_FAILURE_PAUSE_MS = 5_000;
    private static final long LONGEST_FAILURE_PAUSE_MS = 300_000;

    /** Reads the JWKS document at an address (replaceable in tests). */
    @FunctionalInterface
    public interface Fetch {
        /** @param uri the address @return the body @throws IOException when it cannot be read */
        String get(URI uri) throws IOException;
    }

    private final EventsProperties.Oidc settings;
    private final URI jwksUri;
    private final Fetch fetch;
    private final LongSupplier clock;
    private final ReentrantLock lock = new ReentrantLock();
    private volatile Map<String, RSAPublicKey> keys = Map.of();
    private volatile long loadedAt;
    private volatile long triedAt;
    private volatile String lastError;
    private volatile long nextTryAt;
    private volatile int failuresInRow;

    /**
     * @param settings the OIDC settings (enabled)
     * @param allowInsecure whether a plain http JWKS address is allowed (the demo and tests)
     * @param clock ms
     */
    public OidcTokens(EventsProperties.Oidc settings, boolean allowInsecure, LongSupplier clock) {
        this(settings, allowInsecure, clock, httpFetch());
    }

    /**
     * @param settings the OIDC settings (enabled)
     * @param allowInsecure whether a plain http JWKS address is allowed
     * @param clock ms
     * @param fetch reads the JWKS document
     */
    public OidcTokens(EventsProperties.Oidc settings, boolean allowInsecure, LongSupplier clock, Fetch fetch) {
        if (settings.issuer().isBlank() || settings.audience().isBlank() || settings.jwksUri().isBlank()) {
            throw new IllegalStateException("drishti.events.oidc needs issuer, audience and jwks-uri when enabled");
        }
        URI u = URI.create(settings.jwksUri());
        if (!"https".equalsIgnoreCase(u.getScheme()) && !(allowInsecure && "http".equalsIgnoreCase(u.getScheme()))) {
            throw new IllegalStateException("drishti.events.oidc.jwks-uri must be an https address");
        }
        this.settings = settings;
        this.jwksUri = u;
        this.fetch = fetch;
        this.clock = clock;
    }

    /**
     * @param token the compact JWS
     * @return the person
     * @throws AuthException when any check fails (the words never contain the token)
     */
    public Principal check(String token) throws AuthException {
        return check(token, settings.audience());
    }

    /**
     * The same checks with another audience: an application's identity token carries its own client id as aud.
     * @param token the token
     * @param audience the audience the token must name
     * @return the person
     * @throws AuthException when refused (the words never contain the token)
     */
    public Principal check(String token, String audience) throws AuthException {
        return check(token, audience, false);
    }

    /**
     * An application's ID token: the same checks with the application's audience, and the authorised party: when the token names
     * several audiences, or names an authorised party at all, {@code azp} must equal that audience.
     * @param token the token
     * @param audience the application's client id
     * @return the person
     * @throws AuthException when refused (the words never contain the token)
     */
    public Principal checkIdToken(String token, String audience) throws AuthException {
        return check(token, audience, true);
    }

    private Principal check(String token, String audience, boolean idToken) throws AuthException {
        if (audience == null || audience.isBlank()) {
            throw refused("no audience is configured for this token");
        }
        // 1. shape and the fixed algorithm
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw refused("the token is not a signed JWT");
        }
        JsonNode header = json(parts[0]);
        if (!ALG.equals(header.path("alg").asText(null))) {
            throw refused("the token's algorithm is not accepted (only RS256)");
        }
        if (header.has("crit")) {
            throw refused("the token has critical header parameters, which are not accepted");
        }
        // 2. the key, from the configured JWKS only
        String kid = header.hasNonNull("kid") ? header.get("kid").asText() : null;
        RSAPublicKey key = key(kid);
        if (key == null) {
            throw refused("the token's key is not one of the identity provider's keys");
        }
        // 3. the signature
        if (!rs256(key, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), decode(parts[2]))) {
            throw refused("the token's signature does not match the identity provider's keys");
        }
        // 4. issuer and audience
        JsonNode p = json(parts[1]);
        if (!settings.issuer().equals(p.path("iss").asText(null))) {
            throw refused("the token's issuer is not the configured one");
        }
        if (!audienceHas(p.path("aud"), audience)) {
            throw refused("the token is not for this audience");
        }
        if (idToken && ((p.path("aud").isArray() && p.path("aud").size() > 1) || p.has("azp")) && !audience.equals(p.path("azp").asText(null))) {
            throw refused("the token's authorised party (azp) is not this application");
        }
        // 5. time, with the fixed skew
        long now = clock.getAsLong();
        long skew = settings.clockSkewSeconds() * 1000L;
        if (!p.path("exp").isNumber()) {
            throw refused("the token has no expiry");
        }
        long exp = p.get("exp").asLong() * 1000;
        if (exp + skew <= now) {
            throw new AuthException(Frames.AUTH_EXPIRED, "the token has expired");
        }
        if (p.has("nbf") && (!p.get("nbf").isNumber() || p.get("nbf").asLong() * 1000 - skew > now)) {
            throw refused("the token is not valid yet");
        }
        // 6. the person
        JsonNode who = p.path(settings.subjectClaim());
        if (!who.isTextual() || who.asText().isEmpty()) {
            throw refused("the token names no person");
        }
        // then the names that gate group channels and the rules: only names that are one topic segment count
        return new Principal(Principal.Kind.PERSON, "oidc", who.asText(), names(claim(p, settings.rolesClaim())),
                names(claim(p, settings.groupsClaim())), null, exp, "oidc");
    }

    private RSAPublicKey key(String kid) {
        long now = clock.getAsLong();
        // after a failed read the provider is asked again only after a pause (5 s; doubling to 5 min once keys are held), whatever arrives
        boolean mayTry = now >= nextTryAt;
        if (mayTry && (loadedAt == 0 || now - loadedAt > settings.jwksRefreshMinutes() * 60_000L)) {
            load(now);
            mayTry = false;
        }
        RSAPublicKey k = pick(kid);
        if (k == null && mayTry && now - triedAt > UNKNOWN_KID_PAUSE_MS) {
            load(now);
            k = pick(kid);
        }
        return k;
    }

    private RSAPublicKey pick(String kid) {
        Map<String, RSAPublicKey> m = keys;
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
            keys = parseJwks(fetch.get(jwksUri));
            loadedAt = now;
            lastError = null;
            failuresInRow = 0;
            nextTryAt = 0;
        } catch (IOException | RuntimeException e) {
            lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            int n = Math.min(failuresInRow, 20);
            failuresInRow = n + 1;
            // with no key yet nobody can sign in: the pause stays the first one, so the server is back soon after the provider
            nextTryAt = now + (loadedAt == 0 ? FIRST_FAILURE_PAUSE_MS : Math.min(LONGEST_FAILURE_PAUSE_MS, FIRST_FAILURE_PAUSE_MS << n));
        } finally {
            lock.unlock();
        }
    }

    /**
     * @param json a JWKS document
     * @return its RSA signing keys of 2048 bits or more by kid (a key with no kid under ""); every other key is skipped
     */
    public static Map<String, RSAPublicKey> parseJwks(String json) {
        Map<String, RSAPublicKey> out = new HashMap<>();
        try {
            for (JsonNode k : Frames.JSON.readTree(json).path("keys")) {
                boolean signing = !k.hasNonNull("use") || "sig".equals(k.get("use").asText());
                boolean rs256 = !k.hasNonNull("alg") || ALG.equals(k.get("alg").asText());
                if (!"RSA".equals(k.path("kty").asText()) || !signing || !rs256) {
                    continue;
                }
                BigInteger n = new BigInteger(1, decode(k.path("n").asText()));
                BigInteger e = new BigInteger(1, decode(k.path("e").asText()));
                if (n.bitLength() >= 2048) {
                    out.put(k.path("kid").asText(""), (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
                }
            }
        } catch (IOException | GeneralSecurityException | AuthException e) {
            throw new IllegalArgumentException("the JWKS document cannot be read");
        }
        return Map.copyOf(out);
    }

    private static boolean rs256(RSAPublicKey key, byte[] input, byte[] signature) {
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(key);
            s.update(input);
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static boolean audienceHas(JsonNode aud, String want) {
        if (aud.isArray()) {
            for (JsonNode a : aud) {
                if (want.equals(a.asText(null))) {
                    return true;
                }
            }
            return false;
        }
        return aud.isTextual() && want.equals(aud.asText());
    }

    /**
     * @param n a roles or groups claim
     * @return its names: those of a string (apart by spaces or commas) or the strings of a list, each kept only when it is one topic segment; any other shape gives none
     */
    static Set<String> names(JsonNode n) {
        Set<String> out = new LinkedHashSet<>();
        if (n.isTextual()) {
            for (String x : n.asText().split("[\\s,]+")) {
                if (Topics.isSegment(x)) {
                    out.add(x);
                }
            }
        } else if (n.isArray()) {
            n.forEach(x -> {
                if (x.isTextual() && Topics.isSegment(x.asText())) {
                    out.add(x.asText());
                }
            });
        }
        return Set.copyOf(out);
    }

    /** A claim by name, or by a dotted path such as realm_access.roles. */
    private static JsonNode claim(JsonNode root, String dotted) {
        if (root.has(dotted)) {
            return root.get(dotted);
        }
        JsonNode n = root;
        for (String s : dotted.split("\\.")) {
            n = n.path(s);
        }
        return n;
    }

    private static byte[] decode(String part) throws AuthException {
        try {
            return Base64.getUrlDecoder().decode(part);
        } catch (IllegalArgumentException e) {
            throw refused("the token is not a signed JWT");
        }
    }

    private static JsonNode json(String part) throws AuthException {
        try {
            JsonNode n = Frames.JSON.readTree(decode(part));
            if (n == null || !n.isObject()) {
                throw refused("the token is not a signed JWT");
            }
            return n;
        } catch (IOException e) {
            throw refused("the token is not a signed JWT");
        }
    }

    private static AuthException refused(String words) {
        return new AuthException(Frames.AUTH_REQUIRED, words);
    }

    private static Fetch httpFetch() {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
        return uri -> {
            try {
                HttpResponse<java.io.InputStream> r = http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).GET().build(),
                        HttpResponse.BodyHandlers.ofInputStream());
                // read at most the cap (plus one byte to know it was passed), then close: a larger answer is never held in memory
                try (java.io.InputStream in = r.body()) {
                    if (r.statusCode() != 200) {
                        throw new IOException("the JWKS address answered " + r.statusCode());
                    }
                    byte[] body = in.readNBytes(MAX_JWKS_BYTES + 1);
                    if (body.length > MAX_JWKS_BYTES) {
                        throw new IOException("the JWKS document is larger than 1 MB");
                    }
                    return new String(body, StandardCharsets.UTF_8);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        };
    }

    /** @return ms when the keys were last read, 0 never */
    public long loadedAt() {
        return loadedAt;
    }

    /** @return the last read's error in words, or null */
    public String lastError() {
        return lastError;
    }

    /** @return how many keys are held */
    public int size() {
        return keys.size();
    }
}
