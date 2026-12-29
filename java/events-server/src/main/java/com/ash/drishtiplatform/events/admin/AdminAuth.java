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
package com.ash.drishtiplatform.events.admin;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TokenVerifier;

/**
 * Admin sign-in: the admin key (from the environment variable the settings name) exchanged for an HttpOnly, SameSite=Strict session
 * cookie, or an OIDC token carrying the admin role in {@code Authorization: Bearer}.
 */
public final class AdminAuth {

    /** The session cookie's name. */
    public static final String COOKIE = "drishti_events_admin";

    private final EventsProperties.Admin settings;
    private final byte[] key;
    private final TokenVerifier tokens;
    private final boolean oidc;
    private final LongSupplier clock;
    private final Map<String, Long> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    /**
     * @param settings admin settings
     * @param keyValue the admin key, or null when key sign-in is off
     * @param tokens token checks
     * @param oidc whether OIDC is on
     * @param clock ms
     */
    public AdminAuth(EventsProperties.Admin settings, String keyValue, TokenVerifier tokens, boolean oidc, LongSupplier clock) {
        this.settings = settings;
        String k = keyValue == null || keyValue.isBlank() ? null : keyValue;
        Registry.checkLength(k, settings.keyEnv());
        this.key = k == null ? null : k.getBytes(StandardCharsets.UTF_8);
        this.tokens = tokens;
        this.oidc = oidc;
        this.clock = clock;
    }

    /** @return whether any admin sign-in is configured */
    public boolean configured() {
        return key != null || oidc;
    }

    /**
     * @param presented a key
     * @return a new session token, or null when the key is wrong
     */
    public String signIn(String presented) {
        if (key == null || presented == null || !MessageDigest.isEqual(key, presented.getBytes(StandardCharsets.UTF_8))) {
            return null;
        }
        byte[] b = new byte[32];
        random.nextBytes(b);
        String s = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        long now = clock.getAsLong();
        sessions.values().removeIf(until -> until < now);
        sessions.put(s, now + settings.sessionMinutes() * 60_000L);
        return s;
    }

    /** @param req the request whose session ends */
    public void signOut(HttpServletRequest req) {
        String s = cookie(req);
        if (s != null) {
            sessions.remove(s);
        }
    }

    /**
     * @param req a request
     * @return who the admin is ("key session" or "oidc:<hash>"), or null when not signed in
     */
    public String who(HttpServletRequest req) {
        String s = cookie(req);
        if (s != null) {
            Long until = sessions.get(s);
            if (until != null && until > clock.getAsLong()) {
                return "key session " + s.substring(0, 6);
            }
        }
        String auth = req.getHeader("Authorization");
        if (oidc && auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
            try {
                Principal p = tokens.verify(auth.substring(7).trim());
                if ("oidc".equals(p.via()) && p.roles().contains(settings.role())) {
                    return "oidc:" + p.shortHash();
                }
            } catch (AuthException e) {
                return null;
            }
        }
        return null;
    }

    private static String cookie(HttpServletRequest req) {
        if (req.getCookies() == null) {
            return null;
        }
        for (Cookie c : req.getCookies()) {
            if (COOKIE.equals(c.getName())) {
                return c.getValue();
            }
        }
        return null;
    }

    /** @return minutes a session lives */
    public int sessionMinutes() {
        return settings.sessionMinutes();
    }
}
