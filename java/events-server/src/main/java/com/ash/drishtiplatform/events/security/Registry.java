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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.protocol.Topics;

/**
 * The registered applications (their exact origins and keys) and the service publishers (their keys). Keys are read once at start from
 * the environment variables the settings name; a key is never a setting, never logged and compared in constant time.
 */
public final class Registry {

    /** The shortest application, service or admin key accepted. */
    public static final int MIN_KEY_LENGTH = 32;
    /** The realms the server uses itself: a ticket realm may not take them (a ticket would then name an OIDC person or a service). */
    public static final Set<String> RESERVED_REALMS = Set.of("oidc", "service");
    private static final Pattern REALM = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");

    private final Map<String, EventsProperties.App> byOrigin = new HashMap<>();
    private final List<Keyed<EventsProperties.App>> appKeys = new ArrayList<>();
    private final List<Keyed<EventsProperties.Service>> serviceKeys = new ArrayList<>();
    private final List<String> notes = new ArrayList<>();
    private final List<EventsProperties.App> apps;

    private record Keyed<T>(T owner, byte[] key) {
    }

    /**
     * @param apps the registered applications
     * @param services the service publishers
     * @param env reads an environment variable (or a property of that name) by name
     */
    public Registry(List<EventsProperties.App> apps, List<EventsProperties.Service> services, Function<String, String> env) {
        this.apps = List.copyOf(apps);
        for (EventsProperties.App a : apps) {
            if (a.id() == null || a.id().isBlank()) {
                throw new IllegalArgumentException("drishti.events.apps: an application has no id");
            }
            for (String o : a.origins()) {
                String n = normalise(o);
                if (n == null || o.contains("*")) {
                    throw new IllegalArgumentException("drishti.events.apps[" + a.id() + "]: '" + o + "' is not an exact origin (scheme://host[:port])");
                }
                if (byOrigin.put(n, a) != null) {
                    throw new IllegalArgumentException("drishti.events.apps: origin " + o + " belongs to two applications");
                }
            }
            if (a.realm() == null || !REALM.matcher(a.realm()).matches() || RESERVED_REALMS.contains(a.realm())) {
                throw new IllegalArgumentException("drishti.events.apps[" + a.id() + "].realm: '" + a.realm() + "' is not a realm name (1 to 64 of a-z, 0-9, "
                        + "dot, dash, underscore, starting with a letter or digit; " + String.join(" and ", RESERVED_REALMS.stream().sorted().toList())
                        + " are the server's own)");
            }
            if (a.requireIdToken() && (a.idTokenAudience() == null || a.idTokenAudience().isBlank())) {
                throw new IllegalArgumentException("drishti.events.apps[" + a.id() + "].require-id-token needs id-token-audience (the application's client id)");
            }
            for (String g : a.groups()) {
                if (!Topics.isSegment(g)) {
                    throw new IllegalArgumentException("drishti.events.apps[" + a.id() + "].groups: '" + g + "' is not a group name (one topic segment)");
                }
            }
            String k = read(env, a.keyEnv());
            checkLength(k, a.keyEnv());
            if (k != null) {
                appKeys.add(new Keyed<>(a, k.getBytes(StandardCharsets.UTF_8)));
            } else if (a.keyEnv() != null && !a.keyEnv().isBlank()) {
                notes.add("application " + a.id() + ": the variable " + a.keyEnv() + " is not set, so it cannot mint tickets");
            }
        }
        for (EventsProperties.Service s : services) {
            String k = read(env, s.keyEnv());
            checkLength(k, s.keyEnv());
            if (k != null) {
                serviceKeys.add(new Keyed<>(s, k.getBytes(StandardCharsets.UTF_8)));
            } else {
                notes.add("service " + s.name() + ": the variable " + s.keyEnv() + " is not set, so it cannot connect");
            }
        }
    }

    /**
     * @param key a key read from the environment, or null
     * @param variable the variable's name (named in the message; the key never is)
     * @throws IllegalArgumentException when the key is shorter than {@link #MIN_KEY_LENGTH}
     */
    public static void checkLength(String key, String variable) {
        if (key != null && key.length() < MIN_KEY_LENGTH) {
            throw new IllegalArgumentException("the key in the variable " + variable + " is shorter than " + MIN_KEY_LENGTH
                    + " characters; use a long random key (for example: openssl rand -hex 24)");
        }
    }

    private static String read(Function<String, String> env, String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String v = env.apply(name);
        return v == null || v.isBlank() ? null : v;
    }

    /**
     * @param origin an Origin header
     * @return scheme://host[:port] in lower case without a default port, or null when it is not an origin
     */
    public static String normalise(String origin) {
        try {
            URI u = URI.create(origin.trim());
            if (u.getScheme() == null || u.getHost() == null || (u.getPath() != null && !u.getPath().isEmpty() && !"/".equals(u.getPath()))) {
                return null;
            }
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            int port = u.getPort();
            boolean dflt = port == -1 || ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + (dflt ? "" : ":" + port);
        } catch (IllegalArgumentException | NullPointerException e) {
            return null;
        }
    }

    /**
     * @param origin an Origin header
     * @return the application it belongs to, or null
     */
    public EventsProperties.App appForOrigin(String origin) {
        String n = origin == null ? null : normalise(origin);
        return n == null ? null : byOrigin.get(n);
    }

    /**
     * @param id an application id
     * @return the application, or null
     */
    public EventsProperties.App app(String id) {
        return apps.stream().filter(a -> a.id().equals(id)).findFirst().orElse(null);
    }

    /**
     * @param presented a key from an Authorization header
     * @return the application holding it, or null
     */
    public EventsProperties.App appByKey(String presented) {
        return match(appKeys, presented);
    }

    /**
     * @param presented a key from an Authorization header
     * @return the service holding it, or null
     */
    public EventsProperties.Service serviceByKey(String presented) {
        return match(serviceKeys, presented);
    }

    private static <T> T match(List<Keyed<T>> list, String presented) {
        if (presented == null || presented.isEmpty()) {
            return null;
        }
        byte[] p = presented.getBytes(StandardCharsets.UTF_8);
        T found = null;
        for (Keyed<T> k : list) {
            if (MessageDigest.isEqual(k.key(), p)) {
                found = k.owner();
            }
        }
        return found;
    }

    /** @return the registered applications */
    public List<EventsProperties.App> apps() {
        return apps;
    }

    /** @return notes in words for the start log and health (variables not set) */
    public List<String> notes() {
        return List.copyOf(notes);
    }
}
