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

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Wrong keys per address: after {@code limit} wrong keys (application, service or admin) from one address within the window, that address
 * is refused until the window ends, even with a right key, so keys cannot be guessed at speed. The window starts at the first wrong key.
 * An IPv6 address counts by its /64 (one host usually holds a whole /64), and its wrong keys also count for its /48 (one allocation
 * holds 65,536 /64s): past {@value #GROUP_FACTOR} times the limit the whole /48 is refused, so one /48 cannot guess faster by changing
 * /64 or fill the table. At most {@value #MAX_ADDRESSES} addresses, and as many /48s, are tracked one by one; when the address table is
 * full all the same (many networks at once), every untracked address shares one count. Tracked addresses keep their own counts.
 */
public final class KeyAttempts {

    /** The most addresses tracked one by one. */
    public static final int MAX_ADDRESSES = 10_000;

    /** A /48 is refused at this many times the limit of one address. */
    public static final int GROUP_FACTOR = 10;

    private final int limit;
    private final long windowMs;
    private final LongSupplier clock;
    private final Map<String, Window> byAddress = new ConcurrentHashMap<>();
    private final Map<String, Window> byGroup = new ConcurrentHashMap<>();     // IPv6 /48s
    private final int groupLimit;

    private Window overflow;                                    // guarded by this: the one count of the untracked addresses

    private record Window(long start, int failures) {
    }

    /**
     * @param limit wrong keys allowed in the window
     * @param windowMs the window
     * @param clock ms
     */
    public KeyAttempts(int limit, long windowMs, LongSupplier clock) {
        this.limit = Math.max(1, limit);
        this.windowMs = Math.max(1, windowMs);
        this.clock = clock;
        this.groupLimit = (int) Math.min(Integer.MAX_VALUE, (long) this.limit * GROUP_FACTOR);
    }

    /**
     * @param address the caller's address
     * @return whether the address is paused now (its keys are not checked)
     */
    public boolean blocked(String address) {
        long now = clock.getAsLong();
        String k = key(address);
        String g = group(k);
        if (g != null && over(byGroup.get(g), groupLimit, now)) {
            return true;
        }
        Window w = byAddress.get(k);
        if (w == null && byAddress.size() >= MAX_ADDRESSES) {
            synchronized (this) {
                w = overflow;
            }
        }
        return over(w, limit, now);
    }

    /** @param address the caller's address, after a wrong key */
    public void failed(String address) {
        long now = clock.getAsLong();
        String k = key(address);
        String g = group(k);
        if (g != null) {
            count(byGroup, g, now);
        }
        if (!count(byAddress, k, now)) {
            synchronized (this) {
                overflow = next(overflow, now);
            }
        }
    }

    /** Counts one failure for the key; false when the table has no room for it. */
    private boolean count(Map<String, Window> table, String key, long now) {
        if (!table.containsKey(key) && table.size() >= MAX_ADDRESSES) {
            table.values().removeIf(w -> now - w.start() >= windowMs);
            if (table.size() >= MAX_ADDRESSES) {
                return false;
            }
        }
        table.compute(key, (x, w) -> next(w, now));
        return true;
    }

    private boolean over(Window w, int max, long now) {
        return w != null && now - w.start() < windowMs && w.failures() >= max;
    }

    /**
     * @param key a counting key ({@link #key})
     * @return the /48 of an IPv6 counting key, or null for any other address
     */
    public static String group(String key) {
        return key.endsWith("/64") ? key.substring(0, 12) + "/48" : null;
    }

    private Window next(Window w, long now) {
        return w == null || now - w.start() >= windowMs ? new Window(now, 1) : new Window(w.start(), w.failures() + 1);
    }

    /**
     * @param address a numeric address as the servlet container gives it (IPv4, IPv6, IPv6 in brackets)
     * @return the counting key: the IPv4 address, or the IPv6 /64 prefix
     */
    public static String key(String address) {
        String a = address == null ? "" : address.trim();
        if (a.startsWith("[") && a.endsWith("]")) {
            a = a.substring(1, a.length() - 1);
        }
        if (a.indexOf(':') < 0) {
            return a;
        }
        int zone = a.indexOf('%');
        if (zone >= 0) {
            a = a.substring(0, zone);
        }
        try {
            byte[] b = java.net.InetAddress.ofLiteral(a).getAddress();
            if (b.length != 16) {
                return java.net.InetAddress.ofLiteral(a).getHostAddress();
            }
            return java.util.HexFormat.of().formatHex(b, 0, 8) + "/64";
        } catch (IllegalArgumentException e) {
            return a;
        }
    }

    /** @return addresses tracked now */
    public int size() {
        return byAddress.size();
    }
}
