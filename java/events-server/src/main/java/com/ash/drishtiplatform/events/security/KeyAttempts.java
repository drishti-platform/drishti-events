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
 * At most {@value #MAX_ADDRESSES} addresses are tracked; past that, new addresses share one count.
 */
public final class KeyAttempts {

    /** The most addresses tracked one by one. */
    public static final int MAX_ADDRESSES = 10_000;
    private static final String OVERFLOW = "(other addresses)";

    private final int limit;
    private final long windowMs;
    private final LongSupplier clock;
    private final Map<String, Window> byAddress = new ConcurrentHashMap<>();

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
    }

    /**
     * @param address the caller's address
     * @return whether the address is paused now (its keys are not checked)
     */
    public boolean blocked(String address) {
        Window w = byAddress.get(key(address, false));
        long now = clock.getAsLong();
        return w != null && now - w.start() < windowMs && w.failures() >= limit;
    }

    /** @param address the caller's address, after a wrong key */
    public void failed(String address) {
        long now = clock.getAsLong();
        byAddress.compute(key(address, true), (k, w) -> w == null || now - w.start() >= windowMs ? new Window(now, 1) : new Window(w.start(), w.failures() + 1));
    }

    private String key(String address, boolean adding) {
        String a = address == null ? "" : address;
        if (adding && !byAddress.containsKey(a) && byAddress.size() >= MAX_ADDRESSES) {
            long now = clock.getAsLong();
            byAddress.values().removeIf(w -> now - w.start() >= windowMs);
            if (byAddress.size() >= MAX_ADDRESSES) {
                return OVERFLOW;
            }
        }
        return !adding && !byAddress.containsKey(a) && byAddress.containsKey(OVERFLOW) && byAddress.size() >= MAX_ADDRESSES ? OVERFLOW : a;
    }

    /** @return addresses tracked now */
    public int size() {
        return byAddress.size();
    }
}
