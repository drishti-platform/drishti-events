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
package com.ash.drishtiplatform.events.transport;

/**
 * A token bucket: {@code rate} a second, up to {@code burst} at once. Safe for several threads (the Server-Sent Events transport may
 * deliver one connection's frames on several request threads); it holds no thread of its own.
 */
public final class RateLimiter {

    private final double rate;
    private final double burst;
    private double tokens;
    private long last;

    /**
     * @param rate per second
     * @param burst the bucket's size
     * @param now ms
     */
    public RateLimiter(int rate, int burst, long now) {
        this.rate = rate;
        this.burst = Math.max(burst, rate);
        this.tokens = this.burst;
        this.last = now;
    }

    /**
     * @param now ms
     * @return whether one more is allowed now
     */
    public synchronized boolean take(long now) {
        if (now > last) {
            tokens = Math.min(burst, tokens + (now - last) * rate / 1000.0);
            last = now;
        }
        if (tokens >= 1) {
            tokens -= 1;
            return true;
        }
        return false;
    }
}
