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
package com.ash.drishtiplatform.events.channel;

import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

/** The server's hybrid logical clock: wall milliseconds and a counter, written "1794000000120-0003". */
public final class Hlc {

    private final ReentrantLock lock = new ReentrantLock();
    private final LongSupplier wall;
    private long lastWall;
    private int counter;

    /** @param wall the wall clock in ms */
    public Hlc(LongSupplier wall) {
        this.wall = wall;
    }

    /** @return the next stamp; never smaller than the one before */
    public String next() {
        lock.lock();
        try {
            long w = Math.max(wall.getAsLong(), lastWall);
            counter = w == lastWall ? counter + 1 : 0;
            lastWall = w;
            return w + "-" + String.format("%04d", counter);
        } finally {
            lock.unlock();
        }
    }

    /**
     * @param hlc a stamp of this clock
     * @return its wall part, or -1
     */
    public static long wallOf(String hlc) {
        int dash = hlc == null ? -1 : hlc.indexOf('-');
        try {
            return dash > 0 ? Long.parseLong(hlc.substring(0, dash)) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
