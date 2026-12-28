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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * The newest messages for the admin screen's live tail. Data is kept only for topics an admin may unmask; the person is a short hash.
 */
public final class Tail {

    /**
     * One message as the tail shows it.
     * @param n its number in the tail
     * @param time ms
     * @param channel "me:<person hash>" or "group.<name>"
     * @param topic the topic
     * @param kind the kind or null
     * @param source the publishing application or service
     * @param bytes the data's size
     * @param receivers how many connections got it
     * @param data the data, only for unmaskable topics, else null
     */
    public record Entry(long n, long time, String channel, String topic, String kind, String source, int bytes, int receivers, JsonNode data) {
    }

    private final int size;
    private final ArrayDeque<Entry> ring = new ArrayDeque<>();
    private final ReentrantLock lock = new ReentrantLock();
    private final AtomicLong counter = new AtomicLong();

    /** @param size entries kept */
    public Tail(int size) {
        this.size = Math.max(1, size);
    }

    /**
     * @param time ms
     * @param channel the channel's display name
     * @param topic the topic
     * @param kind the kind
     * @param source the source
     * @param bytes data bytes
     * @param receivers receivers
     * @param data data or null
     */
    public void add(long time, String channel, String topic, String kind, String source, int bytes, int receivers, JsonNode data) {
        lock.lock();
        try {
            ring.addFirst(new Entry(counter.incrementAndGet(), time, channel, topic, kind, source, bytes, receivers, data));
            while (ring.size() > size) {
                ring.removeLast();
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * @param after only entries numbered above this
     * @return the newest entries first
     */
    public List<Entry> since(long after) {
        lock.lock();
        try {
            List<Entry> out = new ArrayList<>();
            for (Iterator<Entry> it = ring.iterator(); it.hasNext();) {
                Entry e = it.next();
                if (e.n() <= after) {
                    break;
                }
                out.add(e);
            }
            return out;
        } finally {
            lock.unlock();
        }
    }
}
