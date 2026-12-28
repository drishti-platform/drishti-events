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

import java.util.Collection;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/**
 * The channels of this node, created at first use and dropped (with their retained values) once idle. Nothing is durable: a restart
 * starts a new epoch with no values.
 */
public final class ChannelStore {

    private final ConcurrentHashMap<String, Channel> channels = new ConcurrentHashMap<>();
    private final String epoch;
    private final int ringSize;
    private final long ringMs;
    private final int retainedMax;

    /**
     * @param epoch this run's epoch
     * @param ringSize messages kept for replay per channel
     * @param ringMs ms a message stays in the ring
     * @param retainedMax retained values per channel
     */
    public ChannelStore(String epoch, int ringSize, long ringMs, int retainedMax) {
        this.epoch = epoch;
        this.ringSize = ringSize;
        this.ringMs = ringMs;
        this.retainedMax = retainedMax;
    }

    /**
     * @param key the internal key
     * @param stream the stream name clients see
     * @param now ms
     * @return the channel, created when new
     */
    public Channel channel(String key, String stream, long now) {
        return channels.computeIfAbsent(key, k -> new Channel(k, stream, epoch, ringSize, ringMs, retainedMax, now));
    }

    /**
     * @param key the internal key
     * @return the channel or null
     */
    public Channel find(String key) {
        return channels.get(key);
    }

    /** @return every channel */
    public Collection<Channel> all() {
        return channels.values();
    }

    /** @return this run's epoch */
    public String epoch() {
        return epoch;
    }

    /**
     * Drops idle channels with no subscribers.
     * @param idle whether a channel has been idle long enough
     * @return how many were dropped
     */
    public int dropIdle(Predicate<Channel> idle) {
        int before = channels.size();
        channels.values().removeIf(c -> c.subscribers().isEmpty() && idle.test(c));
        return before - channels.size();
    }
}
