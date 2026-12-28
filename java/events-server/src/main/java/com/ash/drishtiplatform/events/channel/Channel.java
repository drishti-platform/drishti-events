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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongFunction;
import java.util.function.Supplier;

import com.ash.drishtiplatform.events.protocol.Topics;

/**
 * A channel: the unit of isolation, numbering and replay. One per person ({@code me}) and one per group ({@code group.<name>}). Holds the
 * stream's numbering ({@code epoch}, {@code seq}), the replay ring, the retained values and the subscribers. Publishing and fan-out happen
 * under the channel's lock, so every subscriber sees the channel's messages in {@code seq} order.
 */
public final class Channel {

    private final String key;
    private final String stream;
    private final String epoch;
    private final int ringSize;
    private final long ringMs;
    private final int retainedMax;
    private final ReentrantLock lock = new ReentrantLock();
    private final ArrayDeque<StoredMessage> ring = new ArrayDeque<>();
    private final LinkedHashMap<String, StoredMessage> retained = new LinkedHashMap<>();
    private final Set<Subscriber> subscribers = new CopyOnWriteArraySet<>();
    private long seq;
    private long published;
    private volatile long lastActive;

    /**
     * @param key the internal key (a person's channel is keyed by the person, which clients never see)
     * @param stream the stream name clients see
     * @param epoch the numbering's epoch (new at every start)
     * @param ringSize messages kept for replay
     * @param ringMs ms a message stays in the ring
     * @param retainedMax retained values kept
     * @param now ms
     */
    public Channel(String key, String stream, String epoch, int ringSize, long ringMs, int retainedMax, long now) {
        this.key = key;
        this.stream = stream;
        this.epoch = epoch;
        this.ringSize = ringSize;
        this.ringMs = ringMs;
        this.retainedMax = retainedMax;
        this.lastActive = now;
    }

    /** What a publish produced. @param message the message @param receivers how many subscribers got it */
    public record Published(StoredMessage message, int receivers) {
    }

    /**
     * Numbers, keeps and fans out a message, all under the channel's lock.
     * @param build makes the message from its seq
     * @param retain whether it replaces the retained value of its topic and key
     * @param fanout who gets it
     * @param now ms
     * @return the message and its receivers
     */
    public Published publish(LongFunction<StoredMessage> build, boolean retain, Fanout fanout, long now) {
        lock.lock();
        try {
            StoredMessage m = build.apply(seq + 1);
            seq++;
            published++;
            lastActive = now;
            ring.addLast(m);
            trim(now);
            if (retain) {
                retained.remove(m.retainKey());
                retained.put(m.retainKey(), m);
                while (retained.size() > retainedMax) {
                    Iterator<String> it = retained.keySet().iterator();
                    it.next();
                    it.remove();
                }
            }
            return new Published(m, fanout.fanOut(this, m));
        } finally {
            lock.unlock();
        }
    }

    /**
     * Runs an action under the channel's lock (a subscription reads the position and joins in one step).
     * @param action the action
     * @param <T> its result
     * @return its result
     */
    public <T> T locked(Supplier<T> action) {
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }

    /**
     * The messages after a position, or null when the ring no longer holds all of them.
     * @param afterSeq the last seq the client heard
     * @param now ms
     * @return the messages, oldest first, or null
     */
    public List<StoredMessage> since(long afterSeq, long now) {
        lock.lock();
        try {
            trim(now);
            if (afterSeq >= seq) {
                return List.of();
            }
            if (ring.isEmpty() || ring.peekFirst().seq() > afterSeq + 1) {
                return null;
            }
            List<StoredMessage> out = new ArrayList<>();
            for (StoredMessage m : ring) {
                if (m.seq() > afterSeq) {
                    out.add(m);
                }
            }
            return out;
        } finally {
            lock.unlock();
        }
    }

    /**
     * @param pattern a pattern
     * @return the retained values whose topic it matches
     */
    public List<StoredMessage> retained(String pattern) {
        lock.lock();
        try {
            List<StoredMessage> out = new ArrayList<>();
            for (StoredMessage m : retained.values()) {
                if (Topics.matches(pattern, m.topic())) {
                    out.add(m);
                }
            }
            return out;
        } finally {
            lock.unlock();
        }
    }

    /** @return every retained value (a copy) */
    public List<StoredMessage> retainedAll() {
        lock.lock();
        try {
            return new ArrayList<>(retained.values());
        } finally {
            lock.unlock();
        }
    }

    /**
     * Clears retained values of a topic (one key, or all keys when key is null).
     * @param topic the topic
     * @param k the key or null
     * @return how many were cleared
     */
    public int clearRetained(String topic, String k) {
        lock.lock();
        try {
            int before = retained.size();
            retained.values().removeIf(m -> m.topic().equals(topic) && (k == null || k.equals(m.key())));
            return before - retained.size();
        } finally {
            lock.unlock();
        }
    }

    /** @param now ms; trims the ring by age */
    public void trimRing(long now) {
        lock.lock();
        try {
            trim(now);
        } finally {
            lock.unlock();
        }
    }

    private void trim(long now) {
        while (ring.size() > ringSize || (!ring.isEmpty() && ring.peekFirst().at() < now - ringMs)) {
            ring.removeFirst();
        }
    }

    /** @return the internal key */
    public String key() {
        return key;
    }

    /** @return the stream name clients see */
    public String stream() {
        return stream;
    }

    /** @return the epoch */
    public String epoch() {
        return epoch;
    }

    /** @return the last seq */
    public long seq() {
        lock.lock();
        try {
            return seq;
        } finally {
            lock.unlock();
        }
    }

    /** @return messages published since start */
    public long published() {
        return published;
    }

    /** @return the subscribers (live view) */
    public Set<Subscriber> subscribers() {
        return subscribers;
    }

    /** @return ms of the last publish or sign of life */
    public long lastActive() {
        return lastActive;
    }

    /** @param now ms: someone who may use the channel is still connected */
    public void touch(long now) {
        lastActive = now;
    }
}
