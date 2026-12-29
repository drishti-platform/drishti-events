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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.channel.Channel;
import com.ash.drishtiplatform.events.channel.StoredMessage;
import com.ash.drishtiplatform.events.channel.Subscriber;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.person.Switches;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.protocol.Topics;
import com.ash.drishtiplatform.events.security.Principal;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * One connection (a WebSocket or a Server-Sent Events stream): who it is, its subscriptions, and its bounded outbound queue written by its own virtual thread, so one slow
 * browser never delays another. When the queue is full, the newest value per (topic, key) replaces the older one; if still full the oldest
 * messages leave and a {@code gap} says which.
 */
public final class Connection implements Subscriber {

    /** A subscription. @param id the client's id (as text) @param idNode the id as sent @param pattern the pattern @param channel the channel */
    public record Sub(String id, com.fasterxml.jackson.databind.JsonNode idNode, String pattern, Channel channel) {
    }

    /** A frame waiting to be written. */
    private record Out(String text, int bytes, String stream, long seq, String conflateKey, long at) {
        boolean isMsg() {
            return seq > 0;
        }
    }

    private final String id;
    private final Sink sink;
    private final String origin;
    private volatile String address = "";
    private final long openedAt;
    private final LongSupplier clock;
    private final EventsMetrics metrics;
    private final int queueFrames;
    private final int queueBytes;
    private final Map<String, Sub> subs = new ConcurrentHashMap<>();
    private final ReentrantLock qlock = new ReentrantLock();
    private final Condition qcond = qlock.newCondition();
    private final ArrayDeque<Out> queue = new ArrayDeque<>();
    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong received = new AtomicLong();
    private long queuedBytes;
    private long waitingSince;
    private int closeCode;
    private String closeWords;
    private volatile boolean closed;
    private volatile boolean closing;
    private volatile String app;
    private volatile Principal principal;
    private volatile Switches.State switches;
    private volatile String sessionId;
    private volatile boolean authNeedSent;
    private volatile RateLimiter rate;
    private volatile RateLimiter frames;
    private final java.util.concurrent.atomic.AtomicInteger refusedInRow = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicBoolean pendingHeld = new java.util.concurrent.atomic.AtomicBoolean();
    private final java.util.concurrent.atomic.AtomicBoolean signedHeld = new java.util.concurrent.atomic.AtomicBoolean();
    private volatile String signedPerson;

    /**
     * @param id the connection id
     * @param sink where its frames go
     * @param origin the Origin header, or null
     * @param app the application named by the origin, or null
     * @param clock ms
     * @param metrics metrics
     * @param queueFrames frames that may wait
     * @param queueBytes bytes that may wait
     */
    public Connection(String id, Sink sink, String origin, String app, LongSupplier clock, EventsMetrics metrics, int queueFrames, int queueBytes) {
        this.id = id;
        this.sink = sink;
        this.origin = origin;
        this.app = app;
        this.clock = clock;
        this.metrics = metrics;
        this.queueFrames = queueFrames;
        this.queueBytes = queueBytes;
        this.openedAt = clock.getAsLong();
    }

    /** Starts the writer thread. */
    public void start() {
        Thread.ofVirtual().name("events-writer-" + id).start(this::writeLoop);
    }

    @Override
    public boolean offer(Channel channel, StoredMessage m) {
        if (closed || principal == null) {
            return false;
        }
        boolean isSwitch = Topics.SWITCH_TOPIC.equals(m.topic());
        Switches.State st = switches;
        if (!isSwitch && st != null && !st.receive()) {
            return false;
        }
        for (Sub s : subs.values()) {
            if (s.channel() == channel && Topics.matches(s.pattern(), m.topic())) {
                enqueueMessage(m.text(), channel.stream(), m.seq(), m.retainKey(), m.at());
                return true;
            }
        }
        return false;
    }

    /**
     * Queues a message frame (possibly a replayed or retained variant).
     * @param text its JSON
     * @param stream its stream
     * @param seq its seq
     * @param conflateKey topic and key
     * @param at server ms when published
     */
    public void enqueueMessage(String text, String stream, long seq, String conflateKey, long at) {
        enqueue(new Out(text, text.length(), stream, Math.max(1, seq), conflateKey, at));
    }

    /** @param frame a control frame (never dropped for a slow client) */
    public void send(ObjectNode frame) {
        String t = Frames.text(frame);
        enqueue(new Out(t, t.length(), null, 0, null, 0));
    }

    private void enqueue(Out o) {
        qlock.lock();
        try {
            if (closed || closeCode != 0) {
                return;
            }
            if (queue.isEmpty()) {
                waitingSince = clock.getAsLong();
            }
            queue.addLast(o);
            queuedBytes += o.bytes();
            if (queue.size() > queueFrames || queuedBytes > queueBytes) {
                overflow();
            }
            qcond.signal();
        } finally {
            qlock.unlock();
        }
    }

    /** Under qlock: newest value per (topic, key) first, then the oldest messages; a gap per stream says what left. */
    private void overflow() {
        Map<String, long[]> lost = new LinkedHashMap<>();
        Set<String> newer = new HashSet<>();
        for (Iterator<Out> it = queue.descendingIterator(); it.hasNext();) {
            Out o = it.next();
            if (o.isMsg() && o.conflateKey() != null && !newer.add(o.stream() + '\u0001' + o.conflateKey())) {
                it.remove();
                drop(o, lost);
            }
        }
        for (Iterator<Out> it = queue.iterator(); it.hasNext() && (queue.size() > queueFrames || queuedBytes > queueBytes);) {
            Out o = it.next();
            if (o.isMsg()) {
                it.remove();
                drop(o, lost);
            }
        }
        lost.forEach((stream, range) -> {
            ObjectNode g = Frames.frame("gap").put("stream", stream).put("from", range[0]).put("to", range[1]).put("recoverable", true);
            String t = Frames.text(g);
            queue.addLast(new Out(t, t.length(), null, 0, null, 0));
            queuedBytes += t.length();
            metrics.gap();
        });
    }

    private void drop(Out o, Map<String, long[]> lost) {
        queuedBytes -= o.bytes();
        dropped.incrementAndGet();
        lost.merge(o.stream(), new long[] {o.seq(), o.seq()}, (a, b) -> new long[] {Math.min(a[0], b[0]), Math.max(a[1], b[1])});
    }

    private void writeLoop() {
        try {
            while (true) {
                List<Out> batch = new ArrayList<>();
                int code;
                String words;
                qlock.lock();
                try {
                    while (queue.isEmpty() && !closed && closeCode == 0) {
                        qcond.await();
                    }
                    if (closed) {
                        return;
                    }
                    int bytes = 0;
                    while (!queue.isEmpty() && batch.size() < 64 && bytes < 256 * 1024) {
                        Out o = queue.pollFirst();
                        queuedBytes -= o.bytes();
                        bytes += o.bytes();
                        batch.add(o);
                    }
                    code = closeCode;
                    words = closeWords;
                } finally {
                    qlock.unlock();
                }
                if (!batch.isEmpty()) {
                    write(batch);
                }
                qlock.lock();
                try {
                    waitingSince = queue.isEmpty() ? 0 : clock.getAsLong();
                    if (queue.isEmpty() && code != 0) {
                        closeNow(code, words);
                        return;
                    }
                } finally {
                    qlock.unlock();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException e) {
            closeNow(Frames.CLOSE_SERVER, "write failed");
        }
    }

    private void write(List<Out> batch) throws IOException {
        List<String> frames = new ArrayList<>(batch.size());
        for (Out o : batch) {
            frames.add(o.text());
        }
        sink.write(frames);
        long now = clock.getAsLong();
        sent.addAndGet(batch.size());
        metrics.framesOut(batch.size());
        for (Out o : batch) {
            if (o.isMsg() && o.at() > 0) {
                metrics.latency(now - o.at());
            }
        }
    }

    /**
     * Sends what waits, then a bye (when given) and closes.
     * @param code the close code
     * @param bye the bye frame, or null
     */
    public void closeAfter(int code, ObjectNode bye) {
        if (closing) {
            return;
        }
        closing = true;
        if (bye != null) {
            send(bye);
        }
        qlock.lock();
        try {
            if (closeCode == 0) {
                closeCode = code;
                closeWords = bye == null ? "" : bye.path("detail").asText("");
            }
            qcond.signal();
        } finally {
            qlock.unlock();
        }
    }

    /**
     * Closes at once, dropping what waits.
     * @param code the close code
     * @param words the reason
     */
    public void closeNow(int code, String words) {
        qlock.lock();
        try {
            if (closed) {
                return;
            }
            closed = true;
            queue.clear();
            queuedBytes = 0;
            qcond.signalAll();
        } finally {
            qlock.unlock();
        }
        Thread.ofVirtual().start(() -> sink.close(code, clip(words)));
    }

    private static String clip(String words) {
        String w = words == null ? "" : words;
        while (w.getBytes(StandardCharsets.UTF_8).length > 120) {
            w = w.substring(0, w.length() - 1);
        }
        return w;
    }

    /**
     * @param now ms
     * @param slowMs the slow limit
     * @return whether frames have waited longer than the limit
     */
    public boolean isSlow(long now, long slowMs) {
        qlock.lock();
        try {
            return waitingSince > 0 && !queue.isEmpty() && now - waitingSince > slowMs;
        } finally {
            qlock.unlock();
        }
    }

    /** @return frames waiting */
    public int queued() {
        qlock.lock();
        try {
            return queue.size();
        } finally {
            qlock.unlock();
        }
    }

    /**
     * Counts a publish against the rate.
     * @param now ms
     * @return whether allowed
     */
    boolean takeRate(long now) {
        boolean ok = rate.take(now);
        if (ok) {
            refusedInRow.set(0);
        } else {
            refusedInRow.incrementAndGet();
        }
        return ok;
    }

    /** @return refused publishes in a row */
    int refusedInRow() {
        return refusedInRow.get();
    }

    /** @param r the rate of frames of every kind, set once when the connection opens */
    void frameRate(RateLimiter r) {
        this.frames = r;
    }

    /**
     * Counts one frame of any kind against the frame rate.
     * @param now ms
     * @return whether allowed
     */
    boolean takeFrame(long now) {
        RateLimiter f = frames;
        return f == null || f.take(now);
    }

    /** Marks that this connection holds a place among the connections not signed in yet. */
    void holdPending() {
        pendingHeld.set(true);
    }

    /** @return whether it held a pending place, which is given back by this call (once) */
    boolean dropPending() {
        return pendingHeld.getAndSet(false);
    }

    /** @param personKey the person, or null for a service: marks that this connection holds a signed-in place */
    void holdSigned(String personKey) {
        signedPerson = personKey;
        signedHeld.set(true);
    }

    /** @return whether it held a signed-in place, which is given back by this call (once) */
    boolean dropSigned() {
        return signedHeld.getAndSet(false);
    }

    /** @return the person of the signed-in place, or null for a service */
    String signedPerson() {
        return signedPerson;
    }

    /**
     * Completes the sign-in.
     * @param p the principal
     * @param appId the application id
     * @param sid the session id
     * @param r the publish rate limiter
     */
    void signedIn(Principal p, String appId, String sid, RateLimiter r) {
        this.principal = p;
        this.app = appId;
        this.sessionId = sid;
        this.rate = r;
    }

    /** @param p a refreshed principal of the same person */
    void refreshed(Principal p) {
        this.principal = p;
        this.authNeedSent = false;
    }

    /** @return the connection id */
    public String id() {
        return id;
    }

    /** @return the principal, or null before hello */
    public Principal principal() {
        return principal;
    }

    /** @return the application id, or null */
    public String app() {
        return app;
    }

    /** @return where its frames go */
    public Sink sink() {
        return sink;
    }

    /** @return the Origin header, or null */
    public String origin() {
        return origin;
    }

    /** @return the client's address, or empty */
    public String address() {
        return address;
    }

    /** @param a the client's address, set once when the connection opens */
    void address(String a) {
        address = a == null ? "" : a;
    }

    /** @return ms opened */
    public long openedAt() {
        return openedAt;
    }

    /** @return the subscriptions (live) */
    public Map<String, Sub> subs() {
        return subs;
    }

    /** @return the switches in force */
    public Switches.State switches() {
        return switches;
    }

    /** @param s the switches in force */
    public void switches(Switches.State s) {
        this.switches = s;
    }

    /** @return the session id */
    public String sessionId() {
        return sessionId;
    }

    /** @return whether a close has been asked (frames that still arrive are not handled) */
    public boolean closing() {
        return closing || closed;
    }

    /** @return whether it is closed */
    public boolean closed() {
        return closed;
    }

    /** @return frames sent */
    public long sent() {
        return sent.get();
    }

    /** @return messages dropped for slowness */
    public long dropped() {
        return dropped.get();
    }

    /** @return frames received */
    public long received() {
        return received.get();
    }

    /** Counts a received frame. */
    void countReceived() {
        received.incrementAndGet();
    }

    /** @return whether auth need was sent for the current token */
    boolean authNeedSent() {
        return authNeedSent;
    }

    /** Notes that auth need was sent. */
    void markAuthNeedSent() {
        authNeedSent = true;
    }
}
