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
package com.ash.drishtiplatform.events;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;


import org.junit.jupiter.api.Test;

import com.ash.drishtiplatform.events.channel.Channel;
import com.ash.drishtiplatform.events.channel.Dedupe;
import com.ash.drishtiplatform.events.channel.Fanout;
import com.ash.drishtiplatform.events.channel.StoredMessage;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.transport.Connection;
import com.ash.drishtiplatform.events.transport.RateLimiter;
import com.ash.drishtiplatform.events.transport.Sink;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

class ChannelAndQueueTest {

    private static StoredMessage msg(long seq, String topic, String key, long at) {
        var f = Frames.frame("msg").put("id", "m" + seq).put("topic", topic).put("seq", seq).put("stream", "me");
        if (key != null) {
            f.put("key", key);
        }
        return new StoredMessage(f, Frames.text(f), topic, key, seq, at, 1);
    }

    @Test
    void numberingRingAndRetained() {
        AtomicLong now = new AtomicLong(1_000_000);
        Channel ch = new Channel("me:r:u", "me", "e1", 3, 120_000, 2, now.get());
        for (int i = 0; i < 5; i++) {
            String key = "k" + (i % 3);
            ch.publish(seq -> msg(seq, "me.ctx.a", key, now.get()), true, Fanout.LOCAL, now.get());
        }
        assertEquals(5, ch.seq());
        assertNull(ch.since(1, now.get()), "the ring holds only 3");
        assertEquals(List.of(4L, 5L), ch.since(3, now.get()).stream().map(StoredMessage::seq).toList());
        assertEquals(0, ch.since(5, now.get()).size());
        assertEquals(2, ch.retained("me.ctx.>").size(), "at most 2 retained values");
        assertEquals(1, ch.clearRetained("me.ctx.a", "k1"));
        now.addAndGet(200_000);
        assertNull(ch.since(3, now.get()), "older than the window");
    }

    @Test
    void dedupeAndRate() {
        Dedupe d = new Dedupe();
        assertTrue(d.first("c|1", 0));
        assertFalse(d.first("c|1", 10));
        d.forgetBefore(5);
        assertTrue(d.first("c|1", 20));
        RateLimiter r = new RateLimiter(20, 40, 0);
        int ok = 0;
        for (int i = 0; i < 60; i++) {
            ok += r.take(0) ? 1 : 0;
        }
        assertEquals(40, ok);
        assertTrue(r.take(100), "two tokens back after 100 ms");
    }

    @Test
    void fullQueueKeepsNewestPerKeyThenDropsOldestWithAGap() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch firstWrite = new CountDownLatch(1);
        List<String> written = new CopyOnWriteArrayList<>();
        Sink s = new Sink() {
            @Override
            public void write(List<String> frames) throws java.io.IOException {
                written.add(String.join("\n", frames));
                firstWrite.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override
            public void close(int code, String words) {
            }

            @Override
            public String kind() {
                return "test";
            }
        };
        Connection c = new Connection("c1", s, null, null, System::currentTimeMillis, new EventsMetrics(new SimpleMeterRegistry()), 4, 1 << 20);
        c.start();
        c.send(Frames.frame("pong"));
        assertTrue(firstWrite.await(5, TimeUnit.SECONDS), "the writer is now blocked in its first write");
        for (int i = 1; i <= 6; i++) {
            c.enqueueMessage("{\"t\":\"msg\",\"seq\":" + i + "}", "me", i, "me.ctx.a\u0000k", i);
        }
        assertEquals(3, c.queued(), "at the fifth, four older values of one key were replaced by the newest and a gap added; then the sixth");
        assertEquals(4, c.dropped());
        assertTrue(c.isSlow(System.currentTimeMillis() + 60_000, 30_000), "nothing taken while frames wait");
        release.countDown();
        long until = System.currentTimeMillis() + 5000;
        while (c.queued() > 0 && System.currentTimeMillis() < until) {
            Thread.sleep(20);
        }
        String all = String.join("\n", written);
        assertTrue(all.contains("\"t\":\"gap\""), "a gap says which messages left");
        assertTrue(all.contains("\"seq\":6"), "the newest value of the key was kept");
        assertFalse(all.contains("\"seq\":1}"), "the oldest value of the key was replaced");
    }
}
