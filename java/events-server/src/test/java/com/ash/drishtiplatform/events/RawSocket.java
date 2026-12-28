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

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/** A raw WebSocket client for tests: frames as sent, frames as received (batches split). */
final class RawSocket implements AutoCloseable {

    private static final ObjectMapper JSON = new ObjectMapper();
    private final LinkedBlockingQueue<JsonNode> in = new LinkedBlockingQueue<>();
    private final List<JsonNode> kept = new ArrayList<>();
    private WebSocket ws;

    static RawSocket open(URI url, String origin) throws Exception {
        RawSocket r = new RawSocket();
        WebSocket.Builder b = HttpClient.newHttpClient().newWebSocketBuilder().subprotocols("events.v1");
        if (origin != null) {
            b.header("Origin", origin);
        }
        r.ws = b.buildAsync(url, new WebSocket.Listener() {
            private final StringBuilder buf = new StringBuilder();

            @Override
            public CompletionStage<?> onText(WebSocket w, CharSequence data, boolean last) {
                buf.append(data);
                if (last) {
                    try {
                        JsonNode n = JSON.readTree(buf.toString());
                        if (n.isArray()) {
                            n.forEach(r.in::add);
                        } else {
                            r.in.add(n);
                        }
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                    buf.setLength(0);
                }
                w.request(1);
                return null;
            }
        }).get(5, TimeUnit.SECONDS);
        return r;
    }

    void send(String text) {
        ws.sendText(text, true).join();
    }

    /** @return the next frame of this type (others are kept for later calls) */
    JsonNode next(String t) throws InterruptedException {
        for (Iterator<JsonNode> it = kept.iterator(); it.hasNext();) {
            JsonNode n = it.next();
            if (t.equals(n.path("t").asText())) {
                it.remove();
                return n;
            }
        }
        long until = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < until) {
            JsonNode n = in.poll(100, TimeUnit.MILLISECONDS);
            if (n == null) {
                continue;
            }
            if (t.equals(n.path("t").asText())) {
                return n;
            }
            kept.add(n);
        }
        throw new AssertionError("no " + t + " frame within 5 s; kept " + kept);
    }

    @Override
    public void close() {
        ws.sendClose(WebSocket.NORMAL_CLOSURE, "").join();
    }
}
