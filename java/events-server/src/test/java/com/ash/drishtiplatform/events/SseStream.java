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
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.JsonNode;

/** A raw Server-Sent Events client for tests: POST /events/stream, each event's frame queued with its event name checked. */
final class SseStream implements AutoCloseable {

    final int status;
    private final BlockingQueue<JsonNode> frames = new LinkedBlockingQueue<>();
    private final CompletableFuture<HttpResponse<Stream<String>>> response;
    volatile boolean ended;
    /** Set when an event's name was not its frame's type, or its data not JSON (the test asserts it stays null). */
    volatile String mismatch;

    private SseStream(HttpClient http, URI uri, String origin, String bearer, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri).header("Accept", "text/event-stream").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (origin != null) {
            b.header("Origin", origin);
        }
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        response = http.sendAsync(b.build(), HttpResponse.BodyHandlers.ofLines());
        HttpResponse<Stream<String>> r = response.get(5, TimeUnit.SECONDS);
        status = r.statusCode();
        Thread.ofVirtual().start(() -> {
            String[] event = {null};
            try {
                r.body().forEach(line -> {
                    if (line.startsWith("event:")) {
                        event[0] = line.substring(6).trim();
                    } else if (line.startsWith("data:")) {
                        JsonNode f;
                        try {
                            f = Frames.JSON.readTree(line.substring(5).trim());
                        } catch (java.io.IOException e) {
                            mismatch = "data that is not JSON: " + line;
                            return;
                        }
                        if (!f.path("t").asText().equals(event[0])) {
                            mismatch = "the event name is not the frame's type: " + event[0] + " " + f;
                        }
                        frames.add(f);
                    }
                });
            } catch (RuntimeException e) {
                // the stream was closed
            } finally {
                ended = true;
            }
        });
    }

    static SseStream open(HttpClient http, URI uri, String origin, String bearer, String body) throws Exception {
        return new SseStream(http, uri, origin, bearer, body);
    }

    /** @param t a frame type @return the next frame of that type within 5 s (others before it are skipped) */
    JsonNode next(String t) throws InterruptedException {
        long until = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < until) {
            JsonNode f = frames.poll(100, TimeUnit.MILLISECONDS);
            if (f != null && t.equals(f.path("t").asText())) {
                return f;
            }
        }
        throw new AssertionError("no " + t + " frame within 5 s");
    }

    /** @param t a frame type @param ms how long @return whether no frame of that type came */
    boolean silent(String t, long ms) throws InterruptedException {
        long until = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < until) {
            JsonNode f = frames.poll(50, TimeUnit.MILLISECONDS);
            if (f != null && t.equals(f.path("t").asText())) {
                return false;
            }
        }
        return true;
    }

    @Override
    public void close() {
        response.thenAccept(r -> r.body().close());
    }
}
