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
import java.util.List;

import org.springframework.http.MediaType;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * A Server-Sent Events stream as a sink (the contract's {@code fetch} transport): each frame is one event named by its {@code t}, its data
 * the frame; a comment line {@code : hb} when nothing was written for {@code heartbeatMs}. Writes are serialised (the writer thread and
 * the housekeeping's heartbeat).
 */
final class SseSink implements Sink {

    private final SseEmitter emitter;
    private final long heartbeatMs;
    private final Broker.Handshake handshake;
    private long lastWrite;
    private boolean ended;

    /**
     * @param emitter the response stream
     * @param heartbeatMs ms between heartbeats on a quiet stream
     * @param handshake what the stream's request carried (kept for {@code /events/send})
     * @param now ms
     */
    SseSink(SseEmitter emitter, long heartbeatMs, Broker.Handshake handshake, long now) {
        this.emitter = emitter;
        this.heartbeatMs = heartbeatMs;
        this.handshake = handshake;
        this.lastWrite = now;
    }

    @Override
    public synchronized void write(List<String> frames) throws IOException {
        if (ended) {
            throw new IOException("the stream has ended");
        }
        for (String f : frames) {
            emitter.send(SseEmitter.event().name(typeOf(f)).data(f, MediaType.TEXT_PLAIN));
        }
        lastWrite = System.currentTimeMillis();
    }

    @Override
    public synchronized void heartbeat(long now) {
        if (ended || now - lastWrite < heartbeatMs) {
            return;
        }
        try {
            emitter.send(SseEmitter.event().comment("hb"));
            lastWrite = now;
        } catch (IOException | IllegalStateException e) {
            ended = true;
            emitter.completeWithError(e);
        }
    }

    @Override
    public synchronized void close(int code, String words) {
        if (!ended) {
            ended = true;
            try {
                emitter.complete();
            } catch (IllegalStateException e) {
                // completed already
            }
        }
    }

    @Override
    public String kind() {
        return "sse";
    }

    /** @return what the stream's request carried */
    Broker.Handshake handshake() {
        return handshake;
    }

    /** The frame's type: every frame this server writes begins {"t":"<type>", ... */
    static String typeOf(String frame) {
        if (frame.startsWith("{\"t\":\"")) {
            int end = frame.indexOf('"', 6);
            if (end > 6) {
                return frame.substring(6, end);
            }
        }
        return "message";
    }
}
