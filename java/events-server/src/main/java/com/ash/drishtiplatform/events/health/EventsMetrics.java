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
package com.ash.drishtiplatform.events.health;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;

/**
 * The server's metrics (Micrometer; Prometheus text on the admin port at /actuator/prometheus): connections by application, frames in and
 * out, publishes accepted and refused by code, queue depth, gaps, slow closes, retained values, channels, delivery latency.
 */
public final class EventsMetrics {

    private final MeterRegistry registry;
    private final Counter framesIn;
    private final Counter framesOut;
    private final Counter accepted;
    private final Counter gaps;
    private final Counter slowCloses;
    private final Counter unknownFrames;
    private final Timer latency;
    private final ConcurrentHashMap<String, Counter> refused = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Counter> handshakeRefused = new ConcurrentHashMap<>();

    /** @param registry the registry */
    public EventsMetrics(MeterRegistry registry) {
        this.registry = registry;
        framesIn = Counter.builder("drishti.events.frames.in").description("frames received from clients").register(registry);
        framesOut = Counter.builder("drishti.events.frames.out").description("frames sent to clients").register(registry);
        accepted = Counter.builder("drishti.events.publish").tag("result", "accepted").description("publishes").register(registry);
        gaps = Counter.builder("drishti.events.gaps").description("gap frames sent for slow clients").register(registry);
        slowCloses = Counter.builder("drishti.events.slow.closes").description("connections closed for taking nothing").register(registry);
        unknownFrames = Counter.builder("drishti.events.frames.unknown").description("unknown frame types ignored").register(registry);
        latency = Timer.builder("drishti.events.delivery.latency").description("from publish (hlc) to written on the socket")
                .publishPercentiles(0.5, 0.95, 0.99).maximumExpectedValue(Duration.ofSeconds(30)).register(registry);
    }

    /**
     * Registers a gauge.
     * @param name the name
     * @param description words
     * @param value the value now
     * @param tags key, value pairs
     */
    public void gauge(String name, String description, Supplier<Number> value, String... tags) {
        Gauge.builder(name, value).description(description).tags(tags).register(registry);
    }

    /** @param n frames received */
    public void framesIn(int n) {
        framesIn.increment(n);
    }

    /** @param n frames sent */
    public void framesOut(int n) {
        framesOut.increment(n);
    }

    /** A publish was accepted. */
    public void accepted() {
        accepted.increment();
    }

    /** @param code why a publish was refused */
    public void refused(String code) {
        refused.computeIfAbsent(code, c -> Counter.builder("drishti.events.publish").tag("result", c).register(registry)).increment();
    }

    /** @param reason why a connection was refused before or at hello */
    public void connectionRefused(String reason) {
        handshakeRefused.computeIfAbsent(reason, r -> Counter.builder("drishti.events.connections.refused").tag("reason", r).register(registry))
                .increment();
    }

    /** A gap was sent. */
    public void gap() {
        gaps.increment();
    }

    /** A slow connection was closed. */
    public void slowClose() {
        slowCloses.increment();
    }

    /** An unknown frame type was ignored. */
    public void unknownFrame() {
        unknownFrames.increment();
    }

    /** @param ms delivery latency */
    public void latency(long ms) {
        latency.record(Duration.ofMillis(Math.max(0, ms)));
    }
}
