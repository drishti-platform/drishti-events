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
package com.ash.drishtiplatform.events.audit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.health.Health;
import com.ash.drishtiplatform.events.health.HealthCheck;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * The audit trail: one JSON line per event in {@code <data>/audit/audit-<yyyy-mm-dd>.jsonl} (UTC dates). Connects, closes, refusals,
 * tickets minted, rules reloaded, admin sign-ins and actions. Never a payload, a token, a key or a ticket: callers pass names and hashes.
 */
public final class Audit implements HealthCheck {

    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    private final Path dir;
    private final LongSupplier clock;
    private final ReentrantLock lock = new ReentrantLock();
    private volatile String lastError;
    private volatile long written;

    /**
     * @param dir the audit folder (created)
     * @param clock ms
     */
    public Audit(Path dir, LongSupplier clock) {
        this.dir = dir;
        this.clock = clock;
    }

    /**
     * @param event the event name (connect, close, refused, ticket, rules.reload, admin.signin, ...)
     * @param fields names and values (strings, numbers, booleans); never secrets or payloads
     */
    public void write(String event, Map<String, ?> fields) {
        long now = clock.getAsLong();
        ObjectNode n = Frames.JSON.createObjectNode();
        n.put("time", Instant.ofEpochMilli(now).toString());
        n.put("event", event);
        fields.forEach((k, v) -> {
            if (v == null) {
                return;
            }
            if (v instanceof Number num) {
                n.put(k, num.longValue());
            } else if (v instanceof Boolean b) {
                n.put(k, b);
            } else {
                n.put(k, String.valueOf(v));
            }
        });
        String line = Frames.text(n) + "\n";
        lock.lock();
        try {
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("audit-" + DAY.format(Instant.ofEpochMilli(now)) + ".jsonl"), line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            written++;
            lastError = null;
        } catch (IOException e) {
            lastError = e.getMessage();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public String name() {
        return "audit";
    }

    @Override
    public Health health() {
        long now = clock.getAsLong();
        return lastError == null ? Health.up("writing to " + dir + " (" + written + " lines since start)", now)
                : Health.degraded("cannot write the audit trail: " + lastError, now);
    }

    /** @return the audit folder */
    public Path dir() {
        return dir;
    }
}
