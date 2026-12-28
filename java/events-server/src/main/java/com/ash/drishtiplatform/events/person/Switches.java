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
package com.ash.drishtiplatform.events.person;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.security.Principal;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Each person's two switches, one pair for all applications: SHARE (what they publish leaves for the others) and RECEIVE (what the others
 * publish reaches them). Kept on the server, so the choice follows the person across applications, browsers and machines; written to
 * {@code <data>/switches/switches.jsonl} at every change. An admin default and locks per role come from the settings.
 */
public final class Switches {

    /** A person's stored choice. @param share SHARE @param receive RECEIVE @param receiveSince ms when RECEIVE was last turned on @param at ms */
    public record Choice(boolean share, boolean receive, long receiveSince, long at) {
    }

    /**
     * The switches in force for a person.
     * @param share SHARE in force (choice and lock)
     * @param receive RECEIVE in force
     * @param shareLock the words of a SHARE lock, or null
     * @param receiveLock the words of a RECEIVE lock, or null
     * @param receiveSince ms when RECEIVE was last turned on
     */
    public record State(boolean share, boolean receive, String shareLock, String receiveLock, long receiveSince) {
        /** @return the JSON the API and the switch topic carry */
        public ObjectNode json() {
            ObjectNode n = Frames.JSON.createObjectNode().put("share", share).put("receive", receive);
            ObjectNode locks = n.putObject("locked");
            if (shareLock != null) {
                locks.put("share", shareLock);
            }
            if (receiveLock != null) {
                locks.put("receive", receiveLock);
            }
            return n;
        }
    }

    private final EventsProperties.Switches settings;
    private final Path file;
    private final LongSupplier clock;
    private final Map<String, Choice> choices = new ConcurrentHashMap<>();
    private final ReentrantLock writeLock = new ReentrantLock();
    private volatile String lastError;

    /**
     * @param settings defaults and locks
     * @param dir the folder of the switches file (created)
     * @param clock ms
     */
    public Switches(EventsProperties.Switches settings, Path dir, LongSupplier clock) {
        this.settings = settings;
        this.file = dir == null ? null : dir.resolve("switches.jsonl");
        this.clock = clock;
        load();
    }

    private void load() {
        if (file == null || !Files.exists(file)) {
            return;
        }
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                if (line.isBlank()) {
                    continue;
                }
                JsonNode n = Frames.JSON.readTree(line);
                choices.put(n.path("person").asText(), new Choice(n.path("share").asBoolean(true), n.path("receive").asBoolean(true),
                        n.path("receiveSince").asLong(0), n.path("at").asLong(0)));
            }
        } catch (IOException | RuntimeException e) {
            lastError = "the switches file could not be read: " + e.getMessage();
        }
    }

    /**
     * @param p a person
     * @return the switches in force
     */
    public State state(Principal p) {
        Choice c = choices.get(p.personKey());
        boolean share = c == null ? settings.defaultShare() : c.share();
        boolean receive = c == null ? settings.defaultReceive() : c.receive();
        String shareLock = null;
        String receiveLock = null;
        for (EventsProperties.Lock l : settings.locks()) {
            if (p.roles().contains(l.role())) {
                if (l.shareOff() && shareLock == null) {
                    shareLock = l.reason().isEmpty() ? "locked by the administrator" : l.reason();
                }
                if (l.receiveOff() && receiveLock == null) {
                    receiveLock = l.reason().isEmpty() ? "locked by the administrator" : l.reason();
                }
            }
        }
        return new State(share && shareLock == null, receive && receiveLock == null, shareLock, receiveLock, c == null ? 0 : c.receiveSince());
    }

    /**
     * Changes a person's choice. A locked switch cannot be turned on.
     * @param p the person
     * @param share the new SHARE, or null to keep
     * @param receive the new RECEIVE, or null to keep
     * @return the switches in force afterwards
     * @throws IllegalStateException when a locked switch would be turned on (the lock's words)
     */
    public State set(Principal p, Boolean share, Boolean receive) {
        State before = state(p);
        if (Boolean.TRUE.equals(share) && before.shareLock() != null) {
            throw new IllegalStateException(before.shareLock());
        }
        if (Boolean.TRUE.equals(receive) && before.receiveLock() != null) {
            throw new IllegalStateException(before.receiveLock());
        }
        long now = clock.getAsLong();
        choices.compute(p.personKey(), (k, old) -> {
            boolean s = share != null ? share : old == null ? settings.defaultShare() : old.share();
            boolean oldR = old == null ? settings.defaultReceive() : old.receive();
            boolean r = receive != null ? receive : oldR;
            long since = r && !oldR ? now : old == null ? 0 : old.receiveSince();
            return new Choice(s, r, since, now);
        });
        write();
        return state(p);
    }

    private void write() {
        if (file == null) {
            return;
        }
        writeLock.lock();
        try {
            Files.createDirectories(file.getParent());
            List<String> lines = new ArrayList<>();
            choices.forEach((k, c) -> lines.add(Frames.text(Frames.JSON.createObjectNode().put("person", k).put("share", c.share())
                    .put("receive", c.receive()).put("receiveSince", c.receiveSince()).put("at", c.at()))));
            Path tmp = file.resolveSibling("switches.jsonl.writing");
            Files.write(tmp, lines, StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            lastError = null;
        } catch (IOException e) {
            lastError = "the switches file could not be written: " + e.getMessage();
        } finally {
            writeLock.unlock();
        }
    }

    /** @return the last file error, or null */
    public String lastError() {
        return lastError;
    }

    /** @return how many people have chosen */
    public int size() {
        return choices.size();
    }
}
