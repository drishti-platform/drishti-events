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
package com.ash.drishtiplatform.events.rules;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import com.ash.drishtiplatform.events.protocol.Topics;
import com.ash.drishtiplatform.events.security.Principal;

/**
 * The rules in force, from the one rules file. First match wins; no match is refused. Read at start and on reload; when a new file does
 * not parse, the previous rules stay and the error is kept for health and the admin screen.
 */
public final class Rules {

    /** A decision. @param allowed whether allowed @param rule the matching rule, or null @param reason words */
    public record Decision(boolean allowed, Rule rule, String reason) {
    }

    /** The rules loaded from one reading of the file. @param rules the rules @param fileTime ms of the file @param loadedAt ms */
    public record RuleSet(List<Rule> rules, long fileTime, long loadedAt) {
    }

    private final Path file;
    private final LongSupplier clock;
    private final AtomicReference<RuleSet> current = new AtomicReference<>(new RuleSet(List.of(), 0, 0));
    private volatile String lastError;

    /**
     * @param file the rules file (absolute), or null
     * @param clock ms
     */
    public Rules(Path file, LongSupplier clock) {
        this.file = file;
        this.clock = clock;
    }

    /**
     * Reads the file again.
     * @return null when loaded, else the error in words (the previous rules stay)
     */
    public String reload() {
        if (file == null) {
            lastError = "no rules file is set (drishti.events.rules-file): every topic is refused";
            return lastError;
        }
        try {
            long time = Files.getLastModifiedTime(file).toMillis();
            List<Rule> parsed = parse(Files.readString(file));
            current.set(new RuleSet(parsed, time, clock.getAsLong()));
            lastError = null;
            return null;
        } catch (IOException | RuntimeException e) {
            lastError = "the rules file could not be read: " + e.getMessage();
            return lastError;
        }
    }

    /** @return whether the file changed since it was loaded */
    public boolean fileChanged() {
        if (file == null) {
            return false;
        }
        try {
            return Files.getLastModifiedTime(file).toMillis() != current.get().fileTime();
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * @param yaml the rules document
     * @return its rules
     */
    @SuppressWarnings("unchecked")
    public static List<Rule> parse(String yaml) {
        Object root = new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml);
        if (!(root instanceof Map<?, ?> m) || !(m.get("rules") instanceof List<?> list)) {
            throw new IllegalArgumentException("the document has no 'rules:' list");
        }
        List<Rule> out = new ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof Map<?, ?> r)) {
                throw new IllegalArgumentException("rule " + (out.size() + 1) + " is not a mapping");
            }
            List<String> topics = strings(r.get("topics"));
            if (topics.isEmpty()) {
                throw new IllegalArgumentException("rule " + (out.size() + 1) + " names no topics");
            }
            for (String t : topics) {
                if (!Topics.isPattern(t, 255, 16) || Topics.channelOf(t.startsWith("group.*.") ? "group.x." + t.substring(8) : t) == null) {
                    throw new IllegalArgumentException("rule " + (out.size() + 1) + ": '" + t + "' must begin with me. or group.<name>. (or group.*.)");
                }
            }
            Object retain = r.get("retain");
            Object max = r.get("max_bytes");
            out.add(new Rule(out.size(), topics, strings(r.get("publish")), strings(r.get("subscribe")), strings(r.get("not")),
                    retain == null || Boolean.TRUE.equals(retain), max instanceof Number n ? n.intValue() : 0));
        }
        return List.copyOf(out);
    }

    private static List<String> strings(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> l) {
            l.forEach(x -> out.add(String.valueOf(x)));
        } else if (o != null) {
            out.add(String.valueOf(o));
        }
        return out;
    }

    /**
     * @param p who
     * @param topic the topic
     * @return whether p may publish it
     */
    public Decision mayPublish(Principal p, String topic) {
        for (Rule r : current.get().rules()) {
            for (String t : r.topics()) {
                if (Topics.matches(t, topic)) {
                    return decide(r, r.publish(), p, "publish");
                }
            }
        }
        return new Decision(false, null, "no rule names " + topic);
    }

    /**
     * @param p who
     * @param pattern the subscription's pattern
     * @return whether p may subscribe it (the first rule covering the whole pattern)
     */
    public Decision maySubscribe(Principal p, String pattern) {
        for (Rule r : current.get().rules()) {
            for (String t : r.topics()) {
                if (Topics.covers(t, pattern)) {
                    return decide(r, r.subscribe(), p, "subscribe");
                }
            }
        }
        return new Decision(false, null, "no rule covers " + pattern);
    }

    private static Decision decide(Rule r, List<String> who, Principal p, String what) {
        if (Rule.names(r.not(), p)) {
            return new Decision(false, r, r.describe() + " excludes this sign-in");
        }
        if (Rule.names(who, p)) {
            return new Decision(true, r, r.describe() + " allows " + what);
        }
        return new Decision(false, r, r.describe() + " does not allow this sign-in to " + what);
    }

    /** @return the rules in force */
    public RuleSet current() {
        return current.get();
    }

    /** @return the last load's error, or null */
    public String lastError() {
        return lastError;
    }

    /** @return the file, or null */
    public Path file() {
        return file;
    }
}
