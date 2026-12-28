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
package com.ash.drishtiplatform.events.protocol;

import java.util.regex.Pattern;

/**
 * Topics and patterns of the events contract v1: segments of letters, digits and {@code _ - : ~} joined by dots; in a pattern {@code *} is
 * exactly one segment and {@code >} one or more trailing segments. On this server a topic's first segment names its channel:
 * {@code me.<rest>} (the signed-in person's own) or {@code group.<name>.<rest>}; anything else is refused.
 */
public final class Topics {

    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_:~-]+");

    /** The topic the server itself publishes on a person's channel when their switches change; clients may not publish it. */
    public static final String SWITCH_TOPIC = "me.drishti-events.switch";

    /** The reserved prefix of the server's own topics on a person's channel. */
    public static final String RESERVED_PREFIX = "me.drishti-events.";

    private Topics() {
    }

    /**
     * @param name a group's or role's name
     * @return whether it is one topic segment (letters, digits and {@code _ - : ~}; no dot, no wildcard): the only names a group
     *     channel {@code group.<name>} can be opened for
     */
    public static boolean isSegment(String name) {
        return name != null && SEGMENT.matcher(name).matches();
    }

    /** Where a topic or pattern lives. */
    public enum Kind { ME, GROUP }

    /**
     * The channel part of a topic or pattern.
     * @param kind me or group
     * @param group the group's name (null for me)
     */
    public record ChannelRef(Kind kind, String group) {
        /** @return the stream name clients see: "me" or "group.<name>" */
        public String stream() {
            return kind == Kind.ME ? "me" : "group." + group;
        }
    }

    /**
     * @param topic a topic
     * @param maxLength the longest allowed
     * @param maxSegments the most segments allowed
     * @return whether it is a topic a message may carry
     */
    public static boolean isTopic(String topic, int maxLength, int maxSegments) {
        if (topic == null || topic.isEmpty() || topic.length() > maxLength) {
            return false;
        }
        String[] s = topic.split("\\.", -1);
        if (s.length > maxSegments) {
            return false;
        }
        for (String x : s) {
            if (!SEGMENT.matcher(x).matches()) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param pattern a pattern
     * @param maxLength the longest allowed
     * @param maxSegments the most segments allowed
     * @return whether it is a pattern a subscription may name
     */
    public static boolean isPattern(String pattern, int maxLength, int maxSegments) {
        if (pattern == null || pattern.isEmpty() || pattern.length() > maxLength) {
            return false;
        }
        String[] s = pattern.split("\\.", -1);
        if (s.length > maxSegments) {
            return false;
        }
        for (int i = 0; i < s.length; i++) {
            String x = s[i];
            boolean ok = "*".equals(x) || (">".equals(x) && i == s.length - 1) || SEGMENT.matcher(x).matches();
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param pattern a pattern
     * @param topic a topic
     * @return whether the pattern matches the topic
     */
    public static boolean matches(String pattern, String topic) {
        if (pattern.equals(topic)) {
            return true;
        }
        String[] p = pattern.split("\\.", -1);
        String[] t = topic.split("\\.", -1);
        for (int i = 0; i < p.length; i++) {
            if (">".equals(p[i])) {
                return i == p.length - 1 && t.length > i;
            }
            if (i >= t.length) {
                return false;
            }
            if (!"*".equals(p[i]) && !p[i].equals(t[i])) {
                return false;
            }
        }
        return p.length == t.length;
    }

    /**
     * Whether every topic the inner pattern can match is matched by the outer one (a rule covering a subscription).
     * @param outer a rule's pattern
     * @param inner a subscription's pattern
     * @return true when covered
     */
    public static boolean covers(String outer, String inner) {
        String[] o = outer.split("\\.", -1);
        String[] n = inner.split("\\.", -1);
        for (int i = 0; i < o.length; i++) {
            if (">".equals(o[i])) {
                return n.length > i;
            }
            if (i >= n.length) {
                return false;
            }
            if (">".equals(n[i])) {
                return false;
            }
            if ("*".equals(o[i])) {
                continue;
            }
            if (!o[i].equals(n[i])) {
                return false;
            }
        }
        return o.length == n.length;
    }

    /**
     * The channel of a topic or pattern, or null when its first segments do not name one: {@code me.<rest>} or
     * {@code group.<literal>.<rest>}, never a wildcard in those places.
     * @param name a valid topic or pattern
     * @return the channel, or null
     */
    public static ChannelRef channelOf(String name) {
        String[] s = name.split("\\.", -1);
        if (s.length >= 2 && "me".equals(s[0])) {
            return new ChannelRef(Kind.ME, null);
        }
        if (s.length >= 3 && "group".equals(s[0]) && !"*".equals(s[1]) && !">".equals(s[1])) {
            return new ChannelRef(Kind.GROUP, s[1]);
        }
        return null;
    }
}
