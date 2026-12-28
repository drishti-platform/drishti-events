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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** Frames of the events contract v1: JSON objects with a type {@code t}; codes and close codes. */
public final class Frames {

    /** The one JSON mapper of the server. */
    public static final ObjectMapper JSON = new ObjectMapper();

    /** The protocol version spoken. */
    public static final int VERSION = 1;

    /** The WebSocket sub-protocol. */
    public static final String SUBPROTOCOL = "events.v1";

    // close codes (CONTRACTS.md, "Over a WebSocket")
    public static final int CLOSE_NORMAL = 1000;
    public static final int CLOSE_BAD_FRAME = 4400;
    public static final int CLOSE_AUTH = 4401;
    public static final int CLOSE_FORBIDDEN = 4403;
    public static final int CLOSE_NO_HELLO = 4408;
    public static final int CLOSE_TOO_FAST = 4429;
    public static final int CLOSE_SERVER = 4500;

    // the protocol's codes, and this server's own
    public static final String AUTH_REQUIRED = "auth.required";
    public static final String AUTH_EXPIRED = "auth.expired";
    public static final String FORBIDDEN = "forbidden";
    public static final String TOPIC_INVALID = "topic.invalid";
    public static final String LIMIT_SUBS = "limit.subs";
    public static final String LIMIT_RATE = "limit.rate";
    public static final String LIMIT_SIZE = "limit.size";
    public static final String NO_RESPONDER = "no.responder";
    public static final String VERSION_CODE = "version";
    public static final String SLOW = "slow";
    public static final String RESTART = "restart";
    public static final String INTERNAL = "internal";
    /** This server's code: the person switched SHARE off (or it is locked off). */
    public static final String SHARE_OFF = "share.off";
    /** This server's code: a connection limit. */
    public static final String LIMIT_CONNECTIONS = "limit.connections";
    /** This server's code: the frame is not one this server takes. */
    public static final String BAD_FRAME = "frame.invalid";

    private Frames() {
    }

    /**
     * @param t the frame type
     * @return a new frame
     */
    public static ObjectNode frame(String t) {
        ObjectNode n = JSON.createObjectNode();
        n.put("t", t);
        return n;
    }

    /**
     * @param id the failing frame's id, or null
     * @param code the code
     * @param detail words
     * @param retry whether trying again may help (null: unsaid)
     * @return an err frame
     */
    public static ObjectNode err(JsonNode id, String code, String detail, Boolean retry) {
        ObjectNode n = frame("err");
        if (id != null && !id.isNull()) {
            n.set("id", id);
        }
        n.put("code", code);
        n.put("detail", detail);
        if (retry != null) {
            n.put("retry", retry);
        }
        return n;
    }

    /**
     * @param code the code
     * @param detail words
     * @param reconnectAfterMs null: no reconnect field; negative: reconnect false; else afterMs
     * @return a bye frame
     */
    public static ObjectNode bye(String code, String detail, Integer reconnectAfterMs) {
        ObjectNode n = frame("bye");
        n.put("code", code);
        n.put("detail", detail);
        if (reconnectAfterMs != null) {
            if (reconnectAfterMs < 0) {
                n.put("reconnect", false);
            } else {
                n.putObject("reconnect").put("afterMs", reconnectAfterMs);
            }
        }
        return n;
    }

    /**
     * @param node any JSON
     * @return its compact text
     */
    public static String text(JsonNode node) {
        try {
            return JSON.writeValueAsString(node);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("cannot write JSON", e);
        }
    }

    /**
     * @param node any JSON (null counts as 0)
     * @return its size in bytes as compact UTF-8 JSON
     */
    public static int bytes(JsonNode node) {
        if (node == null || node.isMissingNode()) {
            return 0;
        }
        try {
            return JSON.writeValueAsBytes(node).length;
        } catch (JsonProcessingException e) {
            return Integer.MAX_VALUE;
        }
    }
}
