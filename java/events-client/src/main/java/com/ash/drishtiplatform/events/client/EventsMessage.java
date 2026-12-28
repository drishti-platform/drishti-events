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
package com.ash.drishtiplatform.events.client;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * A message received from Drishti Events.
 * @param id the message id (the publisher's id; repeats after a resume carry the same id)
 * @param topic the topic, for example me.ctx.instrument
 * @param data the data
 * @param source the publishing application or service, written by the server
 * @param stream the stream ("me" or "group.<name>")
 * @param seq its number in the stream
 * @param key the key, or null
 * @param kind the kind, or null
 * @param time the publisher's time in ms
 * @param retained whether it is a retained value delivered at subscription
 * @param replayed whether it was replayed after a resume
 */
public record EventsMessage(String id, String topic, JsonNode data, String source, String stream, long seq, String key, String kind, long time,
        boolean retained, boolean replayed) {

    static EventsMessage of(JsonNode f) {
        return new EventsMessage(f.path("id").asText(), f.path("topic").asText(), f.get("data"), f.path("source").asText(null),
                f.path("stream").asText(null), f.path("seq").asLong(0), f.hasNonNull("key") ? f.get("key").asText() : null,
                f.hasNonNull("kind") ? f.get("kind").asText() : null, f.path("time").asLong(0), f.path("retained").asBoolean(false),
                f.path("replayed").asBoolean(false));
    }
}
