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
package com.ash.drishtiplatform.events.channel;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * A message as the server keeps it (replay ring, retained value) and sends it: the {@code msg} frame, never changed after creation.
 * @param frame the msg frame (read only)
 * @param text the frame's compact JSON
 * @param topic the topic
 * @param key the key, or null
 * @param seq the number in its stream
 * @param at server time in ms when published
 * @param dataBytes the size of its data
 */
public record StoredMessage(ObjectNode frame, String text, String topic, String key, long seq, long at, int dataBytes) {

    /** @return the identity of the retained value it replaces: topic and key */
    public String retainKey() {
        return key == null ? topic : topic + '\u0000' + key;
    }
}
