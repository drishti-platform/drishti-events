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

/**
 * Hands a published message to the subscribers that should get it. One node: {@link #LOCAL}, the channel's own subscribers. A later
 * fan-out over a broker (several nodes) implements the same interface.
 */
public interface Fanout {

    /** The subscribers of this node. */
    Fanout LOCAL = (channel, message) -> {
        int n = 0;
        for (Subscriber s : channel.subscribers()) {
            if (s.offer(channel, message)) {
                n++;
            }
        }
        return n;
    };

    /**
     * @param channel the channel
     * @param message the message
     * @return how many subscribers got it
     */
    int fanOut(Channel channel, StoredMessage message);
}
