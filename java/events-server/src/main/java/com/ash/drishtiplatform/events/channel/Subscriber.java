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

/** A connection as a channel sees it: offered each message published on the channel, in order. */
public interface Subscriber {

    /**
     * Offers a message; the subscriber decides (its patterns, the person's RECEIVE switch) and queues it without blocking.
     * @param channel the channel
     * @param message the message
     * @return whether it was queued for this subscriber
     */
    boolean offer(Channel channel, StoredMessage message);
}
