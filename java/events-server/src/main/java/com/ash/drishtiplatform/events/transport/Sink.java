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
package com.ash.drishtiplatform.events.transport;

import java.io.IOException;
import java.util.List;

/** Where a connection's frames go: a WebSocket or a Server-Sent Events stream. Written only by the connection's own writer thread. */
public interface Sink {

    /**
     * Writes frames, in order.
     * @param frames each frame's JSON
     * @throws IOException when the peer has gone
     */
    void write(List<String> frames) throws IOException;

    /**
     * Ends the transport (a WebSocket close code; a stream simply ends).
     * @param code the close code
     * @param words the reason, at most 120 bytes
     */
    void close(int code, String words);

    /**
     * A chance to keep a quiet transport alive (a stream writes a comment line); a WebSocket has its own pings.
     * @param now ms
     */
    default void heartbeat(long now) {
    }

    /** @return the transport's name for the admin screen and metrics: "ws" or "sse" */
    String kind();
}
