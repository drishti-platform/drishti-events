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

import jakarta.websocket.CloseReason;
import jakarta.websocket.Session;

/** A WebSocket as a sink: a batch of frames goes as one text message holding a JSON array (the contract's batch). */
final class WsSink implements Sink {

    private final Session session;

    /** @param session the WebSocket session */
    WsSink(Session session) {
        this.session = session;
    }

    @Override
    public void write(List<String> frames) throws IOException {
        String text = frames.size() == 1 ? frames.get(0) : "[" + String.join(",", frames) + "]";
        session.getBasicRemote().sendText(text);
    }

    @Override
    public void close(int code, String words) {
        try {
            if (session.isOpen()) {
                session.close(new CloseReason(CloseReason.CloseCodes.getCloseCode(code), words));
            }
        } catch (IOException | RuntimeException e) {
            // the peer has gone already
        }
    }

    @Override
    public String kind() {
        return "ws";
    }
}
