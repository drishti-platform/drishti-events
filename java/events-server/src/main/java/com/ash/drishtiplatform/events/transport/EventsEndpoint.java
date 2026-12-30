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

import jakarta.websocket.CloseReason;
import jakarta.websocket.Endpoint;
import jakarta.websocket.EndpointConfig;
import jakarta.websocket.MessageHandler;
import jakarta.websocket.Session;

/** The WebSocket endpoint at {@code /events}: hands text frames to the broker. One instance per connection. */
public final class EventsEndpoint extends Endpoint {

    /** The user property holding what the handshake found. */
    static final String HANDSHAKE = "drishti.events.handshake";

    private final Broker broker;
    private volatile Connection connection;
    private Broker.Handshake handshake;

    /** @param broker the broker */
    public EventsEndpoint(Broker broker) {
        this.broker = broker;
    }

    @Override
    public void onOpen(Session session, EndpointConfig config) {
        handshake = (Broker.Handshake) config.getUserProperties().remove(HANDSHAKE);
        if (handshake == null) {
            handshake = new Broker.Handshake(null, null, null, false, null, false, null);
        }
        connection = broker.open(session, handshake);
        if (!session.isOpen()) {
            // refused and closed while opening: the container's close callback ran before the connection was here to give back
            broker.closed(connection);
            return;
        }
        session.addMessageHandler(String.class, new MessageHandler.Whole<String>() {
            @Override
            public void onMessage(String text) {
                broker.onText(connection, text, handshake);
            }
        });
    }

    @Override
    public void onClose(Session session, CloseReason reason) {
        if (connection != null) {
            broker.closed(connection);
        }
    }

    @Override
    public void onError(Session session, Throwable error) {
        if (connection != null) {
            broker.closed(connection);
        }
    }
}
