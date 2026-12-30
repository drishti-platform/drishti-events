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
package com.ash.drishtiplatform.events;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.HashMap;

import org.junit.jupiter.api.Test;

import com.ash.drishtiplatform.events.transport.Broker;
import com.ash.drishtiplatform.events.transport.Connection;
import com.ash.drishtiplatform.events.transport.EventsEndpoint;

import jakarta.websocket.EndpointConfig;
import jakarta.websocket.Session;

/** A socket refused and closed while opening gives its places back, though the close callback ran before the endpoint knew the connection. */
class EndpointRefusedTest {

    @Test
    void aSessionClosedDuringOpenIsGivenBack() {
        Broker broker = mock(Broker.class);
        Session session = mock(Session.class);
        EndpointConfig config = mock(EndpointConfig.class);
        Connection c = mock(Connection.class);
        when(config.getUserProperties()).thenReturn(new HashMap<>());
        when(broker.open(any(Session.class), any())).thenReturn(c);
        when(session.isOpen()).thenReturn(false);
        new EventsEndpoint(broker).onOpen(session, config);
        verify(broker).closed(c);
    }
}
