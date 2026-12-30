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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

class EventsClientTest {

    @Test
    void patterns() {
        assertTrue(EventsClient.matches("me.ctx.>", "me.ctx.instrument"));
        assertTrue(EventsClient.matches("group.*.ctx.a", "group.fx.ctx.a"));
        assertFalse(EventsClient.matches("me.ctx.>", "me.ctx"));
        assertFalse(EventsClient.matches("me.ctx.a", "me.ctx.b"));
    }

    @Test
    void aRefusedTicketIsReadByItsStatusAndTooManyIsWorthAnotherTry() throws Exception {
        com.sun.net.httpserver.HttpServer s = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/api/v1/tickets", x -> {
            byte[] body = "<html>slow down</html>".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            x.sendResponseHeaders(429, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        s.start();
        try {
            EventsTickets t = new EventsTickets(URI.create("http://127.0.0.1:" + s.getAddress().getPort()), "k");
            EventsException e = org.junit.jupiter.api.Assertions.assertThrows(EventsException.class, () -> t.mint("alice"));
            assertEquals("ticket", e.code());
            org.junit.jupiter.api.Assertions.assertTrue(e.retry());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void anUnreachableServerFailsTheConnectAndRefusesPublishes() throws Exception {
        EventsClient c = EventsClient.builder(URI.create("ws://127.0.0.1:9/events")).reconnect(false).build();
        try {
            c.connect().handle((w, e) -> e).get(10, TimeUnit.SECONDS);
            assertEquals(EventsClient.State.CLOSED, c.state());
            assertEquals("not.open", ((EventsException) c.publish("me.x", 1).handle((x, e) -> e).get()).code());
        } finally {
            c.close();
        }
    }
}
