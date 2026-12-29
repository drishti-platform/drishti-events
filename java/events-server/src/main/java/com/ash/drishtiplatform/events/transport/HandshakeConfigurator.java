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

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import jakarta.websocket.HandshakeResponse;
import jakarta.websocket.server.HandshakeRequest;
import jakarta.websocket.server.ServerEndpointConfig;

import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.config.PortFilter;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.Registry;

/**
 * The handshake: an Origin not registered is refused with 403 before any socket exists; the sub-protocol {@code events.v1} is chosen; a
 * person's token may come as the sub-protocol {@code bearer.<base64url>}; a service key comes in {@code Authorization: Bearer}.
 */
public final class HandshakeConfigurator extends ServerEndpointConfig.Configurator {

    private final Broker broker;
    private final Registry registry;
    private final EventsProperties props;
    private final Audit audit;
    private final EventsMetrics metrics;
    private final KeyAttempts attempts;

    /**
     * @param broker the broker
     * @param registry apps and services
     * @param props settings
     * @param audit audit trail
     * @param metrics metrics
     * @param attempts wrong keys per address
     */
    public HandshakeConfigurator(Broker broker, Registry registry, EventsProperties props, Audit audit, EventsMetrics metrics, KeyAttempts attempts) {
        this.broker = broker;
        this.registry = registry;
        this.props = props;
        this.audit = audit;
        this.metrics = metrics;
        this.attempts = attempts;
    }

    @Override
    public boolean checkOrigin(String origin) {
        if (origin == null || origin.isEmpty()) {
            return true;
        }
        boolean ok = registry.appForOrigin(origin) != null;
        if (!ok) {
            metrics.connectionRefused("origin");
            audit.write("refused", Map.of("reason", "origin", "origin", origin.length() > 200 ? origin.substring(0, 200) : origin,
                    "address", String.valueOf(PortFilter.currentAddress())));
        }
        return ok;
    }

    @Override
    public String getNegotiatedSubprotocol(List<String> supported, List<String> requested) {
        return requested.contains(Frames.SUBPROTOCOL) ? Frames.SUBPROTOCOL : "";
    }

    @Override
    public void modifyHandshake(ServerEndpointConfig sec, HandshakeRequest request, HandshakeResponse response) {
        String origin = first(request, "Origin");
        if (origin != null && origin.isEmpty()) {
            origin = null;
        }
        String bearer = null;
        List<String> protocols = request.getHeaders().get("Sec-WebSocket-Protocol");
        if (protocols != null) {
            for (String line : protocols) {
                for (String p : line.split(",")) {
                    String s = p.trim();
                    if (s.startsWith("bearer.")) {
                        try {
                            bearer = new String(Base64.getUrlDecoder().decode(s.substring(7)), StandardCharsets.UTF_8);
                        } catch (IllegalArgumentException e) {
                            bearer = "";
                        }
                    }
                }
            }
        }
        EventsProperties.Service service = null;
        boolean refused = false;
        String auth = first(request, "Authorization");
        if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String address = PortFilter.currentAddress();
            if (attempts.blocked(address)) {
                refused = true;
            } else {
                service = registry.serviceByKey(auth.substring(7).trim());
                refused = service == null;
                if (refused) {
                    attempts.failed(address);
                }
            }
        }
        String scheme = request.getRequestURI() == null ? null : request.getRequestURI().getScheme();
        boolean insecure = !props.allowInsecure() && !"wss".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(first(request, "X-Forwarded-Proto"));
        sec.getUserProperties().put(EventsEndpoint.HANDSHAKE,
                new Broker.Handshake(origin, origin == null ? null : registry.appForOrigin(origin), service, refused, bearer, insecure, PortFilter.currentAddress()));
    }

    @Override
    public <T> T getEndpointInstance(Class<T> type) {
        return type.cast(new EventsEndpoint(broker));
    }

    private static String first(HandshakeRequest r, String name) {
        for (Map.Entry<String, List<String>> e : r.getHeaders().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name) && e.getValue() != null && !e.getValue().isEmpty()) {
                return e.getValue().get(0);
            }
        }
        return null;
    }
}
