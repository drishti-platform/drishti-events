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
package com.ash.drishtiplatform.events.api;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TicketService;

/**
 * {@code POST /api/v1/tickets}: an application's back end, holding its application key, asks for a short ticket for its signed-in person
 * and hands it to the browser. Server to server: no CORS.
 */
@RestController
public class TicketController {

    private final Registry registry;
    private final TicketService tickets;
    private final Audit audit;
    private final EventsProperties props;

    /**
     * @param registry apps
     * @param tickets the ticket service
     * @param audit audit trail
     * @param props settings
     */
    public TicketController(Registry registry, TicketService tickets, Audit audit, EventsProperties props) {
        this.registry = registry;
        this.tickets = tickets;
        this.audit = audit;
        this.props = props;
    }

    /**
     * @param authorization "Bearer <application key>"
     * @param body {"user": "...", "roles": [...], "groups": [...]}
     * @return {"token": "...", "expiresAt": ms}
     */
    @PostMapping(path = "/api/v1/tickets", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> mint(@RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestBody Map<String, Object> body) {
        if (!props.tickets().enabled()) {
            return ResponseEntity.status(404).body(Map.of("error", "tickets are off on this server"));
        }
        EventsProperties.App app = authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                ? registry.appByKey(authorization.substring(7).trim()) : null;
        if (app == null) {
            audit.write("refused", Map.of("reason", "ticket", "detail", "unknown application key"));
            return ResponseEntity.status(401).body(Map.of("error", "an application key is required"));
        }
        String user = body.get("user") instanceof String u ? u.trim() : "";
        if (user.isEmpty() || user.length() > 128) {
            return ResponseEntity.badRequest().body(Map.of("error", "user: 1 to 128 characters"));
        }
        TicketService.Ticket t = tickets.mint(app.id(), app.realm(), user, list(body.get("roles")), list(body.get("groups")));
        audit.write("ticket", Map.of("app", app.id(), "person", Principal.shortHash(app.realm() + ":" + user)));
        return ResponseEntity.ok(Map.of("token", t.token(), "expiresAt", t.expiresAt()));
    }

    private static List<String> list(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> l) {
            for (Object x : l) {
                String s = String.valueOf(x).trim();
                if (!s.isEmpty() && s.length() <= 128) {
                    out.add(s);
                }
            }
        }
        return out;
    }
}
