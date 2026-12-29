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

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.config.PortFilter;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TicketService;
import com.ash.drishtiplatform.events.security.TokenVerifier;

/**
 * {@code POST /api/v1/tickets}: an application's back end, holding its application key, asks for a short ticket for its signed-in person
 * and hands it to the browser. Server to server: no CORS.
 * <ul>
 * <li>Wrong keys are counted per address ({@link KeyAttempts}); a paused address gets 429.</li>
 * <li>The groups of a ticket must be on the application's {@code groups} list (400 otherwise).</li>
 * <li>With {@code idToken} (always, for an application with {@code require-id-token}) the person, roles and groups come from the identity
 *     token, checked like an OIDC sign-in with the application's {@code id-token-audience} (required; {@code azp} must name it when the
 *     token has several audiences), and the ticket ends no later than the token; groups not on the application's list are dropped.</li>
 * </ul>
 */
@RestController
public class TicketController {

    private final Registry registry;
    private final TicketService tickets;
    private final Audit audit;
    private final EventsProperties props;
    private final TokenVerifier tokens;
    private final KeyAttempts attempts;

    /**
     * @param registry apps
     * @param tickets the ticket service
     * @param audit audit trail
     * @param props settings
     * @param tokens token checks (for identity tokens)
     * @param attempts wrong keys per address
     */
    public TicketController(Registry registry, TicketService tickets, Audit audit, EventsProperties props, TokenVerifier tokens, KeyAttempts attempts) {
        this.registry = registry;
        this.tickets = tickets;
        this.audit = audit;
        this.props = props;
        this.tokens = tokens;
        this.attempts = attempts;
    }

    /**
     * @param authorization "Bearer <application key>"
     * @param body {"user": "...", "roles": [...], "groups": [...]} or {"idToken": "..."}
     * @param req the request (its address counts wrong keys)
     * @return {"token": "...", "expiresAt": ms}
     */
    @PostMapping(path = "/api/v1/tickets", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> mint(@RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestBody Map<String, Object> body, HttpServletRequest req) {
        if (!props.tickets().enabled()) {
            return ResponseEntity.status(404).body(Map.of("error", "tickets are off on this server"));
        }
        String address = PortFilter.client(req);
        if (attempts.blocked(address)) {
            audit.write("refused", Map.of("reason", "ticket", "detail", "address paused after wrong keys", "address", address));
            return ResponseEntity.status(429).body(Map.of("error", "too many wrong keys from this address; try again later"));
        }
        EventsProperties.App app = authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                ? registry.appByKey(authorization.substring(7).trim()) : null;
        if (app == null) {
            attempts.failed(address);
            audit.write("refused", Map.of("reason", "ticket", "detail", "unknown application key", "address", address));
            return ResponseEntity.status(401).body(Map.of("error", "an application key is required"));
        }
        String asked = body.get("user") instanceof String u ? u.trim() : "";
        String user;
        List<String> roles;
        List<String> groups;
        long notAfter = Long.MAX_VALUE;
        Object idToken = body.get("idToken");
        if (idToken != null) {
            if (!(idToken instanceof String t) || t.isBlank()) {
                return ResponseEntity.badRequest().body(Map.of("error", "idToken: a token"));
            }
            if (tokens.oidc() == null) {
                return ResponseEntity.badRequest().body(Map.of("error", "idToken needs OIDC sign-in, which is off on this server"));
            }
            if (app.idTokenAudience().isBlank()) {
                return ResponseEntity.badRequest().body(Map.of("error", "this application has no id-token-audience, so it takes no identity token"));
            }
            Principal p;
            try {
                p = tokens.oidc().checkIdToken(t, app.idTokenAudience());
            } catch (AuthException e) {
                audit.write("refused", Map.of("reason", "ticket", "app", app.id(), "detail", e.getMessage(), "address", address));
                return ResponseEntity.status(401).body(Map.of("error", "the identity token is not accepted: " + e.getMessage()));
            }
            if (!asked.isEmpty() && !asked.equals(p.subject())) {
                return ResponseEntity.badRequest().body(Map.of("error", "user differs from the person of the identity token"));
            }
            user = p.subject();
            roles = List.copyOf(p.roles());
            groups = p.groups().stream().filter(app.groups()::contains).sorted().toList();
            notAfter = p.expiresAt();
        } else {
            if (app.requireIdToken()) {
                return ResponseEntity.badRequest().body(Map.of("error", "this application gets tickets only for an identity token (idToken)"));
            }
            user = asked;
            roles = list(body.get("roles"));
            groups = list(body.get("groups"));
            List<String> notAllowed = groups.stream().filter(g -> !app.groups().contains(g)).toList();
            if (!notAllowed.isEmpty()) {
                audit.write("refused", Map.of("reason", "ticket", "app", app.id(), "detail", "groups not on the application's list", "address", address));
                return ResponseEntity.badRequest().body(Map.of("error", "groups not on this application's list: " + String.join(", ", notAllowed)));
            }
        }
        if (user.isEmpty() || user.length() > 128) {
            return ResponseEntity.badRequest().body(Map.of("error", "user: 1 to 128 characters"));
        }
        TicketService.Ticket t = tickets.mint(app.id(), app.realm(), user, roles, groups, notAfter);
        audit.write("ticket", Map.of("app", app.id(), "person", Principal.shortHash(app.realm() + ":" + user), "via", idToken != null ? "id-token" : "key",
                "address", address));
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
