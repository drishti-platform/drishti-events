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

import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.ash.drishtiplatform.events.person.Switches;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.TokenVerifier;
import com.ash.drishtiplatform.events.transport.Broker;

/**
 * {@code GET / PUT /api/v1/me/switches}: the signed-in person's SHARE and RECEIVE (one pair for all applications), with the person's own
 * token in {@code Authorization: Bearer}. Pages of registered origins may call it (CORS).
 */
@RestController
public class SwitchController {

    private final TokenVerifier tokens;
    private final Switches switches;
    private final Broker broker;

    /**
     * @param tokens token checks
     * @param switches the switches
     * @param broker the broker (applies a change to open connections)
     */
    public SwitchController(TokenVerifier tokens, Switches switches, Broker broker) {
        this.tokens = tokens;
        this.switches = switches;
        this.broker = broker;
    }

    /**
     * @param authorization "Bearer <person token>"
     * @return {"share", "receive", "locked": {"share"?: words, "receive"?: words}}
     */
    @GetMapping("/api/v1/me/switches")
    public ResponseEntity<Object> get(@RequestHeader(name = "Authorization", required = false) String authorization) {
        try {
            return ResponseEntity.ok(switches.state(person(authorization)).json());
        } catch (AuthException e) {
            return ResponseEntity.status(401).body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * @param authorization "Bearer <person token>"
     * @param body {"share"?: bool, "receive"?: bool}
     * @return the switches in force, or 409 with the lock's words
     */
    @PutMapping(path = "/api/v1/me/switches", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Object> put(@RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestBody Map<String, Object> body) {
        Principal p;
        try {
            p = person(authorization);
        } catch (AuthException e) {
            return ResponseEntity.status(401).body(Map.of("error", e.getMessage()));
        }
        Boolean share = body.get("share") instanceof Boolean b ? b : null;
        Boolean receive = body.get("receive") instanceof Boolean b ? b : null;
        try {
            Switches.State st = switches.set(p, share, receive);
            broker.switchesChanged(p, st);
            return ResponseEntity.ok(st.json());
        } catch (IllegalStateException e) {
            return ResponseEntity.status(409).body(Map.of("error", "locked", "reason", e.getMessage()));
        }
    }

    private Principal person(String authorization) throws AuthException {
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new AuthException("auth.required", "a person's token is required");
        }
        return tokens.verify(authorization.substring(7).trim());
    }
}
