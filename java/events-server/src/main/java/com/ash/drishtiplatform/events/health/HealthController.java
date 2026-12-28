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
package com.ash.drishtiplatform.events.health;

import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** {@code GET /health} on the public port: up or down only (the admin port gives each component in words). */
@RestController
public class HealthController {

    private final HealthService health;

    /** @param health the aggregate */
    public HealthController(HealthService health) {
        this.health = health;
    }

    /** @return {"status":"UP"} (200) or {"status":"DOWN"} (503); DEGRADED counts as up */
    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        boolean down = health.overall() == Health.Status.DOWN;
        return ResponseEntity.status(down ? 503 : 200).body(Map.of("status", down ? "DOWN" : "UP"));
    }
}
