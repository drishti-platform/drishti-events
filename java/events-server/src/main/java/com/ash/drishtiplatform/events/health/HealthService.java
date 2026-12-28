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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Aggregates every component's health: the worst status wins. */
public final class HealthService {

    private final List<HealthCheck> checks;

    /** @param checks the components */
    public HealthService(List<HealthCheck> checks) {
        this.checks = List.copyOf(checks);
    }

    /** @return each component's health, in order */
    public Map<String, Health> all() {
        Map<String, Health> out = new LinkedHashMap<>();
        for (HealthCheck c : checks) {
            Health h;
            try {
                h = c.health();
            } catch (RuntimeException e) {
                h = Health.down("the check failed: " + e.getMessage(), System.currentTimeMillis());
            }
            out.put(c.name(), h);
        }
        return out;
    }

    /** @return the worst status */
    public Health.Status overall() {
        Health.Status worst = Health.Status.UP;
        for (Health h : all().values()) {
            if (h.status().ordinal() > worst.ordinal()) {
                worst = h.status();
            }
        }
        return worst;
    }
}
