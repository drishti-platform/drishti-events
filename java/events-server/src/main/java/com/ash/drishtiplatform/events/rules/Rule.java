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
package com.ash.drishtiplatform.events.rules;

import java.util.List;

import com.ash.drishtiplatform.events.security.Principal;

/**
 * One rule of the rules file: topics (patterns) and who may publish and subscribe them.
 * @param index its place in the file (0 first)
 * @param topics the patterns it applies to
 * @param publish who may publish: role:any, role:NAME, app:ID, service:NAME
 * @param subscribe who may subscribe (same forms)
 * @param not who is excluded from both (same forms)
 * @param retain whether a publish replaces the retained value of its topic and key
 * @param maxBytes the largest data in bytes (0: the server's limit)
 */
public record Rule(int index, List<String> topics, List<String> publish, List<String> subscribe, List<String> not, boolean retain, int maxBytes) {

    /**
     * @param who an entry list
     * @param p the principal
     * @return whether an entry names the principal
     */
    static boolean names(List<String> who, Principal p) {
        for (String w : who) {
            if (namesOne(w.trim(), p)) {
                return true;
            }
        }
        return false;
    }

    private static boolean namesOne(String w, Principal p) {
        int colon = w.indexOf(':');
        if (colon < 0) {
            return false;
        }
        String kind = w.substring(0, colon);
        String name = w.substring(colon + 1);
        return switch (kind) {
            case "role" -> p.isPerson() && ("any".equals(name) || p.roles().contains(name));
            case "app" -> p.isPerson() && name.equals(p.app());
            case "service" -> !p.isPerson() && name.equals(p.subject());
            default -> false;
        };
    }

    /** @return a short description for the admin screen and refusals */
    public String describe() {
        return "rule " + (index + 1) + " (" + String.join(", ", topics) + ")";
    }
}
