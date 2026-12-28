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

import java.nio.file.Files;
import java.nio.file.Path;

/** Checks a rules file without a server: {@code python tools/drishti_events.py rules-check <file>}. Exit 0 when it parses. */
public final class RulesCheck {

    private RulesCheck() {
    }

    /** @param args the absolute path of the rules file */
    public static void main(String[] args) {
        if (args.length != 1 || !Path.of(args[0]).isAbsolute()) {
            System.err.println("usage: RulesCheck <absolute path of events-rules.yaml>");
            System.exit(2);
        }
        try {
            var rules = Rules.parse(Files.readString(Path.of(args[0])));
            for (Rule r : rules) {
                System.out.println(r.describe() + ": publish " + r.publish() + ", subscribe " + r.subscribe() + (!r.not().isEmpty() ? ", not " + r.not() : "")
                        + ", retain " + r.retain() + (r.maxBytes() > 0 ? ", max_bytes " + r.maxBytes() : ""));
            }
            System.out.println("OK: " + rules.size() + " rules");
        } catch (Exception e) {
            System.err.println("NOT OK: " + e.getMessage());
            System.exit(1);
        }
    }
}
