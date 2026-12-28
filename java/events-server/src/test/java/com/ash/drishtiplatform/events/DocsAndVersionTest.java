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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import com.ash.drishtiplatform.events.config.ConfigDoc;

/** docs/CONFIGURATION.md is generated and current; the version constant equals the Maven version. */
class DocsAndVersionTest {

    private static Path repo() {
        return Path.of(System.getProperty("basedir", System.getProperty("user.dir"))).toAbsolutePath().getParent().getParent();
    }

    @Test
    void configurationDocumentIsCurrent() throws Exception {
        Path doc = repo().resolve("docs").resolve("CONFIGURATION.md");
        String want = ConfigDoc.render();
        if (Boolean.getBoolean("drishti.events.write-config-doc")) {
            Files.writeString(doc, want, StandardCharsets.UTF_8);
        }
        assertTrue(Files.exists(doc), "docs/CONFIGURATION.md is missing: python tools/drishti_events.py config-doc");
        assertEquals(want, Files.readString(doc), "docs/CONFIGURATION.md is stale: python tools/drishti_events.py config-doc");
    }

    @Test
    void versionEqualsPom() throws Exception {
        String pom = Files.readString(repo().resolve("java").resolve("pom.xml"));
        Matcher m = Pattern.compile("<artifactId>drishti-events-parent</artifactId>\\s*<version>([^<]+)</version>").matcher(pom);
        assertTrue(m.find());
        assertEquals(m.group(1), Version.VALUE);
    }
}
