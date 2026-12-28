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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.ash.drishtiplatform.events.protocol.Topics;
import com.ash.drishtiplatform.events.rules.Rules;
import com.ash.drishtiplatform.events.security.Principal;

class TopicsAndRulesTest {

    private static Principal person(String app, String... roles) {
        return new Principal(Principal.Kind.PERSON, "r", "u", Set.of(roles), Set.of("fx"), app, 0, "ticket");
    }

    @Test
    void topicsAndPatterns() {
        assertTrue(Topics.isTopic("me.ctx.instrument", 128, 8));
        assertFalse(Topics.isTopic("me.ctx.*", 128, 8));
        assertFalse(Topics.isTopic("me..x", 128, 8));
        assertFalse(Topics.isTopic("a.b.c.d.e.f.g.h.i", 128, 8));
        assertFalse(Topics.isTopic("me." + "x".repeat(130), 128, 8));
        assertTrue(Topics.isPattern("me.ctx.>", 128, 8));
        assertFalse(Topics.isPattern("me.>.x", 128, 8));
        assertTrue(Topics.matches("me.ctx.>", "me.ctx.a.b"));
        assertFalse(Topics.matches("me.ctx.>", "me.ctx"));
        assertTrue(Topics.matches("me.*.a", "me.ctx.a"));
        assertFalse(Topics.matches("me.*.a", "me.ctx.b"));
        assertTrue(Topics.covers("me.ctx.>", "me.ctx.*"));
        assertTrue(Topics.covers("me.>", "me.ctx.>"));
        assertFalse(Topics.covers("me.ctx.*", "me.ctx.>"));
        assertFalse(Topics.covers("me.ctx.a", "me.ctx.*"));
        assertTrue(Topics.covers("group.*.ctx.>", "group.fx.ctx.>"));
    }

    @Test
    void channelsByPrefix() {
        assertEquals("me", Topics.channelOf("me.ctx.x").stream());
        assertEquals("group.fx", Topics.channelOf("group.fx.ctx.x").stream());
        assertNull(Topics.channelOf("group.*.ctx.x"));
        assertNull(Topics.channelOf("group.>"));
        assertNull(Topics.channelOf("prices.fx"));
        assertNull(Topics.channelOf("me"));
    }

    @Test
    void firstMatchWinsAndNotExcludes(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("rules.yaml");
        Files.writeString(f, """
                rules:
                  - topics: me.secret.>
                    publish: [app:vault]
                    subscribe: [role:any]
                  - topics: [me.ctx.>, group.*.ctx.>]
                    publish: [role:any, service:runner]
                    subscribe: [role:any]
                    not: [role:sales-desk]
                    retain: false
                    max_bytes: 100
                """);
        Rules r = new Rules(f, System::currentTimeMillis);
        assertNull(r.reload());
        assertTrue(r.mayPublish(person("blotter", "trader"), "me.ctx.instrument").allowed());
        assertFalse(r.mayPublish(person("blotter", "sales-desk"), "me.ctx.instrument").allowed());
        assertFalse(r.mayPublish(person("blotter"), "me.secret.x").allowed());
        assertTrue(r.mayPublish(person("vault"), "me.secret.x").allowed());
        Rules.Decision d = r.mayPublish(person("blotter"), "me.other");
        assertFalse(d.allowed());
        assertNull(d.rule());
        assertTrue(r.maySubscribe(person("x"), "group.fx.ctx.>").allowed());
        assertFalse(r.maySubscribe(person("x"), "me.>").allowed(), "no rule covers the whole of me.>");
        Principal svc = new Principal(Principal.Kind.SERVICE, "service", "runner", Set.of(), Set.of(), null, 0, "service-key");
        assertTrue(r.mayPublish(svc, "group.fx.ctx.run").allowed());
        assertFalse(r.current().rules().get(1).retain());
        assertEquals(100, r.current().rules().get(1).maxBytes());

        Files.writeString(f, "rules: [ {topics: prices.>} ]");
        assertNotNull(r.reload(), "a topic outside me./group. is refused");
        assertEquals(2, r.current().rules().size(), "the previous rules stay");
        assertTrue(r.lastError().contains("must begin with"));
    }

    @Test
    void badDocuments() {
        assertThrows(IllegalArgumentException.class, () -> Rules.parse("nothing: here"));
        assertThrows(IllegalArgumentException.class, () -> Rules.parse("rules: [ {publish: [role:any]} ]"));
    }
}
