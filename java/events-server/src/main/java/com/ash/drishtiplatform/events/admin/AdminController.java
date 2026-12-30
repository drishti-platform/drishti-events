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
package com.ash.drishtiplatform.events.admin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import com.ash.drishtiplatform.events.Version;
import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.channel.Channel;
import com.ash.drishtiplatform.events.channel.StoredMessage;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.config.PortFilter;
import com.ash.drishtiplatform.events.health.Health;
import com.ash.drishtiplatform.events.health.HealthService;
import com.ash.drishtiplatform.events.protocol.Topics;
import com.ash.drishtiplatform.events.rules.Rule;
import com.ash.drishtiplatform.events.rules.Rules;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.transport.Broker;
import com.ash.drishtiplatform.events.transport.Connection;

/**
 * The admin API under {@code /admin/api/v1} (admin port only) and the admin page at {@code /admin}: connections, topics, rules with a
 * tester, and the live tail (data masked unless the topic is listed in the settings; the person always a short hash).
 */
@Controller
public class AdminController {

    private static final String BASE = "/admin/api/v1";

    private final AdminAuth auth;
    private final Broker broker;
    private final Rules rules;
    private final Tail tail;
    private final HealthService health;
    private final Audit audit;
    private final EventsProperties props;
    private final LongSupplier clock;
    private final KeyAttempts attempts;
    private final long startedAt;
    private final Set<String> tailOpenedBy = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /**
     * @param auth admin sign-in
     * @param broker the broker
     * @param rules the rules
     * @param tail the live tail
     * @param health health
     * @param audit audit trail
     * @param props settings
     * @param clock ms
     * @param attempts wrong keys per address
     */
    public AdminController(AdminAuth auth, Broker broker, Rules rules, Tail tail, HealthService health, Audit audit, EventsProperties props,
            LongSupplier clock, KeyAttempts attempts) {
        this.auth = auth;
        this.broker = broker;
        this.rules = rules;
        this.tail = tail;
        this.health = health;
        this.audit = audit;
        this.props = props;
        this.clock = clock;
        this.attempts = attempts;
        this.startedAt = clock.getAsLong();
    }

    /** @return the admin page (its addresses are relative to /admin/) */
    @GetMapping("/admin/")
    public String page() {
        return "forward:/admin/index.html";
    }

    /** @return a redirect to /admin/ */
    @GetMapping("/admin")
    public String pageSlash() {
        return "redirect:/admin/";
    }

    /**
     * @param body {"key": "..."}
     * @param req the request
     * @return 204 with the session cookie, or 401
     */
    @PostMapping(path = BASE + "/session", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Map<String, Object>> signIn(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        if (!auth.configured()) {
            return ResponseEntity.status(403).body(Map.of("error", "admin sign-in is not configured (set the admin key variable or OIDC)"));
        }
        String address = PortFilter.client(req);
        if (attempts.blocked(address)) {
            audit.write("admin.signin", Map.of("ok", false, "reason", "paused", "address", address));
            return ResponseEntity.status(429).body(Map.of("error", "too many wrong keys from this address; try again later"));
        }
        String s = auth.signIn(body.get("key") instanceof String k ? k : null);
        audit.write("admin.signin", Map.of("ok", s != null, "address", address));
        if (s == null) {
            attempts.failed(address);
            return ResponseEntity.status(401).body(Map.of("error", "the key is not right"));
        }
        ResponseCookie c = ResponseCookie.from(AdminAuth.COOKIE, s).httpOnly(true).sameSite("Strict").secure(PortFilter.secure(req))
                .path(req.getContextPath() + "/admin").maxAge(auth.sessionMinutes() * 60L).build();
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, c.toString()).build();
    }

    /**
     * @param req the request
     * @return 204, the cookie cleared
     */
    @DeleteMapping(BASE + "/session")
    @ResponseBody
    public ResponseEntity<Void> signOut(HttpServletRequest req) {
        auth.signOut(req);
        ResponseCookie c = ResponseCookie.from(AdminAuth.COOKIE, "").httpOnly(true).sameSite("Strict").path(req.getContextPath() + "/admin").maxAge(0).build();
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, c.toString()).build();
    }

    /**
     * @param req the request
     * @return version, health, limits and counts
     */
    @GetMapping(BASE + "/overview")
    @ResponseBody
    public ResponseEntity<Object> overview(HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", Version.VALUE);
        m.put("startedAt", startedAt);
        m.put("epoch", broker.channels().epoch());
        m.put("status", health.overall().name());
        m.put("health", healthRows());
        m.put("limits", props.limits());
        m.put("connections", broker.connections().size());
        m.put("channels", broker.channels().all().size());
        m.put("retained", broker.channels().all().stream().mapToInt(c -> c.retainedAll().size()).sum());
        m.put("advertisedUrl", props.publicListener().advertisedUrl());
        m.put("trustedProxies", props.trustedProxies());
        return ResponseEntity.ok(m);
    }

    /**
     * @param req the request
     * @return each component's health in words
     */
    @GetMapping(BASE + "/health")
    @ResponseBody
    public ResponseEntity<Object> health(HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        return ResponseEntity.ok(Map.of("status", health.overall().name(), "components", healthRows()));
    }

    private List<Map<String, Object>> healthRows() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<String, Health> e : health.all().entrySet()) {
            out.add(Map.of("component", e.getKey(), "status", e.getValue().status().name(), "words", e.getValue().words(), "checkedAt",
                    e.getValue().checkedAt()));
        }
        return out;
    }

    /**
     * @param req the request
     * @return the open connections
     */
    @GetMapping(BASE + "/connections")
    @ResponseBody
    public ResponseEntity<Object> connections(HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Connection c : broker.connections()) {
            Principal p = c.principal();
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("id", c.id());
            r.put("person", p == null ? "" : p.isPerson() ? p.subject() : "service " + p.subject());
            r.put("personHash", p == null ? "" : p.shortHash());
            r.put("via", p == null ? "" : p.via());
            r.put("transport", c.sink().kind());
            r.put("app", c.app() == null ? "" : c.app());
            r.put("origin", c.origin() == null ? "" : c.origin());
            r.put("address", c.address());
            r.put("since", c.openedAt());
            r.put("subscriptions", c.subs().size());
            r.put("sent", c.sent());
            r.put("queued", c.queued());
            r.put("dropped", c.dropped());
            r.put("tokenExpiresAt", p == null ? 0 : p.expiresAt());
            r.put("share", c.switches() == null || c.switches().share());
            r.put("receive", c.switches() == null || c.switches().receive());
            rows.add(r);
        }
        return ResponseEntity.ok(rows);
    }

    /**
     * @param body {"id": "..."} or {"person": "<hash>"}
     * @param req the request
     * @return how many were closed
     */
    @PostMapping(path = BASE + "/connections/close", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Object> close(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        String who = auth.who(req);
        if (who == null) {
            return denied();
        }
        String id = body.get("id") instanceof String s ? s : null;
        String person = body.get("person") instanceof String s ? s : null;
        int n = broker.adminClose(id, person);
        audit.write("admin.close", fields("admin", who, "connection", id, "person", person, "closed", n));
        return ResponseEntity.ok(Map.of("closed", n));
    }

    /**
     * @param req the request
     * @return channels and their retained values
     */
    @GetMapping(BASE + "/topics")
    @ResponseBody
    public ResponseEntity<Object> topics(HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        long now = clock.getAsLong();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Channel ch : broker.channels().all()) {
            List<StoredMessage> kept = ch.retainedAll();
            if (kept.isEmpty()) {
                rows.add(topicRow(ch, null, now));
            }
            for (StoredMessage m : kept) {
                rows.add(topicRow(ch, m, now));
            }
        }
        return ResponseEntity.ok(rows);
    }

    private Map<String, Object> topicRow(Channel ch, StoredMessage m, long now) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("channel", broker.display(ch));
        r.put("topic", m == null ? "" : m.topic());
        r.put("key", m == null || m.key() == null ? "" : m.key());
        r.put("retainedAgeMs", m == null ? null : now - m.at());
        r.put("bytes", m == null ? 0 : m.dataBytes());
        r.put("source", m == null ? "" : m.frame().path("source").asText(""));
        r.put("published", ch.published());
        r.put("subscribers", ch.subscribers().size());
        r.put("seq", ch.seq());
        return r;
    }

    /**
     * @param body {"channel": "<as listed>", "topic": "...", "key": optional}
     * @param req the request
     * @return how many values were cleared
     */
    @PostMapping(path = BASE + "/topics/clear", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Object> clear(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        String who = auth.who(req);
        if (who == null) {
            return denied();
        }
        String channel = String.valueOf(body.get("channel"));
        String topic = String.valueOf(body.get("topic"));
        String key = body.get("key") instanceof String k && !k.isEmpty() ? k : null;
        int n = 0;
        for (Channel ch : broker.channels().all()) {
            if (broker.display(ch).equals(channel)) {
                n += ch.clearRetained(topic, key);
            }
        }
        audit.write("admin.clear", fields("admin", who, "channel", channel, "topic", topic, "cleared", n));
        return ResponseEntity.ok(Map.of("cleared", n));
    }

    /**
     * @param req the request
     * @return the rules in force and the file's state
     */
    @GetMapping(BASE + "/rules")
    @ResponseBody
    public ResponseEntity<Object> rules(HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        Rules.RuleSet set = rules.current();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Rule r : set.rules()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("n", r.index() + 1);
            m.put("topics", String.join(", ", r.topics()));
            m.put("publish", String.join(", ", r.publish()));
            m.put("subscribe", String.join(", ", r.subscribe()));
            m.put("not", String.join(", ", r.not()));
            m.put("retain", r.retain());
            m.put("maxBytes", r.maxBytes());
            rows.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("file", rules.file() == null ? "" : rules.file().toString());
        out.put("fileTime", set.fileTime());
        out.put("loadedAt", set.loadedAt());
        out.put("error", rules.lastError());
        out.put("rules", rows);
        return ResponseEntity.ok(out);
    }

    /**
     * @param req the request
     * @return the reload's result
     */
    @PostMapping(BASE + "/rules/reload")
    @ResponseBody
    public ResponseEntity<Object> reload(HttpServletRequest req) {
        String who = auth.who(req);
        if (who == null) {
            return denied();
        }
        String err = broker.reloadRules("admin " + who);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", err == null);
        m.put("error", err);
        return ResponseEntity.ok(m);
    }

    /**
     * May this sign-in publish or subscribe this topic? Answered with the matching rule.
     * @param body {"kind": "person"|"service", "subject", "roles": [], "groups": [], "app", "action": "publish"|"subscribe", "topic"}
     * @param req the request
     * @return {allowed, rule, reason}
     */
    @PostMapping(path = BASE + "/rules/test", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Object> test(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        if (auth.who(req) == null) {
            return denied();
        }
        boolean service = "service".equals(body.get("kind"));
        String subject = String.valueOf(body.getOrDefault("subject", "someone"));
        Principal p = new Principal(service ? Principal.Kind.SERVICE : Principal.Kind.PERSON, service ? "service" : "test", subject, set(body.get("roles")),
                set(body.get("groups")), body.get("app") instanceof String a ? a : null, 0, "test");
        String topic = String.valueOf(body.get("topic"));
        boolean pub = !"subscribe".equals(body.get("action"));
        Topics.ChannelRef ref = Topics.channelOf(topic);
        Map<String, Object> out = new LinkedHashMap<>();
        if (ref == null) {
            out.put("allowed", false);
            out.put("reason", "a topic begins with me. or group.<name>.");
        } else if (ref.kind() == Topics.Kind.GROUP && !service && !p.groups().contains(ref.group())) {
            out.put("allowed", false);
            out.put("reason", "not a member of group " + ref.group());
        } else {
            Rules.Decision d = pub ? rules.mayPublish(p, topic) : rules.maySubscribe(p, topic);
            out.put("allowed", d.allowed());
            out.put("rule", d.rule() == null ? null : d.rule().index() + 1);
            out.put("reason", d.reason());
        }
        return ResponseEntity.ok(out);
    }

    /**
     * The live tail, newest first; data masked unless the topic is listed in the settings. Opening it is audited once per session.
     * @param after only entries numbered above this
     * @param pattern only topics matching this pattern (empty: all)
     * @param req the request
     * @return the entries
     */
    @GetMapping(BASE + "/tail")
    @ResponseBody
    public ResponseEntity<Object> tail(@RequestParam(name = "after", defaultValue = "0") long after,
            @RequestParam(name = "pattern", defaultValue = "") String pattern, HttpServletRequest req) {
        String who = auth.who(req);
        if (who == null) {
            return denied();
        }
        if (tailOpenedBy.add(who)) {
            audit.write("admin.tail", Map.of("admin", who));
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Tail.Entry e : tail.since(after)) {
            if (!pattern.isEmpty() && !Topics.matches(pattern, e.topic())) {
                continue;
            }
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("n", e.n());
            r.put("time", e.time());
            r.put("channel", e.channel());
            r.put("topic", e.topic());
            r.put("kind", e.kind() == null ? "" : e.kind());
            r.put("source", e.source());
            r.put("bytes", e.bytes());
            r.put("receivers", e.receivers());
            r.put("data", e.data() != null ? e.data() : Map.of("$masked", true, "reason", "tail"));
            rows.add(r);
        }
        return ResponseEntity.ok(rows);
    }

    private static Set<String> set(Object o) {
        Set<String> out = new LinkedHashSet<>();
        if (o instanceof List<?> l) {
            l.forEach(x -> out.add(String.valueOf(x)));
        } else if (o instanceof String s) {
            for (String x : s.split("[\\s,]+")) {
                if (!x.isEmpty()) {
                    out.add(x);
                }
            }
        }
        return out;
    }

    private ResponseEntity<Object> denied() {
        return ResponseEntity.status(401).body(Map.of("error", auth.configured() ? "sign in first" : "admin sign-in is not configured"));
    }

    private static Map<String, Object> fields(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }
}
