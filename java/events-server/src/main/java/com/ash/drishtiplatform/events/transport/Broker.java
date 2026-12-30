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
package com.ash.drishtiplatform.events.transport;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.ash.drishtiplatform.events.Version;
import com.ash.drishtiplatform.events.admin.Tail;
import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.channel.Channel;
import com.ash.drishtiplatform.events.channel.ChannelStore;
import com.ash.drishtiplatform.events.channel.Dedupe;
import com.ash.drishtiplatform.events.channel.Fanout;
import com.ash.drishtiplatform.events.channel.Hlc;
import com.ash.drishtiplatform.events.channel.StoredMessage;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.health.Health;
import com.ash.drishtiplatform.events.health.HealthCheck;
import com.ash.drishtiplatform.events.person.Switches;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.protocol.Topics;
import com.ash.drishtiplatform.events.rules.Rules;
import com.ash.drishtiplatform.events.security.AuthException;
import com.ash.drishtiplatform.events.security.Principal;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TokenVerifier;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * The events contract v1 on this server: sign-in at hello, channels by topic prefix, publish and subscribe, retained values, replay,
 * idempotent publishes, the people's switches, limits, and the housekeeping (hello timeout, token expiry, slow clients, idle channels).
 */
public final class Broker implements HealthCheck {

    private static final Logger LOG = LoggerFactory.getLogger(Broker.class);
    private static final List<String> CAN = List.of("publish", "retained", "replay", "batch", "hlc");
    /** The source the server writes on its own messages. */
    public static final String SERVER_SOURCE = "drishti-events";

    private final EventsProperties props;
    private final ChannelStore channels;
    private final Rules rules;
    private final TokenVerifier tokens;
    private final Registry registry;
    private final Switches switches;
    private final Audit audit;
    private final EventsMetrics metrics;
    private final Tail tail;
    private final LongSupplier clock;
    private final Dedupe dedupe = new Dedupe();
    private final Hlc hlc;
    private final Map<String, Connection> connections = new ConcurrentHashMap<>();
    private final Map<String, Resume> sessions = new ConcurrentHashMap<>();
    private final ConnectionCounts counts;
    private final AtomicLong ids = new AtomicLong();
    private final String run = Long.toString(System.currentTimeMillis(), 36);
    private volatile boolean stopping;

    private record Resume(String personKey, long until) {
    }

    /** What the handshake found. @param origin the Origin header @param app the app it names @param service a service signed in by key @param serviceKeyRefused a key was given and refused @param bearer a token from the sub-protocol @param insecure ws:// while not allowed * @param address the client's address (the TCP peer, or as forwarded by a trusted proxy)
     */
    public record Handshake(String origin, EventsProperties.App app, EventsProperties.Service service, boolean serviceKeyRefused, String bearer,
            boolean insecure, String address) {
    }

    /**
     * @param props settings
     * @param channels channels
     * @param rules rules
     * @param tokens token checks
     * @param registry apps and services
     * @param switches the people's switches
     * @param audit audit trail
     * @param metrics metrics
     * @param tail the admin's live tail
     * @param clock ms
     */
    public Broker(EventsProperties props, ChannelStore channels, Rules rules, TokenVerifier tokens, Registry registry, Switches switches, Audit audit,
            EventsMetrics metrics, Tail tail, LongSupplier clock) {
        this.props = props;
        this.channels = channels;
        this.rules = rules;
        this.tokens = tokens;
        this.registry = registry;
        this.switches = switches;
        this.audit = audit;
        this.metrics = metrics;
        this.tail = tail;
        this.clock = clock;
        this.hlc = new Hlc(clock);
        EventsProperties.Limits l = props.limits();
        this.counts = new ConnectionCounts(l.unauthenticatedConnections(), l.unauthenticatedConnectionsPerAddress(), l.connections(), l.connectionsPerPerson());
    }

    // ---------------------------------------------------------------- connections

    /**
     * A socket opened.
     * @param session the session
     * @param hs what the handshake found
     * @return the connection
     */
    public Connection open(jakarta.websocket.Session session, Handshake hs) {
        session.setMaxTextMessageBufferSize(props.limits().frameBytes());
        session.setMaxIdleTimeout(props.protocol().idleTimeoutMs());
        return open(new WsSink(session), hs);
    }

    /**
     * Opens a connection over any transport; the caller then feeds its frames to {@link #onText}.
     * @param sink where its frames go
     * @param hs what the handshake (or the stream's request) found
     * @return the connection
     */
    public Connection open(Sink sink, Handshake hs) {
        EventsProperties.Limits l = props.limits();
        Connection c = new Connection("c-" + run + "-" + Long.toString(ids.incrementAndGet(), 36), sink, hs.origin(),
                hs.app() == null ? null : hs.app().id(), clock, metrics, l.queueFrames(), l.queueBytes());
        c.address(hs.address());
        c.frameRate(new RateLimiter(l.framesPerSecond(), l.framesBurst(), clock.getAsLong()));
        c.start();
        connections.put(c.id(), c);
        boolean placed = counts.tryPending(c.address());
        if (placed) {
            c.holdPending();
        }
        if (stopping) {
            c.closeAfter(1001, Frames.bye(Frames.RESTART, "the server is stopping", restartPause()));
        } else if (hs.insecure()) {
            refuse(c, "insecure", Frames.FORBIDDEN, "this server takes wss:// only", Frames.CLOSE_FORBIDDEN);
        } else if (hs.serviceKeyRefused()) {
            refuse(c, "service-key", Frames.AUTH_REQUIRED, "the service key is not known", Frames.CLOSE_AUTH);
        } else if (hs.origin() == null && hs.service() == null && !props.allowMissingOrigin()) {
            refuse(c, "origin", Frames.FORBIDDEN, "no Origin header: only a service key may connect without one", Frames.CLOSE_FORBIDDEN);
        } else if (!placed) {
            refuse(c, "limit-unauthenticated", Frames.LIMIT_CONNECTIONS, "the server has " + l.unauthenticatedConnections()
                    + " connections that have not signed in (at most "
                    + l.unauthenticatedConnectionsPerAddress() + " from one address)", Frames.CLOSE_TOO_FAST);
        }
        return c;
    }

    /** @param c a closed connection */
    public void closed(Connection c) {
        if (connections.remove(c.id()) == null) {
            return;
        }
        release(c);
        c.closeNow(1000, "");
        for (Connection.Sub s : c.subs().values()) {
            leave(c, s.channel());
        }
        Principal p = c.principal();
        if (p != null) {
            audit.write("close", fields("connection", c.id(), "person", p.shortHash(), "app", c.app(), "sent", c.sent(), "dropped", c.dropped()));
        }
    }

    /** Gives back the places a connection holds in the counts (each once). */
    private void release(Connection c) {
        if (c.dropPending()) {
            counts.releasePending(c.address());
        }
        if (c.dropSigned()) {
            counts.releaseSigned(c.signedPerson());
        }
    }

    private void refuse(Connection c, String reason, String code, String detail, int closeCode) {
        metrics.connectionRefused(reason);
        audit.write("refused", fields("connection", c.id(), "reason", reason, "origin", c.origin(), "detail", detail, "address", c.address()));
        c.closeAfter(closeCode, Frames.bye(code, detail, closeCode == Frames.CLOSE_AUTH ? 2000 : -1));
    }

    /**
     * A text message arrived: one frame or a batch.
     * @param c the connection
     * @param text the text
     * @param hs the handshake
     */
    public void onText(Connection c, String text, Handshake hs) {
        if (c.closing()) {
            return;
        }
        if (text.length() > props.limits().frameBytes()) {
            c.closeAfter(Frames.CLOSE_BAD_FRAME, Frames.bye(Frames.LIMIT_SIZE, "the frame is larger than " + props.limits().frameBytes() + " bytes", -1));
            return;
        }
        JsonNode root;
        try {
            root = Frames.JSON.readTree(text);
        } catch (Exception e) {
            c.closeAfter(Frames.CLOSE_BAD_FRAME, Frames.bye(Frames.BAD_FRAME, "not JSON", -1));
            return;
        }
        if (root != null && root.isArray()) {
            for (JsonNode f : root) {
                frame(c, f, hs);
            }
        } else {
            frame(c, root, hs);
        }
    }

    private void frame(Connection c, JsonNode f, Handshake hs) {
        if (c.closing()) {
            return;
        }
        c.countReceived();
        metrics.framesIn(1);
        if (!c.takeFrame(clock.getAsLong())) {
            metrics.refused(Frames.LIMIT_RATE);
            audit.write("refused", fields("connection", c.id(), "reason", "frame-rate", "origin", c.origin(), "address", c.address()));
            c.closeAfter(Frames.CLOSE_TOO_FAST, Frames.bye(Frames.LIMIT_RATE, "more than " + props.limits().framesPerSecond() + " frames a second", 5000));
            return;
        }
        if (f == null || !f.isObject() || !f.path("t").isTextual()) {
            c.closeAfter(Frames.CLOSE_BAD_FRAME, Frames.bye(Frames.BAD_FRAME, "not a frame", -1));
            return;
        }
        String t = f.get("t").asText();
        if (c.principal() == null) {
            if ("hello".equals(t)) {
                hello(c, f, hs);
            } else {
                c.closeAfter(Frames.CLOSE_AUTH, Frames.bye(Frames.AUTH_REQUIRED, "hello first", 2000));
            }
            return;
        }
        try {
            switch (t) {
                case "sub" -> sub(c, f);
                case "unsub" -> unsub(c, f);
                case "pub" -> pub(c, f);
                case "replay" -> replay(c, f);
                case "auth" -> auth(c, f);
                case "ping" -> c.send(Frames.frame("pong").put("ts", f.path("ts").asLong()).put("time", clock.getAsLong()));
                case "req" -> {
                    ObjectNode r = Frames.frame("res");
                    r.set("re", f.get("id"));
                    r.putObject("error").put("code", Frames.NO_RESPONDER).put("detail", "this server does not answer requests");
                    c.send(r);
                }
                case "bye" -> c.closeAfter(Frames.CLOSE_NORMAL, null);
                case "hello", "cancel" -> {
                    // a second hello or a cancel: nothing to do
                }
                default -> metrics.unknownFrame();
            }
        } catch (RuntimeException e) {
            LOG.warn("frame {} on connection {} failed: {}", t, c.id(), e.toString());
            c.send(Frames.err(f.get("id"), Frames.INTERNAL, "the server could not handle this frame", true));
        }
    }

    // ---------------------------------------------------------------- hello and auth

    private void hello(Connection c, JsonNode f, Handshake hs) {
        if (f.path("v").asInt(0) != Frames.VERSION) {
            c.closeAfter(Frames.CLOSE_BAD_FRAME, Frames.bye(Frames.VERSION_CODE, "this server speaks version 1", -1));
            return;
        }
        Principal p;
        String app;
        if (hs.service() != null) {
            p = new Principal(Principal.Kind.SERVICE, "service", hs.service().name(), java.util.Set.of(), java.util.Set.of(), null, 0, "service-key");
            app = hs.service().name();
        } else {
            String token = f.path("token").isTextual() ? f.get("token").asText() : hs.bearer();
            try {
                p = tokens.verify(token);
            } catch (AuthException e) {
                refuse(c, "token", e.code(), e.getMessage(), Frames.CLOSE_AUTH);
                return;
            }
            if (hs.app() != null) {
                app = hs.app().id();
                if ("ticket".equals(p.via()) && !hs.app().realm().equals(p.realm())) {
                    refuse(c, "realm", Frames.AUTH_REQUIRED, "the ticket belongs to another realm than this application", Frames.CLOSE_AUTH);
                    return;
                }
            } else {
                app = p.app() != null ? p.app() : "unknown";
            }
        }
        EventsProperties.Limits l = props.limits();
        // the caps are checked and taken in one step (no count of the open connections that two hellos could both pass)
        String pk = p.isPerson() ? p.personKey() : null;
        String full = counts.trySigned(pk);
        if ("server".equals(full)) {
            refuse(c, "limit-server", Frames.LIMIT_CONNECTIONS, "the server has " + l.connections() + " connections", Frames.CLOSE_TOO_FAST);
            return;
        }
        if ("person".equals(full)) {
            refuse(c, "limit-person", Frames.LIMIT_CONNECTIONS, "this person has " + l.connectionsPerPerson() + " connections", Frames.CLOSE_TOO_FAST);
            return;
        }
        c.holdSigned(pk);
        if (c.dropPending()) {
            counts.releasePending(c.address());
        }
        if (connections.get(c.id()) != c) {
            // closed while signing in: give the place back
            release(c);
            return;
        }
        long now = clock.getAsLong();
        String asked = f.path("session").asText(null);
        Resume r = asked == null ? null : sessions.get(asked);
        boolean resumed = r != null && r.personKey().equals(p.personKey()) && r.until() > now;
        String sid = resumed ? asked : "s-" + UUID.randomUUID();
        sessions.put(sid, new Resume(p.personKey(), now + props.delivery().sessionMinutes() * 60_000L));
        c.signedIn(p, app, sid, new RateLimiter(l.publishPerSecond(), l.publishBurst(), now));
        if (p.isPerson()) {
            c.switches(switches.state(p));
        }
        ObjectNode w = Frames.frame("welcome").put("v", Frames.VERSION).put("session", sid).put("time", now)
                .put("heartbeatMs", props.protocol().heartbeatMs());
        ArrayNode can = w.putArray("can");
        CAN.forEach(can::add);
        w.putObject("limits").put("frameBytes", l.frameBytes()).put("subs", l.subs()).put("publishPerSecond", l.publishPerSecond());
        if (p.expiresAt() > 0) {
            w.put("tokenExpiresAt", p.expiresAt());
        }
        w.put("resumed", resumed);
        w.put("server", Version.SERVER);
        c.send(w);
        audit.write("connect", fields("connection", c.id(), "person", p.shortHash(), "via", p.via(), "app", app, "origin", c.origin(), "address", c.address(), "resumed", resumed));
    }

    private void auth(Connection c, JsonNode f) {
        Principal old = c.principal();
        if (!old.isPerson()) {
            return;
        }
        Principal p;
        try {
            p = tokens.verify(f.path("token").asText(null));
        } catch (AuthException e) {
            c.send(Frames.err(null, e.code(), e.getMessage(), true));
            return;
        }
        if (!p.personKey().equals(old.personKey())) {
            refuse(c, "token-person", Frames.AUTH_REQUIRED, "the fresh token names another person", Frames.CLOSE_AUTH);
            return;
        }
        c.refreshed(p);
        c.switches(switches.state(p));
        recheck(c);
        c.send(Frames.frame("auth").put("expiresAt", p.expiresAt()));
    }

    /** Drops the subscriptions a connection may no longer hold (groups, rules). */
    private void recheck(Connection c) {
        Principal p = c.principal();
        for (Connection.Sub s : new ArrayList<>(c.subs().values())) {
            String why = subscribeRefusal(p, s.pattern());
            if (why != null) {
                c.subs().remove(s.id());
                leave(c, s.channel());
                c.send(Frames.err(s.idNode(), Frames.FORBIDDEN, why, false));
            }
        }
    }

    // ---------------------------------------------------------------- channels

    private String channelKey(Principal p, Topics.ChannelRef ref) {
        return ref.kind() == Topics.Kind.ME ? "me:" + p.personKey() : "group." + ref.group();
    }

    private String channelDisplay(Channel ch) {
        return ch.key().startsWith("me:") ? "me:" + Principal.shortHash(ch.key().substring(3)) : ch.key();
    }

    private void leave(Connection c, Channel ch) {
        boolean still = c.subs().values().stream().anyMatch(s -> s.channel() == ch);
        if (!still) {
            ch.subscribers().remove(c);
        }
    }

    /** @return null when allowed, else the reason (topic shape, groups, rules) */
    private String subscribeRefusal(Principal p, String pattern) {
        Topics.ChannelRef ref = Topics.channelOf(pattern);
        if (ref == null) {
            return "a pattern begins with me. or group.<name>.";
        }
        if (!p.isPerson()) {
            return "a service only publishes";
        }
        if (ref.kind() == Topics.Kind.GROUP && !p.groups().contains(ref.group())) {
            return "not a member of group " + ref.group();
        }
        if (pattern.startsWith(Topics.RESERVED_PREFIX)) {
            return null;
        }
        Rules.Decision d = rules.maySubscribe(p, pattern);
        return d.allowed() ? null : d.reason();
    }

    private void sub(Connection c, JsonNode f) {
        JsonNode idNode = f.get("id");
        String id = idNode == null ? "" : idNode.asText();
        String pattern = f.path("topic").asText("");
        EventsProperties.Limits l = props.limits();
        Principal p = c.principal();
        if (!Topics.isPattern(pattern, l.topicLength(), l.topicSegments()) || Topics.channelOf(pattern) == null) {
            c.send(Frames.err(idNode, Frames.TOPIC_INVALID, "a pattern begins with me. or group.<name>. (at most " + l.topicLength() + " characters, "
                    + l.topicSegments() + " segments)", false));
            return;
        }
        String why = subscribeRefusal(p, pattern);
        if (why != null) {
            audit.write("refused", fields("connection", c.id(), "reason", "subscribe", "person", p.shortHash(), "detail", why));
            c.send(Frames.err(idNode, Frames.FORBIDDEN, why, false));
            return;
        }
        if (!c.subs().containsKey(id) && c.subs().size() >= l.subs()) {
            c.send(Frames.err(idNode, Frames.LIMIT_SUBS, "at most " + l.subs() + " subscriptions", false));
            return;
        }
        long now = clock.getAsLong();
        Topics.ChannelRef ref = Topics.channelOf(pattern);
        Channel ch = channels.channel(channelKey(p, ref), ref.stream(), now);
        Switches.State st = c.switches();
        boolean receive = st == null || st.receive();
        long receiveSince = st == null ? 0 : st.receiveSince();
        JsonNode after = f.path("after").path(ch.stream());
        ch.locked(() -> {
            Connection.Sub old = c.subs().put(id, new Connection.Sub(id, idNode, pattern, ch));
            if (old != null && old.channel() != ch) {
                leave(c, old.channel());
            }
            ch.subscribers().add(c);
            ObjectNode subd = Frames.frame("subd");
            subd.set("id", idNode);
            subd.putObject("streams").putObject(ch.stream()).put("epoch", ch.epoch()).put("seq", ch.seq()).put("at", hlc.next());
            boolean recovered = true;
            List<StoredMessage> missed = List.of();
            if (after.isObject()) {
                JsonNode ep = after.get("epoch");
                boolean sameEpoch = ep == null || ep.isNull() || ch.epoch().equals(ep.asText());
                List<StoredMessage> since = sameEpoch ? ch.since(after.path("seq").asLong(0), now) : null;
                if (since == null) {
                    recovered = false;
                } else {
                    missed = since;
                }
            }
            subd.put("recovered", recovered);
            c.send(subd);
            for (StoredMessage m : missed) {
                if (Topics.matches(pattern, m.topic()) && (receive || Topics.SWITCH_TOPIC.equals(m.topic())) && m.at() >= receiveSince) {
                    queueAgain(c, ch.stream(), m, "replayed");
                }
            }
            if (f.path("retained").asBoolean(false)) {
                for (StoredMessage m : ch.retained(pattern)) {
                    if (receive || Topics.SWITCH_TOPIC.equals(m.topic())) {
                        queueAgain(c, ch.stream(), m, "retained");
                    }
                }
            }
            return null;
        });
    }

    /**
     * A stored message sent again (replayed or retained) waits as a message, not as a control frame: a slow client loses it to the
     * queue's limits (with a gap) instead of the server holding every copy.
     */
    private static void queueAgain(Connection c, String stream, StoredMessage m, String mark) {
        c.enqueueMessage(Frames.text(m.frame().deepCopy().put(mark, true)), stream, m.seq(), m.retainKey(), 0);
    }

    private void unsub(Connection c, JsonNode f) {
        Connection.Sub s = c.subs().remove(f.path("id").asText(""));
        if (s != null) {
            leave(c, s.channel());
        }
    }

    private void pub(Connection c, JsonNode f) {
        JsonNode idNode = f.get("id");
        String id = idNode == null ? "" : idNode.asText("");
        String topic = f.path("topic").asText("");
        Principal p = c.principal();
        EventsProperties.Limits l = props.limits();
        long now = clock.getAsLong();
        if (id.isEmpty() || id.length() > 64) {
            refusePub(c, idNode, Frames.BAD_FRAME, "a publish needs an id of at most 64 characters", false);
            return;
        }
        if (!c.takeRate(now)) {
            refusePub(c, idNode, Frames.LIMIT_RATE, "at most " + l.publishPerSecond() + " publishes a second", true);
            if (c.refusedInRow() >= l.refusedBeforeClose()) {
                c.closeAfter(Frames.CLOSE_TOO_FAST, Frames.bye(Frames.LIMIT_RATE, "too many publishes", 5000));
            }
            return;
        }
        Topics.ChannelRef ref = Topics.isTopic(topic, l.topicLength(), l.topicSegments()) ? Topics.channelOf(topic) : null;
        if (ref == null) {
            refusePub(c, idNode, Frames.TOPIC_INVALID, "a topic begins with me. or group.<name>. (at most " + l.topicLength() + " characters, "
                    + l.topicSegments() + " segments)", false);
            return;
        }
        if (topic.startsWith(Topics.RESERVED_PREFIX)) {
            refusePub(c, idNode, Frames.FORBIDDEN, "topics under " + Topics.RESERVED_PREFIX + " belong to the server", false);
            return;
        }
        if (!p.isPerson() && ref.kind() == Topics.Kind.ME) {
            refusePub(c, idNode, Frames.TOPIC_INVALID, "a service has no channel of its own: publish to group.<name>.", false);
            return;
        }
        if (p.isPerson() && ref.kind() == Topics.Kind.GROUP && !p.groups().contains(ref.group())) {
            refusePub(c, idNode, Frames.FORBIDDEN, "not a member of group " + ref.group(), false);
            return;
        }
        Switches.State st = c.switches();
        if (p.isPerson() && st != null && !st.share()) {
            refusePub(c, idNode, Frames.SHARE_OFF, st.shareLock() != null ? st.shareLock() : "SHARE is off for this person", false);
            return;
        }
        Rules.Decision d = rules.mayPublish(p, topic);
        if (!d.allowed()) {
            audit.write("refused", fields("connection", c.id(), "reason", "publish", "person", p.shortHash(), "detail", d.reason()));
            refusePub(c, idNode, Frames.FORBIDDEN, d.reason(), false);
            return;
        }
        JsonNode data = f.has("data") ? f.get("data") : Frames.JSON.nullNode();
        int dataBytes = Frames.bytes(data);
        int max = d.rule().maxBytes() > 0 ? Math.min(d.rule().maxBytes(), l.dataBytes()) : l.dataBytes();
        if (dataBytes > max) {
            refusePub(c, idNode, Frames.LIMIT_SIZE, "data is at most " + max + " bytes", false);
            return;
        }
        JsonNode meta = f.get("meta");
        if (meta != null && Frames.bytes(meta) > l.metaBytes()) {
            refusePub(c, idNode, Frames.LIMIT_SIZE, "meta is at most " + l.metaBytes() + " bytes", false);
            return;
        }
        Channel ch = channels.channel(channelKey(p, ref), ref.stream(), now);
        if (dedupe.first(ch.key() + '\u0001' + id, now)) {
            String key = f.hasNonNull("key") ? f.get("key").asText() : null;
            String kind = f.hasNonNull("kind") ? f.get("kind").asText() : null;
            long time = f.path("time").isNumber() ? f.get("time").asLong() : now;
            publish(ch, id, topic, data, key, kind, meta, time, c.app(), d.rule().retain(), dataBytes);
            metrics.accepted();
        }
        if (!f.path("ack").isBoolean() || f.get("ack").asBoolean()) {
            ObjectNode ok = Frames.frame("ok");
            ok.set("id", idNode);
            c.send(ok);
        }
    }

    private void refusePub(Connection c, JsonNode idNode, String code, String detail, boolean retry) {
        metrics.refused(code);
        c.send(Frames.err(idNode, code, detail, retry));
    }

    private Channel.Published publish(Channel ch, String id, String topic, JsonNode data, String key, String kind, JsonNode meta, long time, String source,
            boolean retain, int dataBytes) {
        long now = clock.getAsLong();
        Channel.Published pub = ch.publish(seq -> {
            ObjectNode m = Frames.frame("msg").put("id", id).put("topic", topic).put("stream", ch.stream()).put("seq", seq);
            m.set("data", data);
            m.put("time", time).put("source", source == null ? "unknown" : source);
            if (key != null) {
                m.put("key", key);
            }
            if (kind != null) {
                m.put("kind", kind);
            }
            if (meta != null && !meta.isNull()) {
                m.set("meta", meta);
            }
            m.put("hlc", hlc.next());
            return new StoredMessage(m, Frames.text(m), topic, key, seq, now, dataBytes);
        }, retain, Fanout.LOCAL, now);
        boolean show = props.admin().tailShowDataTopics().stream().anyMatch(pt -> Topics.matches(pt, topic));
        tail.add(now, channelDisplay(ch), topic, kind, source, dataBytes, pub.receivers(), show ? data : null);
        return pub;
    }

    private void replay(Connection c, JsonNode f) {
        String stream = f.path("stream").asText("");
        Principal p = c.principal();
        long from = f.path("from").asLong(0);
        long to = f.path("to").asLong(from);
        Channel ch = null;
        if ("me".equals(stream) && p.isPerson()) {
            ch = channels.find("me:" + p.personKey());
        } else if (stream.startsWith("group.") && p.isPerson() && p.groups().contains(stream.substring(6))) {
            ch = channels.find(stream);
        }
        JsonNode ep = f.get("epoch");
        List<StoredMessage> list = ch == null || (ep != null && !ep.isNull() && !ch.epoch().equals(ep.asText())) ? null : ch.since(from - 1, clock.getAsLong());
        if (list == null) {
            c.send(Frames.frame("gap").put("stream", stream).put("from", from).put("to", to).put("recoverable", false));
            return;
        }
        Switches.State st = c.switches();
        for (StoredMessage m : list) {
            if (m.seq() > to) {
                break;
            }
            boolean wanted = c.subs().values().stream().anyMatch(s -> Topics.matches(s.pattern(), m.topic()));
            if (wanted && (st == null || st.receive() || Topics.SWITCH_TOPIC.equals(m.topic())) && (st == null || m.at() >= st.receiveSince())) {
                queueAgain(c, ch.stream(), m, "replayed");
            }
        }
    }

    // ---------------------------------------------------------------- switches

    /**
     * A person's switches changed: their connections apply it at once and the server publishes the new state on the person's own channel
     * (topic {@value Topics#SWITCH_TOPIC}, retained), so every application of the person can show it.
     * @param p the person
     * @param state the switches in force
     */
    public void switchesChanged(Principal p, Switches.State state) {
        for (Connection c : connections.values()) {
            Principal cp = c.principal();
            if (cp != null && cp.personKey().equals(p.personKey())) {
                c.switches(switches.state(cp));
            }
        }
        long now = clock.getAsLong();
        Channel ch = channels.channel("me:" + p.personKey(), "me", now);
        ObjectNode data = state.json();
        publish(ch, "sw-" + UUID.randomUUID(), Topics.SWITCH_TOPIC, data, null, "switch", null, now, SERVER_SOURCE, true, Frames.bytes(data));
        audit.write("switches", fields("person", p.shortHash(), "share", state.share(), "receive", state.receive()));
    }

    // ---------------------------------------------------------------- housekeeping

    /** Every second: hello timeouts, token expiry, slow clients. */
    public void tick() {
        long now = clock.getAsLong();
        EventsProperties.Protocol pr = props.protocol();
        for (Connection c : connections.values()) {
            if (c.closed()) {
                continue;
            }
            Principal p = c.principal();
            if (p == null) {
                if (now - c.openedAt() > pr.helloTimeoutMs()) {
                    metrics.connectionRefused("no-hello");
                    c.closeAfter(Frames.CLOSE_NO_HELLO, Frames.bye(Frames.AUTH_REQUIRED, "no hello within " + pr.helloTimeoutMs() + " ms", 2000));
                }
                continue;
            }
            if (p.expiresAt() > 0) {
                if (now >= p.expiresAt()) {
                    audit.write("close", fields("connection", c.id(), "person", p.shortHash(), "reason", "token expired"));
                    c.closeAfter(Frames.CLOSE_AUTH, Frames.bye(Frames.AUTH_EXPIRED, "the token has expired", 0));
                    continue;
                } else if (!c.authNeedSent() && now >= p.expiresAt() - pr.authNeedSeconds() * 1000L) {
                    c.markAuthNeedSent();
                    c.send(Frames.frame("auth").put("need", true));
                }
            }
            c.sink().heartbeat(now);
            if (c.isSlow(now, props.limits().slowCloseMs())) {
                metrics.slowClose();
                audit.write("close", fields("connection", c.id(), "person", p.shortHash(), "reason", "slow"));
                c.closeNow(1008, "slow: took nothing for " + props.limits().slowCloseMs() + " ms");
            }
        }
    }

    /** Every ten seconds: forgotten publish ids, the rings by age, idle channels, old sessions, a changed rules file. */
    public void sweep() {
        long now = clock.getAsLong();
        dedupe.forgetBefore(now - props.delivery().dedupeMs());
        sessions.values().removeIf(r -> r.until() < now);
        java.util.Set<String> live = new java.util.HashSet<>();
        for (Connection c : connections.values()) {
            Principal p = c.principal();
            if (p != null && p.isPerson()) {
                live.add("me:" + p.personKey());
                p.groups().forEach(g -> live.add("group." + g));
            }
        }
        long idleMs = props.delivery().retainIdleMinutes() * 60_000L;
        for (Channel ch : channels.all()) {
            ch.trimRing(now);
            if (live.contains(ch.key())) {
                ch.touch(now);
            }
        }
        channels.dropIdle(ch -> now - ch.lastActive() > idleMs);
        if (props.rulesCheckSeconds() > 0 && rules.fileChanged()) {
            reloadRules("file changed");
        }
    }

    /**
     * Reloads the rules and drops subscriptions they no longer allow.
     * @param why words for the audit
     * @return null when loaded, else the error
     */
    public String reloadRules(String why) {
        String err = rules.reload();
        audit.write("rules.reload", fields("why", why, "ok", err == null, "rules", rules.current().rules().size(), "error", err));
        if (err == null) {
            connections.values().stream().filter(c -> c.principal() != null).forEach(this::recheck);
        } else {
            LOG.warn("rules not reloaded: {}", err);
        }
        return err;
    }

    /** A planned stop: every client hears bye restart with a jittered pause, then the sockets close. */
    public void shutdown() {
        stopping = true;
        for (Connection c : connections.values()) {
            c.closeAfter(1001, Frames.bye(Frames.RESTART, "the server is restarting", restartPause()));
        }
    }

    private static int restartPause() {
        return 1000 + ThreadLocalRandom.current().nextInt(4000);
    }

    // ---------------------------------------------------------------- admin

    /**
     * @param session a session id named in a welcome
     * @return the open Server-Sent Events connection signed in with it, or null
     */
    public Connection streamBySession(String session) {
        for (Connection c : connections.values()) {
            if (!c.closed() && c.sink() instanceof SseSink && session.equals(c.sessionId())) {
                return c;
            }
        }
        return null;
    }

    /** @return the settings */
    public EventsProperties props() {
        return props;
    }

    /** @return the open connections */
    public Collection<Connection> connections() {
        return connections.values();
    }

    /**
     * Closes connections by id or by person hash.
     * @param id a connection id, or null
     * @param person a person's short hash, or null
     * @return how many were closed
     */
    public int adminClose(String id, String person) {
        int n = 0;
        for (Connection c : connections.values()) {
            Principal p = c.principal();
            boolean hit = (id != null && id.equals(c.id())) || (person != null && p != null && person.equals(p.shortHash()));
            if (hit) {
                c.closeAfter(Frames.CLOSE_FORBIDDEN, Frames.bye(Frames.FORBIDDEN, "closed by an administrator", -1));
                n++;
            }
        }
        return n;
    }

    /** @return the channels */
    public ChannelStore channels() {
        return channels;
    }

    /**
     * @param ch a channel
     * @return its display name (a person's channel by hash)
     */
    public String display(Channel ch) {
        return channelDisplay(ch);
    }

    /** @return publish ids remembered */
    public int dedupeSize() {
        return dedupe.size();
    }

    @Override
    public String name() {
        return "transport";
    }

    @Override
    public Health health() {
        long now = clock.getAsLong();
        int n = connections.size();
        int max = props.limits().connections();
        if (stopping) {
            return Health.down("stopping", now);
        }
        return n >= max ? Health.degraded(n + " of " + max + " connections: new ones are refused", now)
                : Health.up(n + " connections, " + channels.all().size() + " channels, epoch " + channels.epoch(), now);
    }

    static Map<String, Object> fields(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    /** @return the fan-out health: queued frames over all connections */
    public HealthCheck fanoutHealth() {
        return new HealthCheck() {
            @Override
            public String name() {
                return "fanout";
            }

            @Override
            public Health health() {
                long now = clock.getAsLong();
                int queued = connections.values().stream().mapToInt(Connection::queued).sum();
                return Health.up("one node; " + queued + " frames waiting over all connections", now);
            }
        };
    }
}
